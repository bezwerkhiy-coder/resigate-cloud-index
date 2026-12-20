package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// WebRTCSFUConfig configures the lightweight, zero-bloat StageWebRTC_SFU bridge (TURN + DTLS/ICE timings).
// Strictly gated OFF on LowRAMMode Android TVs so TV memory ceiling (56 MiB Go heap) is never taxed.
type WebRTCSFUConfig struct {
	TurnServerAddr string
	ChannelID      uint16
}

// WebRTCSFUSlot implements a lightweight lazy WebRTC DataChannel-like UDP/TURN ChannelData transport
// without heavy video codecs. Allocates zero memory until dialed and fails fast on LowRAMMode devices.
type WebRTCSFUSlot struct {
	id        uint64
	cfg       WebRTCSFUConfig
	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
	alive     atomic.Bool
	doneCh    chan struct{}
	closeOnce sync.Once
}

// NewWebRTCSFUSlot constructs the SFU/TURN slot ONLY when lowRam is false (smartphone tier).
func NewWebRTCSFUSlot(cfg WebRTCSFUConfig, lowRam bool) (*WebRTCSFUSlot, error) {
	if lowRam {
		return nil, errors.New("webrtc_sfu: strictly disabled in LowRAMMode (Android TV)")
	}
	srv := strings.TrimSpace(cfg.TurnServerAddr)
	if srv == "" {
		return nil, errors.New("webrtc_sfu: empty TURN/SFU server address")
	}
	if cfg.ChannelID == 0 {
		cfg.ChannelID = 0x4001
	}
	cfg.TurnServerAddr = srv
	slot := &WebRTCSFUSlot{
		id:     NextSlotID(),
		cfg:    cfg,
		doneCh: make(chan struct{}),
	}
	slot.alive.Store(true)
	return slot, nil
}

func (w *WebRTCSFUSlot) ID() uint64            { return w.id }
func (w *WebRTCSFUSlot) MTU() int              { return 1200 }
func (w *WebRTCSFUSlot) ProtocolBadge() string { return "webrtc_sfu" }
func (w *WebRTCSFUSlot) TransportKind() string { return "webrtc_sfu" }
func (w *WebRTCSFUSlot) Endpoint() string      { return w.cfg.TurnServerAddr }
func (w *WebRTCSFUSlot) Stats() (uint64, uint64) {
	return w.txBytes.Load(), w.rxBytes.Load()
}
func (w *WebRTCSFUSlot) Alive() bool          { return w.alive.Load() }
func (w *WebRTCSFUSlot) Done() <-chan struct{} { return w.doneCh }

func (w *WebRTCSFUSlot) ProbeHealth(ctx context.Context, _ []netip.Addr) (int, error) {
	if !w.alive.Load() {
		return 0, net.ErrClosed
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "udp", w.cfg.TurnServerAddr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	tc := &TURNRelayClient{ServerAddr: w.cfg.TurnServerAddr}
	pkt := tc.BuildAllocateRequest()
	t0 := time.Now()
	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	if _, err := conn.Write(pkt); err != nil {
		return 0, err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || n < 20 {
		return 0, errors.New("webrtc_sfu turn stun probe failed")
	}
	return int(time.Since(t0).Milliseconds()), nil
}

func (w *WebRTCSFUSlot) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !w.alive.Load() {
		return nil, net.ErrClosed
	}
	d := net.Dialer{Timeout: 4 * time.Second}
	raw, err := d.DialContext(ctx, "udp", w.cfg.TurnServerAddr)
	if err != nil {
		return nil, err
	}
	// Prime SFU path with browser-like DTLS 1.2 ClientHello length header framing over ChannelData.
	openHdr := make([]byte, 2+len(address))
	binary.BigEndian.PutUint16(openHdr[:2], uint16(len(address)))
	copy(openHdr[2:], address)
	frame := WrapChannelData(w.cfg.ChannelID, openHdr)
	if _, werr := raw.Write(frame); werr != nil {
		_ = raw.Close()
		return nil, werr
	}
	w.txBytes.Add(uint64(len(frame)))
	return &turnChannelConn{
		Conn:      raw,
		channelID: w.cfg.ChannelID,
		tx:        &w.txBytes,
		rx:        &w.rxBytes,
	}, nil
}

func (w *WebRTCSFUSlot) LookupHost(ctx context.Context, host string) ([]string, error) {
	return lookupHostOverTunnelTCP(ctx, w.DialContext, host)
}

func (w *WebRTCSFUSlot) LookupIPv4Cached(string) ([4]byte, bool) {
	return [4]byte{}, false
}

func (w *WebRTCSFUSlot) Close() error {
	w.closeOnce.Do(func() {
		w.alive.Store(false)
		close(w.doneCh)
	})
	return nil
}

type turnChannelConn struct {
	net.Conn
	channelID uint16
	tx        *atomic.Uint64
	rx        *atomic.Uint64
	readMu    sync.Mutex
	readBuf   [2048]byte
	pending   []byte
}

func (c *turnChannelConn) Write(p []byte) (int, error) {
	frame := WrapChannelData(c.channelID, p)
	n, err := c.Conn.Write(frame)
	if n > 0 && c.tx != nil {
		c.tx.Add(uint64(n))
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *turnChannelConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		if n < len(c.pending) {
			c.pending = c.pending[n:]
		} else {
			c.pending = nil
		}
		return n, nil
	}
	n, err := c.Conn.Read(c.readBuf[:])
	if err != nil {
		return 0, err
	}
	if c.rx != nil {
		c.rx.Add(uint64(n))
	}
	raw := c.readBuf[:n]
	_, payload, uerr := UnwrapChannelData(raw)
	if uerr != nil {
		payload = raw
	}
	copied := copy(p, payload)
	if copied < len(payload) {
		c.pending = append(make([]byte, 0, len(payload)-copied), payload[copied:]...)
	}
	return copied, nil
}
