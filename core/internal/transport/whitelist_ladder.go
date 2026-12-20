package transport

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/dns/dnsmessage"
)

// EscalationStage tracks the ordered whitelist bypass progression:
// Normal -> WARP/MASQUE -> WebTunnel/XHTTP -> TURN/WebRTC -> DNSTT Bootstrap.
type EscalationStage int

const (
	StageNormal EscalationStage = iota
	StageWarp
	StageWebTunnel
	StageTURN
	StageDNSTT
)

func (s EscalationStage) String() string {
	switch s {
	case StageWarp:
		return "warp"
	case StageWebTunnel:
		return "webtunnel"
	case StageTURN:
		return "turn"
	case StageDNSTT:
		return "dnstt"
	default:
		return "normal"
	}
}

func (s EscalationStage) Title() string {
	switch s {
	case StageWarp:
		return "WARP / MASQUE (ступень 2)"
	case StageWebTunnel:
		return "CloudRelay / WebTunnel (ступень 3)"
	case StageTURN:
		return "WebRTC SFU / TURN (ступень 4)"
	case StageDNSTT:
		return "DNSTT бутстрап (ступень 5)"
	default:
		return "Обычный режим (ступень 1)"
	}
}

// WhitelistLadder manages automatic ordered escalation across whitelist bypass transports
// when strict operator filtering blocks direct SoftEther/OpenVPN pools.
type WhitelistLadder struct {
	mu            sync.Mutex
	enabled       bool
	stage         EscalationStage
	failStreak    int
	lastEscalated time.Time
	lastAutoCheck time.Time
}

func NewWhitelistLadder(enabled bool) *WhitelistLadder {
	return &WhitelistLadder{
		enabled: enabled,
		stage:   StageNormal,
	}
}

func (w *WhitelistLadder) SetEnabled(enabled bool) {
	w.mu.Lock()
	w.enabled = enabled
	if !enabled {
		w.stage = StageNormal
		w.failStreak = 0
	}
	w.mu.Unlock()
}

func (w *WhitelistLadder) Stage() EscalationStage {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.stage
}

// RecordBlockedAttempt increments consecutive failures and advances one step up the ladder after threshold hits.
func (w *WhitelistLadder) RecordBlockedAttempt() (newStage EscalationStage, changed bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.enabled {
		return w.stage, false
	}
	w.failStreak++
	if w.failStreak < 2 {
		return w.stage, false
	}
	w.failStreak = 0
	if w.stage < StageDNSTT {
		w.stage++
		w.lastEscalated = time.Now()
		return w.stage, true
	}
	return w.stage, false
}

// Escalate manually advances to the next whitelist bypass stage up to StageDNSTT.
func (w *WhitelistLadder) Escalate() EscalationStage {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.enabled {
		return StageNormal
	}
	if w.stage < StageDNSTT {
		w.stage++
		w.lastEscalated = time.Now()
	}
	w.failStreak = 0
	return w.stage
}

// TryAutoPromote probes direct normal connectivity at most once per 90s while escalated
// and returns to StageNormal cleanly when the ISP/whitelist restriction lifts.
func (w *WhitelistLadder) TryAutoPromote(now time.Time, probeFn func() bool) bool {
	if w == nil || probeFn == nil {
		return false
	}
	w.mu.Lock()
	if !w.enabled || w.stage == StageNormal {
		w.mu.Unlock()
		return false
	}
	if !w.lastAutoCheck.IsZero() && now.Sub(w.lastAutoCheck) < 90*time.Second {
		w.mu.Unlock()
		return false
	}
	w.lastAutoCheck = now
	w.mu.Unlock()

	if !probeFn() {
		return false
	}
	w.ResetNormal()
	return true
}

func (w *WhitelistLadder) ResetNormal() {
	w.mu.Lock()
	w.stage = StageNormal
	w.failStreak = 0
	w.mu.Unlock()
}

// WebTunnelConfig holds parsed webtunnel:// URI parameters (HTTPS Upgrade tunnel over uTLS Chrome).
type WebTunnelConfig struct {
	Host       string
	Port       int
	Path       string
	SNI        string
	HostHeader string
	Remark     string
	RawURI     string
}

func ParseWebTunnelURI(raw string) (*WebTunnelConfig, error) {
	clean := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(clean), "webtunnel://") {
		return nil, errors.New("expected webtunnel:// scheme")
	}
	u, err := url.Parse(clean)
	if err != nil {
		return nil, err
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, errors.New("webtunnel: empty host")
	}
	port := 443
	if ps := u.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p <= 0 || p > 65535 {
			return nil, errors.New("webtunnel: invalid port")
		}
		port = p
	}
	q := u.Query()
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = host
	}
	path := u.Path
	if qp := strings.TrimSpace(q.Get("path")); qp != "" {
		path = qp
	}
	if path == "" {
		path = "/ws"
	}
	hh := strings.TrimSpace(q.Get("host"))
	if hh == "" {
		hh = sni
	}
	return &WebTunnelConfig{
		Host:       host,
		Port:       port,
		Path:       path,
		SNI:        sni,
		HostHeader: hh,
		Remark:     strings.TrimSpace(u.Fragment),
		RawURI:     clean,
	}, nil
}

// WebTunnelSlot implements TransportSlot over uTLS Chrome WebSocket HTTP/1.1 Upgrade.
type WebTunnelSlot struct {
	id        uint64
	cfg       *WebTunnelConfig
	endpoint  string
	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
	alive     atomic.Bool
	doneCh    chan struct{}
	closeOnce sync.Once
}

func NewWebTunnelSlot(cfg *WebTunnelConfig) (*WebTunnelSlot, error) {
	if cfg == nil {
		return nil, errors.New("nil webtunnel config")
	}
	s := &WebTunnelSlot{
		id:       NextSlotID(),
		cfg:      cfg,
		endpoint: net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		doneCh:   make(chan struct{}),
	}
	s.alive.Store(true)
	return s, nil
}

func (w *WebTunnelSlot) ID() uint64           { return w.id }
func (w *WebTunnelSlot) Endpoint() string     { return w.endpoint }
func (w *WebTunnelSlot) MTU() int             { return 1400 }
func (w *WebTunnelSlot) ProtocolBadge() string { return "WEBTUNNEL" }
func (w *WebTunnelSlot) TransportKind() string { return "webtunnel" }
func (w *WebTunnelSlot) Stats() (uint64, uint64) {
	return w.txBytes.Load(), w.rxBytes.Load()
}
func (w *WebTunnelSlot) Alive() bool         { return w.alive.Load() }
func (w *WebTunnelSlot) Done() <-chan struct{} { return w.doneCh }

func (w *WebTunnelSlot) dialWSBase(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: 6 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", w.endpoint)
	if err != nil {
		return nil, err
	}
	uc := utls.UClient(raw, &utls.Config{
		ServerName: w.cfg.SNI,
		NextProtos: []string{"http/1.1"},
	}, utls.HelloChrome_Auto)
	if err := uc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	key := base64.StdEncoding.EncodeToString(nonce[:])
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		w.cfg.Path, w.cfg.HostHeader, key,
	)
	if _, err := io.WriteString(uc, req); err != nil {
		_ = uc.Close()
		return nil, err
	}
	br := bufio.NewReader(uc)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		_ = uc.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = uc.Close()
		return nil, fmt.Errorf("webtunnel upgrade failed: %s", resp.Status)
	}
	return newWSStreamConn(uc, br), nil
}

func (w *WebTunnelSlot) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !w.alive.Load() {
		return nil, net.ErrClosed
	}
	wsConn, err := w.dialWSBase(ctx)
	if err != nil {
		return nil, err
	}
	addrBytes := []byte(address)
	if len(addrBytes) > 512 {
		_ = wsConn.Close()
		return nil, errors.New("address too long")
	}
	hdr := make([]byte, 2+len(addrBytes))
	binary.BigEndian.PutUint16(hdr[:2], uint16(len(addrBytes)))
	copy(hdr[2:], addrBytes)
	if _, err := wsConn.Write(hdr); err != nil {
		_ = wsConn.Close()
		return nil, err
	}
	w.txBytes.Add(uint64(len(hdr)))
	return &countedConn{Conn: wsConn, tx: &w.txBytes, rx: &w.rxBytes}, nil
}

func (w *WebTunnelSlot) LookupHost(ctx context.Context, host string) ([]string, error) {
	return lookupHostOverTunnelTCP(ctx, w.DialContext, host)
}

func (w *WebTunnelSlot) LookupIPv4Cached(string) ([4]byte, bool) {
	return [4]byte{}, false
}

func (w *WebTunnelSlot) ProbeHealth(ctx context.Context, _ []netip.Addr) (int, error) {
	if !w.alive.Load() {
		return 0, net.ErrClosed
	}
	t0 := time.Now()
	c, err := w.dialWSBase(ctx)
	if err != nil {
		return 0, err
	}
	_ = c.Close()
	return int(time.Since(t0).Milliseconds()), nil
}

func (w *WebTunnelSlot) Close() error {
	w.closeOnce.Do(func() {
		w.alive.Store(false)
		close(w.doneCh)
	})
	return nil
}

// wsStreamConn implements masked client-side RFC 6455 binary WebSocket frames over net.Conn.
type wsStreamConn struct {
	net.Conn
	br      *bufio.Reader
	rmu     sync.Mutex
	wmu     sync.Mutex
	pending []byte
}

func newWSStreamConn(c net.Conn, br *bufio.Reader) *wsStreamConn {
	if br == nil {
		br = bufio.NewReader(c)
	}
	return &wsStreamConn{Conn: c, br: br}
}

func (w *wsStreamConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.wmu.Lock()
	defer w.wmu.Unlock()

	var hdr [14]byte
	hdr[0] = 0x82 // FIN + Binary frame
	n := len(p)
	off := 2
	switch {
	case n <= 125:
		hdr[1] = 0x80 | byte(n)
	case n <= 65535:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		off = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		off = 10
	}
	var mask [4]byte
	binary.LittleEndian.PutUint32(mask[:], mrand.Uint32())
	copy(hdr[off:off+4], mask[:])
	off += 4

	var stackFrame [4096]byte
	var frame []byte
	if off+n <= len(stackFrame) {
		frame = stackFrame[:off+n]
	} else {
		frame = make([]byte, off+n)
	}
	copy(frame[:off], hdr[:off])
	for i := 0; i < n; i++ {
		frame[off+i] = p[i] ^ mask[i&3]
	}
	if _, err := w.Conn.Write(frame); err != nil {
		return 0, err
	}
	return n, nil
}

func (w *wsStreamConn) writePong(payload []byte) {
	if len(payload) > 125 {
		payload = payload[:125]
	}
	w.wmu.Lock()
	defer w.wmu.Unlock()
	var frame [2 + 4 + 125]byte
	frame[0] = 0x8A // FIN + Pong
	frame[1] = 0x80 | byte(len(payload))
	binary.LittleEndian.PutUint32(frame[2:6], mrand.Uint32())
	for i := range payload {
		frame[6+i] = payload[i] ^ frame[2+(i&3)]
	}
	_, _ = w.Conn.Write(frame[:6+len(payload)])
}

func (w *wsStreamConn) Read(p []byte) (int, error) {
	w.rmu.Lock()
	defer w.rmu.Unlock()
	for len(w.pending) == 0 {
		var h [2]byte
		if _, err := io.ReadFull(w.br, h[:]); err != nil {
			return 0, err
		}
		opcode := h[0] & 0x0f
		masked := h[1]&0x80 != 0
		plen := uint64(h[1] & 0x7f)
		if plen == 126 {
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, err
			}
			plen = uint64(binary.BigEndian.Uint16(ext[:]))
		} else if plen == 127 {
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, err
			}
			plen = binary.BigEndian.Uint64(ext[:])
		}
		if plen > 16*1024*1024 {
			return 0, errors.New("ws frame too large")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, mask[:]); err != nil {
				return 0, err
			}
		}
		payload := make([]byte, plen)
		if plen > 0 {
			if _, err := io.ReadFull(w.br, payload); err != nil {
				return 0, err
			}
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i&3]
			}
		}
		if opcode == 0x8 {
			return 0, io.EOF
		}
		if opcode == 0x9 {
			w.writePong(payload)
			continue
		}
		if opcode == 0xa {
			continue
		}
		w.pending = payload
	}
	copied := copy(p, w.pending)
	w.pending = w.pending[copied:]
	if len(w.pending) == 0 {
		w.pending = nil // Release backing slice immediately for GC
	}
	return copied, nil
}

// =====================================================================
// TURN / WebRTC STUN Relay Framing (RFC 5766 / RFC 8656)
// =====================================================================

const (
	stunMagicCookie         uint32 = 0x2112A442
	stunMsgAllocateRequest  uint16 = 0x0003
	stunMsgAllocateSuccess  uint16 = 0x0103
	stunMsgChannelBindReq   uint16 = 0x0009
	stunAttrRequestedTrans  uint16 = 0x0019
	stunAttrXorRelayedAddr  uint16 = 0x0016
	stunAttrXorPeerAddr     uint16 = 0x0012
	stunAttrChannelNumber   uint16 = 0x000C
)

// TURNRelayClient implements STUN/TURN Allocate + ChannelData wire framing for relaying traffic
// through whitelisted WebRTC/TURN servers when standard encrypted VPN transports are filtered.
type TURNRelayClient struct {
	ServerAddr string
	TxID       [12]byte
}

func (c *TURNRelayClient) BuildAllocateRequest() []byte {
	var txID [12]byte
	_, _ = rand.Read(txID[:])
	c.TxID = txID

	// Attribute REQUESTED-TRANSPORT (0x0019): len=4, proto=17 (UDP), reserved=0
	pkt := make([]byte, 20+8)
	binary.BigEndian.PutUint16(pkt[0:2], stunMsgAllocateRequest)
	binary.BigEndian.PutUint16(pkt[2:4], 8) // payload bytes length
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])

	binary.BigEndian.PutUint16(pkt[20:22], stunAttrRequestedTrans)
	binary.BigEndian.PutUint16(pkt[22:24], 4)
	pkt[24] = 17 // UDP
	return pkt
}

func (c *TURNRelayClient) ParseAllocateRelayedIPv4(resp []byte) (netip.AddrPort, error) {
	if len(resp) < 20 || binary.BigEndian.Uint32(resp[4:8]) != stunMagicCookie {
		return netip.AddrPort{}, errors.New("invalid stun/turn response")
	}
	msgType := binary.BigEndian.Uint16(resp[0:2])
	if msgType != stunMsgAllocateSuccess {
		return netip.AddrPort{}, fmt.Errorf("unexpected turn msg type 0x%04x", msgType)
	}
	msgLen := int(binary.BigEndian.Uint16(resp[2:4]))
	pos := 20
	end := pos + msgLen
	if end > len(resp) {
		end = len(resp)
	}
	for pos+4 <= end {
		attrType := binary.BigEndian.Uint16(resp[pos : pos+2])
		attrLen := int(binary.BigEndian.Uint16(resp[pos+2 : pos+4]))
		pos += 4
		if pos+attrLen > end {
			break
		}
		if attrType == stunAttrXorRelayedAddr && attrLen >= 8 && resp[pos+1] == 0x01 {
			xPort := binary.BigEndian.Uint16(resp[pos+2:pos+4]) ^ uint16(stunMagicCookie>>16)
			xIP := binary.BigEndian.Uint32(resp[pos+4:pos+8]) ^ stunMagicCookie
			var ip [4]byte
			binary.BigEndian.PutUint32(ip[:], xIP)
			return netip.AddrPortFrom(netip.AddrFrom4(ip), xPort), nil
		}
		pad := (4 - (attrLen % 4)) % 4
		pos += attrLen + pad
	}
	return netip.AddrPort{}, errors.New("turn response missing XOR-RELAYED-ADDRESS")
}

// WrapChannelData prepends RFC 5766 4-byte TURN ChannelData header (channel 0x4000..0x7FFF).
func WrapChannelData(channel uint16, payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint16(out[0:2], channel)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(payload)))
	copy(out[4:], payload)
	return out
}

// UnwrapChannelData parses a TURN ChannelData frame.
func UnwrapChannelData(frame []byte) (channel uint16, payload []byte, err error) {
	if len(frame) < 4 {
		return 0, nil, errors.New("short turn channel data")
	}
	ch := binary.BigEndian.Uint16(frame[0:2])
	if ch < 0x4000 || ch > 0x7FFF {
		return 0, nil, fmt.Errorf("invalid turn channel 0x%04x", ch)
	}
	n := int(binary.BigEndian.Uint16(frame[2:4]))
	if 4+n > len(frame) {
		return 0, nil, errors.New("truncated turn channel data")
	}
	return ch, frame[4 : 4+n], nil
}

// =====================================================================
// DNSTT Emergency Bootstrap Codec (DNS TXT/CNAME over RFC 1035)
// =====================================================================

var dnsttBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// DNSTTBootstrapClient encodes short control/index payloads into valid DNS TXT queries
// under a delegated tunnel zone (emergency 100-500 kbps bootstrap under hard whitelists).
type DNSTTBootstrapClient struct {
	TunnelDomain string // e.g. "t.bootstrap.example.org"
	ResolverAddr string // e.g. "8.8.8.8:53"
}

func (d *DNSTTBootstrapClient) EncodeTXTQuery(txID uint16, payload []byte) ([]byte, error) {
	dom := strings.Trim(strings.ToLower(strings.TrimSpace(d.TunnelDomain)), ".")
	if dom == "" {
		return nil, errors.New("empty dnstt domain")
	}
	enc := strings.ToLower(dnsttBase32.EncodeToString(payload))
	var labels []string
	for len(enc) > 0 {
		chunk := 50
		if len(enc) < chunk {
			chunk = len(enc)
		}
		labels = append(labels, enc[:chunk])
		enc = enc[chunk:]
	}
	qname := strings.Join(labels, ".") + "." + dom + "."
	if len(labels) == 0 {
		qname = "ping." + dom + "."
	}
	name, err := dnsmessage.NewName(qname)
	if err != nil {
		return nil, err
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               txID,
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{
			{
				Name:  name,
				Type:  dnsmessage.TypeTXT,
				Class: dnsmessage.ClassINET,
			},
		},
	}
	return msg.Pack()
}

func (d *DNSTTBootstrapClient) DecodeTXTAnswer(dnsPacket []byte) ([]byte, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(dnsPacket); err != nil {
		return nil, err
	}
	var joined strings.Builder
	for _, ans := range msg.Answers {
		if txt, ok := ans.Body.(*dnsmessage.TXTResource); ok {
			for _, part := range txt.TXT {
				joined.WriteString(strings.TrimSpace(part))
			}
		}
	}
	if joined.Len() == 0 {
		return nil, errors.New("no TXT records in dnstt answer")
	}
	return base64.StdEncoding.DecodeString(joined.String())
}

// PackTXTResponse is used both by diagnostics and unit tests to construct a valid RFC 1035 TXT answer packet.
func PackTXTResponse(queryPacket, responsePayload []byte) ([]byte, error) {
	var req dnsmessage.Message
	if err := req.Unpack(queryPacket); err != nil || len(req.Questions) == 0 {
		return nil, errors.New("invalid dns query")
	}
	b64 := base64.StdEncoding.EncodeToString(responsePayload)
	var chunks []string
	for len(b64) > 0 {
		n := 200
		if len(b64) < n {
			n = len(b64)
		}
		chunks = append(chunks, b64[:n])
		b64 = b64[n:]
	}
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 req.ID,
			Response:           true,
			RecursionDesired:   req.RecursionDesired,
			RecursionAvailable: true,
		},
		Questions: req.Questions,
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  req.Questions[0].Name,
					Type:  dnsmessage.TypeTXT,
					Class: dnsmessage.ClassINET,
					TTL:   10,
				},
				Body: &dnsmessage.TXTResource{TXT: chunks},
			},
		},
	}
	return resp.Pack()
}
