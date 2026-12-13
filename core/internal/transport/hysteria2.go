package transport

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/blake2b"
)

const hysteria2FrameTCPRequest = 0x401

// Hysteria2Config holds parsed hy2:// / hysteria2:// URI fields.
type Hysteria2Config struct {
	Password     string
	Host         string
	Port         int
	SNI          string
	Insecure     bool
	ObfsType     string // "" or "salamander"
	ObfsPassword string
	PinSHA256    string
	Remark       string
	RawURI       string
}

// ParseHysteria2URI parses hy2:// or hysteria2:// links.
func ParseHysteria2URI(raw string) (*Hysteria2Config, error) {
	clean := strings.TrimSpace(raw)
	low := strings.ToLower(clean)
	if !strings.HasPrefix(low, "hy2://") && !strings.HasPrefix(low, "hysteria2://") {
		return nil, errors.New("expected hy2:// or hysteria2:// scheme")
	}
	u, err := url.Parse(clean)
	if err != nil {
		return nil, fmt.Errorf("hy2 parse: %w", err)
	}
	host := strings.TrimSpace(u.Hostname())
	portStr := u.Port()
	if portStr == "" {
		portStr = "443"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 || host == "" {
		return nil, errors.New("hy2: invalid host or port")
	}
	auth := u.User.Username()
	if pass, hasPass := u.User.Password(); hasPass {
		auth = auth + ":" + pass
	}
	q := u.Query()
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = host
	}
	obfs := strings.ToLower(strings.TrimSpace(q.Get("obfs")))
	obfsPass := q.Get("obfs-password")
	if obfs == "salamander" && obfsPass == "" {
		return nil, errors.New("hy2: obfs=salamander requires obfs-password")
	}
	insec := q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true")
	return &Hysteria2Config{
		Password:     auth,
		Host:         host,
		Port:         port,
		SNI:          sni,
		Insecure:     insec,
		ObfsType:     obfs,
		ObfsPassword: obfsPass,
		PinSHA256:    strings.TrimSpace(q.Get("pinSHA256")),
		Remark:       strings.TrimSpace(u.Fragment),
		RawURI:       clean,
	}, nil
}

// SalamanderPacketConn wraps net.PacketConn with Hysteria2 Salamander UDP obfuscation
// (8-byte random salt + BLAKE2b-256(password || salt) XOR keystream).
type SalamanderPacketConn struct {
	net.PacketConn
	password []byte
}

// NewSalamanderPacketConn wraps conn with Salamander XOR obfuscation.
func NewSalamanderPacketConn(conn net.PacketConn, password string) *SalamanderPacketConn {
	return &SalamanderPacketConn{
		PacketConn: conn,
		password:   []byte(password),
	}
}

var salamanderBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048)
		return &b
	},
}

func (s *SalamanderPacketConn) obfuscateInto(dst, plain []byte) []byte {
	need := 8 + len(plain)
	var out []byte
	if cap(dst) >= need {
		out = dst[:need]
	} else {
		out = make([]byte, need)
	}
	_, _ = rand.Read(out[:8])
	key := salamanderKey(s.password, out[:8])
	for i := range plain {
		out[8+i] = plain[i] ^ key[i&31]
	}
	return out
}

func (s *SalamanderPacketConn) obfuscate(plain []byte) []byte {
	return s.obfuscateInto(nil, plain)
}

func (s *SalamanderPacketConn) deobfuscateInto(dst, pkt []byte) (int, bool) {
	if len(pkt) < 8 {
		return 0, false
	}
	key := salamanderKey(s.password, pkt[:8])
	n := len(pkt) - 8
	if n > len(dst) {
		n = len(dst)
	}
	for i := 0; i < n; i++ {
		dst[i] = pkt[8+i] ^ key[i&31]
	}
	return n, true
}

func (s *SalamanderPacketConn) deobfuscate(pkt []byte) ([]byte, bool) {
	if len(pkt) < 8 {
		return nil, false
	}
	plain := make([]byte, len(pkt)-8)
	n, ok := s.deobfuscateInto(plain, pkt)
	if !ok {
		return nil, false
	}
	return plain[:n], true
}

func salamanderKey(password, salt []byte) [32]byte {
	var stackBuf [128]byte
	if len(password)+len(salt) <= len(stackBuf) {
		n := copy(stackBuf[:], password)
		copy(stackBuf[n:], salt)
		return blake2b.Sum256(stackBuf[:n+len(salt)])
	}
	in := make([]byte, 0, len(password)+len(salt))
	in = append(in, password...)
	in = append(in, salt...)
	return blake2b.Sum256(in)
}

func (s *SalamanderPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bp := salamanderBufPool.Get().(*[]byte)
	defer salamanderBufPool.Put(bp)
	buf := *bp
	if len(buf) < len(p)+8 {
		buf = make([]byte, len(p)+8)
	} else {
		buf = buf[:len(p)+8]
	}
	n, addr, err := s.PacketConn.ReadFrom(buf)
	if err != nil {
		return 0, addr, err
	}
	copied, ok := s.deobfuscateInto(p, buf[:n])
	if !ok {
		return 0, addr, errors.New("salamander short packet")
	}
	return copied, addr, nil
}

func (s *SalamanderPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	bp := salamanderBufPool.Get().(*[]byte)
	defer salamanderBufPool.Put(bp)
	obf := s.obfuscateInto((*bp)[:0], p)
	if _, err := s.PacketConn.WriteTo(obf, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

// EncodeHysteria2TCPRequest serializes a Hysteria2 0x401 TCP stream request header.
func EncodeHysteria2TCPRequest(targetAddr string, padLen int) []byte {
	addrB := []byte(targetAddr)
	if padLen < 0 {
		padLen = 0
	}
	out := make([]byte, 0, 16+len(addrB)+padLen)
	out = quicvarint.Append(out, hysteria2FrameTCPRequest)
	out = quicvarint.Append(out, uint64(len(addrB)))
	out = append(out, addrB...)
	out = quicvarint.Append(out, uint64(padLen))
	if padLen > 0 {
		pad := make([]byte, padLen)
		_, _ = rand.Read(pad)
		out = append(out, pad...)
	}
	return out
}

// Hysteria2Slot implements TransportSlot over quic-go + HTTP/3 auth + optional Salamander UDP obfuscation.
type Hysteria2Slot struct {
	id        uint64
	cfg       *Hysteria2Config
	endpoint  string
	mu        sync.Mutex
	quicConn  quic.Connection
	tr        *quic.Transport
	udpConn   net.PacketConn
	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
	powerIdle atomic.Bool
	alive     atomic.Bool
	doneCh    chan struct{}
	wakeCh    chan struct{}
	closeOnce sync.Once
}

// ConnectHysteria2Slot dials and authenticates a Hysteria2 QUIC connection (HTTP/3 POST /auth -> status 233).
func ConnectHysteria2Slot(ctx context.Context, cfg *Hysteria2Config) (*Hysteria2Slot, error) {
	if cfg == nil {
		return nil, errors.New("nil hy2 config")
	}
	ep := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	s := &Hysteria2Slot{
		id:       NextSlotID(),
		cfg:      cfg,
		endpoint: ep,
		doneCh:   make(chan struct{}),
		wakeCh:   make(chan struct{}, 1),
	}
	if err := s.dialAndAuth(ctx); err != nil {
		return nil, err
	}
	s.alive.Store(true)
	go s.watchQUICDone()
	return s, nil
}

func (h *Hysteria2Slot) watchQUICDone() {
	h.mu.Lock()
	qc := h.quicConn
	h.mu.Unlock()
	if qc == nil {
		return
	}
	select {
	case <-h.doneCh:
	case <-qc.Context().Done():
		_ = h.Close()
	}
}

func (h *Hysteria2Slot) dialAndAuth(ctx context.Context) error {
	rAddr, err := net.ResolveUDPAddr("udp", h.endpoint)
	if err != nil {
		return err
	}
	rawUDP, err := net.ListenUDP("udp", nil)
	if err != nil {
		return err
	}
	var pktConn net.PacketConn = rawUDP
	if h.cfg.ObfsType == "salamander" {
		pktConn = NewSalamanderPacketConn(rawUDP, h.cfg.ObfsPassword)
	}

	tlsConf := &tls.Config{
		ServerName:         h.cfg.SNI,
		InsecureSkipVerify: h.cfg.Insecure || h.cfg.PinSHA256 != "",
		NextProtos:         []string{"h3"},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if h.cfg.PinSHA256 == "" {
				return nil
			}
			for _, rc := range rawCerts {
				if verifyCertSHA256Pin(rc, h.cfg.PinSHA256) {
					return nil
				}
			}
			return errors.New("hy2 pinSHA256 mismatch")
		},
	}
	qCfg := &quic.Config{
		HandshakeIdleTimeout: 5 * time.Second,
		MaxIdleTimeout:       90 * time.Second,
		KeepAlivePeriod:      0, // Avoid continuous 15s screen-off LTE radio wakeups
		EnableDatagrams:      true,
	}
	tr := &quic.Transport{Conn: pktConn}
	qConn, err := tr.Dial(ctx, rAddr, tlsConf, qCfg)
	if err != nil {
		_ = tr.Close()
		_ = rawUDP.Close()
		return fmt.Errorf("hy2 quic dial: %w", err)
	}

	h3Tr := &http3.Transport{QUICConfig: qCfg}
	cc := h3Tr.NewClientConn(qConn)
	str, err := cc.OpenRequestStream(ctx)
	if err != nil {
		_ = qConn.CloseWithError(0, "auth stream err")
		_ = tr.Close()
		_ = rawUDP.Close()
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
	if err != nil {
		_ = str.Close()
		_ = qConn.CloseWithError(0, "auth req err")
		_ = tr.Close()
		_ = rawUDP.Close()
		return err
	}
	req.Header.Set("Hysteria-Auth", h.cfg.Password)
	req.Header.Set("Hysteria-CC-RX", "0")
	req.Header.Set("Hysteria-Padding", randomASCIIPadding(16, 48))
	if err := str.SendRequestHeader(req); err != nil {
		_ = str.Close()
		_ = qConn.CloseWithError(0, "auth write err")
		_ = tr.Close()
		_ = rawUDP.Close()
		return err
	}
	resp, err := str.ReadResponse()
	_ = str.Close()
	if err != nil {
		_ = qConn.CloseWithError(0, "auth read err")
		_ = tr.Close()
		_ = rawUDP.Close()
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 233 {
		_ = qConn.CloseWithError(0, "auth denied")
		_ = tr.Close()
		_ = rawUDP.Close()
		return fmt.Errorf("hy2 auth rejected: HTTP %d", resp.StatusCode)
	}

	h.mu.Lock()
	h.udpConn = pktConn
	h.tr = tr
	h.quicConn = qConn
	h.mu.Unlock()
	return nil
}

func (h *Hysteria2Slot) ID() uint64           { return h.id }
func (h *Hysteria2Slot) Endpoint() string     { return h.endpoint }
func (h *Hysteria2Slot) MTU() int             { return 1380 }
func (h *Hysteria2Slot) TransportKind() string { return "hysteria2" }
func (h *Hysteria2Slot) ProtocolBadge() string {
	if h.cfg.ObfsType == "salamander" {
		return "HY2-OBFS"
	}
	return "HY2"
}
func (h *Hysteria2Slot) Stats() (uint64, uint64) { return h.txBytes.Load(), h.rxBytes.Load() }
func (h *Hysteria2Slot) Alive() bool             { return h.alive.Load() }
func (h *Hysteria2Slot) Done() <-chan struct{}   { return h.doneCh }
func (h *Hysteria2Slot) SetPowerIdle(idle bool) {
	prev := h.powerIdle.Swap(idle)
	if prev && !idle && h.wakeCh != nil {
		select {
		case h.wakeCh <- struct{}{}:
		default:
		}
	}
}

func (h *Hysteria2Slot) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !h.alive.Load() {
		return nil, net.ErrClosed
	}
	if strings.HasPrefix(strings.ToLower(network), "udp") {
		return nil, errors.New("hy2: udp datagram relay not supported on TCP stream path")
	}
	h.mu.Lock()
	qc := h.quicConn
	h.mu.Unlock()
	if qc == nil || qc.Context().Err() != nil {
		_ = h.Close()
		return nil, net.ErrClosed
	}
	str, err := qc.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	req := EncodeHysteria2TCPRequest(address, 16)
	if _, err := str.Write(req); err != nil {
		_ = str.Close()
		return nil, err
	}
	h.txBytes.Add(uint64(len(req)))

	return &countedConn{
		Conn: &hy2StreamConn{
			Stream:   str,
			lAddr:    qc.LocalAddr(),
			rAddr:    stubAddr(address),
		},
		tx: &h.txBytes,
		rx: &h.rxBytes,
	}, nil
}

func (h *Hysteria2Slot) LookupHost(ctx context.Context, host string) ([]string, error) {
	return lookupHostOverTunnelTCP(ctx, h.DialContext, host)
}

func (h *Hysteria2Slot) LookupIPv4Cached(string) ([4]byte, bool) {
	return [4]byte{}, false
}

func (h *Hysteria2Slot) ProbeHealth(ctx context.Context, dnsAddrs []netip.Addr) (int, error) {
	if !h.alive.Load() {
		return 0, net.ErrClosed
	}
	h.mu.Lock()
	qc := h.quicConn
	h.mu.Unlock()
	if qc == nil {
		return 0, net.ErrClosed
	}
	select {
	case <-qc.Context().Done():
		return 0, qc.Context().Err()
	default:
	}
	t0 := time.Now()
	c, err := h.DialContext(ctx, "tcp", "1.1.1.1:443")
	if err != nil {
		return 0, err
	}
	_ = c.Close()
	return int(time.Since(t0).Milliseconds()), nil
}

func (h *Hysteria2Slot) Close() error {
	h.closeOnce.Do(func() {
		h.alive.Store(false)
		close(h.doneCh)
		h.mu.Lock()
		qc := h.quicConn
		tr := h.tr
		uc := h.udpConn
		h.quicConn = nil
		h.tr = nil
		h.udpConn = nil
		h.mu.Unlock()
		if qc != nil {
			_ = qc.CloseWithError(0, "closed")
		}
		if tr != nil {
			_ = tr.Close()
		}
		if uc != nil {
			_ = uc.Close()
		}
	})
	return nil
}

type hy2StreamConn struct {
	quic.Stream
	lAddr    net.Addr
	rAddr    net.Addr
	respOnce sync.Once
	respErr  error
}

func (c *hy2StreamConn) Read(p []byte) (int, error) {
	c.respOnce.Do(func() {
		c.respErr = readHysteria2TCPResponse(c.Stream)
	})
	if c.respErr != nil {
		return 0, c.respErr
	}
	return c.Stream.Read(p)
}

func (c *hy2StreamConn) LocalAddr() net.Addr  { return c.lAddr }
func (c *hy2StreamConn) RemoteAddr() net.Addr { return c.rAddr }

func readHysteria2TCPResponse(r io.Reader) error {
	var status [1]byte
	if _, err := io.ReadFull(r, status[:]); err != nil {
		return err
	}
	br := quicvarint.NewReader(r)
	msgLen, err := quicvarint.Read(br)
	if err != nil {
		return err
	}
	var msg string
	if msgLen > 4096 {
		return fmt.Errorf("hy2 response message too large: %d", msgLen)
	}
	if msgLen > 0 {
		buf := make([]byte, msgLen)
		if _, err := io.ReadFull(r, buf); err != nil {
			return err
		}
		msg = string(buf)
	}
	padLen, err := quicvarint.Read(br)
	if err != nil {
		return err
	}
	if padLen > 8192 {
		return fmt.Errorf("hy2 response padding too large: %d", padLen)
	}
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(padLen)); err != nil {
			return err
		}
	}
	if status[0] != 0x00 {
		if msg == "" {
			msg = fmt.Sprintf("status 0x%02x", status[0])
		}
		return fmt.Errorf("hy2 stream rejected: %s", msg)
	}
	return nil
}
