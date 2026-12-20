package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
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
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/blake2b"

	"resigate/core/internal/netbridge"
)

func protectUDPFd(c syscall.RawConn) error {
	if !netbridge.HasSocketBinder() {
		return nil
	}
	var bindErr error
	_ = c.Control(func(fd uintptr) {
		// Binding/protecting socket on physical Android interface avoids routing loops when tun0 is active.
		if err := netbridge.BindSocketToNetwork(int(fd), ""); err != nil {
			bindErr = err
		}
	})
	// Do not fail Hysteria2 dial on non-Android or when default interface binding isn't needed.
	_ = bindErr
	return nil
}

const (
	hysteria2FrameTCPRequest = 0x401
	hy2DefaultRecvBPSWiFi    = 12_500_000 // 100 Mbps server->client Brutal pacing cap on Wi-Fi
	hy2DefaultRecvBPSTV      = 6_250_000  // 50 Mbps cap on TV / Low-RAM
	hy2DefaultRecvBPSCell    = 3_750_000  // 30 Mbps cap on mobile LTE/4G
)

var hy2ProfileRecvBPS atomic.Uint64

// SetHysteria2NetworkProfile tunes Hysteria2 Brutal RX pacing cap (Hysteria-CC-RX) by network/device profile.
func SetHysteria2NetworkProfile(profile string, lowRam bool) {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "cellular":
		hy2ProfileRecvBPS.Store(hy2DefaultRecvBPSCell)
	case "tv":
		if lowRam {
			hy2ProfileRecvBPS.Store(hy2DefaultRecvBPSTV)
		} else {
			hy2ProfileRecvBPS.Store(hy2DefaultRecvBPSWiFi)
		}
	default:
		if lowRam {
			hy2ProfileRecvBPS.Store(hy2DefaultRecvBPSTV)
		} else {
			hy2ProfileRecvBPS.Store(hy2DefaultRecvBPSWiFi)
		}
	}
}

func effectiveHysteria2RecvBPS(cfgBPS uint64) uint64 {
	if cfgBPS > 0 {
		return cfgBPS
	}
	if v := hy2ProfileRecvBPS.Load(); v > 0 {
		return v
	}
	return hy2DefaultRecvBPSWiFi
}

// Hysteria2Config holds parsed hy2:// / hysteria2:// URI fields including mport Port Hopping & Brutal RX rate.
type Hysteria2Config struct {
	Password     string
	Host         string
	Port         int
	MPorts       []int         // optional mport hopping ports (e.g. ?mport=20000-20050,30000)
	HopInterval  time.Duration // port rotation period (default 45s)
	RecvBPS      uint64        // client receive bandwidth hint for Hysteria-CC-RX (bytes/sec)
	SNI          string
	Insecure     bool
	ObfsType     string // "" or "salamander"
	ObfsPassword string
	PinSHA256    string
	Remark       string
	RawURI       string
}

// ParseHysteria2MPorts expands a Hysteria2 mport specification (e.g. "20000-20010,30000") into a bounded list of ports.
func ParseHysteria2MPorts(spec string) []int {
	s := strings.TrimSpace(spec)
	if s == "" {
		return nil
	}
	seen := make(map[int]bool, 64)
	var out []int
	const maxPorts = 256
	for _, seg := range strings.Split(s, ",") {
		seg = strings.TrimSpace(seg)
		if seg == "" || len(out) >= maxPorts {
			continue
		}
		if dash := strings.IndexByte(seg, '-'); dash > 0 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(seg[:dash]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(seg[dash+1:]))
			if err1 != nil || err2 != nil || lo <= 0 || hi > 65535 || lo > hi {
				continue
			}
			// Sample evenly across large ranges so memory stays tiny while preserving port spread.
			step := 1
			if span := hi - lo + 1; span > maxPorts-len(out) {
				step = span / max(maxPorts-len(out), 1)
				if step < 1 {
					step = 1
				}
			}
			for p := lo; p <= hi && len(out) < maxPorts; p += step {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		} else {
			if p, err := strconv.Atoi(seg); err == nil && p > 0 && p <= 65535 && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// sanitizeHysteria2SNI cleans malformed/double-encoded query SNIs found in public feeds
// (e.g. "off%2Cjp%2Cjp", "www.bing.com%2Ckr", "https://t.me/...", "127.0.0.1").
func sanitizeHysteria2SNI(rawSNI, host string) string {
	s := strings.TrimSpace(rawSNI)
	for i := 0; i < 2 && strings.ContainsRune(s, '%'); i++ {
		if unesc, err := url.QueryUnescape(s); err == nil && unesc != s {
			s = strings.TrimSpace(unesc)
		} else {
			break
		}
	}
	if low := strings.ToLower(s); strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = strings.TrimSpace(u.Hostname())
		} else {
			s = ""
		}
	}
	if cut := strings.IndexAny(s, ",# \t\r\n/"); cut >= 0 {
		s = strings.TrimSpace(s[:cut])
	}
	low := strings.ToLower(s)
	if s == "" || low == "off" || low == "none" || low == "null" || low == "localhost" || low == "127.0.0.1" {
		s = ""
	}
	if s != "" {
		for i := 0; i < len(s); i++ {
			c := s[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == ':'
			if !ok {
				s = ""
				break
			}
		}
	}
	if s != "" {
		return s
	}
	cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
	if _, err := netip.ParseAddr(cleanHost); err == nil {
		return ""
	}
	return cleanHost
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
	sni := sanitizeHysteria2SNI(q.Get("sni"), host)
	obfs := strings.ToLower(strings.TrimSpace(q.Get("obfs")))
	obfsPass := q.Get("obfs-password")
	if obfs == "salamander" && obfsPass == "" {
		return nil, errors.New("hy2: obfs=salamander requires obfs-password")
	}
	insec := q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true")
	mports := ParseHysteria2MPorts(q.Get("mport"))
	hopSec, _ := strconv.Atoi(strings.TrimSpace(q.Get("hopInterval")))
	hopInterval := 45 * time.Second
	if hopSec >= 10 && hopSec <= 600 {
		hopInterval = time.Duration(hopSec) * time.Second
	}
	return &Hysteria2Config{
		Password:     auth,
		Host:         host,
		Port:         port,
		MPorts:       mports,
		HopInterval:  hopInterval,
		SNI:          sni,
		Insecure:     insec,
		ObfsType:     obfs,
		ObfsPassword: obfsPass,
		PinSHA256:    strings.TrimSpace(q.Get("pinSHA256")),
		Remark:       strings.TrimSpace(u.Fragment),
		RawURI:       clean,
	}, nil
}

// portHoppingPacketConn wraps net.PacketConn to rotate outbound UDP destination ports across mports
// while presenting the canonical remote address to quic-go so active QUIC sessions stay unbroken.
type portHoppingPacketConn struct {
	net.PacketConn
	canonicalAddr *net.UDPAddr
	ports         []int
	interval      time.Duration
	mu            sync.RWMutex
	curPortIdx    int
	lastHop       time.Time
}

func newPortHoppingPacketConn(base net.PacketConn, canonical *net.UDPAddr, ports []int, interval time.Duration) *portHoppingPacketConn {
	if interval <= 0 {
		interval = 45 * time.Second
	}
	return &portHoppingPacketConn{
		PacketConn:    base,
		canonicalAddr: canonical,
		ports:         ports,
		interval:      interval,
		lastHop:       time.Now(),
	}
}

func (p *portHoppingPacketConn) currentTargetAddr() *net.UDPAddr {
	p.mu.RLock()
	needHop := time.Since(p.lastHop) >= p.interval
	idx := p.curPortIdx
	p.mu.RUnlock()
	if needHop {
		p.mu.Lock()
		if time.Since(p.lastHop) >= p.interval {
			p.curPortIdx = (p.curPortIdx + 1) % len(p.ports)
			p.lastHop = time.Now()
		}
		idx = p.curPortIdx
		p.mu.Unlock()
	}
	return &net.UDPAddr{
		IP:   p.canonicalAddr.IP,
		Port: p.ports[idx],
		Zone: p.canonicalAddr.Zone,
	}
}

func (p *portHoppingPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(p.ports) > 0 {
		return p.PacketConn.WriteTo(b, p.currentTargetAddr())
	}
	return p.PacketConn.WriteTo(b, addr)
}

func (p *portHoppingPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := p.PacketConn.ReadFrom(b)
	if err == nil && p.canonicalAddr != nil {
		if ua, ok := addr.(*net.UDPAddr); ok && ua.IP.Equal(p.canonicalAddr.IP) {
			return n, p.canonicalAddr, nil
		}
	}
	return n, addr, err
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

// Hysteria2Slot implements TransportSlot over quic-go + HTTP/3 auth + Brutal CC + optional Salamander/mport + UDP relay.
type Hysteria2Slot struct {
	id         uint64
	cfg        *Hysteria2Config
	endpoint   string
	mu         sync.Mutex
	quicConn   quic.Connection
	tr         *quic.Transport
	udpConn    net.PacketConn
	udpEnabled atomic.Bool
	udpOnce    sync.Once
	udpMu      sync.RWMutex
	udpSess    map[uint32]*hy2UDPConn
	udpNextID  atomic.Uint32
	txBytes    atomic.Uint64
	rxBytes    atomic.Uint64
	powerIdle  atomic.Bool
	alive      atomic.Bool
	doneCh     chan struct{}
	wakeCh     chan struct{}
	closeOnce  sync.Once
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
	epAddr := h.endpoint
	if host, port, err := net.SplitHostPort(epAddr); err == nil {
		if _, perr := netip.ParseAddr(strings.Trim(host, "[]")); perr != nil {
			if ips, rerr := netbridge.ResolveDirectIPv4(ctx, host); rerr == nil && len(ips) > 0 {
				epAddr = net.JoinHostPort(ips[0], port)
			}
		}
	}
	rAddr, err := net.ResolveUDPAddr("udp", epAddr)
	if err != nil {
		return err
	}
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			return protectUDPFd(c)
		},
	}
	pktAny, err := lc.ListenPacket(ctx, "udp", ":0")
	if err != nil {
		return err
	}
	rawUDP, ok := pktAny.(*net.UDPConn)
	if !ok {
		_ = pktAny.Close()
		return errors.New("hy2: expected *net.UDPConn")
	}
	var pktConn net.PacketConn = rawUDP
	if len(h.cfg.MPorts) > 0 {
		pktConn = newPortHoppingPacketConn(pktConn, rAddr, h.cfg.MPorts, h.cfg.HopInterval)
	}
	if h.cfg.ObfsType == "salamander" {
		pktConn = NewSalamanderPacketConn(pktConn, h.cfg.ObfsPassword)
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
		KeepAlivePeriod:      20 * time.Second, // Prevent 56-58s NAT/server QUIC idle drops on TV & Wi-Fi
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
	req.Header.Set("Hysteria-CC-RX", strconv.FormatUint(effectiveHysteria2RecvBPS(h.cfg.RecvBPS), 10))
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
	h.udpEnabled.Store(strings.EqualFold(strings.TrimSpace(resp.Header.Get("Hysteria-UDP")), "true"))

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
		if !h.udpEnabled.Load() {
			return nil, errors.New("hy2: server disabled UDP relay")
		}
		return h.dialUDP(address)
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

// EncodeHysteria2UDPMessage serializes a single-fragment Hysteria2 QUIC UDP datagram frame.
func EncodeHysteria2UDPMessage(sessionID uint32, packetID uint16, addr string, payload []byte) []byte {
	addrB := []byte(addr)
	out := make([]byte, 0, 12+len(addrB)+len(payload))
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], sessionID)
	binary.BigEndian.PutUint16(hdr[4:6], packetID)
	hdr[6] = 0 // fragID
	hdr[7] = 1 // fragCount
	out = append(out, hdr[:]...)
	out = quicvarint.Append(out, uint64(len(addrB)))
	out = append(out, addrB...)
	out = append(out, payload...)
	return out
}

// DecodeHysteria2UDPMessage parses a Hysteria2 QUIC UDP datagram frame.
func DecodeHysteria2UDPMessage(raw []byte) (sessionID uint32, packetID uint16, fragID, fragCount uint8, addr string, payload []byte, err error) {
	if len(raw) < 9 {
		return 0, 0, 0, 0, "", nil, errors.New("hy2 udp datagram too short")
	}
	sessionID = binary.BigEndian.Uint32(raw[0:4])
	packetID = binary.BigEndian.Uint16(raw[4:6])
	fragID = raw[6]
	fragCount = raw[7]
	br := bytes.NewReader(raw[8:])
	addrLen, verr := quicvarint.Read(br)
	if verr != nil || addrLen > 512 || int(addrLen) > br.Len() {
		return 0, 0, 0, 0, "", nil, errors.New("hy2 udp invalid addr len")
	}
	addrBuf := make([]byte, addrLen)
	_, _ = io.ReadFull(br, addrBuf)
	rem := make([]byte, br.Len())
	_, _ = io.ReadFull(br, rem)
	return sessionID, packetID, fragID, fragCount, string(addrBuf), rem, nil
}

func (h *Hysteria2Slot) ensureUDPDemux() {
	h.udpOnce.Do(func() {
		h.udpMu.Lock()
		if h.udpSess == nil {
			h.udpSess = make(map[uint32]*hy2UDPConn, 16)
		}
		h.udpMu.Unlock()
		go h.udpReceiveLoop()
	})
}

func (h *Hysteria2Slot) udpReceiveLoop() {
	for h.alive.Load() {
		h.mu.Lock()
		qc := h.quicConn
		h.mu.Unlock()
		if qc == nil {
			return
		}
		raw, err := qc.ReceiveDatagram(qc.Context())
		if err != nil {
			return
		}
		h.rxBytes.Add(uint64(len(raw)))
		sid, _, _, fragCnt, _, payload, derr := DecodeHysteria2UDPMessage(raw)
		if derr != nil || fragCnt != 1 || len(payload) == 0 {
			continue
		}
		h.udpMu.RLock()
		c := h.udpSess[sid]
		h.udpMu.RUnlock()
		if c != nil {
			select {
			case c.rxCh <- payload:
			default:
			}
		}
	}
}

func (h *Hysteria2Slot) dialUDP(address string) (net.Conn, error) {
	h.mu.Lock()
	qc := h.quicConn
	h.mu.Unlock()
	if qc == nil || qc.Context().Err() != nil {
		return nil, net.ErrClosed
	}
	h.ensureUDPDemux()
	sid := h.udpNextID.Add(1)
	c := &hy2UDPConn{
		slot:      h,
		sessionID: sid,
		target:    address,
		lAddr:     qc.LocalAddr(),
		rAddr:     stubAddr(address),
		rxCh:      make(chan []byte, 32),
		closeCh:   make(chan struct{}),
	}
	h.udpMu.Lock()
	h.udpSess[sid] = c
	h.udpMu.Unlock()
	return c, nil
}

type hy2UDPConn struct {
	slot      *Hysteria2Slot
	sessionID uint32
	pktSeq    atomic.Uint32
	target    string
	lAddr     net.Addr
	rAddr     net.Addr
	rxCh      chan []byte
	closeCh   chan struct{}
	closeOnce sync.Once
	rdMu      sync.Mutex
	rDeadline time.Time
}

func (c *hy2UDPConn) Read(p []byte) (int, error) {
	c.rdMu.Lock()
	dl := c.rDeadline
	c.rdMu.Unlock()
	var timerCh <-chan time.Time
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, osDeadlineErr{}
		}
		tm := time.NewTimer(d)
		defer tm.Stop()
		timerCh = tm.C
	}
	select {
	case data := <-c.rxCh:
		return copy(p, data), nil
	case <-c.closeCh:
		return 0, net.ErrClosed
	case <-c.slot.doneCh:
		return 0, net.ErrClosed
	case <-timerCh:
		return 0, osDeadlineErr{}
	}
}

func (c *hy2UDPConn) Write(p []byte) (int, error) {
	c.slot.mu.Lock()
	qc := c.slot.quicConn
	c.slot.mu.Unlock()
	if qc == nil {
		return 0, net.ErrClosed
	}
	pktID := uint16(c.pktSeq.Add(1))
	frame := EncodeHysteria2UDPMessage(c.sessionID, pktID, c.target, p)
	if err := qc.SendDatagram(frame); err != nil {
		return 0, err
	}
	c.slot.txBytes.Add(uint64(len(frame)))
	return len(p), nil
}

func (c *hy2UDPConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closeCh)
		c.slot.udpMu.Lock()
		delete(c.slot.udpSess, c.sessionID)
		c.slot.udpMu.Unlock()
	})
	return nil
}

func (c *hy2UDPConn) LocalAddr() net.Addr  { return c.lAddr }
func (c *hy2UDPConn) RemoteAddr() net.Addr { return c.rAddr }
func (c *hy2UDPConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}
func (c *hy2UDPConn) SetReadDeadline(t time.Time) error {
	c.rdMu.Lock()
	c.rDeadline = t
	c.rdMu.Unlock()
	return nil
}
func (c *hy2UDPConn) SetWriteDeadline(time.Time) error { return nil }

type osDeadlineErr struct{}

func (osDeadlineErr) Error() string   { return "i/o timeout" }
func (osDeadlineErr) Timeout() bool   { return true }
func (osDeadlineErr) Temporary() bool { return true }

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
