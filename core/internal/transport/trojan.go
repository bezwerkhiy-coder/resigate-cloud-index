package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"resigate/core/internal/netbridge"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// TrojanConfig stores parsed trojan:// URI fields (TLS/REALITY/uTLS over TCP, WebSocket, or gRPC).
type TrojanConfig struct {
	Password      string
	PasswordHash  [56]byte // hex(SHA-224(password))
	Host          string
	Port          int
	SNI           string
	Security      string // tls | reality
	PublicKey     [32]byte
	ShortID       []byte
	ALPN          []string
	Fingerprint   string
	TransportType string // tcp | ws | grpc
	Path          string
	ServiceName   string
	HostHeader    string
	AllowInsecure bool
	Remark        string
	RawURI        string
}

// ParseTrojanURI parses standard trojan:// share links into TrojanConfig.
func ParseTrojanURI(raw string) (*TrojanConfig, error) {
	clean := strings.TrimSpace(raw)
	clean = strings.ReplaceAll(clean, "&amp;", "&")
	if !strings.HasPrefix(strings.ToLower(clean), "trojan://") {
		return nil, errors.New("expected trojan:// scheme")
	}
	u, err := url.Parse(clean)
	if err != nil {
		return nil, fmt.Errorf("trojan parse: %w", err)
	}
	pass := u.User.Username()
	if p2, has := u.User.Password(); has {
		pass = pass + ":" + p2
	}
	if strings.TrimSpace(pass) == "" {
		return nil, errors.New("trojan: empty password")
	}
	host := strings.TrimSpace(u.Hostname())
	portStr := u.Port()
	if portStr == "" {
		portStr = "443"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 || host == "" {
		return nil, errors.New("trojan: invalid host or port")
	}
	qRaw := u.Query()
	qLower := make(map[string]string, len(qRaw))
	for k, vals := range qRaw {
		if len(vals) > 0 {
			lk := strings.ToLower(strings.TrimSpace(k))
			if _, exists := qLower[lk]; !exists {
				qLower[lk] = strings.TrimSpace(vals[0])
			}
		}
	}
	qGet := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := qLower[strings.ToLower(k)]; ok && v != "" {
				return v
			}
		}
		return ""
	}
	sec := strings.ToLower(qGet("security"))
	if sec == "" {
		sec = "tls"
	}
	if sec != "tls" && sec != "reality" {
		return nil, fmt.Errorf("trojan: unsupported security %q", sec)
	}
	var pubKey [32]byte
	var shortID []byte
	if sec == "reality" {
		pbk := qGet("pbk")
		if pbk == "" {
			return nil, errors.New("trojan: reality missing pbk")
		}
		rawKey, derr := decodeFlexibleBase64(pbk)
		if derr != nil || len(rawKey) != 32 {
			return nil, errors.New("trojan: invalid reality pbk")
		}
		copy(pubKey[:], rawKey)
		if sidStr := qGet("sid"); sidStr != "" {
			if dec, herr := hex.DecodeString(sidStr); herr == nil && len(dec) <= 8 {
				shortID = dec
			}
		}
	}
	tt := strings.ToLower(qGet("type"))
	switch tt {
	case "", "raw", "none":
		tt = "tcp"
	case "tcp", "ws", "grpc":
	default:
		return nil, fmt.Errorf("trojan: unsupported transport type %q", tt)
	}
	sni := qGet("sni", "peer")
	if sni == "" {
		sni = host
	}
	fp := strings.ToLower(qGet("fp"))
	if fp == "" {
		fp = "chrome"
	}
	path := qGet("path")
	if path != "" {
		if unesc, uerr := url.PathUnescape(path); uerr == nil && unesc != "" {
			path = unesc
		}
		if qIdx := strings.IndexByte(path, '?'); qIdx >= 0 {
			if strings.Contains(strings.ToLower(path[qIdx+1:]), "ed=") {
				path = path[:qIdx]
			}
		}
		if path != "" && !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		if strings.ContainsAny(path, " \t\r\n") {
			path = strings.Fields(path)[0]
		}
	}
	if path == "" {
		path = "/"
	}
	svc := qGet("serviceName")
	if svc == "" && tt == "grpc" {
		svc = strings.TrimPrefix(path, "/")
	}
	hostHdr := qGet("host")
	if hostHdr == "" || strings.HasPrefix(hostHdr, "/") || strings.ContainsAny(hostHdr, " \t\r\n") {
		hostHdr = sni
	}
	var alpn []string
	if rawALPN := qGet("alpn"); rawALPN != "" {
		for _, tok := range strings.Split(rawALPN, ",") {
			t := strings.TrimSpace(tok)
			if t != "" {
				alpn = append(alpn, t)
			}
		}
	}
	insecStr := strings.ToLower(qGet("allowInsecure", "insecure"))
	insec := insecStr == "1" || insecStr == "true"

	sum := sha256.Sum224([]byte(pass))
	var hashHex [56]byte
	hex.Encode(hashHex[:], sum[:])

	return &TrojanConfig{
		Password:      pass,
		PasswordHash:  hashHex,
		Host:          host,
		Port:          port,
		SNI:           sni,
		Security:      sec,
		PublicKey:     pubKey,
		ShortID:       shortID,
		ALPN:          alpn,
		Fingerprint:   fp,
		TransportType: tt,
		Path:          path,
		ServiceName:   svc,
		HostHeader:    hostHdr,
		AllowInsecure: insec,
		Remark:        strings.TrimSpace(u.Fragment),
		RawURI:        clean,
	}, nil
}

// EncodeTrojanRequest builds a standard Trojan wire request header:
// [56B hex(SHA224(pass))][\r\n][cmd:1B][SOCKS5 atyp+addr+port][\r\n].
func EncodeTrojanRequest(passHash [56]byte, cmd byte, address string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("trojan target addr: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, errors.New("trojan invalid target port")
	}

	out := make([]byte, 0, 64+len(host))
	out = append(out, passHash[:]...)
	out = append(out, '\r', '\n', cmd)

	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		u := addr.Unmap()
		if u.Is4() {
			b4 := u.As4()
			out = append(out, 0x01)
			out = append(out, b4[:]...)
		} else {
			b16 := u.As16()
			out = append(out, 0x04)
			out = append(out, b16[:]...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("trojan invalid target domain")
		}
		out = append(out, 0x03, byte(len(host)))
		out = append(out, host...)
	}
	var pBuf [2]byte
	binary.BigEndian.PutUint16(pBuf[:], uint16(port))
	out = append(out, pBuf[:]...)
	out = append(out, '\r', '\n')
	return out, nil
}

// tlsFragmentConn fragments the very first TLS ClientHello write into 2-3 small TCP segments
// with tiny pacing jitter to defeat simple SNI DPI without adding overhead to subsequent records.
type tlsFragmentConn struct {
	net.Conn
	done atomic.Bool
}

func (c *tlsFragmentConn) Write(p []byte) (int, error) {
	if c.done.Swap(true) || len(p) < 64 {
		return c.Conn.Write(p)
	}
	// Only fragment TLS Handshake records (0x16 0x03 ...).
	if p[0] != 0x16 || p[1] != 0x03 {
		return c.Conn.Write(p)
	}
	const chunkSz = 42
	written := 0
	for len(p) > 0 {
		step := chunkSz
		if len(p) < step || written >= chunkSz*2 {
			step = len(p)
		}
		n, err := c.Conn.Write(p[:step])
		written += n
		if err != nil {
			return written, err
		}
		p = p[step:]
		if len(p) > 0 {
			time.Sleep(5 * time.Millisecond)
		}
	}
	return written, nil
}

// TrojanSlot implements TransportSlot for Trojan over uTLS (TCP / WS / gRPC) with TLS session caching
// and automatic zero-overhead ClientHello fragmentation fallback on RST/EOF.
type TrojanSlot struct {
	id         uint64
	cfg        *TrojanConfig
	endpoint   string
	sessCache  utls.ClientSessionCache
	h2Mu       sync.Mutex
	h2Conns    []*http2.ClientConn
	h2Raws     []net.Conn
	h2Next     atomic.Uint32
	txBytes    atomic.Uint64
	rxBytes    atomic.Uint64
	powerIdle  atomic.Bool
	alive      atomic.Bool
	doneCh     chan struct{}
	closeOnce  sync.Once
}

// NewTrojanSlot creates a Trojan TransportSlot ready for live dialing.
func NewTrojanSlot(cfg *TrojanConfig) (*TrojanSlot, error) {
	if cfg == nil || cfg.Host == "" || cfg.Port <= 0 {
		return nil, errors.New("trojan: invalid config")
	}
	s := &TrojanSlot{
		id:        NextSlotID(),
		cfg:       cfg,
		endpoint:  net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		sessCache: utls.NewLRUClientSessionCache(64),
		doneCh:    make(chan struct{}),
	}
	s.alive.Store(true)
	return s, nil
}

func (t *TrojanSlot) ID() uint64            { return t.id }
func (t *TrojanSlot) Endpoint() string      { return t.endpoint }
func (t *TrojanSlot) MTU() int              { return 1400 }
func (t *TrojanSlot) TransportKind() string { return "trojan" }
func (t *TrojanSlot) ProtocolBadge() string {
	switch t.cfg.TransportType {
	case "ws":
		return "TROJAN-WS"
	case "grpc":
		return "TROJAN-GRPC"
	default:
		return "TROJAN"
	}
}
func (t *TrojanSlot) Stats() (uint64, uint64) { return t.txBytes.Load(), t.rxBytes.Load() }
func (t *TrojanSlot) Alive() bool             { return t.alive.Load() }
func (t *TrojanSlot) Done() <-chan struct{}   { return t.doneCh }
func (t *TrojanSlot) SetPowerIdle(idle bool)  { t.powerIdle.Store(idle) }

func (t *TrojanSlot) dialTLS(ctx context.Context, fragment bool) (net.Conn, error) {
	alpn := []string{"http/1.1"}
	if t.cfg.TransportType == "ws" {
		alpn = []string{"http/1.1"}
	} else if t.cfg.TransportType == "grpc" {
		alpn = []string{"h2"}
	}
	if len(t.cfg.ALPN) > 0 {
		alpn = append([]string(nil), t.cfg.ALPN...)
	}
	return t.dialTLSWithALPN(ctx, fragment, alpn)
}

func (t *TrojanSlot) dialTLSWithALPN(ctx context.Context, fragment bool, alpn []string) (net.Conn, error) {
	raw, err := netbridge.DirectDialContext(ctx, 6*time.Second, 20*time.Second, "tcp", t.endpoint)
	if err != nil {
		return nil, err
	}
	var wire net.Conn = raw
	if fragment {
		wire = &tlsFragmentConn{Conn: raw}
	}
	if t.cfg.Security == "reality" {
		rc, rerr := dialRealityHandshake(ctx, wire, t.cfg.SNI, t.cfg.Fingerprint, t.cfg.PublicKey, t.cfg.ShortID, alpn)
		if rerr != nil {
			_ = raw.Close()
			return nil, rerr
		}
		return rc, nil
	}
	uc, err := dialUTLSWithALPN(wire, &utls.Config{
		ServerName:                         t.cfg.SNI,
		NextProtos:                         alpn,
		InsecureSkipVerify:                 t.cfg.AllowInsecure,
		ClientSessionCache:                 t.sessCache,
		PreferSkipResumptionOnNilExtension: true,
	}, selectUTLSFingerprint(t.cfg.Fingerprint), alpn)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := uc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return uc, nil
}

func (t *TrojanSlot) dialSecuredBase(ctx context.Context) (net.Conn, error) {
	conn, err := t.dialTLS(ctx, false)
	if err == nil {
		return conn, nil
	}
	// Retry once without forced ALPN when strict Trojan TCP servers reject explicit http/1.1/h2 negotiation.
	if ctx.Err() == nil && strings.Contains(strings.ToLower(err.Error()), "no application protocol") {
		if c2, err2 := t.dialTLSWithALPN(ctx, false, nil); err2 == nil {
			return c2, nil
		}
	}
	// Retry once with ClientHello fragmentation if direct TLS handshake hit SNI DPI reset/EOF.
	if ctx.Err() == nil && isLikelyDPIHandshakeReset(err) {
		return t.dialTLS(ctx, true)
	}
	return nil, err
}

func isLikelyDPIHandshakeReset(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		strings.Contains(msg, "reset by peer") || strings.Contains(msg, "wsarecv") ||
		strings.Contains(msg, "broken pipe") || strings.Contains(msg, "eof")
}

func (t *TrojanSlot) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !t.alive.Load() {
		return nil, net.ErrClosed
	}
	if strings.HasPrefix(strings.ToLower(network), "udp") {
		return nil, errors.New("trojan: udp relay disabled on TCP stream path")
	}
	reqHdr, err := EncodeTrojanRequest(t.cfg.PasswordHash, 0x01, address)
	if err != nil {
		return nil, err
	}
	if t.cfg.TransportType == "grpc" {
		stream, err := t.openGRPCStream(ctx, reqHdr)
		if err != nil {
			return nil, err
		}
		t.txBytes.Add(uint64(len(reqHdr)))
		return &countedConn{Conn: stream, tx: &t.txBytes, rx: &t.rxBytes}, nil
	}
	base, err := t.dialSecuredBase(ctx)
	if err != nil {
		return nil, err
	}
	if t.cfg.TransportType == "ws" {
		stream, err := t.openWSStream(ctx, base, reqHdr)
		if err != nil {
			_ = base.Close()
			return nil, err
		}
		t.txBytes.Add(uint64(len(reqHdr)))
		return &countedConn{Conn: stream, tx: &t.txBytes, rx: &t.rxBytes}, nil
	}
	stopW := bindConnContextDeadline(ctx, base, 5*time.Second)
	_, err = base.Write(reqHdr)
	stopW()
	if err != nil {
		_ = base.Close()
		return nil, err
	}
	t.txBytes.Add(uint64(len(reqHdr)))
	return &countedConn{Conn: base, tx: &t.txBytes, rx: &t.rxBytes}, nil
}

func (t *TrojanSlot) openWSStream(ctx context.Context, base net.Conn, initialPayload []byte) (net.Conn, error) {
	stopDL := bindConnContextDeadline(ctx, base, 5*time.Second)
	defer stopDL()

	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
		t.cfg.Path, t.cfg.HostHeader, wsKey,
	)
	if _, err := io.WriteString(base, req); err != nil {
		return nil, err
	}
	br := bufio.NewReader(base)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("trojan ws upgrade status %d", resp.StatusCode)
	}
	ws := newWSStreamConn(base, br)
	if _, err := ws.Write(initialPayload); err != nil {
		_ = ws.Close()
		return nil, err
	}
	return ws, nil
}

func (t *TrojanSlot) getOrDialH2Client(ctx context.Context) (*http2.ClientConn, error) {
	const poolSize = 2
	slot := int(t.h2Next.Add(1)-1) % poolSize

	t.h2Mu.Lock()
	if len(t.h2Conns) < poolSize {
		t.h2Conns = make([]*http2.ClientConn, poolSize)
		t.h2Raws = make([]net.Conn, poolSize)
	}
	if cc := t.h2Conns[slot]; cc != nil && cc.CanTakeNewRequest() {
		t.h2Mu.Unlock()
		return cc, nil
	}
	oldRaw := t.h2Raws[slot]
	t.h2Conns[slot] = nil
	t.h2Raws[slot] = nil
	t.h2Mu.Unlock()
	if oldRaw != nil {
		_ = oldRaw.Close()
	}

	base, err := t.dialSecuredBase(ctx)
	if err != nil {
		return nil, err
	}
	tr2 := &http2.Transport{}
	cc, err := tr2.NewClientConn(base)
	if err != nil {
		_ = base.Close()
		return nil, fmt.Errorf("trojan h2: %w", err)
	}
	t.h2Mu.Lock()
	if !t.alive.Load() {
		t.h2Mu.Unlock()
		_ = base.Close()
		return nil, net.ErrClosed
	}
	if existing := t.h2Conns[slot]; existing != nil && existing.CanTakeNewRequest() {
		t.h2Mu.Unlock()
		_ = base.Close()
		return existing, nil
	}
	if t.h2Raws[slot] != nil {
		_ = t.h2Raws[slot].Close()
	}
	t.h2Conns[slot] = cc
	t.h2Raws[slot] = base
	t.h2Mu.Unlock()
	return cc, nil
}

func (t *TrojanSlot) openGRPCStream(ctx context.Context, initialPayload []byte) (net.Conn, error) {
	cc, err := t.getOrDialH2Client(ctx)
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	svc := strings.Trim(t.cfg.ServiceName, "/")
	if svc == "" {
		svc = "GunService"
	}
	urlStr := "https://" + t.cfg.HostHeader + "/" + svc + "/Tun"
	initFrame := EncodeGRPCHunkFrame(initialPayload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, urlStr, io.MultiReader(bytes.NewReader(initFrame), pr))
	if err != nil {
		_ = pw.Close()
		return nil, err
	}
	req.Host = t.cfg.HostHeader
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("User-Agent", "grpc-go/1.64.0")

	resp, err := cc.RoundTrip(req)
	if err != nil {
		_ = pw.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = pw.Close()
		return nil, fmt.Errorf("trojan grpc status %d", resp.StatusCode)
	}
	return &grpcHunkConn{r: resp.Body, w: pw, addrStr: t.endpoint}, nil
}

func (t *TrojanSlot) LookupHost(ctx context.Context, host string) ([]string, error) {
	return lookupHostOverTunnelTCP(ctx, t.DialContext, host)
}

func (t *TrojanSlot) LookupIPv4Cached(string) ([4]byte, bool) {
	return [4]byte{}, false
}

func (t *TrojanSlot) ProbeHealth(ctx context.Context, _ []netip.Addr) (int, error) {
	if !t.alive.Load() {
		return 0, net.ErrClosed
	}
	t0 := time.Now()
	c, err := t.DialContext(ctx, "tcp", "1.1.1.1:443")
	if err != nil {
		return 0, err
	}
	_ = c.Close()
	return int(time.Since(t0).Milliseconds()), nil
}

func (t *TrojanSlot) Close() error {
	t.closeOnce.Do(func() {
		t.alive.Store(false)
		close(t.doneCh)
		t.h2Mu.Lock()
		raws := t.h2Raws
		t.h2Conns = nil
		t.h2Raws = nil
		t.h2Mu.Unlock()
		for _, r := range raws {
			if r != nil {
				_ = r.Close()
			}
		}
	})
	return nil
}
