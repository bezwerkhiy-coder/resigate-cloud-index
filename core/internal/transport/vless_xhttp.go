package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// VlessConfig stores parsed vless:// URI connection parameters (REALITY/TLS + XHTTP/WS/gRPC/TCP).
type VlessConfig struct {
	UUID          [16]byte
	Host          string
	Port          int
	SNI           string
	Fingerprint   string
	Security      string // reality | tls | none
	Flow          string // e.g. xtls-rprx-vision (filtered in community scan until vision framing is added)
	PublicKeyHex  string
	PublicKey     [32]byte
	ShortID       []byte
	TransportType string // xhttp | tcp | ws | grpc
	Path          string
	ServiceName   string
	HostHeader    string
	AllowInsecure bool
	Remark        string
	RawURI        string
}

// IsSupported reports whether this VLESS link uses a security, flow, and transport combination
// natively implemented by VlessXHTTPSlot.
func (c *VlessConfig) IsSupported() bool {
	if c == nil || c.Host == "" || c.Port <= 0 || c.Port > 65535 {
		return false
	}
	if strings.TrimSpace(c.Flow) != "" {
		return false
	}
	switch c.Security {
	case "reality":
		if c.PublicKeyHex == "" {
			return false
		}
	case "tls", "none":
	default:
		return false
	}
	switch c.TransportType {
	case "tcp", "ws", "xhttp", "grpc":
		return true
	default:
		return false
	}
}

// ParseVlessURI parses standard Xray/sing-box vless:// share links.
func ParseVlessURI(raw string) (*VlessConfig, error) {
	clean := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(clean), "vless://") {
		return nil, errors.New("expected vless:// scheme")
	}
	u, err := url.Parse(clean)
	if err != nil {
		return nil, fmt.Errorf("vless parse: %w", err)
	}
	uuidStr := strings.ReplaceAll(strings.TrimSpace(u.User.Username()), "-", "")
	if len(uuidStr) != 32 {
		return nil, errors.New("vless: invalid UUID")
	}
	var uuid [16]byte
	if _, err := hex.Decode(uuid[:], []byte(uuidStr)); err != nil {
		return nil, fmt.Errorf("vless UUID hex: %w", err)
	}
	host := strings.TrimSpace(u.Hostname())
	portStr := u.Port()
	if portStr == "" {
		portStr = "443"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 || host == "" {
		return nil, errors.New("vless: invalid host or port")
	}
	q := u.Query()
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec == "" {
		sec = "tls"
	}
	tt := strings.ToLower(strings.TrimSpace(q.Get("type")))
	switch tt {
	case "", "raw":
		tt = "tcp"
	case "splithttp":
		tt = "xhttp"
	}
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = host
	}
	fp := strings.ToLower(strings.TrimSpace(q.Get("fp")))
	if fp == "" {
		fp = "chrome"
	}
	path := strings.TrimSpace(q.Get("path"))
	if path == "" {
		path = "/"
	}
	svcName := strings.TrimSpace(q.Get("serviceName"))
	if svcName == "" && tt == "grpc" {
		svcName = strings.TrimPrefix(path, "/")
		if svcName == "" {
			svcName = "GunService"
		}
	}
	allowInsec := q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true") ||
		q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true")
	cfg := &VlessConfig{
		UUID:          uuid,
		Host:          host,
		Port:          port,
		SNI:           sni,
		Fingerprint:   fp,
		Security:      sec,
		Flow:          strings.TrimSpace(q.Get("flow")),
		TransportType: tt,
		Path:          path,
		ServiceName:   svcName,
		HostHeader:    strings.TrimSpace(q.Get("host")),
		AllowInsecure: allowInsec,
		Remark:        strings.TrimSpace(u.Fragment),
		RawURI:        clean,
	}
	if cfg.HostHeader == "" {
		cfg.HostHeader = sni
	}
	if pbk := strings.TrimSpace(q.Get("pbk")); pbk != "" {
		rawKey, err := decodeFlexibleBase64(pbk)
		if err != nil || len(rawKey) != 32 {
			return nil, errors.New("vless: invalid REALITY pbk (expected 32-byte base64url key)")
		}
		copy(cfg.PublicKey[:], rawKey)
		cfg.PublicKeyHex = hex.EncodeToString(rawKey)
	}
	if sid := strings.TrimSpace(q.Get("sid")); sid != "" {
		b, err := hex.DecodeString(sid)
		if err != nil {
			return nil, errors.New("vless: invalid REALITY shortId hex")
		}
		cfg.ShortID = b
	}
	if sec == "reality" && cfg.PublicKeyHex == "" {
		return nil, errors.New("vless: security=reality requires pbk")
	}
	return cfg, nil
}

func decodeFlexibleBase64(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// EncodeVLESSRequest formats a VLESS v0 binary header (version 0, UUID, addons=0, command, port, addr).
func EncodeVLESSRequest(uuid [16]byte, command byte, address string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	buf := make([]byte, 0, 32+len(host))
	buf = append(buf, 0x00)       // Version 0
	buf = append(buf, uuid[:]...) // 16-byte UUID
	buf = append(buf, 0x00)       // Addons length = 0
	buf = append(buf, command)    // 0x01 TCP, 0x02 UDP
	buf = binary.BigEndian.AppendUint16(buf, uint16(p))

	if ip, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			buf = append(buf, 0x01)
			v4 := ip.As4()
			buf = append(buf, v4[:]...)
			return buf, nil
		}
		buf = append(buf, 0x03)
		v6 := ip.As16()
		buf = append(buf, v6[:]...)
		return buf, nil
	}
	if len(host) > 255 {
		return nil, errors.New("domain too long")
	}
	buf = append(buf, 0x02, byte(len(host)))
	buf = append(buf, host...)
	return buf, nil
}

// ReadVLESSResponse consumes the 2-byte (+ variable addons) VLESS v0 server response header.
func ReadVLESSResponse(r io.Reader) error {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 0x00 {
		return fmt.Errorf("vless unexpected version 0x%02x", hdr[0])
	}
	if hdr[1] > 0 {
		skip := make([]byte, hdr[1])
		if _, err := io.ReadFull(r, skip); err != nil {
			return err
		}
	}
	return nil
}

func selectUTLSFingerprint(fp string) utls.ClientHelloID {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "firefox":
		return utls.HelloFirefox_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "golang", "go":
		return utls.HelloGolang
	case "random", "randomized":
		return utls.HelloRandomized
	default:
		// Chrome 133 enables post-quantum X25519MLKEM768 + ALPS fingerprint.
		return utls.HelloChrome_Auto
	}
}

// VlessXHTTPSlot implements TransportSlot as a modular L4 driver for VLESS+REALITY/TLS+XHTTP/WS/TCP.
type VlessXHTTPSlot struct {
	id        uint64
	cfg       *VlessConfig
	endpoint  string
	h2Mu      sync.Mutex
	h2Conn    *http2.ClientConn
	h2Raw     net.Conn
	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
	powerIdle atomic.Bool
	alive     atomic.Bool
	doneCh    chan struct{}
	closeOnce sync.Once
}

// NewVlessXHTTPSlot validates cfg and prepares an L4 plugin TransportSlot ready for gateway/pool dialing.
func NewVlessXHTTPSlot(cfg *VlessConfig) (*VlessXHTTPSlot, error) {
	if cfg == nil {
		return nil, errors.New("nil vless config")
	}
	ep := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	s := &VlessXHTTPSlot{
		id:       NextSlotID(),
		cfg:      cfg,
		endpoint: ep,
		doneCh:   make(chan struct{}),
	}
	s.alive.Store(true)
	return s, nil
}

func (v *VlessXHTTPSlot) ID() uint64       { return v.id }
func (v *VlessXHTTPSlot) Endpoint() string { return v.endpoint }
func (v *VlessXHTTPSlot) MTU() int         { return 1400 }
func (v *VlessXHTTPSlot) TransportKind() string {
	return "vless_xhttp"
}
func (v *VlessXHTTPSlot) ProtocolBadge() string {
	switch v.cfg.TransportType {
	case "xhttp":
		return "VLESS-XHTTP"
	case "ws":
		return "VLESS-WS"
	case "grpc":
		return "VLESS-gRPC"
	default:
		if v.cfg.Security == "reality" {
			return "VLESS-REALITY"
		}
		return "VLESS-TLS"
	}
}
func (v *VlessXHTTPSlot) Stats() (uint64, uint64) {
	return v.txBytes.Load(), v.rxBytes.Load()
}
func (v *VlessXHTTPSlot) Alive() bool         { return v.alive.Load() }
func (v *VlessXHTTPSlot) Done() <-chan struct{} { return v.doneCh }
func (v *VlessXHTTPSlot) SetPowerIdle(idle bool) {
	v.powerIdle.Store(idle)
}

func (v *VlessXHTTPSlot) dialSecuredBase(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: 6 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", v.endpoint)
	if err != nil {
		return nil, err
	}
	if v.cfg.Security == "none" {
		return raw, nil
	}
	if v.cfg.Security == "reality" {
		uc, err := v.dialRealityTLS(ctx, raw)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		return uc, nil
	}
	alpn := []string{"h2", "http/1.1"}
	if v.cfg.TransportType == "ws" {
		alpn = []string{"http/1.1"}
	} else if v.cfg.TransportType == "grpc" {
		alpn = []string{"h2"}
	}
	uc, err := dialUTLSWithALPN(raw, &utls.Config{
		ServerName:         v.cfg.SNI,
		NextProtos:         alpn,
		InsecureSkipVerify: v.cfg.AllowInsecure,
	}, selectUTLSFingerprint(v.cfg.Fingerprint), alpn)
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

func dialUTLSWithALPN(raw net.Conn, cfg *utls.Config, fp utls.ClientHelloID, alpn []string) (*utls.UConn, error) {
	if len(alpn) > 0 && fp != utls.HelloRandomized {
		if spec, err := utls.UTLSIdToSpec(fp); err == nil {
			for _, ext := range spec.Extensions {
				if alpnExt, ok := ext.(*utls.ALPNExtension); ok {
					alpnExt.AlpnProtocols = append([]string(nil), alpn...)
				}
			}
			uc := utls.UClient(raw, cfg, utls.HelloCustom)
			if err := uc.ApplyPreset(&spec); err == nil {
				return uc, nil
			}
		}
	}
	return utls.UClient(raw, cfg, fp), nil
}

// dialRealityTLS executes the authentic XTLS REALITY TLS 1.3 ClientHello handshake:
//   - Ephemeral X25519 ECDH with server PublicKey (pbk)
//   - HKDF-SHA256(sharedKey, ClientHello.Random[:20], "REALITY") -> 32-byte authKey
//   - AES-256-GCM(authKey, Random[20:32], version||timestamp||shortId, AAD=RawClientHelloWithZeroSessionID) -> SessionID
//   - Ed25519 server certificate HMAC-SHA512(authKey, cert.PublicKey) == cert.Signature verification
func (v *VlessXHTTPSlot) dialRealityTLS(ctx context.Context, raw net.Conn) (net.Conn, error) {
	pubKey, err := ecdh.X25519().NewPublicKey(v.cfg.PublicKey[:])
	if err != nil {
		return nil, fmt.Errorf("reality pubkey: %w", err)
	}
	alpn := []string{"h2", "http/1.1"}
	if v.cfg.TransportType == "ws" {
		alpn = []string{"http/1.1"}
	} else if v.cfg.TransportType == "grpc" {
		alpn = []string{"h2"}
	}

	var authKey []byte
	var certVerified atomic.Bool
	uCfg := &utls.Config{
		ServerName:             v.cfg.SNI,
		NextProtos:             alpn,
		InsecureSkipVerify:     true, // REALITY authenticates via HMAC-SHA512 over temporary Ed25519 cert
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if err := verifyRealityPeerCert(rawCerts, authKey); err != nil {
				return err
			}
			certVerified.Store(true)
			return nil
		},
	}

	fp := selectUTLSFingerprint(v.cfg.Fingerprint)
	if fp == utls.HelloRandomized {
		fp = utls.HelloChrome_Auto
	}
	uc, err := dialUTLSWithALPN(raw, uCfg, fp, alpn)
	if err != nil {
		return nil, err
	}
	if err := uc.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("reality build hello: %w", err)
	}
	hello := uc.HandshakeState.Hello
	if len(hello.Raw) < 71 || hello.Raw[38] != 32 || len(hello.Random) < 32 {
		return nil, errors.New("reality: ClientHello layout lacks 32-byte legacy SessionId")
	}
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[39:71], hello.SessionId) // Zero SessionId inside Raw BEFORE AEAD AAD computation

	// ClientHello SessionId plaintext (16 bytes): [ver_major, ver_minor, ver_patch, 0, unix_u32_be, shortId[0..8]]
	hello.SessionId[0] = 1
	hello.SessionId[1] = 8
	hello.SessionId[2] = 24
	hello.SessionId[3] = 0
	binary.BigEndian.PutUint32(hello.SessionId[4:8], uint32(time.Now().Unix()))
	sid := v.cfg.ShortID
	if len(sid) > 8 {
		sid = sid[:8]
	}
	copy(hello.SessionId[8:16], sid)

	ecdhe := uc.HandshakeState.State13.KeyShareKeys.Ecdhe
	if ecdhe == nil {
		ecdhe = uc.HandshakeState.State13.KeyShareKeys.MlkemEcdhe
	}
	if ecdhe == nil {
		return nil, errors.New("reality: uTLS preset did not generate an X25519 key share")
	}
	sharedKey, err := ecdhe.ECDH(pubKey)
	if err != nil {
		return nil, fmt.Errorf("reality ecdh: %w", err)
	}
	authKey, err = hkdf.Key(sha256.New, sharedKey, hello.Random[:20], "REALITY", 32)
	if err != nil {
		return nil, fmt.Errorf("reality hkdf: %w", err)
	}
	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aead.Seal(hello.SessionId[:0], hello.Random[20:32], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[39:71], hello.SessionId)

	if err := uc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("reality handshake: %w", err)
	}
	if !certVerified.Load() {
		_ = uc.Close()
		return nil, errors.New("reality: handshake completed without verified REALITY cert")
	}
	return uc, nil
}

func verifyRealityPeerCert(rawCerts [][]byte, authKey []byte) error {
	if len(rawCerts) == 0 || len(authKey) != 32 {
		return errors.New("reality: missing server certificate or authKey")
	}
	cert, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("reality: parse cert: %w", err)
	}
	edPub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return errors.New("reality: server fell back to non-REALITY target cert")
	}
	mac := hmac.New(sha512.New, authKey)
	mac.Write(edPub)
	if !hmac.Equal(mac.Sum(nil), cert.Signature) {
		return errors.New("reality: server cert HMAC mismatch")
	}
	return nil
}

func (v *VlessXHTTPSlot) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !v.alive.Load() {
		return nil, net.ErrClosed
	}
	if !v.cfg.IsSupported() {
		return nil, fmt.Errorf("vless unsupported config (flow=%q type=%q sec=%q)", v.cfg.Flow, v.cfg.TransportType, v.cfg.Security)
	}
	cmd := byte(0x01)
	if strings.HasPrefix(strings.ToLower(network), "udp") {
		cmd = 0x02
	}
	reqHdr, err := EncodeVLESSRequest(v.cfg.UUID, cmd, address)
	if err != nil {
		return nil, err
	}
	if v.cfg.TransportType == "xhttp" {
		stream, err := v.openXHTTPStream(ctx, reqHdr)
		if err != nil {
			return nil, err
		}
		v.txBytes.Add(uint64(len(reqHdr)))
		return &countedConn{Conn: stream, tx: &v.txBytes, rx: &v.rxBytes}, nil
	}
	if v.cfg.TransportType == "grpc" {
		stream, err := v.openGRPCStream(ctx, reqHdr)
		if err != nil {
			return nil, err
		}
		v.txBytes.Add(uint64(len(reqHdr)))
		return &countedConn{Conn: stream, tx: &v.txBytes, rx: &v.rxBytes}, nil
	}
	base, err := v.dialSecuredBase(ctx)
	if err != nil {
		return nil, err
	}

	var stream net.Conn
	switch v.cfg.TransportType {
	case "ws":
		stream, err = v.openWSStream(base, reqHdr)
	default:
		_, err = base.Write(reqHdr)
		stream = &vlessRespConn{Conn: base}
	}
	if err != nil {
		_ = base.Close()
		return nil, err
	}
	v.txBytes.Add(uint64(len(reqHdr)))
	return &countedConn{Conn: stream, tx: &v.txBytes, rx: &v.rxBytes}, nil
}

func (v *VlessXHTTPSlot) getOrDialH2Client(ctx context.Context) (*http2.ClientConn, error) {
	v.h2Mu.Lock()
	if v.h2Conn != nil && v.h2Conn.CanTakeNewRequest() {
		cc := v.h2Conn
		v.h2Mu.Unlock()
		return cc, nil
	}
	oldRaw := v.h2Raw
	v.h2Conn = nil
	v.h2Raw = nil
	v.h2Mu.Unlock()
	if oldRaw != nil {
		_ = oldRaw.Close()
	}

	base, err := v.dialSecuredBase(ctx)
	if err != nil {
		return nil, err
	}
	tr2 := &http2.Transport{}
	cc, err := tr2.NewClientConn(base)
	if err != nil {
		_ = base.Close()
		return nil, fmt.Errorf("xhttp h2: %w", err)
	}

	v.h2Mu.Lock()
	if !v.alive.Load() {
		v.h2Mu.Unlock()
		_ = base.Close()
		return nil, net.ErrClosed
	}
	if v.h2Conn != nil && v.h2Conn.CanTakeNewRequest() {
		existing := v.h2Conn
		v.h2Mu.Unlock()
		_ = base.Close()
		return existing, nil
	}
	if v.h2Raw != nil {
		_ = v.h2Raw.Close()
	}
	v.h2Conn = cc
	v.h2Raw = base
	v.h2Mu.Unlock()
	return cc, nil
}

func (v *VlessXHTTPSlot) openXHTTPStream(ctx context.Context, initialPayload []byte) (net.Conn, error) {
	cc, err := v.getOrDialH2Client(ctx)
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	urlStr := "https://" + v.cfg.HostHeader + v.cfg.Path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, urlStr, io.MultiReader(bytes.NewReader(initialPayload), pr))
	if err != nil {
		_ = pw.Close()
		return nil, err
	}
	req.Host = v.cfg.HostHeader
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Padding", randomASCIIPadding(16, 48))

	resp, err := cc.RoundTrip(req)
	if err != nil {
		_ = pw.Close()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		_ = pw.Close()
		return nil, fmt.Errorf("xhttp status %d", resp.StatusCode)
	}
	return &vlessRespConn{Conn: &rwPipeConn{r: resp.Body, w: pw, addrStr: v.endpoint}}, nil
}

// EncodeGRPCHunkFrame wraps raw payload bytes into a gRPC length-prefixed Gun/Tun protobuf Hunk (field 1 bytes).
func EncodeGRPCHunkFrame(payload []byte) []byte {
	var lenVarint [binary.MaxVarintLen64]byte
	vn := binary.PutUvarint(lenVarint[:], uint64(len(payload)))
	pbLen := 1 + vn + len(payload)
	out := make([]byte, 5+pbLen)
	out[0] = 0x00 // uncompressed gRPC message
	binary.BigEndian.PutUint32(out[1:5], uint32(pbLen))
	out[5] = 0x0a // protobuf field 1, wire type 2 (bytes)
	copy(out[6:6+vn], lenVarint[:vn])
	copy(out[6+vn:], payload)
	return out
}

// ReadGRPCHunkFrame decodes one gRPC length-prefixed Gun/Tun protobuf Hunk from r.
func ReadGRPCHunkFrame(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x00 {
		return nil, fmt.Errorf("grpc: unsupported compressed frame flag 0x%02x", hdr[0])
	}
	frameLen := binary.BigEndian.Uint32(hdr[1:5])
	if frameLen > 4<<20 {
		return nil, fmt.Errorf("grpc: frame too large (%d bytes)", frameLen)
	}
	if frameLen == 0 {
		return nil, nil
	}
	raw := make([]byte, frameLen)
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, err
	}
	pos := 0
	for pos < len(raw) {
		tag, tn := binary.Uvarint(raw[pos:])
		if tn <= 0 {
			return nil, errors.New("grpc: malformed protobuf tag")
		}
		pos += tn
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if wireType == 2 {
			sz, sn := binary.Uvarint(raw[pos:])
			if sn <= 0 || pos+sn+int(sz) > len(raw) {
				return nil, errors.New("grpc: malformed protobuf length")
			}
			pos += sn
			chunk := raw[pos : pos+int(sz)]
			pos += int(sz)
			if fieldNum == 1 {
				return chunk, nil
			}
			continue
		}
		break
	}
	return nil, nil
}

type grpcHunkConn struct {
	r         io.ReadCloser
	w         io.WriteCloser
	addrStr   string
	readBuf   []byte
	writeMu   sync.Mutex
	closeOnce sync.Once
}

func (c *grpcHunkConn) Read(p []byte) (int, error) {
	for len(c.readBuf) == 0 {
		chunk, err := ReadGRPCHunkFrame(c.r)
		if err != nil {
			return 0, err
		}
		c.readBuf = chunk
	}
	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

func (c *grpcHunkConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	const maxChunk = 32 * 1024
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunk {
			chunk = p[:maxChunk]
		}
		frame := EncodeGRPCHunkFrame(chunk)
		if _, err := c.w.Write(frame); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

func (c *grpcHunkConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		_ = c.w.Close()
		err = c.r.Close()
	})
	return err
}

func (c *grpcHunkConn) LocalAddr() net.Addr                { return stubAddr("127.0.0.1:0") }
func (c *grpcHunkConn) RemoteAddr() net.Addr               { return stubAddr(c.addrStr) }
func (c *grpcHunkConn) SetDeadline(t time.Time) error      { return nil }
func (c *grpcHunkConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *grpcHunkConn) SetWriteDeadline(t time.Time) error { return nil }

func (v *VlessXHTTPSlot) openGRPCStream(ctx context.Context, initialPayload []byte) (net.Conn, error) {
	cc, err := v.getOrDialH2Client(ctx)
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	svc := strings.Trim(v.cfg.ServiceName, "/")
	if svc == "" {
		svc = "GunService"
	}
	urlStr := "https://" + v.cfg.HostHeader + "/" + svc + "/Tun"
	initFrame := EncodeGRPCHunkFrame(initialPayload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, urlStr, io.MultiReader(bytes.NewReader(initFrame), pr))
	if err != nil {
		_ = pw.Close()
		return nil, err
	}
	req.Host = v.cfg.HostHeader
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
		return nil, fmt.Errorf("grpc status %d", resp.StatusCode)
	}
	return &vlessRespConn{Conn: &grpcHunkConn{r: resp.Body, w: pw, addrStr: v.endpoint}}, nil
}

func (v *VlessXHTTPSlot) openWSStream(base net.Conn, initialPayload []byte) (net.Conn, error) {
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	key := base64.StdEncoding.EncodeToString(nonce[:])
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		v.cfg.Path, v.cfg.HostHeader, key,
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
		return nil, fmt.Errorf("ws upgrade failed: %s", resp.Status)
	}
	wsConn := newWSStreamConn(base, br)
	if len(initialPayload) > 0 {
		if _, err := wsConn.Write(initialPayload); err != nil {
			_ = wsConn.Close()
			return nil, err
		}
	}
	return &vlessRespConn{Conn: wsConn}, nil
}

type vlessRespConn struct {
	net.Conn
	respOnce sync.Once
	respErr  error
}

func (c *vlessRespConn) Read(p []byte) (int, error) {
	c.respOnce.Do(func() {
		c.respErr = ReadVLESSResponse(c.Conn)
	})
	if c.respErr != nil {
		return 0, c.respErr
	}
	return c.Conn.Read(p)
}

func (v *VlessXHTTPSlot) LookupHost(ctx context.Context, host string) ([]string, error) {
	return lookupHostOverTunnelTCP(ctx, v.DialContext, host)
}

func (v *VlessXHTTPSlot) LookupIPv4Cached(string) ([4]byte, bool) {
	return [4]byte{}, false
}

func (v *VlessXHTTPSlot) ProbeHealth(ctx context.Context, dnsAddrs []netip.Addr) (int, error) {
	if !v.alive.Load() {
		return 0, net.ErrClosed
	}
	t0 := time.Now()
	c, err := v.DialContext(ctx, "tcp", "1.1.1.1:443")
	if err != nil {
		return 0, err
	}
	_ = c.Close()
	return int(time.Since(t0).Milliseconds()), nil
}

func (v *VlessXHTTPSlot) Close() error {
	v.closeOnce.Do(func() {
		v.alive.Store(false)
		close(v.doneCh)
		v.h2Mu.Lock()
		raw := v.h2Raw
		v.h2Conn = nil
		v.h2Raw = nil
		v.h2Mu.Unlock()
		if raw != nil {
			_ = raw.Close()
		}
	})
	return nil
}

type countedConn struct {
	net.Conn
	tx, rx *atomic.Uint64
}

func (c *countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.rx != nil {
		c.rx.Add(uint64(n))
	}
	return n, err
}

func (c *countedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.tx != nil {
		c.tx.Add(uint64(n))
	}
	return n, err
}

func randomASCIIPadding(minLen, maxLen int) string {
	var b [1]byte
	_, _ = rand.Read(b[:])
	n := minLen + int(b[0])%(maxLen-minLen+1)
	raw := make([]byte, (n*3)/4+2)
	_, _ = rand.Read(raw)
	s := base64.RawURLEncoding.EncodeToString(raw)
	if len(s) > n {
		return s[:n]
	}
	return s
}

func verifyCertSHA256Pin(rawCert []byte, wantHex string) bool {
	if wantHex == "" {
		return true
	}
	sum := sha256.Sum256(rawCert)
	got := hex.EncodeToString(sum[:])
	clean := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(wantHex, ":", ""), "-", ""))
	return got == clean
}
