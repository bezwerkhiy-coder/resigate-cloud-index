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
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"resigate/core/internal/netbridge"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// VlessConfig stores parsed vless:// URI connection parameters (REALITY/TLS + XHTTP/WS/gRPC/HTTPUpgrade/TCP + Vision).
type VlessConfig struct {
	UUID          [16]byte
	Host          string
	Port          int
	SNI           string
	Fingerprint   string
	Security      string // reality | tls | none
	Flow          string // "" | xtls-rprx-vision | xtls-rprx-vision-udp443
	PublicKeyHex  string
	PublicKey     [32]byte
	ShortID       []byte
	TransportType string // xhttp | tcp | ws | grpc | httpupgrade
	Mode          string // "" | auto | stream-one | stream-up | packet-up (for xhttp)
	Path          string
	ServiceName   string
	HostHeader    string
	AllowInsecure bool
	Remark        string
	RawURI        string
}

func normalizeVisionFlow(flow string) string {
	switch strings.ToLower(strings.TrimSpace(flow)) {
	case "xtls-rprx-vision", "xtls-rprx-vision-udp443":
		return "xtls-rprx-vision"
	default:
		return ""
	}
}

func isVisionFlow(flow string) bool {
	return normalizeVisionFlow(flow) != ""
}

// IsSupported reports whether this VLESS link uses a security, flow, and transport combination
// natively implemented by VlessXHTTPSlot.
func (c *VlessConfig) IsSupported() bool {
	if c == nil || c.Host == "" || c.Port <= 0 || c.Port > 65535 {
		return false
	}
	flow := strings.ToLower(strings.TrimSpace(c.Flow))
	if flow != "" {
		if !isVisionFlow(flow) {
			return false
		}
		if c.TransportType != "tcp" || (c.Security != "reality" && c.Security != "tls") {
			return false
		}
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
	case "tcp", "ws", "xhttp", "grpc", "httpupgrade":
		return true
	default:
		return false
	}
}

// ParseVlessURI parses standard Xray/sing-box vless:// share links.
func ParseVlessURI(raw string) (*VlessConfig, error) {
	clean := strings.TrimSpace(raw)
	clean = strings.ReplaceAll(clean, "&amp;", "&")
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
		Mode:          strings.ToLower(strings.TrimSpace(q.Get("mode"))),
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

// EncodeVLESSRequest formats a VLESS v0 binary header without addons.
func EncodeVLESSRequest(uuid [16]byte, command byte, address string) ([]byte, error) {
	return EncodeVLESSRequestWithFlow(uuid, "", command, address)
}

// EncodeVLESSRequestWithFlow formats a VLESS v0 binary header with optional Protobuf Addons{Flow: ...}.
func EncodeVLESSRequestWithFlow(uuid [16]byte, flow string, command byte, address string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	var addons []byte
	if norm := normalizeVisionFlow(flow); norm != "" {
		// proto3 Addons { string Flow = 1; } -> field 1, wire type 2 (0x0a), length, utf8 bytes.
		addons = make([]byte, 2+len(norm))
		addons[0] = 0x0a
		addons[1] = byte(len(norm))
		copy(addons[2:], norm)
	}
	buf := make([]byte, 0, 32+len(addons)+len(host))
	buf = append(buf, 0x00)              // Version 0
	buf = append(buf, uuid[:]...)        // 16-byte UUID
	buf = append(buf, byte(len(addons))) // Addons length
	buf = append(buf, addons...)         // Protobuf addons (empty or Flow)
	buf = append(buf, command)           // 0x01 TCP, 0x02 UDP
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
	sessCache utls.ClientSessionCache
	h2Mu      sync.Mutex
	h2Conns   []*http2.ClientConn
	h2Raws    []net.Conn
	h2Next    atomic.Uint32
	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
	powerIdle atomic.Bool
	alive     atomic.Bool
	doneCh    chan struct{}
	closeOnce sync.Once
}

var vlessH2PoolSize atomic.Int32

// SetVlessH2PoolSize tunes the per-slot HTTP/2 connection pool size (2 on LowRAM/LTE, 3 on Wi-Fi).
func SetVlessH2PoolSize(n int) {
	if n < 1 {
		n = 1
	}
	if n > 4 {
		n = 4
	}
	vlessH2PoolSize.Store(int32(n))
}

func currentVlessH2PoolSize() int {
	if n := int(vlessH2PoolSize.Load()); n > 0 {
		return n
	}
	return 2
}

// NewVlessXHTTPSlot validates cfg and prepares an L4 plugin TransportSlot ready for gateway/pool dialing.
func NewVlessXHTTPSlot(cfg *VlessConfig) (*VlessXHTTPSlot, error) {
	if cfg == nil {
		return nil, errors.New("nil vless config")
	}
	ep := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	s := &VlessXHTTPSlot{
		id:        NextSlotID(),
		cfg:       cfg,
		endpoint:  ep,
		sessCache: utls.NewLRUClientSessionCache(64),
		doneCh:    make(chan struct{}),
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
	case "httpupgrade":
		return "VLESS-UPGRADE"
	case "grpc":
		return "VLESS-gRPC"
	default:
		if isVisionFlow(v.cfg.Flow) {
			return "VLESS-VISION"
		}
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
	conn, _, err := v.dialSecuredBaseWithRaw(ctx)
	return conn, err
}

func (v *VlessXHTTPSlot) dialSecuredBaseWithRaw(ctx context.Context) (net.Conn, net.Conn, error) {
	raw, err := netbridge.DirectDialContext(ctx, 6*time.Second, 20*time.Second, "tcp", v.endpoint)
	if err != nil {
		return nil, nil, err
	}
	if v.cfg.Security == "none" {
		return raw, raw, nil
	}
	if v.cfg.Security == "reality" {
		uc, err := v.dialRealityTLS(ctx, raw)
		if err != nil {
			_ = raw.Close()
			return nil, nil, err
		}
		return uc, raw, nil
	}
	alpn := []string{"h2", "http/1.1"}
	if v.cfg.TransportType == "ws" || v.cfg.TransportType == "httpupgrade" {
		alpn = []string{"http/1.1"}
	} else if v.cfg.TransportType == "grpc" {
		alpn = []string{"h2"}
	}
	dialTLSOnce := func(tcpConn net.Conn, frag bool) (*utls.UConn, error) {
		var wire net.Conn = tcpConn
		if frag {
			wire = &tlsFragmentConn{Conn: tcpConn}
		}
		uc, uerr := dialUTLSWithALPN(wire, &utls.Config{
			ServerName:                         v.cfg.SNI,
			NextProtos:                         alpn,
			InsecureSkipVerify:                 v.cfg.AllowInsecure,
			ClientSessionCache:                 v.sessCache,
			PreferSkipResumptionOnNilExtension: true,
		}, selectUTLSFingerprint(v.cfg.Fingerprint), alpn)
		if uerr != nil {
			return nil, uerr
		}
		if herr := uc.HandshakeContext(ctx); herr != nil {
			return nil, herr
		}
		return uc, nil
	}
	uc, err := dialTLSOnce(raw, false)
	if err != nil {
		_ = raw.Close()
		// Zero-overhead fallback: retry once with ClientHello fragmentation if plain TLS hit SNI DPI reset/EOF.
		if ctx.Err() == nil && isLikelyDPIHandshakeReset(err) {
			raw2, derr2 := netbridge.DirectDialContext(ctx, 6*time.Second, 20*time.Second, "tcp", v.endpoint)
			if derr2 != nil {
				return nil, nil, err
			}
			uc2, uerr2 := dialTLSOnce(raw2, true)
			if uerr2 != nil {
				_ = raw2.Close()
				return nil, nil, uerr2
			}
			raw = raw2
			uc = uc2
		} else {
			return nil, nil, err
		}
	}
	if isVisionFlow(v.cfg.Flow) && uc.ConnectionState().Version != utls.VersionTLS13 {
		_ = uc.Close()
		return nil, nil, fmt.Errorf("vless vision requires outer TLS 1.3 (got 0x%04x)", uc.ConnectionState().Version)
	}
	return uc, raw, nil
}

func dialUTLSWithALPN(raw net.Conn, cfg *utls.Config, fp utls.ClientHelloID, alpn []string) (*utls.UConn, error) {
	safeCfg := cfg
	if safeCfg != nil {
		cp := safeCfg.Clone()
		// HelloCustom presets built from UTLSIdToSpec omit PreSharedKeyExtension; without this flag,
		// a cached TLS 1.3 session ticket panics inside uTLS initPskExt on connection #2.
		cp.PreferSkipResumptionOnNilExtension = true
		safeCfg = cp
	}
	if len(alpn) > 0 && fp != utls.HelloRandomized {
		if spec, err := utls.UTLSIdToSpec(fp); err == nil {
			for _, ext := range spec.Extensions {
				if alpnExt, ok := ext.(*utls.ALPNExtension); ok {
					alpnExt.AlpnProtocols = append([]string(nil), alpn...)
				}
			}
			uc := utls.UClient(raw, safeCfg, utls.HelloCustom)
			if err := uc.ApplyPreset(&spec); err == nil {
				return uc, nil
			}
		}
	}
	return utls.UClient(raw, safeCfg, fp), nil
}

// dialRealityHandshake executes the authentic XTLS REALITY TLS 1.3 ClientHello handshake:
//   - Ephemeral X25519 ECDH with server PublicKey (pbk)
//   - HKDF-SHA256(sharedKey, ClientHello.Random[:20], "REALITY") -> 32-byte authKey
//   - AES-256-GCM(authKey, Random[20:32], version||timestamp||shortId, AAD=RawClientHelloWithZeroSessionID) -> SessionID
//   - Ed25519 server certificate HMAC-SHA512(authKey, cert.PublicKey) == cert.Signature verification
func dialRealityHandshake(
	ctx context.Context,
	raw net.Conn,
	sni string,
	fingerprint string,
	pubKeyBytes [32]byte,
	shortID []byte,
	alpn []string,
) (net.Conn, error) {
	pubKey, err := ecdh.X25519().NewPublicKey(pubKeyBytes[:])
	if err != nil {
		return nil, fmt.Errorf("reality pubkey: %w", err)
	}
	var authKey []byte
	var certVerified atomic.Bool
	uCfg := &utls.Config{
		ServerName:             sni,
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

	fp := selectUTLSFingerprint(fingerprint)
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
	// Advertise modern Xray CalVer 25.3.6 so servers enforcing minClientVer >= 24.x/25.x accept the handshake.
	hello.SessionId[0] = 25
	hello.SessionId[1] = 3
	hello.SessionId[2] = 6
	hello.SessionId[3] = 0
	binary.BigEndian.PutUint32(hello.SessionId[4:8], uint32(time.Now().Unix()))
	sid := shortID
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

func (v *VlessXHTTPSlot) dialRealityTLS(ctx context.Context, raw net.Conn) (net.Conn, error) {
	alpn := []string{"h2", "http/1.1"}
	if v.cfg.TransportType == "ws" || v.cfg.TransportType == "httpupgrade" {
		alpn = []string{"http/1.1"}
	} else if v.cfg.TransportType == "grpc" {
		alpn = []string{"h2"}
	}
	return dialRealityHandshake(ctx, raw, v.cfg.SNI, v.cfg.Fingerprint, v.cfg.PublicKey, v.cfg.ShortID, alpn)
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
		if _, pStr, err := net.SplitHostPort(address); err == nil && pStr == "443" &&
			strings.EqualFold(strings.TrimSpace(v.cfg.Flow), "xtls-rprx-vision") {
			return nil, errors.New("vless xtls-rprx-vision blocks QUIC udp/443 without -udp443 flow")
		}
	}
	reqHdr, err := EncodeVLESSRequestWithFlow(v.cfg.UUID, v.cfg.Flow, cmd, address)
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
	base, rawTCP, err := v.dialSecuredBaseWithRaw(ctx)
	if err != nil {
		return nil, err
	}

	var stream net.Conn
	switch v.cfg.TransportType {
	case "ws":
		stream, err = v.openWSStream(ctx, base, reqHdr)
	case "httpupgrade":
		stream, err = v.openHTTPUpgradeStream(ctx, base, reqHdr)
	default:
		if isVisionFlow(v.cfg.Flow) {
			vc := newVisionConn(base, rawTCP, v.cfg.UUID, reqHdr)
			return &countedConn{Conn: vc, tx: &v.txBytes, rx: &v.rxBytes}, nil
		}
		stopW := bindConnContextDeadline(ctx, base, 5*time.Second)
		_, err = base.Write(reqHdr)
		stopW()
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
	poolSz := currentVlessH2PoolSize()
	slotIdx := int(v.h2Next.Add(1)-1) % poolSz

	v.h2Mu.Lock()
	if len(v.h2Conns) < poolSz {
		oldConns := v.h2Conns
		oldRaws := v.h2Raws
		v.h2Conns = make([]*http2.ClientConn, poolSz)
		v.h2Raws = make([]net.Conn, poolSz)
		copy(v.h2Conns, oldConns)
		copy(v.h2Raws, oldRaws)
	}
	if cc := v.h2Conns[slotIdx]; cc != nil && cc.CanTakeNewRequest() {
		v.h2Mu.Unlock()
		return cc, nil
	}
	oldRaw := v.h2Raws[slotIdx]
	v.h2Conns[slotIdx] = nil
	v.h2Raws[slotIdx] = nil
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
	if slotIdx < len(v.h2Conns) && v.h2Conns[slotIdx] != nil && v.h2Conns[slotIdx].CanTakeNewRequest() {
		existing := v.h2Conns[slotIdx]
		v.h2Mu.Unlock()
		_ = base.Close()
		return existing, nil
	}
	if slotIdx < len(v.h2Raws) && v.h2Raws[slotIdx] != nil {
		_ = v.h2Raws[slotIdx].Close()
	}
	if slotIdx < len(v.h2Conns) {
		v.h2Conns[slotIdx] = cc
		v.h2Raws[slotIdx] = base
	}
	v.h2Mu.Unlock()
	return cc, nil
}

type xhttpStatusError struct {
	stage  string
	status int
}

func (e *xhttpStatusError) Error() string {
	return fmt.Sprintf("xhttp %s status %d", e.stage, e.status)
}

func (e *xhttpStatusError) shouldFallbackToStreamOne() bool {
	return e != nil && (e.status == http.StatusRequestEntityTooLarge ||
		e.status == http.StatusMethodNotAllowed ||
		e.status == http.StatusNotFound ||
		e.status == http.StatusBadRequest)
}

func splitXHTTPPathAndQuery(rawPath string) (string, string) {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return "/", ""
	}
	query := ""
	if qIdx := strings.IndexByte(p, '?'); qIdx >= 0 {
		query = p[qIdx+1:]
		p = p[:qIdx]
	}
	if p == "" {
		p = "/"
	} else if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p, query
}

func buildXHTTPURL(host, path, extraQuery, xPadding string) string {
	q := "x_padding=" + xPadding
	if extraQuery != "" {
		q = extraQuery + "&" + q
	}
	return "https://" + host + path + "?" + q
}

func (v *VlessXHTTPSlot) openXHTTPStream(ctx context.Context, initialPayload []byte) (net.Conn, error) {
	if v.cfg.Mode == "packet-up" {
		conn, err := v.openXHTTPPacketUpStream(ctx, initialPayload)
		if err == nil {
			return conn, nil
		}
		var stErr *xhttpStatusError
		if errors.As(err, &stErr) && stErr.shouldFallbackToStreamOne() && ctx.Err() == nil {
			// Server or reverse proxy rejected packet-up (e.g. HTTP 413/405/404) — transparently
			// retry once in XHTTP stream-one mode on the same H2 session.
			if fallbackConn, fbErr := v.openXHTTPStreamOne(ctx, initialPayload); fbErr == nil {
				return fallbackConn, nil
			}
		}
		return nil, err
	}
	return v.openXHTTPStreamOne(ctx, initialPayload)
}

func (v *VlessXHTTPSlot) openXHTTPStreamOne(ctx context.Context, initialPayload []byte) (net.Conn, error) {
	cc, err := v.getOrDialH2Client(ctx)
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	basePath, baseQuery := splitXHTTPPathAndQuery(v.cfg.Path)
	pad := randomASCIIPadding(120, 220)
	urlStr := buildXHTTPURL(v.cfg.HostHeader, basePath, baseQuery, pad)
	ctxSess, cancelSess := context.WithCancel(context.Background())
	stopDial := func() bool { return false }
	if ctx != nil {
		stopDial = context.AfterFunc(ctx, cancelSess)
	}
	req, err := http.NewRequestWithContext(ctxSess, http.MethodPost, urlStr, io.MultiReader(bytes.NewReader(initialPayload), pr))
	if err != nil {
		stopDial()
		cancelSess()
		_ = pw.Close()
		return nil, err
	}
	req.Host = v.cfg.HostHeader
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Referer", urlStr)
	req.Header.Set("X-Padding", pad)

	resp, err := cc.RoundTrip(req)
	stopDial()
	if err != nil {
		cancelSess()
		_ = pw.Close()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		cancelSess()
		_ = pw.Close()
		return nil, &xhttpStatusError{stage: "stream-one", status: resp.StatusCode}
	}
	return &vlessRespConn{Conn: &rwPipeConn{r: resp.Body, w: pw, addrStr: v.endpoint, onClose: cancelSess}}, nil
}

// openXHTTPPacketUpStream implements Xray XHTTP mode=packet-up (GET downstream + sequential numbered POST
// uploads with standard 120..220 B x_padding query/Referer metadata), enabling VLESS through Cloudflare CDN
// and reverse proxies that reject streaming POST bodies.
func (v *VlessXHTTPSlot) openXHTTPPacketUpStream(ctx context.Context, initialPayload []byte) (net.Conn, error) {
	cc, err := v.getOrDialH2Client(ctx)
	if err != nil {
		return nil, err
	}
	var sidBytes [16]byte
	_, _ = rand.Read(sidBytes[:])
	sidBytes[6] = (sidBytes[6] & 0x0f) | 0x40
	sidBytes[8] = (sidBytes[8] & 0x3f) | 0x80
	sessionID := fmt.Sprintf("%x-%x-%x-%x-%x", sidBytes[0:4], sidBytes[4:6], sidBytes[6:8], sidBytes[8:10], sidBytes[10:16])

	cleanPath, baseQuery := splitXHTTPPathAndQuery(v.cfg.Path)
	basePath := strings.TrimRight(cleanPath, "/")
	downPad := randomASCIIPadding(120, 220)
	downURL := buildXHTTPURL(v.cfg.HostHeader, basePath+"/"+sessionID, baseQuery, downPad)
	ctxSess, cancelSess := context.WithCancel(context.Background())
	stopDial := func() bool { return false }
	if ctx != nil {
		stopDial = context.AfterFunc(ctx, cancelSess)
	}

	// Launch GET downstream concurrently so Xray upserts the session without deadlocking buffering CDNs.
	type getOutcome struct {
		resp *http.Response
		err  error
	}
	getCh := make(chan getOutcome, 1)
	var getMu sync.Mutex
	var getAborted bool
	getReq, err := http.NewRequestWithContext(ctxSess, http.MethodGet, downURL, nil)
	if err != nil {
		stopDial()
		cancelSess()
		return nil, err
	}
	getReq.Host = v.cfg.HostHeader
	getReq.Header.Set("Referer", downURL)
	getReq.Header.Set("X-Padding", downPad)
	go func() {
		r, rerr := cc.RoundTrip(getReq)
		getMu.Lock()
		if getAborted {
			getMu.Unlock()
			if r != nil && r.Body != nil {
				_ = r.Body.Close()
			}
			return
		}
		getCh <- getOutcome{resp: r, err: rerr}
		getMu.Unlock()
	}()
	abortGet := func() {
		getMu.Lock()
		getAborted = true
		select {
		case gr := <-getCh:
			if gr.resp != nil && gr.resp.Body != nil {
				_ = gr.resp.Body.Close()
			}
		default:
		}
		getMu.Unlock()
		cancelSess()
	}

	// Send numbered POST chunks (starting with seq=0 initial VLESS request header).
	postSeq := func(seq uint64, body []byte) error {
		postCtx, postCancel := context.WithTimeout(ctxSess, 12*time.Second)
		defer postCancel()
		pad := randomASCIIPadding(120, 220)
		upPath := fmt.Sprintf("%s/%s/%d", basePath, sessionID, seq)
		upURL := buildXHTTPURL(v.cfg.HostHeader, upPath, baseQuery, pad)
		pReq, perr := http.NewRequestWithContext(postCtx, http.MethodPost, upURL, bytes.NewReader(body))
		if perr != nil {
			return perr
		}
		pReq.Host = v.cfg.HostHeader
		pReq.ContentLength = int64(len(body))
		pReq.Header.Set("Content-Type", "application/octet-stream")
		pReq.Header.Set("Referer", upURL)
		pReq.Header.Set("X-Padding", pad)
		pResp, perr := cc.RoundTrip(pReq)
		if perr != nil {
			return perr
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(pResp.Body, 4096))
		_ = pResp.Body.Close()
		if pResp.StatusCode < 200 || pResp.StatusCode >= 300 {
			return &xhttpStatusError{stage: fmt.Sprintf("packet-up seq=%d", seq), status: pResp.StatusCode}
		}
		return nil
	}
	if err := postSeq(0, initialPayload); err != nil {
		stopDial()
		abortGet()
		return nil, err
	}

	var getRes getOutcome
	select {
	case getRes = <-getCh:
	case <-ctxSess.Done():
		stopDial()
		abortGet()
		return nil, ctxSess.Err()
	}
	stopDial()
	if getRes.err != nil {
		cancelSess()
		return nil, getRes.err
	}
	getResp := getRes.resp
	if getResp.StatusCode < 200 || getResp.StatusCode >= 300 {
		_ = getResp.Body.Close()
		cancelSess()
		return nil, &xhttpStatusError{stage: "packet-up GET", status: getResp.StatusCode}
	}

	pr, pw := io.Pipe()
	go func() {
		defer cancelSess()
		defer pr.Close()
		buf := make([]byte, 32*1024)
		var seq uint64 = 1
		for {
			n, rerr := pr.Read(buf)
			if n > 0 {
				if perr := postSeq(seq, buf[:n]); perr != nil {
					return
				}
				seq++
			}
			if rerr != nil {
				return
			}
		}
	}()
	return &vlessRespConn{Conn: &rwPipeConn{r: getResp.Body, w: pw, addrStr: v.endpoint, onClose: cancelSess}}, nil
}

var grpcWriteBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024+32)
		return &b
	},
}

// encodeGRPCHunkFrameInto writes a gRPC length-prefixed Gun/Tun protobuf Hunk into dst without heap allocs.
func encodeGRPCHunkFrameInto(dst, payload []byte) []byte {
	var lenVarint [binary.MaxVarintLen64]byte
	vn := binary.PutUvarint(lenVarint[:], uint64(len(payload)))
	pbLen := 1 + vn + len(payload)
	need := 5 + pbLen
	var out []byte
	if cap(dst) >= need {
		out = dst[:need]
	} else {
		out = make([]byte, need)
	}
	out[0] = 0x00 // uncompressed gRPC message
	binary.BigEndian.PutUint32(out[1:5], uint32(pbLen))
	out[5] = 0x0a // protobuf field 1, wire type 2 (bytes)
	copy(out[6:6+vn], lenVarint[:vn])
	copy(out[6+vn:], payload)
	return out
}

// EncodeGRPCHunkFrame wraps raw payload bytes into a gRPC length-prefixed Gun/Tun protobuf Hunk (field 1 bytes).
func EncodeGRPCHunkFrame(payload []byte) []byte {
	return encodeGRPCHunkFrameInto(nil, payload)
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
	bp := grpcWriteBufPool.Get().(*[]byte)
	defer grpcWriteBufPool.Put(bp)
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunk {
			chunk = p[:maxChunk]
		}
		frame := encodeGRPCHunkFrameInto((*bp)[:0], chunk)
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

// bindConnContextDeadline enforces a bounded handshake deadline and immediately wakes blocked
// Read/Write calls if ctx cancels, clearing the deadline cleanly when the returned stop func runs.
func bindConnContextDeadline(ctx context.Context, conn net.Conn, maxWait time.Duration) func() {
	dl := time.Now().Add(maxWait)
	if ctx != nil {
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
			dl = ctxDL
		}
	}
	_ = conn.SetDeadline(dl)
	stopCancel := func() bool { return false }
	if ctx != nil {
		stopCancel = context.AfterFunc(ctx, func() {
			_ = conn.SetDeadline(time.Now())
		})
	}
	return func() {
		stopCancel()
		_ = conn.SetDeadline(time.Time{})
	}
}

func (v *VlessXHTTPSlot) openWSStream(ctx context.Context, base net.Conn, initialPayload []byte) (net.Conn, error) {
	stopDL := bindConnContextDeadline(ctx, base, 5*time.Second)
	defer stopDL()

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
		_ = resp.Body.Close()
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

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (v *VlessXHTTPSlot) openHTTPUpgradeStream(ctx context.Context, base net.Conn, initialPayload []byte) (net.Conn, error) {
	stopDL := bindConnContextDeadline(ctx, base, 5*time.Second)
	defer stopDL()

	path := v.cfg.Path
	if path == "" || !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
		path, v.cfg.HostHeader,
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
		return nil, fmt.Errorf("httpupgrade failed: %s", resp.Status)
	}
	bc := &bufferedConn{Conn: base, r: br}
	if len(initialPayload) > 0 {
		if _, err := bc.Write(initialPayload); err != nil {
			_ = bc.Close()
			return nil, err
		}
	}
	return &vlessRespConn{Conn: bc}, nil
}

const (
	visionCmdContinue byte = 0x00
	visionCmdEnd      byte = 0x01
	visionCmdDirect   byte = 0x02
	visionMaxBlockLen      = 8192
)

var (
	visionTLS13SupportedVersions = []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04}
	visionTestSeed               = [4]uint32{900, 500, 900, 256}
)

const (
	visionReadPadding  = 0
	visionReadPlainTLS = 1
	visionReadDirect   = 2
)

type visionConn struct {
	tlsConn        net.Conn
	rawConn        net.Conn
	uuid           [16]byte
	pendingHeader  []byte
	wroteUUID      bool
	switchedDirect atomic.Bool

	stateMu              sync.Mutex
	packetsToFilter      int
	isInnerTLS           bool
	isTLS12OrAbove       bool
	enableXTLS           bool
	remainingServerHello int
	cipherSuite          uint16

	writeMu      sync.Mutex
	writePadding bool
	writeDirect  bool

	readMu           sync.Mutex
	readRespDone     bool
	readMode         int
	readUUIDChecked  bool
	remainingCmd     int
	remainingContent int
	remainingPadding int
	currentCmd       byte
	readInBuf        []byte
	readPlainBuf     []byte
	directPrefix     []byte
}

func newVisionConn(tlsConn, rawConn net.Conn, uuid [16]byte, vlessHeader []byte) *visionConn {
	return &visionConn{
		tlsConn:          tlsConn,
		rawConn:          rawConn,
		uuid:             uuid,
		pendingHeader:    append([]byte(nil), vlessHeader...),
		packetsToFilter:  8,
		writePadding:     true,
		readMode:         visionReadPadding,
		remainingCmd:     -1,
		remainingContent: -1,
		remainingPadding: -1,
	}
}

func (v *visionConn) filterTLS(data []byte) (isInnerTLS, isTLS12OrAbove, enableXTLS bool, packetsLeft int) {
	v.stateMu.Lock()
	defer v.stateMu.Unlock()
	if v.packetsToFilter > 0 {
		v.packetsToFilter--
		if len(data) >= 6 {
			if data[0] == 0x16 && data[1] == 0x03 && data[2] == 0x03 && data[5] == 0x02 {
				v.remainingServerHello = int(binary.BigEndian.Uint16(data[3:5])) + 5
				v.isTLS12OrAbove = true
				v.isInnerTLS = true
				if len(data) >= 79 && v.remainingServerHello >= 79 {
					sidLen := int(data[43])
					if 43+sidLen+3 <= len(data) {
						v.cipherSuite = binary.BigEndian.Uint16(data[43+sidLen+1 : 43+sidLen+3])
					}
				}
			} else if data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x01 {
				v.isInnerTLS = true
			}
		}
		if v.remainingServerHello > 0 {
			end := v.remainingServerHello
			if end > len(data) {
				end = len(data)
			}
			v.remainingServerHello -= len(data)
			if bytes.Contains(data[:end], visionTLS13SupportedVersions) {
				if v.cipherSuite != 0x1305 {
					v.enableXTLS = true
				}
				v.packetsToFilter = 0
			} else if v.remainingServerHello <= 0 {
				v.packetsToFilter = 0
			}
		}
	}
	return v.isInnerTLS, v.isTLS12OrAbove, v.enableXTLS, v.packetsToFilter
}

func isCompleteTLSAppDataRecords(b []byte) bool {
	if len(b) < 5 {
		return false
	}
	i := 0
	for i < len(b) {
		if i+5 > len(b) {
			return false
		}
		if b[i] != 0x17 || b[i+1] != 0x03 || b[i+2] != 0x03 {
			return false
		}
		recLen := int(binary.BigEndian.Uint16(b[i+3 : i+5]))
		i += 5
		if i+recLen > len(b) {
			return false
		}
		i += recLen
	}
	return i == len(b)
}

func reshapeVisionChunks(p []byte) [][]byte {
	const maxContent = visionMaxBlockLen - 21
	if len(p) <= maxContent {
		return [][]byte{p}
	}
	var out [][]byte
	for len(p) > maxContent {
		splitAt := bytes.LastIndex(p[:maxContent], []byte{0x17, 0x03, 0x03})
		if splitAt < 21 {
			splitAt = maxContent
		}
		out = append(out, p[:splitAt])
		p = p[splitAt:]
	}
	if len(p) > 0 {
		out = append(out, p)
	}
	return out
}

func buildVisionPaddedBlock(content []byte, cmd byte, uuid *[16]byte, longPadding bool) []byte {
	cLen := len(content)
	var padLen int
	if cLen < int(visionTestSeed[0]) && longPadding {
		rBig, _ := rand.Int(rand.Reader, big.NewInt(int64(visionTestSeed[1])))
		padLen = int(rBig.Int64()) + int(visionTestSeed[2]) - cLen
	} else {
		rBig, _ := rand.Int(rand.Reader, big.NewInt(int64(visionTestSeed[3])))
		padLen = int(rBig.Int64())
	}
	if padLen < 0 {
		padLen = 0
	}
	maxPad := visionMaxBlockLen - 21 - cLen
	if padLen > maxPad {
		padLen = maxPad
	}
	extra := 0
	if uuid != nil {
		extra = 16
	}
	buf := make([]byte, extra+5+cLen+padLen)
	off := 0
	if uuid != nil {
		copy(buf[0:16], uuid[:])
		off = 16
	}
	buf[off] = cmd
	binary.BigEndian.PutUint16(buf[off+1:off+3], uint16(cLen))
	binary.BigEndian.PutUint16(buf[off+3:off+5], uint16(padLen))
	copy(buf[off+5:off+5+cLen], content)
	return buf
}

func (v *visionConn) ensureVLESSHeaderFlushedIfNeeded() {
	v.writeMu.Lock()
	defer v.writeMu.Unlock()
	if len(v.pendingHeader) == 0 {
		return
	}
	block := buildVisionPaddedBlock(nil, visionCmdContinue, &v.uuid, true)
	v.wroteUUID = true
	combined := make([]byte, 0, len(v.pendingHeader)+len(block))
	combined = append(combined, v.pendingHeader...)
	combined = append(combined, block...)
	v.pendingHeader = nil
	_, _ = v.tlsConn.Write(combined)
}

func (v *visionConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	v.writeMu.Lock()
	defer v.writeMu.Unlock()

	if v.writeDirect && v.rawConn != nil {
		return v.rawConn.Write(p)
	}
	if !v.writePadding {
		if len(v.pendingHeader) > 0 {
			comb := make([]byte, len(v.pendingHeader)+len(p))
			copy(comb, v.pendingHeader)
			copy(comb[len(v.pendingHeader):], p)
			v.pendingHeader = nil
			if _, err := v.tlsConn.Write(comb); err != nil {
				return 0, err
			}
			return len(p), nil
		}
		return v.tlsConn.Write(p)
	}

	isInnerTLS, isTLS12OrAbove, enableXTLS, packetsLeft := v.filterTLS(p)
	isComplete := isCompleteTLSAppDataRecords(p)
	chunks := reshapeVisionChunks(p)

	var wire bytes.Buffer
	if len(v.pendingHeader) > 0 {
		wire.Write(v.pendingHeader)
		v.pendingHeader = nil
	}

	longPad := isInnerTLS
	switchDirectNow := false
	for i, chunk := range chunks {
		var uPtr *[16]byte
		if !v.wroteUUID {
			uPtr = &v.uuid
			v.wroteUUID = true
		}
		isAppData := isInnerTLS && len(chunk) >= 6 && chunk[0] == 0x17 && chunk[1] == 0x03 && chunk[2] == 0x03 && isComplete
		cmd := visionCmdContinue
		if isAppData {
			if enableXTLS {
				switchDirectNow = true
			}
			if i == len(chunks)-1 {
				cmd = visionCmdEnd
				if enableXTLS {
					cmd = visionCmdDirect
				}
			}
			wire.Write(buildVisionPaddedBlock(chunk, cmd, uPtr, true))
			v.writePadding = false
			longPad = false
			continue
		}
		if !isTLS12OrAbove && packetsLeft <= 1 {
			v.writePadding = false
			wire.Write(buildVisionPaddedBlock(chunk, visionCmdEnd, uPtr, longPad))
			for _, rem := range chunks[i+1:] {
				wire.Write(rem)
			}
			break
		}
		if i == len(chunks)-1 && !v.writePadding {
			cmd = visionCmdEnd
			if enableXTLS {
				cmd = visionCmdDirect
			}
		}
		wire.Write(buildVisionPaddedBlock(chunk, cmd, uPtr, longPad))
	}

	if _, err := v.tlsConn.Write(wire.Bytes()); err != nil {
		return 0, err
	}
	if switchDirectNow && v.rawConn != nil {
		v.writeDirect = true
		v.switchedDirect.Store(true)
	}
	return len(p), nil
}

func (v *visionConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	v.ensureVLESSHeaderFlushedIfNeeded()

	v.readMu.Lock()
	defer v.readMu.Unlock()

	if !v.readRespDone {
		v.readRespDone = true
		if err := ReadVLESSResponse(v.tlsConn); err != nil {
			return 0, err
		}
	}

	for {
		if len(v.readPlainBuf) > 0 {
			n := copy(p, v.readPlainBuf)
			v.readPlainBuf = v.readPlainBuf[n:]
			return n, nil
		}
		switch v.readMode {
		case visionReadDirect:
			if len(v.directPrefix) > 0 {
				n := copy(p, v.directPrefix)
				v.directPrefix = v.directPrefix[n:]
				return n, nil
			}
			return v.rawConn.Read(p)
		case visionReadPlainTLS:
			return v.tlsConn.Read(p)
		}

		tmp := make([]byte, 8192)
		n, err := v.tlsConn.Read(tmp)
		if n > 0 {
			v.readInBuf = append(v.readInBuf, tmp[:n]...)
			v.processVisionReadBuf()
			if len(v.readPlainBuf) > 0 {
				continue
			}
		}
		if err != nil {
			if len(v.readPlainBuf) > 0 {
				nCopy := copy(p, v.readPlainBuf)
				v.readPlainBuf = v.readPlainBuf[nCopy:]
				return nCopy, nil
			}
			return 0, err
		}
	}
}

func (v *visionConn) processVisionReadBuf() {
	if !v.readUUIDChecked {
		if len(v.readInBuf) < 21 {
			if len(v.readInBuf) > 0 && v.readInBuf[0] != v.uuid[0] {
				v.readUUIDChecked = true
				v.readMode = visionReadPlainTLS
				v.readPlainBuf = append(v.readPlainBuf, v.readInBuf...)
				v.readInBuf = nil
			}
			return
		}
		v.readUUIDChecked = true
		if bytes.Equal(v.readInBuf[:16], v.uuid[:]) {
			v.readInBuf = v.readInBuf[16:]
			v.remainingCmd = 5
		} else {
			v.readMode = visionReadPlainTLS
			v.readPlainBuf = append(v.readPlainBuf, v.readInBuf...)
			v.readInBuf = nil
			return
		}
	}

	var blockDecoded []byte
	flushBlock := func() {
		if len(blockDecoded) > 0 {
			v.filterTLS(blockDecoded)
			v.readPlainBuf = append(v.readPlainBuf, blockDecoded...)
			blockDecoded = blockDecoded[:0]
		}
	}
	for len(v.readInBuf) > 0 {
		if v.remainingCmd > 0 {
			b := v.readInBuf[0]
			v.readInBuf = v.readInBuf[1:]
			switch v.remainingCmd {
			case 5:
				v.currentCmd = b
			case 4:
				v.remainingContent = int(b) << 8
			case 3:
				v.remainingContent |= int(b)
			case 2:
				v.remainingPadding = int(b) << 8
			case 1:
				v.remainingPadding |= int(b)
			}
			v.remainingCmd--
		} else if v.remainingContent > 0 {
			take := v.remainingContent
			if len(v.readInBuf) < take {
				take = len(v.readInBuf)
			}
			blockDecoded = append(blockDecoded, v.readInBuf[:take]...)
			v.readInBuf = v.readInBuf[take:]
			v.remainingContent -= take
		} else if v.remainingPadding > 0 {
			skip := v.remainingPadding
			if len(v.readInBuf) < skip {
				skip = len(v.readInBuf)
			}
			v.readInBuf = v.readInBuf[skip:]
			v.remainingPadding -= skip
		}

		if v.remainingCmd <= 0 && v.remainingContent <= 0 && v.remainingPadding <= 0 {
			flushBlock()
			switch v.currentCmd {
			case visionCmdContinue:
				v.remainingCmd = 5
			case visionCmdDirect:
				v.remainingCmd = -1
				v.remainingContent = -1
				v.remainingPadding = -1
				if len(v.readInBuf) > 0 {
					blockDecoded = append(blockDecoded, v.readInBuf...)
					v.readInBuf = nil
				}
				v.readMode = visionReadDirect
				v.switchedDirect.Store(true)
				inPlain, rawTail := drainTLSInternalBuffers(v.tlsConn)
				if len(inPlain) > 0 {
					blockDecoded = append(blockDecoded, inPlain...)
				}
				if len(rawTail) > 0 {
					v.directPrefix = append(v.directPrefix, rawTail...)
				}
				goto doneLoop
			default:
				v.remainingCmd = -1
				v.remainingContent = -1
				v.remainingPadding = -1
				if len(v.readInBuf) > 0 {
					blockDecoded = append(blockDecoded, v.readInBuf...)
					v.readInBuf = nil
				}
				v.readMode = visionReadPlainTLS
				goto doneLoop
			}
		}
	}

doneLoop:
	flushBlock()
}

// drainTLSInternalBuffers extracts any unconsumed decrypted bytes (`input`) and unread coalesced
// raw wire bytes (`rawInput`) buffered inside *utls.UConn / *utls.Conn / *tls.Conn right before switching
// to raw XTLS Vision direct-copy so zero bytes are lost or corrupt outer decryption.
func drainTLSInternalBuffers(c net.Conn) (inputPlain []byte, rawTail []byte) {
	var target reflect.Value
	switch tc := c.(type) {
	case *utls.UConn:
		if tc == nil || tc.Conn == nil {
			return nil, nil
		}
		target = reflect.ValueOf(tc.Conn).Elem()
	case *utls.Conn:
		if tc == nil {
			return nil, nil
		}
		target = reflect.ValueOf(tc).Elem()
	case *tls.Conn:
		if tc == nil {
			return nil, nil
		}
		target = reflect.ValueOf(tc).Elem()
	default:
		return nil, nil
	}
	if !target.IsValid() || target.Kind() != reflect.Struct {
		return nil, nil
	}
	if inF := target.FieldByName("input"); inF.IsValid() && inF.CanAddr() && inF.Type() == reflect.TypeOf(bytes.Reader{}) {
		if rdr := (*bytes.Reader)(unsafe.Pointer(inF.UnsafeAddr())); rdr != nil && rdr.Len() > 0 {
			inputPlain, _ = io.ReadAll(rdr)
		}
	}
	if rawF := target.FieldByName("rawInput"); rawF.IsValid() && rawF.CanAddr() && rawF.Type() == reflect.TypeOf(bytes.Buffer{}) {
		if buf := (*bytes.Buffer)(unsafe.Pointer(rawF.UnsafeAddr())); buf != nil && buf.Len() > 0 {
			rawTail = append([]byte(nil), buf.Bytes()...)
			buf.Reset()
		}
	}
	return inputPlain, rawTail
}

func (v *visionConn) Close() error {
	if v.switchedDirect.Load() && v.rawConn != nil {
		return v.rawConn.Close()
	}
	return v.tlsConn.Close()
}

func (v *visionConn) LocalAddr() net.Addr  { return v.tlsConn.LocalAddr() }
func (v *visionConn) RemoteAddr() net.Addr { return v.tlsConn.RemoteAddr() }
func (v *visionConn) SetDeadline(t time.Time) error {
	if v.rawConn != nil {
		_ = v.rawConn.SetDeadline(t)
	}
	return v.tlsConn.SetDeadline(t)
}
func (v *visionConn) SetReadDeadline(t time.Time) error {
	if v.rawConn != nil {
		_ = v.rawConn.SetReadDeadline(t)
	}
	return v.tlsConn.SetReadDeadline(t)
}
func (v *visionConn) SetWriteDeadline(t time.Time) error {
	if v.rawConn != nil {
		_ = v.rawConn.SetWriteDeadline(t)
	}
	return v.tlsConn.SetWriteDeadline(t)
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
		raws := v.h2Raws
		v.h2Conns = nil
		v.h2Raws = nil
		v.h2Mu.Unlock()
		for _, r := range raws {
			if r != nil {
				_ = r.Close()
			}
		}
	})
	return nil
}

type rwPipeConn struct {
	r         io.ReadCloser
	w         io.WriteCloser
	addrStr   string
	onClose   func()
	closeOnce sync.Once
}

func (c *rwPipeConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *rwPipeConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *rwPipeConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		_ = c.w.Close()
		err = c.r.Close()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}
func (c *rwPipeConn) LocalAddr() net.Addr                { return stubAddr("127.0.0.1:0") }
func (c *rwPipeConn) RemoteAddr() net.Addr               { return stubAddr(c.addrStr) }
func (c *rwPipeConn) SetDeadline(t time.Time) error      { return nil }
func (c *rwPipeConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *rwPipeConn) SetWriteDeadline(t time.Time) error { return nil }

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
