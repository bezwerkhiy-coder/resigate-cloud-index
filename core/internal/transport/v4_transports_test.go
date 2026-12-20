package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

func TestParseTrojanURIAndWireHeader(t *testing.T) {
	raw := "trojan://mySecretPass@198.51.100.10:443?sni=cdn.example.com&type=ws&path=/tr&host=edge.example.com&fp=chrome#DE-Trojan"
	cfg, err := ParseTrojanURI(raw)
	if err != nil {
		t.Fatalf("ParseTrojanURI failed: %v", err)
	}
	if cfg.Host != "198.51.100.10" || cfg.Port != 443 || cfg.TransportType != "ws" || cfg.SNI != "cdn.example.com" || cfg.HostHeader != "edge.example.com" {
		t.Fatalf("unexpected trojan config: %+v", cfg)
	}
	hdr, err := EncodeTrojanRequest(cfg.PasswordHash, 0x01, "example.com:443")
	if err != nil {
		t.Fatalf("EncodeTrojanRequest failed: %v", err)
	}
	if len(hdr) < 64 || hdr[56] != '\r' || hdr[57] != '\n' || hdr[58] != 0x01 || hdr[59] != 0x03 {
		t.Fatalf("malformed trojan wire header: len=%d", len(hdr))
	}
	slot, err := NewTrojanSlot(cfg)
	if err != nil {
		t.Fatalf("NewTrojanSlot failed: %v", err)
	}
	defer slot.Close()
	if slot.ProtocolBadge() != "TROJAN-WS" || slot.TransportKind() != "trojan" {
		t.Fatalf("unexpected badge/kind: %s / %s", slot.ProtocolBadge(), slot.TransportKind())
	}
}

func TestVlessXHTTPPacketUpModeParse(t *testing.T) {
	uri := "vless://11111111-2222-3333-4444-555555555555@198.51.100.20:443?security=tls&type=xhttp&mode=packet-up&path=/x&host=cdn.example.com&sni=cdn.example.com#NL-XHTTP"
	cfg, err := ParseVlessURI(uri)
	if err != nil || !cfg.IsSupported() {
		t.Fatalf("ParseVlessURI packet-up failed: err=%v cfg=%+v", err, cfg)
	}
	if cfg.Mode != "packet-up" || cfg.TransportType != "xhttp" {
		t.Fatalf("expected xhttp packet-up, got type=%s mode=%s", cfg.TransportType, cfg.Mode)
	}
}

func TestHysteria2MPortsAndUDPFraming(t *testing.T) {
	ports := ParseHysteria2MPorts("20000-20004,30000,20002")
	if len(ports) != 6 || ports[0] != 20000 || ports[5] != 30000 {
		t.Fatalf("unexpected mports: %v", ports)
	}
	cfg, err := ParseHysteria2URI("hy2://pass@198.51.100.30:443?sni=example.com&mport=20000-20010&hopInterval=30#FI-HY2")
	if err != nil {
		t.Fatalf("ParseHysteria2URI failed: %v", err)
	}
	if len(cfg.MPorts) != 11 || cfg.HopInterval != 30*time.Second {
		t.Fatalf("unexpected mport config: ports=%d hop=%v", len(cfg.MPorts), cfg.HopInterval)
	}

	SetHysteria2NetworkProfile("cellular", false)
	if got := effectiveHysteria2RecvBPS(0); got != hy2DefaultRecvBPSCell {
		t.Fatalf("expected cellular HY2 recv BPS %d, got %d", hy2DefaultRecvBPSCell, got)
	}
	SetHysteria2NetworkProfile("wifi", false)
	if got := effectiveHysteria2RecvBPS(0); got != hy2DefaultRecvBPSWiFi {
		t.Fatalf("expected wifi HY2 recv BPS %d, got %d", hy2DefaultRecvBPSWiFi, got)
	}

	payload := []byte("dns-query-payload")
	frame := EncodeHysteria2UDPMessage(42, 7, "1.1.1.1:53", payload)
	sid, pid, fid, fcnt, addr, dec, err := DecodeHysteria2UDPMessage(frame)
	if err != nil {
		t.Fatalf("DecodeHysteria2UDPMessage failed: %v", err)
	}
	if sid != 42 || pid != 7 || fid != 0 || fcnt != 1 || addr != "1.1.1.1:53" || !bytes.Equal(dec, payload) {
		t.Fatalf("HY2 UDP roundtrip mismatch: sid=%d pid=%d addr=%q payload=%q", sid, pid, addr, dec)
	}
}

func TestTLSFragmentConnSplitsClientHelloOnlyOnce(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	fc := &tlsFragmentConn{Conn: c1}
	hello := make([]byte, 180)
	hello[0] = 0x16
	hello[1] = 0x03
	hello[2] = 0x01
	for i := 3; i < len(hello); i++ {
		hello[i] = byte(i)
	}

	readChunks := make(chan int, 1)
	go func() {
		buf := make([]byte, 256)
		total := 0
		chunks := 0
		for total < len(hello) {
			n, err := c2.Read(buf)
			if n > 0 {
				total += n
				chunks++
			}
			if err != nil {
				break
			}
		}
		readChunks <- chunks
	}()

	n, err := fc.Write(hello)
	if err != nil || n != len(hello) {
		t.Fatalf("fragment write failed: n=%d err=%v", n, err)
	}
	if chunks := <-readChunks; chunks < 2 {
		t.Fatalf("expected TLS ClientHello fragmented into >=2 chunks, got %d", chunks)
	}
}

func BenchmarkEncodeGRPCHunkFramePooled(b *testing.B) {
	payload := bytes.Repeat([]byte("V"), 16*1024)
	dst := make([]byte, 0, 32*1024+32)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := encodeGRPCHunkFrameInto(dst[:0], payload)
		if len(out) < len(payload) {
			b.Fatal("short frame")
		}
	}
}

func BenchmarkEncodeHysteria2UDPMessage(b *testing.B) {
	payload := bytes.Repeat([]byte("U"), 1200)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := EncodeHysteria2UDPMessage(1, uint16(i), "1.1.1.1:53", payload)
		if len(out) < len(payload) {
			b.Fatal("short udp frame")
		}
	}
}

func makeSelfSignedTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestDialUTLSWithALPNRepeatedSessionResumptionNoPanic(t *testing.T) {
	cert := makeSelfSignedTestCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// Write 1 byte so TLS 1.3 NewSessionTicket is guaranteed to flush to client cache.
				_, _ = conn.Write([]byte("K"))
				var buf [8]byte
				_, _ = conn.Read(buf[:])
			}(c)
		}
	}()

	cache := utls.NewLRUClientSessionCache(16)
	alpn := []string{"h2", "http/1.1"}
	for attempt := 0; attempt < 3; attempt++ {
		raw, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatalf("attempt %d dial: %v", attempt, err)
		}
		uc, err := dialUTLSWithALPN(raw, &utls.Config{
			ServerName:         "localhost",
			NextProtos:         alpn,
			InsecureSkipVerify: true,
			ClientSessionCache: cache,
		}, utls.HelloChrome_Auto, alpn)
		if err != nil {
			_ = raw.Close()
			t.Fatalf("attempt %d dialUTLSWithALPN: %v", attempt, err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err = uc.HandshakeContext(ctx)
		cancel()
		if err != nil {
			_ = raw.Close()
			t.Fatalf("attempt %d handshake failed: %v", attempt, err)
		}
		var b [1]byte
		if _, err := io.ReadFull(uc, b[:]); err != nil || b[0] != 'K' {
			_ = uc.Close()
			t.Fatalf("attempt %d read failed: b=%q err=%v", attempt, b[:], err)
		}
		_ = uc.Close()
	}
}

func TestVlessXHTTPPacketUpFallbackToStreamOneOn413(t *testing.T) {
	cert := makeSelfSignedTestCert(t)
	var sawPacketUp413 atomic.Bool
	var sawStreamOneOK atomic.Bool
	var sawPaddingLen atomic.Int32

	h2Srv := &http2.Server{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pad := r.URL.Query().Get("x_padding")
		if len(pad) > 0 {
			sawPaddingLen.Store(int32(len(pad)))
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/0") {
			sawPacketUp413.Store(true)
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/xhttp" {
			sawStreamOneOK.Store(true)
			w.WriteHeader(http.StatusOK)
			// Reply with valid VLESS v0 response header (version=0x00, addonsLen=0x00) + "OK".
			_, _ = w.Write([]byte{0x00, 0x00, 'O', 'K'})
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				if tc, ok := conn.(*tls.Conn); ok {
					if err := tc.Handshake(); err != nil {
						_ = conn.Close()
						return
					}
				}
				h2Srv.ServeConn(conn, &http2.ServeConnOpts{Handler: handler})
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	uri := "vless://11111111-2222-3333-4444-555555555555@" + host + ":" + portStr +
		"?security=tls&type=xhttp&mode=packet-up&path=/xhttp&host=localhost&sni=localhost&allowInsecure=1"
	cfg, err := ParseVlessURI(uri)
	if err != nil {
		t.Fatalf("ParseVlessURI: %v", err)
	}
	slot, err := NewVlessXHTTPSlot(cfg)
	if err != nil {
		t.Fatalf("NewVlessXHTTPSlot: %v", err)
	}
	defer slot.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := slot.DialContext(ctx, "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("expected packet-up 413 to fall back cleanly to stream-one, got err: %v", err)
	}
	defer conn.Close()

	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "OK" {
		t.Fatalf("unexpected fallback stream payload: %q err=%v", buf, err)
	}
	if !sawPacketUp413.Load() || !sawStreamOneOK.Load() {
		t.Fatalf("expected packet-up 413 (%v) followed by stream-one 200 (%v)", sawPacketUp413.Load(), sawStreamOneOK.Load())
	}
	if pl := sawPaddingLen.Load(); pl < 100 || pl > 250 {
		t.Fatalf("expected x_padding length in [100,250], got %d", pl)
	}
}

func TestProbeWarpMASQUEViaDialerReturnsViaPoolH2(t *testing.T) {
	cert := makeSelfSignedTestCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
				var b [1]byte
				_, _ = conn.Read(b[:])
			}(c)
		}
	}()

	var customDialCalls atomic.Int32
	customDial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		customDialCalls.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	res := ProbeWarpMASQUEViaDialer(ctx, []string{"162.159.198.1:443"}, "localhost", customDial)
	if res.Mode != WarpPathH2 || !res.ViaPool || res.Endpoint != "162.159.198.1:443" {
		t.Fatalf("unexpected ProbeWarpMASQUEViaDialer result: %+v", res)
	}
	if customDialCalls.Load() == 0 {
		t.Fatal("expected ProbeWarpMASQUEViaDialer to invoke custom non-WARP dialer")
	}
}

func TestOpenWSStreamHonorsContextCancelNoHang(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Drain client HTTP Upgrade request on peer side, then intentionally hang forever without replying.
	go func() {
		buf := make([]byte, 1024)
		_, _ = c2.Read(buf)
		time.Sleep(5 * time.Second)
	}()

	slot, err := NewVlessXHTTPSlot(&VlessConfig{
		Host:          "198.51.100.1",
		Port:          443,
		SNI:           "example.com",
		HostHeader:    "example.com",
		Security:      "tls",
		TransportType: "ws",
		Path:          "/ws",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer slot.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	_, err = slot.openWSStream(ctx, c1, []byte("hdr"))
	if err == nil {
		t.Fatal("expected openWSStream to fail on hung peer")
	}
	if elapsed := time.Since(t0); elapsed > 1200*time.Millisecond {
		t.Fatalf("openWSStream hung past context deadline (%v)", elapsed)
	}
}
