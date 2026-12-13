package transport

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestParseVlessAndWireHeaderRoundtrip(t *testing.T) {
	uri := "vless://01020304-0506-0708-090a-0b0c0d0e0f10@example.com:443?security=reality&sni=www.apple.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=a1b2&type=xhttp&path=/api/v1#MyNode"
	cfg, err := ParseVlessURI(uri)
	if err != nil {
		t.Fatalf("ParseVlessURI failed: %v", err)
	}
	if cfg.Security != "reality" || cfg.TransportType != "xhttp" || cfg.SNI != "www.apple.com" || cfg.Remark != "MyNode" {
		t.Fatalf("unexpected parsed VlessConfig: %+v", cfg)
	}
	if len(cfg.ShortID) != 2 || cfg.ShortID[0] != 0xa1 {
		t.Fatalf("unexpected ShortID: %x", cfg.ShortID)
	}

	hdr, err := EncodeVLESSRequest(cfg.UUID, 0x01, "example.org:8443")
	if err != nil {
		t.Fatalf("EncodeVLESSRequest failed: %v", err)
	}
	if hdr[0] != 0x00 || !bytes.Equal(hdr[1:17], cfg.UUID[:]) || hdr[18] != 0x01 {
		t.Fatalf("malformed VLESS header prefix: %x", hdr[:20])
	}
	if hdr[21] != 0x02 { // Domain atyp
		t.Fatalf("expected atyp=0x02 for domain, got 0x%02x", hdr[21])
	}

	if err := ReadVLESSResponse(bytes.NewReader([]byte{0x00, 0x02, 0xAA, 0xBB})); err != nil {
		t.Fatalf("ReadVLESSResponse failed: %v", err)
	}
	if _, err := ParseVlessURI("vless://bad@example.com:443?security=reality"); err == nil {
		t.Fatal("expected error on invalid UUID / missing pbk")
	}
}

func TestParseHysteria2SalamanderAndTCPRequest(t *testing.T) {
	uri := "hy2://pass123@hy.example.com:8443/?sni=bing.com&obfs=salamander&obfs-password=obfsKey&insecure=1#FastHY2"
	cfg, err := ParseHysteria2URI(uri)
	if err != nil {
		t.Fatalf("ParseHysteria2URI failed: %v", err)
	}
	if cfg.Password != "pass123" || cfg.ObfsType != "salamander" || !cfg.Insecure || cfg.SNI != "bing.com" {
		t.Fatalf("unexpected Hysteria2Config: %+v", cfg)
	}

	s := NewSalamanderPacketConn(nil, cfg.ObfsPassword)
	plain := []byte("quic-initial-payload-packet-bytes")
	obf := s.obfuscate(plain)
	if len(obf) != len(plain)+8 || bytes.Equal(obf[8:], plain) {
		t.Fatal("salamander obfuscation did not mutate payload cleanly")
	}
	got, ok := s.deobfuscate(obf)
	if !ok || !bytes.Equal(got, plain) {
		t.Fatalf("salamander deobfuscate mismatch: ok=%v got=%x", ok, got)
	}

	req := EncodeHysteria2TCPRequest("api.github.com:443", 8)
	if len(req) < 20 {
		t.Fatalf("unexpected short Hysteria2 TCP request: %d", len(req))
	}
}

func TestWarpH3H2SkipProbeAndCooldown(t *testing.T) {
	ResetWarpSkipCooldown()
	// Case 1: H3 works immediately.
	r1 := ProbeWarpPath(context.Background(), []string{"162.159.198.1:443"},
		func(context.Context, string) error { return nil },
		func(context.Context, string) error { return errors.New("not needed") },
	)
	if r1.Mode != WarpPathH3 {
		t.Fatalf("expected WarpPathH3, got %v", r1.Mode)
	}

	// Case 2: UDP/H3 blocked -> falls back to H2.
	r2 := ProbeWarpPath(context.Background(), []string{"162.159.198.1:443"},
		func(context.Context, string) error { return errors.New("udp filtered") },
		func(context.Context, string) error { return nil },
	)
	if r2.Mode != WarpPathH2 {
		t.Fatalf("expected WarpPathH2 fallback, got %v", r2.Mode)
	}

	// Case 3: Both blocked -> Skip + 15m pause.
	r3 := ProbeWarpPath(context.Background(), []string{"162.159.198.1:443"},
		func(context.Context, string) error { return errors.New("udp blocked") },
		func(context.Context, string) error { return errors.New("tcp blocked") },
	)
	if r3.Mode != WarpPathSkip || !IsWarpSkipped(time.Now()) {
		t.Fatalf("expected WarpPathSkip with active cooldown, got %+v", r3)
	}
	ResetWarpSkipCooldown()
	if IsWarpSkipped(time.Now()) {
		t.Fatal("expected cooldown cleared after ResetWarpSkipCooldown")
	}
}

func TestWhitelistLadderWebTunnelTURNDNSTTCodecs(t *testing.T) {
	// 1. Ladder escalation order: Normal -> WARP -> WebTunnel -> TURN -> DNSTT.
	ladder := NewWhitelistLadder(true)
	if ladder.Stage() != StageNormal {
		t.Fatalf("expected initial StageNormal, got %v", ladder.Stage())
	}
	if ladder.Escalate() != StageWarp || ladder.Escalate() != StageWebTunnel || ladder.Escalate() != StageTURN || ladder.Escalate() != StageDNSTT {
		t.Fatal("unexpected escalation order")
	}
	ladder.ResetNormal()
	if ladder.Stage() != StageNormal {
		t.Fatal("expected ResetNormal to return StageNormal")
	}

	// 2. WebTunnel URI parser.
	wc, err := ParseWebTunnelURI("webtunnel://cdn.example.net:443/tunnel?sni=cdn.example.net#WT")
	if err != nil || wc.Path != "/tunnel" || wc.Remark != "WT" {
		t.Fatalf("ParseWebTunnelURI failed: %v %+v", err, wc)
	}

	// 3. TURN Allocate + ChannelData codec.
	tc := &TURNRelayClient{ServerAddr: "turn.example.com:3478"}
	alloc := tc.BuildAllocateRequest()
	if len(alloc) != 28 {
		t.Fatalf("unexpected STUN Allocate request len: %d", len(alloc))
	}
	wrapped := WrapChannelData(0x4005, []byte("hello-turn"))
	ch, payload, err := UnwrapChannelData(wrapped)
	if err != nil || ch != 0x4005 || string(payload) != "hello-turn" {
		t.Fatalf("TURN ChannelData roundtrip failed: ch=0x%x payload=%q err=%v", ch, payload, err)
	}

	// 4. DNSTT TXT query -> answer roundtrip.
	dc := &DNSTTBootstrapClient{TunnelDomain: "boot.example.org"}
	q, err := dc.EncodeTXTQuery(0x4242, []byte("get-index"))
	if err != nil {
		t.Fatalf("EncodeTXTQuery failed: %v", err)
	}
	wantResp := []byte("signed-index-chunk-1234567890")
	ansPkt, err := PackTXTResponse(q, wantResp)
	if err != nil {
		t.Fatalf("PackTXTResponse failed: %v", err)
	}
	gotResp, err := dc.DecodeTXTAnswer(ansPkt)
	if err != nil || !bytes.Equal(gotResp, wantResp) {
		t.Fatalf("DNSTT TXT roundtrip failed: got=%q want=%q err=%v", gotResp, wantResp, err)
	}
}

func TestAntiAIPaddingBudgetAndIdleSuspend(t *testing.T) {
	m := NewAntiAIPaddingMachine(false)
	if m.Active() || m.ComputePaddingBytes(100) != 0 {
		t.Fatal("AntiAIPaddingMachine must be disabled by default")
	}
	m.SetEnabled(true)
	if !m.Active() {
		t.Fatal("expected Active when enabled and screen on")
	}
	m.SetIdle(true)
	if m.Active() || m.ComputePaddingBytes(100) != 0 {
		t.Fatal("expected 0 padding while powerIdle=true")
	}
	m.SetIdle(false)

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	padded := NewAntiAIPaddedConn(a, m)
	reader := NewAntiAIPaddedConn(b, nil)
	msg := bytes.Repeat([]byte("A"), 200)

	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, len(msg))
		if _, err := ioReadFull(reader, buf); err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(buf, msg) {
			errCh <- errors.New("payload mismatch")
			return
		}
		errCh <- nil
	}()
	if _, err := padded.Write(msg); err != nil {
		t.Fatalf("padded write failed: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("padded read failed: %v", err)
	}
	realB, padB := m.Stats()
	if realB == 0 || padB*100 > realB*30 {
		t.Fatalf("padding exceeded 30%% budget: real=%d pad=%d", realB, padB)
	}

	// Verify L3Stack builds and cleans up cleanly.
	l3, err := NewL3Stack(netip.MustParseAddr("172.16.0.2"), nil, 1280)
	if err != nil {
		t.Fatalf("NewL3Stack failed: %v", err)
	}
	defer l3.Close()
	if l3.LocalIPv4() != ([4]byte{172, 16, 0, 2}) {
		t.Fatalf("unexpected L3 local IPv4: %v", l3.LocalIPv4())
	}
}

func ioReadFull(c net.Conn, buf []byte) (int, error) {
	off := 0
	for off < len(buf) {
		n, err := c.Read(buf[off:])
		off += n
		if err != nil {
			return off, err
		}
	}
	return off, nil
}
