package gateway

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"resigate/core/internal/pool"
	"resigate/core/internal/split"
)

func TestCloseYouTubeNonShadowConnsAndSlotEviction(t *testing.T) {
	p := pool.New(pool.Config{MaxSlots: 2})
	defer p.Close()
	g := New(Config{Pool: p, Router: split.NewRouter(split.Config{Mode: split.ModeSmartSplit})})
	defer g.Close()

	cYTMon, uYTMon := net.Pipe()
	cYTShad, uYTShad := net.Pipe()
	cGen, uGen := net.Pipe()
	defer func() {
		_ = cYTMon.Close(); _ = uYTMon.Close()
		_ = cYTShad.Close(); _ = uYTShad.Close()
		_ = cGen.Close(); _ = uGen.Close()
	}()

	tsMon := g.trackStream(0, true, cYTMon, uYTMon)
	tsShad := g.trackStream(pool.ShadowSlotIndex, true, cYTShad, uYTShad)
	tsGen := g.trackStream(0, false, cGen, uGen)

	g.CloseYouTubeNonShadowConns()
	g.streamMu.Lock()
	_, monAlive := g.activeStreams[tsMon]
	_, shadAlive := g.activeStreams[tsShad]
	_, genAlive := g.activeStreams[tsGen]
	g.streamMu.Unlock()
	if monAlive || !shadAlive || !genAlive {
		t.Fatalf("unexpected stream retention after CloseYouTubeNonShadowConns: mon=%v shad=%v gen=%v", monAlive, shadAlive, genAlive)
	}

	g.CloseSlotConns(0)
	g.streamMu.Lock()
	_, genStill := g.activeStreams[tsGen]
	_, shadStill := g.activeStreams[tsShad]
	g.streamMu.Unlock()
	if genStill || !shadStill {
		t.Fatalf("expected slot 0 general stream evicted while shadow remains: gen=%v shad=%v", genStill, shadStill)
	}

	if shouldHedgeSlotOrder(-1, split.LoadBalanceBalanced, []int{pool.ShadowSlotIndex, 0}) {
		t.Fatalf("expected hedge disabled when ShadowSlotIndex leads slotOrder so monetized slots cannot hijack YouTube")
	}
	if !shouldHedgeSlotOrder(-1, split.LoadBalanceBalanced, []int{0, 1}) {
		t.Fatalf("expected hedge enabled for normal multi-slot balanced pool order")
	}
}

func TestBuildProxyPACIncludesLANAndRUWhitelist(t *testing.T) {
	p := pool.New(pool.Config{MaxSlots: 2})
	defer p.Close()
	r := split.NewRouter(split.Config{
		Mode:            split.ModeSmartSplit,
		BypassLAN:       true,
		BypassRUDomains: true,
	})
	g := New(Config{Pool: p, Router: r, KillSwitch: true})

	pac := g.BuildProxyPAC("192.168.1.114:17890")
	if !strings.Contains(pac, "PROXY 192.168.1.114:17890") {
		t.Fatalf("expected PAC proxy endpoint, got:\n%s", pac)
	}
	if !strings.Contains(pac, "dnsDomainIs(host, \".ru\")") {
		t.Fatalf("expected RU direct rule in PAC:\n%s", pac)
	}
	if !strings.Contains(pac, "192.168.0.0") {
		t.Fatalf("expected RFC1918 LAN direct check in PAC:\n%s", pac)
	}
	tgHedge := g.hedgeDelayForTarget("", "149.154.167.50", split.ClassSocialBurst)
	genHedge := g.hedgeDelayForTarget("example.org", "93.184.216.34", split.ClassDefault)
	if tgHedge >= genHedge {
		t.Fatalf("expected tighter hedge stagger for Telegram IP (%v) vs generic host (%v)", tgHedge, genHedge)
	}
	if err := g.Close(); err != nil {
		t.Fatalf("expected clean Gateway.Close, got %v", err)
	}
}

func TestIsLANIPAndPACModes(t *testing.T) {
	lanIPs := []string{"127.0.0.1", "10.0.0.5", "172.16.0.1", "172.31.255.254", "192.168.1.42", "100.64.1.2", "169.254.1.1", "::1", "fd12:3456::1"}
	for _, s := range lanIPs {
		if !IsLANIP(net.ParseIP(s)) {
			t.Fatalf("expected %s to be recognized as LAN", s)
		}
	}
	wanIPs := []string{"8.8.8.8", "1.1.1.1", "172.32.0.1", "100.128.0.1", "2001:4860:4860::8888"}
	for _, s := range wanIPs {
		if IsLANIP(net.ParseIP(s)) {
			t.Fatalf("expected public IP %s to be rejected as WAN", s)
		}
	}

	p := pool.New(pool.Config{MaxSlots: 1})
	defer p.Close()
	r := split.NewRouter(split.Config{
		Mode: split.ModeSmartSplit,
		CustomRules: []split.Rule{
			{Type: "suffix", Value: "corp.example", Action: split.ActionDirect},
		},
	})
	g := New(Config{Pool: p, Router: r, KillSwitch: true})
	defer g.Close()
	pac := g.BuildProxyPAC("192.168.1.10:17890")
	if strings.Contains(pac, "; DIRECT") {
		t.Fatalf("KillSwitch PAC must not include '; DIRECT' fallback:\n%s", pac)
	}
	if !strings.Contains(pac, `dnsDomainIs(host, ".corp.example")`) {
		t.Fatalf("expected custom direct rule in PAC:\n%s", pac)
	}

	r.Update(split.Config{Mode: split.ModeDirect})
	pacDirect := g.BuildProxyPAC("192.168.1.10:17890")
	if !strings.Contains(pacDirect, `return "DIRECT";`) || strings.Contains(pacDirect, "PROXY") {
		t.Fatalf("ModeDirect PAC should return DIRECT only:\n%s", pacDirect)
	}
}

func TestGatewayPreChecksBlockAndKillSwitch(t *testing.T) {
	p := pool.New(pool.Config{MaxSlots: 1})
	defer p.Close()
	r := split.NewRouter(split.Config{
		Mode:     split.ModeSmartSplit,
		BlockAds: true,
	})
	g := New(Config{Pool: p, Router: r, KillSwitch: true})
	defer g.Close()

	// 1. Blocked host via HTTP CONNECT -> 403 Forbidden BEFORE 200 OK
	c1, s1 := net.Pipe()
	go func() {
		defer s1.Close()
		g.handleHTTP(s1, bufio.NewReader(s1), -1)
	}()
	_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c1.Write([]byte("CONNECT doubleclick.net:443 HTTP/1.1\r\nHost: doubleclick.net:443\r\n\r\n"))
	resp1, _ := bufio.NewReader(c1).ReadString('\n')
	_ = c1.Close()
	if !strings.Contains(resp1, "403 Forbidden") {
		t.Fatalf("expected 403 Forbidden for blocked CONNECT, got %q", resp1)
	}

	// 2. KillSwitch with 0 healthy slots via HTTP CONNECT -> 503 Service Unavailable
	c2, s2 := net.Pipe()
	go func() {
		defer s2.Close()
		g.handleHTTP(s2, bufio.NewReader(s2), -1)
	}()
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c2.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"))
	resp2, _ := bufio.NewReader(c2).ReadString('\n')
	_ = c2.Close()
	if !strings.Contains(resp2, "503 Service Unavailable") {
		t.Fatalf("expected 503 Service Unavailable under KillSwitch, got %q", resp2)
	}

	// 3. Blocked host via SOCKS5 -> reply code 0x02 (not allowed by ruleset)
	c3, s3 := net.Pipe()
	go func() {
		defer s3.Close()
		g.handleSOCKS5(s3, bufio.NewReader(s3), -1)
	}()
	_ = c3.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c3.Write([]byte{0x05, 0x01, 0x00})
	authResp := make([]byte, 2)
	_, _ = c3.Read(authResp)
	dom := "doubleclick.net"
	var req bytes.Buffer
	req.Write([]byte{0x05, 0x01, 0x00, 0x03, byte(len(dom))})
	req.WriteString(dom)
	req.Write([]byte{0x01, 0xBB})
	_, _ = c3.Write(req.Bytes())
	s5Resp := make([]byte, 10)
	_, _ = c3.Read(s5Resp)
	_ = c3.Close()
	if s5Resp[1] != 0x02 {
		t.Fatalf("expected SOCKS5 reply 0x02 (not allowed), got 0x%02x", s5Resp[1])
	}
}

func TestGoogleVideoAndFailoverTargetSNIReResolution(t *testing.T) {
	if !isGoogleVideoHost("rr1---sn-n8v7kn76.googlevideo.com.") || !isGoogleVideoHost("googlevideo.com") {
		t.Fatalf("expected googlevideo.com domains to match")
	}
	if isGoogleVideoHost("youtubei.googleapis.com") || isGoogleVideoHost("notgooglevideo.com") {
		t.Fatalf("non-googlevideo hosts must not match")
	}
	// Primary attempt (0) keeps IP literal; backup failover attempt (>0) re-resolves via SNI hostname!
	if got := targetForAttempt("youtubei.googleapis.com", "212.112.117.16:443", 0); got != "212.112.117.16:443" {
		t.Fatalf("attempt 0 must preserve target IP, got %q", got)
	}
	if got := targetForAttempt("youtubei.googleapis.com", "212.112.117.16:443", 1); got != "youtubei.googleapis.com:443" {
		t.Fatalf("attempt 1 must switch regional IP literal to SNI host, got %q", got)
	}
	if got := targetForAttempt("192.168.1.5", "212.112.117.16:443", 1); got != "212.112.117.16:443" {
		t.Fatalf("IP-only host hint must not overwrite target, got %q", got)
	}
}

func TestLimitShadowSlotOrder(t *testing.T) {
	base := []int{pool.ShadowSlotIndex, 0, 1, 2}

	// googlevideo and media CDN domains stay pinned strictly to ShadowSlotIndex.
	for _, h := range []string{"rr1---sn-abc.googlevideo.com", "i.ytimg.com", "yt3.ggpht.com"} {
		got := limitShadowSlotOrder(base, h, "142.251.156.4:443", true)
		if !reflect.DeepEqual(got, []int{pool.ShadowSlotIndex}) {
			t.Fatalf("host %q expected shadow-only, got %v", h, got)
		}
	}

	// Regional Google IP literal without authoritative TLS SNI (e.g. only reverse-DNS cache or empty host)
	// must NEVER cascade across foreign main slots.
	for _, h := range []string{"", "142.251.156.4", "www.youtube.com", "youtubei.googleapis.com"} {
		got := limitShadowSlotOrder(base, h, "142.251.156.4:443", false)
		if !reflect.DeepEqual(got, []int{pool.ShadowSlotIndex}) {
			t.Fatalf("non-authoritative IP target host=%q expected shadow-only, got %v", h, got)
		}
	}

	// Authoritative YouTube control/API domains stay strictly shadow-only when backup slot is NOT ad-free,
	// preventing Cronet H2 ad leakage; allow 1 backup ONLY when backup slot is confirmed ad-free.
	gotAuth := limitShadowSlotOrder(base, "youtubei.googleapis.com", "142.251.156.4:443", true)
	if !reflect.DeepEqual(gotAuth, []int{pool.ShadowSlotIndex}) {
		t.Fatalf("authoritative YT API host with monetized backup expected [99], got %v", gotAuth)
	}
	gotDomainTarget := limitShadowSlotOrder(base, "www.youtube.com", "www.youtube.com:443", true)
	if !reflect.DeepEqual(gotDomainTarget, []int{pool.ShadowSlotIndex}) {
		t.Fatalf("domain target YT host with monetized backup expected [99], got %v", gotDomainTarget)
	}
	gotAuthAdFree := limitShadowSlotOrderWithCheck(base, "youtubei.googleapis.com", "142.251.156.4:443", true, true)
	if !reflect.DeepEqual(gotAuthAdFree, []int{pool.ShadowSlotIndex, 0}) {
		t.Fatalf("authoritative YT API host with ad-free backup expected [99 0], got %v", gotAuthAdFree)
	}
	if !isAuthoritativeNegativeDNSErr(errors.New(`dial tcp 0.0.0.0:443: connect tcp 0.0.0.0:443: connection was refused`)) {
		t.Fatalf("expected 0.0.0.0 sinkhole error classified as authoritative negative DNS")
	}
	if !isAuthoritativeNegativeDNSErr(errors.New(`connect tcp [::]:443: connection was refused`)) {
		t.Fatalf("expected [::] sinkhole error classified as authoritative negative DNS")
	}

	// Non-shadow primary order stays untouched.
	nonShadow := []int{0, 1, 2, 3}
	if got := limitShadowSlotOrder(nonShadow, "example.com", "93.184.216.34:443", false); !reflect.DeepEqual(got, nonShadow) {
		t.Fatalf("non-shadow slot order must remain untouched, got %v", got)
	}
}

func buildSyntheticPQClientHello(sni string, padKeyShareLen int) []byte {
	var exts bytes.Buffer
	// Fake large post-quantum key_share extension (type 0x0033) placed BEFORE server_name.
	exts.Write([]byte{0x00, 0x33})
	_ = binary.Write(&exts, binary.BigEndian, uint16(padKeyShareLen))
	exts.Write(make([]byte, padKeyShareLen))
	// server_name extension (type 0x0000).
	nameBytes := []byte(sni)
	sniEntryLen := 1 + 2 + len(nameBytes)
	sniExtLen := 2 + sniEntryLen
	exts.Write([]byte{0x00, 0x00})
	_ = binary.Write(&exts, binary.BigEndian, uint16(sniExtLen))
	_ = binary.Write(&exts, binary.BigEndian, uint16(sniEntryLen))
	exts.WriteByte(0x00) // host_name
	_ = binary.Write(&exts, binary.BigEndian, uint16(len(nameBytes)))
	exts.Write(nameBytes)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // legacy version TLS 1.2
	body.Write(make([]byte, 32))   // random
	body.WriteByte(0)              // session id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01})
	body.Write([]byte{0x01, 0x00}) // compression methods
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	bLen := body.Len()
	hs.Write([]byte{byte(bLen >> 16), byte(bLen >> 8), byte(bLen)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func TestReadInitialClientPayloadReassemblesSplitPQClientHello(t *testing.T) {
	const wantSNI = "rr2---sn-pqtest.googlevideo.com"
	ch := buildSyntheticPQClientHello(wantSNI, 1500)
	if len(ch) <= 1360 {
		t.Fatalf("expected synthetic PQ ClientHello > 1360B, got %d", len(ch))
	}

	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	go func() {
		_, _ = c.Write(ch[:1360])
		time.Sleep(10 * time.Millisecond)
		_, _ = c.Write(ch[1360:])
	}()

	got, ok := readInitialClientPayload(s, s, 200*time.Millisecond, 150*time.Millisecond)
	if !ok {
		t.Fatalf("expected ok=true for split PQ ClientHello")
	}
	if !bytes.Equal(got, ch) {
		t.Fatalf("expected full %dB reassembled ClientHello, got %dB", len(ch), len(got))
	}
	if isIncompleteTLSRecord(got) {
		t.Fatalf("reassembled ClientHello must not be flagged incomplete")
	}
	if sni := split.ExtractTLSSNI(got); sni != wantSNI {
		t.Fatalf("expected SNI %q after reassembly, got %q", wantSNI, sni)
	}

	// Truncated TLS record when 2nd segment never arrives within tlsContTimeout must be flagged incomplete.
	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()
	go func() {
		_, _ = c2.Write(ch[:900])
	}()
	partial, ok2 := readInitialClientPayload(s2, s2, 200*time.Millisecond, 40*time.Millisecond)
	if !ok2 || len(partial) != 900 || !isIncompleteTLSRecord(partial) {
		t.Fatalf("expected incomplete 900B TLS record flagged, ok=%v len=%d incomplete=%v", ok2, len(partial), isIncompleteTLSRecord(partial))
	}
}
