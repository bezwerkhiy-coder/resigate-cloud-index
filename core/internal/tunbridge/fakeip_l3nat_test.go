package tunbridge

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	"resigate/core/internal/gateway"
	"resigate/core/internal/split"
)

func TestFakeIPPoolBoundsLRUAndDNSReply(t *testing.T) {
	if !IsFakeIP(netip.MustParseAddr("198.18.0.16")) || !IsFakeIP(netip.MustParseAddr("198.19.255.254")) {
		t.Fatal("expected RFC 2544 198.18.0.0/15 to be recognized as FakeIP")
	}
	if IsFakeIP(netip.MustParseAddr("198.17.255.255")) || IsFakeIP(netip.MustParseAddr("198.20.0.1")) {
		t.Fatal("out-of-range IP misclassified as FakeIP")
	}

	p := NewFakeIPPool(64)
	ip1 := p.Allocate("Example.COM.")
	ip1Again := p.Allocate("example.com")
	if ip1 != ip1Again {
		t.Fatalf("expected deterministic reuse, got %v vs %v", ip1, ip1Again)
	}
	if dom, ok := p.LookupDomain(ip1); !ok || dom != "example.com" {
		t.Fatalf("LookupDomain failed: ok=%v dom=%q", ok, dom)
	}

	// Build a valid DNS A query and verify BuildDNSAReply output parses cleanly.
	qn, _ := dnsmessage.NewName("youtube.com.")
	qMsg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x4242, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qn, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	qRaw, err := qMsg.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	rep := BuildDNSAReply(qRaw, ip1, 2)
	var parser dnsmessage.Parser
	hdr, err := parser.Start(rep)
	if err != nil || !hdr.Response || hdr.ID != 0x4242 || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("invalid DNS reply hdr=%+v err=%v", hdr, err)
	}
	_ = parser.SkipAllQuestions()
	ans, err := parser.AllAnswers()
	if err != nil || len(ans) != 1 || ans[0].Header.TTL != 2 {
		t.Fatalf("unexpected DNS answers: %+v err=%v", ans, err)
	}
	if got := netip.AddrFrom4(ans[0].Body.(*dnsmessage.AResource).A); got != ip1 {
		t.Fatalf("expected A=%v, got %v", ip1, got)
	}

	// Verify LRU eviction at cap=64 reuses oldest IP cleanly.
	for i := 0; i < 64; i++ {
		_ = p.Allocate("d" + string(rune('a'+i%26)) + string(rune('0'+i/26)) + ".test")
	}
	if _, ok := p.LookupDomain(ip1); !ok {
		t.Fatal("evicted IP slot should now map to a newer domain")
	}
}

func TestL3NatRoundTripChecksumsAndMSSClamp(t *testing.T) {
	tbl := NewL3NatTable()
	origSrc := [4]byte{10, 88, 0, 2}
	origDst := [4]byte{198, 18, 0, 42}
	realDst := [4]byte{142, 250, 74, 14}
	tunLoc := [4]byte{10, 211, 1, 7}

	e, ok := tbl.Insert(origSrc, 51234, origDst, 443, realDst, tunLoc, 1240, 0, 77)
	if !ok {
		t.Fatal("Insert failed")
	}
	if e.NatPort < l3NatPortMin || e.NatPort > l3NatPortMax {
		t.Fatalf("NatPort %d outside disjoint range %d..%d", e.NatPort, l3NatPortMin, l3NatPortMax)
	}

	// Construct IPv4 + TCP SYN with MSS=1460 (must be clamped to 1240).
	syn := make([]byte, 44)
	syn[0] = 0x45
	binary.BigEndian.PutUint16(syn[2:4], 44)
	syn[8] = 64
	syn[9] = 6
	copy(syn[12:16], origSrc[:])
	copy(syn[16:20], origDst[:])
	binary.BigEndian.PutUint16(syn[20:22], 51234)
	binary.BigEndian.PutUint16(syn[22:24], 443)
	syn[32] = 6 << 4 // 24-byte TCP header
	syn[33] = 0x02   // SYN
	syn[40], syn[41] = 2, 4
	binary.BigEndian.PutUint16(syn[42:44], 1460)

	if !RewriteIPv4L4InPlace(syn, e.TunLocalIP, e.NatPort, e.RealDstIP, e.OrigDstPort, e.MaxMSS) {
		t.Fatal("RewriteIPv4L4InPlace outbound failed")
	}
	if gotMSS := binary.BigEndian.Uint16(syn[42:44]); gotMSS != 1240 {
		t.Fatalf("expected MSS clamped to 1240, got %d", gotMSS)
	}
	if onesComplementChecksum(syn[:20]) != 0 {
		t.Fatal("invalid IPv4 header checksum after outbound rewrite")
	}
	var pseudo [12]byte
	copy(pseudo[0:4], tunLoc[:])
	copy(pseudo[4:8], realDst[:])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], 24)
	if onesComplementChecksum(pseudo[:], syn[20:44]) != 0 {
		t.Fatal("invalid TCP checksum after outbound rewrite")
	}

	// Simulate inbound SYN-ACK from realDst:443 -> tunLoc:NatPort and verify demux back to orig tuple.
	synAck := make([]byte, 40)
	synAck[0] = 0x45
	binary.BigEndian.PutUint16(synAck[2:4], 40)
	synAck[8] = 56
	synAck[9] = 6
	copy(synAck[12:16], realDst[:])
	copy(synAck[16:20], tunLoc[:])
	binary.BigEndian.PutUint16(synAck[20:22], 443)
	binary.BigEndian.PutUint16(synAck[22:24], e.NatPort)
	synAck[32] = 5 << 4
	synAck[33] = 0x12 // SYN-ACK

	if !tbl.TryRewriteInboundTCP(77, synAck) {
		t.Fatal("TryRewriteInboundTCP did not claim matching flow")
	}
	if [4]byte(synAck[12:16]) != origDst || [4]byte(synAck[16:20]) != origSrc {
		t.Fatalf("unexpected inbound rewritten IPs: src=%v dst=%v", synAck[12:16], synAck[16:20])
	}
	if binary.BigEndian.Uint16(synAck[22:24]) != 51234 {
		t.Fatalf("unexpected inbound dst port: %d", binary.BigEndian.Uint16(synAck[22:24]))
	}
	if onesComplementChecksum(synAck[:20]) != 0 {
		t.Fatal("invalid inbound IPv4 checksum")
	}

	// RemoveOutbound cleans up cleanly after failed SendRawIP fallback.
	key := l3OutKey{origSrc, 51234, origDst, 443}
	tbl.RemoveOutbound(key)
	if _, found := tbl.LookupOutbound(key, false); found {
		t.Fatal("expected entry removed after RemoveOutbound")
	}
}

func TestFastPathNATEligibilityKeepsYouTubeControlOnSmartPath(t *testing.T) {
	rtr := split.NewRouter(split.Config{
		Mode:            split.ModeSmartSplit,
		BypassRUDomains: true,
		ProxyStreaming:  true,
		ProxySocial:     true,
		ProxyAIServices: true,
	})
	gw := gateway.New(gateway.Config{Router: rtr})
	gw.SetFeatureFlags(true, false, "")

	// Heavy media CDNs allowed on L3 NAT Fast-Path.
	for _, h := range []string{"rr1---sn-abc.googlevideo.com", "i.ytimg.com", "yt3.ggpht.com", "vod.akamaized.net"} {
		if !isFastPathNATEligible(h, 443, rtr, gw) {
			t.Fatalf("expected %s eligible for L3 NAT Fast-Path", h)
		}
	}
	// YouTube control/API, strict AI, direct .ru, and port 853 MUST stay off L3 NAT Fast-Path!
	for _, h := range []string{"www.youtube.com", "youtubei.googleapis.com", "youtu.be", "chatgpt.com", "vk.com"} {
		if isFastPathNATEligible(h, 443, rtr, gw) {
			t.Fatalf("expected %s excluded from L3 NAT Fast-Path", h)
		}
	}
	if isFastPathNATEligible("i.ytimg.com", 853, rtr, gw) {
		t.Fatal("port 853 must never enter L3 NAT Fast-Path")
	}
	// When DPI-Direct is ON, vetted DPI-Direct hosts (e.g. i.ytimg.com) stay on Smart-Path for MSG_OOB.
	gw.SetFeatureFlags(true, true, "")
	if isFastPathNATEligible("i.ytimg.com", 443, rtr, gw) {
		t.Fatal("expected i.ytimg.com deferred to DPI-Direct when enabled")
	}
}

func TestL3NatMSSClampsSoftEther1460To1340(t *testing.T) {
	tbl := NewL3NatTable()
	e, ok := tbl.Insert([4]byte{10, 0, 0, 2}, 51000, [4]byte{198, 18, 0, 5}, 443, [4]byte{142, 250, 1, 1}, [4]byte{10, 211, 1, 9}, 1460, 0, 88)
	if !ok {
		t.Fatal("Insert failed")
	}
	if e.MaxMSS != 1340 {
		t.Fatalf("expected 1460 clamped to 1340 (not 1240), got %d", e.MaxMSS)
	}
	eSmall, ok := tbl.Insert([4]byte{10, 0, 0, 2}, 51001, [4]byte{198, 18, 0, 6}, 443, [4]byte{142, 250, 1, 2}, [4]byte{10, 211, 1, 9}, 400, 0, 88)
	if !ok || eSmall.MaxMSS != 1240 {
		t.Fatalf("expected tiny MSS fallback to 1240, got ok=%v mss=%d", ok, eSmall.MaxMSS)
	}
}

func TestICMPPortUnreachableBuildersV4AndV6(t *testing.T) {
	// IPv4 UDP:443 (QUIC Initial stub)
	v4 := make([]byte, 36)
	v4[0] = 0x45
	binary.BigEndian.PutUint16(v4[2:4], 36)
	v4[8] = 64
	v4[9] = 17
	copy(v4[12:16], []byte{10, 8, 0, 2})
	copy(v4[16:20], []byte{198, 18, 0, 77})
	binary.BigEndian.PutUint16(v4[20:22], 54321)
	binary.BigEndian.PutUint16(v4[22:24], 443)
	binary.BigEndian.PutUint16(v4[24:26], 16)

	rep4 := BuildICMPv4PortUnreachable(v4)
	if len(rep4) != 56 {
		t.Fatalf("expected 56-byte ICMPv4 Port Unreachable, got %d", len(rep4))
	}
	if rep4[9] != 1 || rep4[20] != 3 || rep4[21] != 3 {
		t.Fatalf("unexpected ICMPv4 proto/type/code: %d/%d/%d", rep4[9], rep4[20], rep4[21])
	}
	if [4]byte(rep4[12:16]) != [4]byte{198, 18, 0, 77} || [4]byte(rep4[16:20]) != [4]byte{10, 8, 0, 2} {
		t.Fatalf("ICMPv4 src/dst not swapped: src=%v dst=%v", rep4[12:16], rep4[16:20])
	}
	if onesComplementChecksum(rep4[:20]) != 0 {
		t.Fatal("invalid ICMPv4 outer IPv4 checksum")
	}
	if onesComplementChecksum(rep4[20:]) != 0 {
		t.Fatal("invalid ICMPv4 payload checksum")
	}
	// Must ignore non-initial IPv4 fragments and multicast destinations.
	frag := append([]byte(nil), v4...)
	binary.BigEndian.PutUint16(frag[6:8], 1)
	if BuildICMPv4PortUnreachable(frag) != nil {
		t.Fatal("expected nil for non-initial IPv4 fragment")
	}
	mcast := append([]byte(nil), v4...)
	mcast[16] = 224
	if BuildICMPv4PortUnreachable(mcast) != nil {
		t.Fatal("expected nil for multicast IPv4 destination")
	}

	// IPv6 UDP:443
	v6 := make([]byte, 56)
	v6[0] = 0x60
	binary.BigEndian.PutUint16(v6[4:6], 16)
	v6[6] = 17
	v6[7] = 64
	copy(v6[8:24], []byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})
	copy(v6[24:40], []byte{0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88})
	binary.BigEndian.PutUint16(v6[40:42], 54321)
	binary.BigEndian.PutUint16(v6[42:44], 443)
	rep6 := BuildICMPv6PortUnreachable(v6)
	if len(rep6) != 96 || rep6[6] != 58 || rep6[40] != 1 || rep6[41] != 4 {
		t.Fatalf("unexpected ICMPv6 Port Unreachable len=%d nh=%d type=%d code=%d", len(rep6), rep6[6], rep6[40], rep6[41])
	}
	var pseudo [40]byte
	copy(pseudo[0:16], rep6[8:24])
	copy(pseudo[16:32], rep6[24:40])
	binary.BigEndian.PutUint32(pseudo[32:36], 56)
	pseudo[39] = 58
	if onesComplementChecksum(pseudo[:], rep6[40:]) != 0 {
		t.Fatal("invalid ICMPv6 checksum")
	}
}
