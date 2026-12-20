package tunbridge

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestBuildEmptyDNSReplyForAAAA(t *testing.T) {
	name, err := dnsmessage.NewName("rr1---sn-video.googlevideo.com.")
	if err != nil {
		t.Fatal(err)
	}
	q := dnsmessage.Question{
		Name:  name,
		Type:  dnsmessage.TypeAAAA,
		Class: dnsmessage.ClassINET,
	}
	reply := buildEmptyDNSReply(0x1234, q, dnsmessage.RCodeSuccess)
	if len(reply) < 12 {
		t.Fatalf("expected valid DNS packet, got %d bytes", len(reply))
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(reply)
	if err != nil {
		t.Fatalf("parse reply failed: %v", err)
	}
	if hdr.ID != 0x1234 || !hdr.Response || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("unexpected header: %+v", hdr)
	}
	gotQ, err := p.Question()
	if err != nil || gotQ.Type != dnsmessage.TypeAAAA {
		t.Fatalf("unexpected question: %+v err=%v", gotQ, err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatalf("SkipAllQuestions failed: %v", err)
	}
	if _, err := p.AnswerHeader(); err != dnsmessage.ErrSectionDone {
		t.Fatalf("expected 0 answers (NODATA), got err=%v", err)
	}
}

func TestDNSCacheTTLFreshStaleAndTxIDRewrite(t *testing.T) {
	c := newDNSCache()
	name, _ := dnsmessage.NewName("example.com.")
	respMsg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x0001, Response: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 45},
			Body:   &dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}},
		}},
	}
	wire, err := respMsg.Pack()
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	c.Put("example.com:1", wire, now)

	got, fresh, ok := c.Get("example.com:1", 0xBEEF, now.Add(10*time.Second))
	if !ok || !fresh || binary.BigEndian.Uint16(got[:2]) != 0xBEEF {
		t.Fatalf("expected fresh cache hit with rewritten txID 0xBEEF, ok=%v fresh=%v", ok, fresh)
	}
	gotStale, freshStale, okStale := c.Get("example.com:1", 0xCAFE, now.Add(60*time.Second))
	if !okStale || freshStale || binary.BigEndian.Uint16(gotStale[:2]) != 0xCAFE {
		t.Fatalf("expected stale-usable hit after 60s, ok=%v fresh=%v", okStale, freshStale)
	}
	_, _, okExpired := c.Get("example.com:1", 0x1111, now.Add(11*time.Minute))
	if okExpired {
		t.Fatalf("expected entry expired beyond 10m stale window")
	}
}

func TestDoTServerNameLookup(t *testing.T) {
	if sni := dotServerNameForIP("94.140.14.14"); sni != "dns.adguard-dns.com" {
		t.Fatalf("expected dns.adguard-dns.com for AdGuard DNS, got %q", sni)
	}
	if sni := dotServerNameForIP("1.1.1.1"); sni != "cloudflare-dns.com" {
		t.Fatalf("expected cloudflare-dns.com, got %q", sni)
	}
	if sni := dotServerNameForIP("192.168.1.1"); sni != "" {
		t.Fatalf("expected empty SNI for LAN resolver, got %q", sni)
	}
}

func TestInvalidateSlotClearsDoTState(t *testing.T) {
	c1, s1 := net.Pipe()
	c2, s2 := net.Pipe()
	defer func() { _ = s1.Close(); _ = s2.Close() }()

	b := &Bridge{
		dotConns: map[string][]net.Conn{
			"2:9.9.9.9": {c1},
			"3:9.9.9.9": {c2},
		},
		dotCooldown: map[int]time.Time{
			2: time.Now().Add(time.Minute),
			3: time.Now().Add(time.Minute),
		},
	}
	b.InvalidateSlot(2)

	if len(b.dotConns["2:9.9.9.9"]) != 0 {
		t.Fatalf("expected slot 2 DoT pooled conns cleared")
	}
	if len(b.dotConns["3:9.9.9.9"]) != 1 {
		t.Fatalf("expected slot 3 DoT pooled conns untouched")
	}
	if b.isDoTBlocked(2, time.Now()) {
		t.Fatalf("expected slot 2 DoT cooldown cleared")
	}
	if !b.isDoTBlocked(3, time.Now()) {
		t.Fatalf("expected slot 3 DoT cooldown untouched")
	}
}

func TestStaleRefreshSingleflightDedup(t *testing.T) {
	b := &Bridge{}
	if !b.tryAcquireStaleRefresh("api.telegram.org:1") {
		t.Fatalf("first acquire must succeed")
	}
	if b.tryAcquireStaleRefresh("api.telegram.org:1") {
		t.Fatalf("duplicate inflight acquire must be deduplicated")
	}
	b.releaseStaleRefresh("api.telegram.org:1")
	if !b.tryAcquireStaleRefresh("api.telegram.org:1") {
		t.Fatalf("acquire after release must succeed")
	}
}

func TestFilterHTTPSRecordWireGranular(t *testing.T) {
	// Build a Type 65 HTTPS answer with alpn=(h3,h2), port=443, ipv4hint=142.250.74.14, ech=(dummy 8 bytes), ipv6hint=(16 bytes).
	rdata := []byte{
		0x00, 0x01, // Priority 1
		0x00,       // TargetName "."
		0x00, 0x01, 0x00, 0x06, 0x02, 'h', '3', 0x02, 'h', '2', // key 1 alpn = h3, h2
		0x00, 0x03, 0x00, 0x02, 0x01, 0xBB, // key 3 port = 443
		0x00, 0x04, 0x00, 0x04, 142, 250, 74, 14, // key 4 ipv4hint
		0x00, 0x05, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, // key 5 ech
		0x00, 0x06, 0x00, 0x10, 0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, // key 6 ipv6hint
	}
	qName := dnsmessage.MustNewName("youtube.com.")
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 77, Response: true, RecursionDesired: true, RecursionAvailable: true},
		Questions: []dnsmessage.Question{{
			Name:  qName,
			Type:  dnsmessage.Type(65),
			Class: dnsmessage.ClassINET,
		}},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: qName, Type: dnsmessage.Type(65), Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.UnknownResource{Type: dnsmessage.Type(65), Data: rdata},
		}},
	}
	wire, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack Type 65 test query: %v", err)
	}
	filtered, ok := FilterHTTPSRecordWire(wire, true, true, true)
	if !ok || len(filtered) < 12 {
		t.Fatal("FilterHTTPSRecordWire failed")
	}
	var out dnsmessage.Message
	if err := out.Unpack(filtered); err != nil {
		t.Fatalf("unpack filtered Type 65: %v", err)
	}
	if len(out.Answers) != 1 {
		t.Fatalf("expected 1 filtered HTTPS RR, got %d", len(out.Answers))
	}
	ur, ok := out.Answers[0].Body.(*dnsmessage.UnknownResource)
	if !ok {
		t.Fatalf("expected UnknownResource body")
	}
	// Parse remaining SvcParams: MUST keep key 1 (h2 only!), key 3, key 4; MUST strip key 5 (ech) & key 6 (ipv6hint)!
	pos := 3 // 2B priority + 1B root
	seenKeys := map[uint16][]byte{}
	for pos+4 <= len(ur.Data) {
		k := uint16(ur.Data[pos])<<8 | uint16(ur.Data[pos+1])
		l := int(uint16(ur.Data[pos+2])<<8 | uint16(ur.Data[pos+3]))
		pos += 4
		seenKeys[k] = ur.Data[pos : pos+l]
		pos += l
	}
	if _, hasECH := seenKeys[5]; hasECH {
		t.Fatal("expected ECH (key 5) stripped")
	}
	if _, hasV6 := seenKeys[6]; hasV6 {
		t.Fatal("expected ipv6hint (key 6) stripped")
	}
	if string(seenKeys[1]) != "\x02h2" {
		t.Fatalf("expected alpn stripped to h2 only, got %x", seenKeys[1])
	}
	if len(seenKeys[4]) != 4 || seenKeys[4][0] != 142 {
		t.Fatalf("expected ipv4hint preserved, got %v", seenKeys[4])
	}
}
