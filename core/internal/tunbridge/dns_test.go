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
