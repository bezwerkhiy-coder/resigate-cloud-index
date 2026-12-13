package gateway

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestAuthoritativeNegativeDNSErrDetection(t *testing.T) {
	positives := []string{
		"no A records for brunhild.challenges.cloudflare.com",
		"no IPv4 address for example.invalid",
		"dns rcode RCodeNameError",
		"lookup foo.bar: no such host",
	}
	for _, msg := range positives {
		if !isAuthoritativeNegativeDNSErr(errors.New(msg)) {
			t.Fatalf("expected negative DNS classification for %q", msg)
		}
	}
	negatives := []string{
		"read udp 10.211.1.65:62639: i/o timeout",
		"EOF",
		"connection reset by peer",
		"dns rcode RCodeServerFailure",
	}
	for _, msg := range negatives {
		if isAuthoritativeNegativeDNSErr(errors.New(msg)) {
			t.Fatalf("transient error %q must NOT be treated as authoritative negative DNS", msg)
		}
	}
}

func TestDPIDirectEligibilityAndCloudflareGuard(t *testing.T) {
	if !IsCloudflareIP(netip.MustParseAddr("104.16.12.3")) || !IsCloudflareIP(netip.MustParseAddr("172.67.5.9")) {
		t.Fatal("Cloudflare IPv4 must be detected")
	}
	if IsCloudflareIP(netip.MustParseAddr("8.8.8.8")) || IsCloudflareIP(netip.MustParseAddr("157.240.1.1")) {
		t.Fatal("non-Cloudflare IPv4 misclassified")
	}
	for _, h := range []string{"www.instagram.com", "i.ytimg.com", "yt3.ggpht.com", "en.wikipedia.org"} {
		if !IsDPIDirectEligibleHost(h) {
			t.Fatalf("expected %s eligible for optional DPI-Direct", h)
		}
	}
	for _, h := range []string{"www.youtube.com", "youtubei.googleapis.com", "rr1.googlevideo.com", "discord.com", "x.com", "rutracker.org", "chatgpt.com", "1.2.3.4"} {
		if IsDPIDirectEligibleHost(h) {
			t.Fatalf("expected %s blocked from DPI-Direct", h)
		}
	}
}

func TestComputeOOBSNIOffsetCacheAndFakeIPTarget(t *testing.T) {
	ch := make([]byte, 80)
	ch[0] = 0x16
	ch[1], ch[2] = 0x03, 0x01
	ch[5] = 0x01
	copy(ch[45:], []byte("www.instagram.com"))
	cut, ok := ComputeOOBSNIOffset(ch, "www.instagram.com")
	if !ok || cut != 50 {
		t.Fatalf("expected cut=50 (after www.i), got cut=%d ok=%v", cut, ok)
	}
	ch2 := make([]byte, 80)
	ch2[0], ch2[1], ch2[2], ch2[5] = 0x16, 0x03, 0x01, 0x01
	copy(ch2[40:], []byte("i.ytimg.com"))
	cut2, ok2 := ComputeOOBSNIOffset(ch2, "i.ytimg.com")
	if !ok2 || cut2 != 41 {
		t.Fatalf("expected cut=41, got cut=%d ok=%v", cut2, ok2)
	}

	c := &DPIDirectCache{blocked: make(map[string]time.Time)}
	c.MarkBlocked("Instagram.com")
	if !c.IsBlocked("instagram.com") {
		t.Fatal("expected instagram.com blocked")
	}
	c.MarkOK("instagram.com")
	if c.IsBlocked("instagram.com") {
		t.Fatal("expected instagram.com unblocked after MarkOK")
	}

	if !isFakeIPTarget("198.18.0.22:443") || isFakeIPTarget("142.250.74.14:443") {
		t.Fatal("isFakeIPTarget mismatch")
	}
	// FakeIP MUST re-resolve by domain even on attemptIdx == 0.
	if got := targetForAttempt("example.com", "198.18.0.22:443", 0); got != "example.com:443" {
		t.Fatalf("expected FakeIP attempt 0 rewritten to example.com:443, got %q", got)
	}
	// Real IP literal stays intact on attemptIdx == 0 and re-resolves on attemptIdx == 1.
	if got := targetForAttempt("example.com", "93.184.216.34:443", 0); got != "93.184.216.34:443" {
		t.Fatalf("expected real IP unchanged on attempt 0, got %q", got)
	}
	if got := targetForAttempt("example.com", "93.184.216.34:443", 1); got != "example.com:443" {
		t.Fatalf("expected real IP rewritten on attempt 1, got %q", got)
	}
}
