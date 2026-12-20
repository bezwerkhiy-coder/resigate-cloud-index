package split

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestResiShieldDynamicHashSetAllowlistAndHeuristics(t *testing.T) {
	// 1. Critical YouTube & Google hosts MUST NEVER be blocked even if present in a downloaded filter list!
	InstallDynamicAdblockForTest(
		[]string{
			"static.doubleclick.net",
			"s.youtube.com",
			"jnn-pa.googleapis.com",
			"||tracker.evil-ads.example^",
			"0.0.0.0 metrics.cloaked-cdn.example",
			"telemetry.smarttv.example",
		},
		[]string{"custom-doh.example"},
	)

	for _, safe := range []string{
		"static.doubleclick.net",
		"s.youtube.com",
		"jnn-pa.googleapis.com",
		"rr1---sn-4g5e6nze.googlevideo.com",
		"i.ytimg.com",
		"yt3.ggpht.com",
	} {
		if IsAdTrackerDomain(safe) {
			t.Fatalf("allowlisted playback host %q must NEVER be blocked", safe)
		}
	}

	// 2. Dynamic hash set blocks exact + subdomains cleanly
	for _, blocked := range []string{
		"tracker.evil-ads.example",
		"sub.tracker.evil-ads.example",
		"metrics.cloaked-cdn.example",
		"eu.telemetry.smarttv.example",
	} {
		if !IsAdTrackerDomain(blocked) {
			t.Fatalf("expected dynamic adblock host %q to be blocked", blocked)
		}
	}

	// 3. Dynamic DoH & RFC 9462 DDR bypass domains blocked
	if !IsDoHBypassDomain("_dns.resolver.arpa") || !IsDoHBypassDomain("custom-doh.example") {
		t.Fatalf("expected DDR and dynamic DoH hosts to be blocked")
	}

	// 4. Heuristic ad subdomains catch unknown ad hosts without false positives
	if !IsAdTrackerDomain("adserver.random-site.org") || !IsAdTrackerDomain("admetrics.game-app.net") {
		t.Fatalf("expected structural ad subdomains to be caught by heuristics")
	}
	for _, benign := range []string{"admin.example.org", "address.example.org", "adobe.com", "addon.mozilla.org"} {
		if IsAdTrackerDomain(benign) {
			t.Fatalf("false positive on benign host %q", benign)
		}
	}

	// 5. Binary cache save + reload round-trip
	cacheFile := filepath.Join(t.TempDir(), "adblock_hashes_v1.bin")
	st := globalAdSet.Load()
	saveDynamicAdblockCache(cacheFile, st)
	globalAdSet.Store(nil)
	if IsDynamicAdBlocked("tracker.evil-ads.example") {
		t.Fatalf("expected cleared dynamic adset to return false")
	}
	cnt, _, ok := LoadDynamicAdblockCache(cacheFile)
	if !ok || cnt != 4 {
		t.Fatalf("expected reload of 4 binary hashes, got ok=%v cnt=%d", ok, cnt)
	}
	if !IsDynamicAdBlocked("sub.tracker.evil-ads.example") || !IsDynamicDoHBlocked("custom-doh.example") {
		t.Fatalf("reloaded binary hash cache did not match expected entries")
	}

	// 6. Tightened YouTube ad-free territories
	for _, cc := range []string{"AL", "MM", "MN", "KH", "LA", "RU", "CU"} {
		if !IsNoAdsYouTubeCountry(cc) {
			t.Fatalf("expected %s in noAdsYouTubeCountries", cc)
		}
	}
	for _, cc := range []string{"BY", "MD", "BS", "ET", "TJ", "TM", "GE", "AM", "UZ", "KG", "MC", "AD", "US", "JP", "KR"} {
		if IsNoAdsYouTubeCountry(cc) {
			t.Fatalf("expected monetized/unstable %s excluded from noAdsYouTubeCountries", cc)
		}
	}
	if !strings.Contains(DefaultAdblockFeedURLs[0], "hagezi/dns-blocklists") {
		t.Fatalf("expected HaGeZi feed configured")
	}
}
