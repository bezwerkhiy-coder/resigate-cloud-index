package pool

import (
	"testing"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/scanner"
	"resigate/core/internal/split"
)

func TestEvictCooldownNoImmediateRetry(t *testing.T) {
	p := New(Config{MaxSlots: 4, BasePort: 0})
	dead := scanner.ProbedNode{
		Candidate: catalog.Candidate{
			ID:           "198.51.100.55:443",
			EntryIP:      "198.51.100.55",
			Port:         443,
			Proto:        "tcp",
			CountryShort: "DE",
		},
		ExitIP:        "198.51.100.55",
		ExitCountryCC: "DE",
		Reputation:    scanner.ReputationReport{ExitIP: "198.51.100.55", Tier: "GOLD", CleanCount: 5, TotalCount: 5, FunctionalOK: true},
	}
	alive := scanner.ProbedNode{
		Candidate: catalog.Candidate{
			ID:           "203.0.113.77:443",
			EntryIP:      "203.0.113.77",
			Port:         443,
			Proto:        "tcp",
			CountryShort: "NL",
		},
		ExitIP:        "203.0.113.77",
		ExitCountryCC: "NL",
		Reputation:    scanner.ReputationReport{ExitIP: "203.0.113.77", Tier: "SILVER", CleanCount: 0, TotalCount: 0, FunctionalOK: true},
	}

	p.mu.Lock()
	p.candidates = []scanner.ProbedNode{dead, alive}
	p.markCooldownLocked(dead.Candidate.Endpoint(), dead.ExitIP, 5*time.Minute)
	picked, ok := p.popNextCandidateLocked()
	p.mu.Unlock()

	if !ok {
		t.Fatal("expected alive reserve candidate to be popped")
	}
	if picked.ExitIP != alive.ExitIP {
		t.Fatalf("expected alive %s to be popped instead of cooled-down %s, got %s", alive.ExitIP, dead.ExitIP, picked.ExitIP)
	}
}

func TestOrderedSlotsNeverBypassesAdFreeShadowControlHost(t *testing.T) {
	p := New(Config{
		MaxSlots:         4,
		BasePort:         0,
		DeviceProfile:    "tv",
		YouTubeNoAds:     true,
		SmartTierRouting: true,
	})
	defer p.Close()

	// Main slot 0: ultra-fast monetized US (20 Mbps).
	mainNode := scanner.ProbedNode{
		Candidate:     catalog.Candidate{ID: "us:443", EntryIP: "198.51.100.1", Port: 443, Proto: "tcp", CountryShort: "US"},
		ExitIP:        "198.51.100.1",
		ExitCountryCC: "US",
		SpeedKbps:     20000,
		TargetPingMs:  80,
		Reputation:    scanner.ReputationReport{ExitIP: "198.51.100.1", Tier: "GOLD", CleanCount: 5, TotalCount: 5, FunctionalOK: true},
	}
	if !p.AdoptLiveTunnel(mainNode, newMockTestSlot(101, "198.51.100.1:443", "softether", "SE")) {
		t.Fatal("failed to adopt main US slot")
	}

	// Shadow #99: slow ad-free AL (900 kbps).
	shadowNode := scanner.ProbedNode{
		Candidate:     catalog.Candidate{ID: "al:443", EntryIP: "203.0.113.10", Port: 443, Proto: "tcp", CountryShort: "AL"},
		ExitIP:        "203.0.113.10",
		ExitCountryCC: "AL",
		SpeedKbps:     900,
		TargetPingMs:  190,
		AdFreeYT:      true,
		Reputation:    scanner.ReputationReport{ExitIP: "203.0.113.10", Tier: "GOLD", CleanCount: 5, TotalCount: 5, FunctionalOK: true},
	}
	if !p.AdoptYouTubeTunnel(shadowNode, newMockTestSlot(102, "203.0.113.10:443", "softether", "SE")) {
		t.Fatal("failed to adopt shadow AL slot")
	}

	// Control/ad-decision hosts MUST stay on Shadow #99 even when main pool is 20x faster.
	for _, h := range []string{"youtubei.googleapis.com", "www.youtube.com", "jnn-pa.googleapis.com", "youtube.googleapis.com"} {
		order := p.OrderedSlotsForClass(h, split.ClassVideoStream, split.LoadBalanceAggressive)
		if len(order) == 0 || order[0] != ShadowSlotIndex {
			t.Fatalf("expected ShadowSlotIndex (99) first for %s, got %v", h, order)
		}
	}
	// Media host in explicit No-Ads mode also stays on Shadow #99 when >=350 kbps.
	mediaOrder := p.OrderedSlotsForClass("rr1---sn-al.googlevideo.com", split.ClassVideoStream, split.LoadBalanceAggressive)
	if len(mediaOrder) == 0 || mediaOrder[0] != ShadowSlotIndex {
		t.Fatalf("expected ShadowSlotIndex (99) first for media host at 900 kbps, got %v", mediaOrder)
	}
	if !p.IsSlotAdFreeYouTube(ShadowSlotIndex) {
		t.Fatal("expected IsSlotAdFreeYouTube(ShadowSlotIndex) == true")
	}
	if p.IsSlotAdFreeYouTube(0) {
		t.Fatal("expected IsSlotAdFreeYouTube(0) == false for monetized US slot")
	}
}
