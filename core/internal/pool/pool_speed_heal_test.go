package pool

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/scanner"
	"resigate/core/internal/split"
)

type failingProbeStubSlot struct {
	*adaptiveStubSlot
	probeErr error
}

func (f *failingProbeStubSlot) ProbeHealth(context.Context, []netip.Addr) (int, error) {
	return 0, f.probeErr
}

func TestSpeedPriorityShadowBypassFastBronzeAndSort(t *testing.T) {
	// 1. TV SpeedPriority explicit No-Ads mode keeps healthy 4.5-5.5 Mbps ad-free shadows pinned
	// even when 12-25 Mbps WARP/FAST slots are in the main pool, bypassing only starved <3500 kbps shadows.
	if !shouldBypassSlowShadowMode("tv", 3000, 8500, true, true) {
		t.Fatal("expected TV speedPriority to bypass starved 3000 kbps ad-free shadow against 8500 kbps main pool")
	}
	if shouldBypassSlowShadowMode("tv", 4476, 7337, true, true) {
		t.Fatal("expected TV explicit No-Ads mode to keep healthy 4476 kbps ad-free shadow pinned against 7337 kbps main pool")
	}
	if shouldBypassSlowShadowMode("tv", 5500, 12000, true, false) {
		t.Fatal("expected TV explicit No-Ads mode to keep 5500 kbps ad-free shadow against 12000 kbps main pool")
	}
	if shouldBypassSlowShadowMode("tv", 5500, 25000, true, true) {
		t.Fatal("expected TV explicit No-Ads mode to keep 5500 kbps ad-free shadow even with 25 Mbps WARP-AWG in pool")
	}

	// 2. When YouTubeNoAds=false, prependShadow must NOT prepend ShadowSlotIndex=99 even if shadow slot is alive!
	p := New(Config{MaxSlots: 4, Blacklist: catalog.NewBlacklist(""), SmartTierRouting: true, YouTubeNoAds: false})
	defer p.Close()
	p.SetSpeedPriority(true)

	attachTestSlot(p, 1001, "198.51.100.1", "KR", "GOLD", "tcp", "softether", 220, 2100)
	attachTestSlot(p, 1002, "198.51.100.2", "US", "BRONZE", "tcp", "softether", 140, 18000)
	attachTestSlot(p, 1003, "198.51.100.3", "KR", "GOLD", "tcp", "softether", 210, 1800)
	attachTestSlot(p, 1004, "198.51.100.4", "KR", "GOLD", "tcp", "softether", 250, 1400)

	shadowNode := scanner.ProbedNode{
		Candidate:     catalog.Candidate{ID: "shadow:99", EntryIP: "213.109.64.130", Port: 443, Proto: "tcp"},
		ExitIP:        "213.109.64.130",
		ExitCountryCC: "KG",
		SpeedKbps:     4476,
		TargetPingMs:  165,
		AdFreeYT:      true,
		Reputation:    scanner.ReputationReport{Tier: "BRONZE", CleanCount: 3},
	}
	if !p.AdoptYouTubeTunnel(shadowNode, newAdaptiveStubSlot(9900, "213.109.64.130:443", "softether", "se")) {
		t.Fatal("AdoptYouTubeTunnel failed")
	}
	ytSlots := p.OrderedSlotsForClass("rr1---sn-abc.googlevideo.com", split.ClassVideoStream, split.LoadBalanceAggressive)
	if len(ytSlots) == 0 || ytSlots[0] == ShadowSlotIndex {
		t.Fatalf("expected YouTubeNoAds=false to skip ShadowSlotIndex, got %v", ytSlots)
	}

	// 3. SpeedPriority fast BRONZE (22 Mbps, 120 ms) upgrades a slow non-primary KR GOLD (1400 kbps)
	// while still keeping at least 1 clean GOLD slot untouched!
	// Clear connectedAt so 45s freshness guard allows immediate test promotion.
	for i := 0; i < 4; i++ {
		p.slots[i].mu.Lock()
		p.slots[i].connectedAt = time.Now().Add(-2 * time.Minute)
		p.slots[i].mu.Unlock()
	}
	fastBronze := scanner.ProbedNode{
		Candidate:     catalog.Candidate{ID: "98.169.175.14:443", EntryIP: "98.169.175.14", Port: 443, Proto: "tcp"},
		ExitIP:        "98.169.175.14",
		ExitCountryCC: "US",
		SpeedKbps:     22000,
		TargetPingMs:  120,
		Reputation:    scanner.ReputationReport{Tier: "BRONZE", CleanCount: 2},
	}
	if !p.adoptTunnel(fastBronze, newAdaptiveStubSlot(2005, "98.169.175.14:443", "softether", "se"), true) {
		t.Fatal("expected SpeedPriority to promote 22 Mbps BRONZE over slow non-primary KR GOLD")
	}
	goldLeft := 0
	promoted := false
	for i := 0; i < 4; i++ {
		p.slots[i].mu.RLock()
		if p.slots[i].healthy && p.slots[i].node != nil {
			if p.slots[i].node.Reputation.Tier == "GOLD" {
				goldLeft++
			}
			if p.slots[i].node.ExitIP == "98.169.175.14" {
				promoted = true
			}
		}
		p.slots[i].mu.RUnlock()
	}
	if !promoted || goldLeft < 1 {
		t.Fatalf("expected 22 Mbps BRONZE promoted while keeping >=1 clean GOLD slot (promoted=%v, goldLeft=%d)", promoted, goldLeft)
	}

	// 4. sortCandidatesForMode puts top-2 clean GOLD/SILVER first, then fast BRONZE/FAST above slow GOLD.
	cands := []scanner.ProbedNode{
		{ExitIP: "1.1.1.1", SpeedKbps: 1500, TargetPingMs: 240, Reputation: scanner.ReputationReport{Tier: "GOLD", CleanCount: 5}},
		{ExitIP: "1.1.1.2", SpeedKbps: 30000, TargetPingMs: 120, Reputation: scanner.ReputationReport{Tier: "BRONZE", CleanCount: 2}},
		{ExitIP: "1.1.1.3", SpeedKbps: 12000, TargetPingMs: 90, Reputation: scanner.ReputationReport{Tier: "GOLD", CleanCount: 5}},
		{ExitIP: "1.1.1.4", SpeedKbps: 800, TargetPingMs: 310, Reputation: scanner.ReputationReport{Tier: "GOLD", CleanCount: 5}},
		{ExitIP: "1.1.1.5", SpeedKbps: 9000, TargetPingMs: 80, Reputation: scanner.ReputationReport{Tier: "SILVER", CleanCount: 5}},
	}
	sortCandidatesForMode(cands, true)
	// Top 2 clean GOLD/SILVER should be at index 0..1 (1.1.1.3 and 1.1.1.5), followed immediately by 30 Mbps BRONZE (1.1.1.2)!
	if cands[2].ExitIP != "1.1.1.2" {
		t.Fatalf("expected 30 Mbps BRONZE ranked immediately after top-2 clean slots, got order [%s, %s, %s, %s, %s]",
			cands[0].ExitIP, cands[1].ExitIP, cands[2].ExitIP, cands[3].ExitIP, cands[4].ExitIP)
	}
}

func TestRecordSlotStallProbeAndHeal(t *testing.T) {
	p := New(Config{MaxSlots: 3, Blacklist: catalog.NewBlacklist(""), SmartTierRouting: true})
	defer p.Close()

	// Seed a backup candidate so eviction has an immediate replacement candidate or clean count check.
	attachTestSlot(p, 3001, "10.1.0.1", "DE", "GOLD", "tcp", "softether", 90, 8000)
	attachTestSlot(p, 3002, "10.1.0.2", "FR", "FAST", "tcp", "softether", 110, 12000)

	// Install a wedged slot 2 whose ProbeHealth fails -> RecordSlotStall must rotate away and evict slot 2.
	wedgedNode := scanner.ProbedNode{
		Candidate:     catalog.Candidate{ID: "10.1.0.3:443", EntryIP: "10.1.0.3", Port: 443, Proto: "tcp"},
		ExitIP:        "10.1.0.3",
		ExitCountryCC: "KR",
		SpeedKbps:     2000,
		TargetPingMs:  280,
		Reputation:    scanner.ReputationReport{Tier: "GOLD", CleanCount: 5},
	}
	wedgedTun := &failingProbeStubSlot{
		adaptiveStubSlot: newAdaptiveStubSlot(3003, "10.1.0.3:443", "softether", "se"),
		probeErr:         errors.New("i/o timeout"),
	}
	if !p.AdoptLiveTunnel(wedgedNode, wedgedTun) {
		t.Fatal("failed to attach wedged slot")
	}
	_ = p.SelectSlot(2)

	p.RecordSlotStall(2, "l3nat_blackhole")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if p.StallHealCount() >= 1 && p.PrimarySlotIndex() != 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if p.StallHealCount() < 1 {
		t.Fatalf("expected StallHealCount >= 1 after failed stall probe, got %d", p.StallHealCount())
	}
	if p.PrimarySlotIndex() == 2 {
		t.Fatal("expected RecordSlotStall to rotate primary away from stalled slot 2")
	}
}

func TestOrderedNonWarpHealthySlotsExcludesWarp(t *testing.T) {
	p := New(Config{MaxSlots: 4, Blacklist: catalog.NewBlacklist(""), SmartTierRouting: true})
	defer p.Close()

	attachTestSlot(p, 4001, "198.51.100.11", "DE", "GOLD", "tcp", "softether", 70, 12000)
	attachTestSlot(p, 4002, "162.159.198.1", "CF", "FAST", "WARP-H2", "warp_masque", 40, 25000)
	attachTestSlot(p, 4003, "162.159.195.1", "CF", "FAST", "WARP-AWG", "warp_awg", 35, 25000)
	attachTestSlot(p, 4004, "198.51.100.12", "NL", "SILVER", "tcp", "vless_xhttp", 65, 14000)

	all := p.OrderedSingleHopHealthySlots()
	if len(all) != 4 {
		t.Fatalf("expected 4 healthy slots, got %d", len(all))
	}
	nonWarp := p.OrderedNonWarpHealthySlots()
	if len(nonWarp) != 2 {
		t.Fatalf("expected exactly 2 non-WARP healthy slots, got %v", nonWarp)
	}
	for _, idx := range nonWarp {
		p.slots[idx].mu.RLock()
		tk := p.slots[idx].tun.TransportKind()
		p.slots[idx].mu.RUnlock()
		if isWarpTransportKind(tk) {
			t.Fatalf("OrderedNonWarpHealthySlots leaked WARP slot %d (kind=%s)", idx, tk)
		}
	}
}
