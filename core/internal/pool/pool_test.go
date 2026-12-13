package pool

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/scanner"
)

func TestAddLiveCandidateReservesDistinctSlots(t *testing.T) {
	// Verify slot reservation claims distinct indices atomically without racing on slot 0.
	p := New(Config{
		MaxSlots:  4,
		Blacklist: catalog.NewBlacklist(""),
	})
	defer p.Close()

	// Pre-populate 4 distinct mock candidates (invalid ports fail dial rapidly without real network).
	nodes := []scanner.ProbedNode{
		{Candidate: catalog.Candidate{ID: "127.0.0.1:1", EntryIP: "127.0.0.1", Port: 1}, ExitIP: "10.0.0.1", Reputation: scanner.ReputationReport{Tier: "GOLD", CleanCount: 5}},
		{Candidate: catalog.Candidate{ID: "127.0.0.2:1", EntryIP: "127.0.0.2", Port: 1}, ExitIP: "10.0.0.2", Reputation: scanner.ReputationReport{Tier: "GOLD", CleanCount: 5}},
		{Candidate: catalog.Candidate{ID: "127.0.0.3:1", EntryIP: "127.0.0.3", Port: 1}, ExitIP: "10.0.0.3", Reputation: scanner.ReputationReport{Tier: "SILVER", CleanCount: 4}},
		{Candidate: catalog.Candidate{ID: "127.0.0.4:1", EntryIP: "127.0.0.4", Port: 1}, ExitIP: "10.0.0.4", Reputation: scanner.ReputationReport{Tier: "SILVER", CleanCount: 4}},
	}
	for _, n := range nodes {
		p.AddLiveCandidate(n)
	}

	// All 4 distinct endpoints must be recorded as claimed/in-progress immediately (not duplicate slot 0).
	p.mu.RLock()
	claimed := len(p.usedExitIPs)
	connectingOrSet := 0
	for i := 0; i < p.maxSlots; i++ {
		p.slots[i].mu.RLock()
		if p.slots[i].node != nil || p.slots[i].connecting {
			connectingOrSet++
		}
		p.slots[i].mu.RUnlock()
	}
	p.mu.RUnlock()

	if claimed+connectingOrSet == 0 {
		t.Fatalf("expected slots to claim candidates; got claimed=%d set=%d", claimed, connectingOrSet)
	}
	// If any goroutine already failed the invalid dial quickly, connectingOrSet still records s.node != nil per distinct slot!
	if connectingOrSet != 4 {
		t.Fatalf("expected all 4 distinct slots claimed immediately, got %d", connectingOrSet)
	}
}

func TestBeginEndStreamAndRegistrableDomain(t *testing.T) {
	p := New(Config{MaxSlots: 2, Blacklist: catalog.NewBlacklist("")})
	defer p.Close()

	p.BeginStream(0)
	p.BeginStream(0)
	p.EndStream(0)
	if p.slots[0].activeStreams.Load() != 1 {
		t.Fatalf("expected 1 active stream on slot 0, got %d", p.slots[0].activeStreams.Load())
	}
	p.EndStream(0)
	p.EndStream(0) // extra decrement must clamp at 0
	if p.slots[0].activeStreams.Load() != 0 {
		t.Fatalf("expected active streams clamped to 0, got %d", p.slots[0].activeStreams.Load())
	}

	if got := registrableDomainKey("mail.accounts.google.com."); got != "google.com" {
		t.Fatalf("expected registrable key google.com, got %q", got)
	}
	if got := registrableDomainKey("1.1.1.1:443"); got != "1.1.1.1" {
		t.Fatalf("expected IP key 1.1.1.1, got %q", got)
	}

	if keepaliveForProfile("tv") >= keepaliveForProfile("cellular") {
		t.Fatalf("expected TV keepalive to be tighter than cellular keepalive")
	}
	for _, prof := range []string{"tv", "wifi", "cellular"} {
		if ka := keepaliveForProfile(prof); ka <= 0 || ka >= 5*time.Second {
			t.Fatalf("expected %s keepalive strictly inside SoftEther 10s ping-restart (<5s), got %v", prof, ka)
		}
	}
	usScore := scoreSlotForHost("GOLD", "tcp", 10000, 200, 0, 0, "US", true)
	kgScore := scoreSlotForHost("SILVER", "tcp", 4000, 400, 0, 0, "KG", true)
	if kgScore <= usScore {
		t.Fatalf("expected clean KG YouTube no-ads slot (%d) to prioritize over US slot (%d) when boost enabled", kgScore, usScore)
	}
	fastUDP := scoreSlotForHost("GOLD", "udp", 18000, 120, 3, 0, "JP", false)
	slowTCP := scoreSlotForHost("GOLD", "tcp", 500, 100, 0, 0, "KR", false)
	if fastUDP <= slowTCP {
		t.Fatalf("expected fast UDP slot under load (%d) to beat slow 500kbps TCP slot (%d)", fastUDP, slowTCP)
	}
}

func TestPoolCooldownSkipsFailedNodeUnlessEmergencyZeroHealthy(t *testing.T) {
	p := New(Config{MaxSlots: 2, Blacklist: catalog.NewBlacklist("")})
	defer p.Close()

	n1 := scanner.ProbedNode{
		Candidate:  catalog.Candidate{ID: "1.1.1.1:443", EntryIP: "1.1.1.1", Port: 443, Proto: "tcp"},
		ExitIP:     "1.1.1.1",
		Reputation: scanner.ReputationReport{Tier: "GOLD", CleanCount: 5},
	}
	n2 := scanner.ProbedNode{
		Candidate:  catalog.Candidate{ID: "2.2.2.2:1194", EntryIP: "2.2.2.2", Port: 1194, Proto: "udp"},
		ExitIP:     "2.2.2.2",
		Reputation: scanner.ReputationReport{Tier: "GOLD", CleanCount: 5},
	}

	p.mu.Lock()
	p.candidates = []scanner.ProbedNode{n1, n2}
	p.markCooldownLocked(n1.Candidate.Endpoint(), n1.ExitIP, 60*time.Second)
	got, ok := p.popNextCandidateLocked()
	p.mu.Unlock()
	if !ok || got.ExitIP != "2.2.2.2" {
		t.Fatalf("expected cooldown node 1.1.1.1 to be skipped in favor of 2.2.2.2, got ok=%v exit=%s", ok, got.ExitIP)
	}

	// Emergency pass 2: when healthy==0 and only cooldown candidate remains, still recover instead of starving!
	p.mu.Lock()
	got2, ok2 := p.popNextCandidateLocked()
	p.mu.Unlock()
	if !ok2 || got2.ExitIP != "1.1.1.1" {
		t.Fatalf("expected emergency pass to recover remaining candidate when healthy==0, got ok=%v exit=%s", ok2, got2.ExitIP)
	}
}

func TestPoolYouTubeMetadataAndNonBlockingClose(t *testing.T) {
	p := New(Config{MaxSlots: 4, Blacklist: catalog.NewBlacklist("")})
	if p.TargetSlots() != 4 {
		t.Fatalf("expected TargetSlots=4, got %d", p.TargetSlots())
	}
	if p.HasDedicatedNoAdsYouTubeSlot() {
		t.Fatalf("expected HasDedicatedNoAdsYouTubeSlot=false on empty pool")
	}
	if _, ok := p.PinBestExistingYouTubeSlot(true); ok {
		t.Fatalf("expected PinBestExistingYouTubeSlot=false on empty pool")
	}
	if idx, _, _, _, _, _, _, ok := p.YouTubeSlotInfo(); ok || idx != -1 {
		t.Fatalf("expected empty YouTubeSlotInfo")
	}
	if p.AdoptYouTubeTunnel(scanner.ProbedNode{}, nil) {
		t.Fatalf("expected nil tunnel adoption rejected")
	}
	// Shadow YouTube slot must never leak into general OrderedHealthySlots or non-YouTube host ordering.
	if len(p.OrderedHealthySlots()) != 0 {
		t.Fatalf("expected empty OrderedHealthySlots on empty pool")
	}
	if got := p.OrderedSlotsForHost("instagram.com", "balanced"); len(got) != 0 {
		t.Fatalf("expected non-YouTube host never to see shadow slot, got %v", got)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("expected Pool.Close nil error, got %v", err)
	}
}

func TestPoolRejectsRejectedNodesAndAllowsCustom(t *testing.T) {
	p := New(Config{MaxSlots: 4})
	defer p.Close()

	nodes := []scanner.ProbedNode{
		{
			Candidate:  catalog.Candidate{ID: "1.1.1.1:443", EntryIP: "1.1.1.1", Port: 443},
			ExitIP:     "10.1.0.1",
			Reputation: scanner.ReputationReport{Tier: "GOLD", CleanCount: 5},
		},
		{
			Candidate:  catalog.Candidate{ID: "2.2.2.2:443", EntryIP: "2.2.2.2", Port: 443},
			ExitIP:     "10.1.0.2",
			Reputation: scanner.ReputationReport{Tier: "REJECTED", CleanCount: 1, HardFlags: 2},
		},
		{
			Candidate:  catalog.Candidate{ID: "3.3.3.3:443", EntryIP: "3.3.3.3", Port: 443, IsCustom: true},
			ExitIP:     "10.1.0.3",
			Reputation: scanner.ReputationReport{Tier: "REJECTED", CleanCount: 1, HardFlags: 1},
		},
	}

	p.SeedCandidates(nodes)
	if got := p.CandidateCount(); got != 2 {
		t.Fatalf("expected 2 candidates (GOLD + custom), got %d", got)
	}
	p.mu.RLock()
	for _, c := range p.candidates {
		if c.ExitIP == "10.1.0.2" {
			p.mu.RUnlock()
			t.Fatalf("public REJECTED node 10.1.0.2 leaked into pool candidates")
		}
	}
	p.mu.RUnlock()
}

func TestSmartTierRoutingToggleControlsFastAdmissionAndPruning(t *testing.T) {
	fastNode := scanner.ProbedNode{
		Candidate:  catalog.Candidate{ID: "4.4.4.4:443", EntryIP: "4.4.4.4", Port: 443},
		ExitIP:     "10.2.0.4",
		SpeedKbps:  12000,
		Reputation: scanner.ReputationReport{Tier: "FAST", CleanCount: 1, FunctionalOK: true},
	}
	goldNode := scanner.ProbedNode{
		Candidate:  catalog.Candidate{ID: "5.5.5.5:443", EntryIP: "5.5.5.5", Port: 443},
		ExitIP:     "10.2.0.5",
		SpeedKbps:  4000,
		Reputation: scanner.ReputationReport{Tier: "GOLD", CleanCount: 5, FunctionalOK: true},
	}

	// 1. With SmartTierRouting=false, FAST nodes must be excluded from pool candidates.
	pOff := New(Config{MaxSlots: 4, SmartTierRouting: false})
	defer pOff.Close()
	pOff.SeedCandidates([]scanner.ProbedNode{goldNode, fastNode})
	if got := pOff.CandidateCount(); got != 1 {
		t.Fatalf("expected only 1 GOLD candidate when SmartTierRouting=false, got %d", got)
	}

	// 2. With SmartTierRouting=true, FAST nodes are admitted alongside GOLD; live toggle OFF prunes FAST cleanly.
	pOn := New(Config{MaxSlots: 4, SmartTierRouting: true})
	defer pOn.Close()
	pOn.SeedCandidates([]scanner.ProbedNode{goldNode, fastNode})
	if got := pOn.CandidateCount(); got != 2 {
		t.Fatalf("expected 2 candidates (GOLD + FAST) when SmartTierRouting=true, got %d", got)
	}
	pOn.SetSmartTierRouting(false)
	if got := pOn.CandidateCount(); got != 1 {
		t.Fatalf("expected SetSmartTierRouting(false) to prune FAST candidate, got %d", got)
	}
}

func TestSnapshotPopulatesNormalizedSlotProto(t *testing.T) {
	p := New(Config{MaxSlots: 3, Blacklist: catalog.NewBlacklist("")})
	defer p.Close()

	p.slots[0].mu.Lock()
	p.slots[0].node = &scanner.ProbedNode{
		Candidate: catalog.Candidate{EntryIP: "1.2.3.4", Port: 1212, Proto: " UDP "},
		ExitIP:    "1.2.3.4",
	}
	p.slots[0].mu.Unlock()

	p.slots[1].mu.Lock()
	p.slots[1].node = &scanner.ProbedNode{
		Candidate: catalog.Candidate{EntryIP: "5.6.7.8", Port: 443, Proto: "TCP"},
		ExitIP:    "5.6.7.8",
	}
	p.slots[1].mu.Unlock()

	states, _, _, _, _, _ := p.Snapshot()
	if len(states) != 3 {
		t.Fatalf("expected 3 slot states, got %d", len(states))
	}
	if states[0].Proto != "udp" || states[1].Proto != "tcp" || states[2].Proto != "" {
		t.Fatalf("unexpected normalized slot protos: %q, %q, %q", states[0].Proto, states[1].Proto, states[2].Proto)
	}
	rawEmpty, err := json.Marshal(states[2])
	if err != nil {
		t.Fatalf("marshal slot 2: %v", err)
	}
	if strings.Contains(string(rawEmpty), `"proto"`) {
		t.Fatalf("expected empty proto omitted via omitempty, got %s", rawEmpty)
	}
	rawUDP, err := json.Marshal(states[0])
	if err != nil {
		t.Fatalf("marshal slot 0: %v", err)
	}
	if !strings.Contains(string(rawUDP), `"proto":"udp"`) {
		t.Fatalf("expected proto=udp in JSON, got %s", rawUDP)
	}
}

func TestShouldBypassSlowShadowProfilesAndAdFree(t *testing.T) {
	// Live TV incident: KG ad-free shadow degraded to 2868 kbps while NL main slot runs at 7777 kbps -> MUST bypass.
	if !shouldBypassSlowShadow("tv", 2868, 7777, true) {
		t.Fatal("expected TV to bypass congested 2868 kbps ad-free shadow when main slot is 7777 kbps")
	}
	// Healthy TV ad-free shadow (5500 kbps) stays pinned even if main pool is 7800 kbps.
	if shouldBypassSlowShadow("tv", 5500, 7777, true) {
		t.Fatal("expected TV to keep healthy 5500 kbps ad-free shadow")
	}
	// Severely starved TV ad-free shadow (1800 kbps vs 4800 kbps) bypasses.
	if !shouldBypassSlowShadow("tv", 1800, 4800, true) {
		t.Fatal("expected TV to bypass 1800 kbps ad-free shadow against 4800 kbps main slot")
	}
	// When main pool is also slow (2500 kbps), keep ad-free shadow on TV.
	if shouldBypassSlowShadow("tv", 1800, 2500, true) {
		t.Fatal("expected TV to keep ad-free shadow when main pool is not meaningfully faster")
	}
	// Phone keeps 2400 kbps ad-free shadow against 12000 kbps main slot.
	if shouldBypassSlowShadow("wifi", 2400, 12000, true) {
		t.Fatal("expected mobile/wifi to keep 2400 kbps ad-free shadow")
	}
	// Phone bypasses severely starved 650 kbps ad-free shadow against 3500 kbps main slot.
	if !shouldBypassSlowShadow("wifi", 650, 3500, true) {
		t.Fatal("expected mobile/wifi to bypass severely starved 650 kbps ad-free shadow")
	}
	// Live TV 21:00 incident: KG ad-free shadow fell to 717 kbps while KR main slot was 3070 kbps -> MUST bypass.
	if !shouldBypassSlowShadow("tv", 717, 3070, true) {
		t.Fatal("expected TV to bypass 717 kbps ad-free shadow when main slot is 3070 kbps (>4x faster)")
	}
	// Phone 20:18 incident: monetized Turbo shadow (1662 kbps) vs 4247 kbps GOLD main -> MUST bypass.
	if !shouldBypassSlowShadow("wifi", 1662, 4247, false) {
		t.Fatal("expected mobile/wifi to bypass slower non-ad-free Turbo shadow (1662 vs 4247 kbps)")
	}
	if !shouldBypassSlowShadow("tv", 2500, 3500, false) {
		t.Fatal("expected TV to bypass slower non-ad-free Turbo shadow (2500 vs 3500 kbps)")
	}
	// Unknown/zero speed must never blindly bypass.
	if shouldBypassSlowShadow("tv", 0, 8000, true) || shouldBypassSlowShadow("tv", 1500, 0, true) {
		t.Fatal("expected zero speed never to trigger slow-shadow bypass")
	}
}

func TestShadowThroughputEWMAAndRetiredTotals(t *testing.T) {
	p := New(Config{MaxSlots: 2, Blacklist: catalog.NewBlacklist(""), LowRAMMode: true})
	defer p.Close()

	// Without active streams, ShadowSlotIndex keeps the 48 KiB/s idle filter.
	p.UpdateLiveThroughputSample(ShadowSlotIndex, 32*1024)
	if v := p.shadowYTSlot.liveSpeedKbps.Load(); v != 0 {
		t.Fatalf("expected 0 kbps on idle shadow with 32 KiB/s burst, got %d", v)
	}
	// Seed cached 5569 kbps; with an active stream, sustained 32 KiB/s (~262 kbps) decays EWMA downward.
	p.shadowYTSlot.liveSpeedKbps.Store(5569)
	p.BeginStream(ShadowSlotIndex)
	p.UpdateLiveThroughputSample(ShadowSlotIndex, 32*1024)
	p.EndStream(ShadowSlotIndex)
	got := p.shadowYTSlot.liveSpeedKbps.Load()
	if got >= 5569 || got <= 0 {
		t.Fatalf("expected active congested shadow EWMA to decay below 5569, got %d", got)
	}

	// Retired shadow counters are reflected monotonically in Snapshot totals.
	p.retiredShadowTx.Add(12345)
	p.retiredShadowRx.Add(6789012)
	_, _, _, totalTx, totalRx, _ := p.Snapshot()
	if totalTx != 12345 || totalRx != 6789012 {
		t.Fatalf("expected retired shadow bytes in Snapshot totals, got tx=%d rx=%d", totalTx, totalRx)
	}
	tx, rx, healthy := p.ShadowTrafficStats()
	if tx != 0 || rx != 0 || healthy {
		t.Fatalf("expected empty ShadowTrafficStats on nil tunnel, got tx=%d rx=%d healthy=%v", tx, rx, healthy)
	}
	hc, exitIP, _, _, _ := p.ActiveSummary()
	if hc != 0 || exitIP != "" {
		t.Fatalf("expected empty ActiveSummary, got hc=%d exit=%q", hc, exitIP)
	}
}

func TestLocalNetworkErrorClassificationAndBackoffReset(t *testing.T) {
	if !isLocalNetworkError(errors.New("dial tcp 1.2.3.4:995: connect: network is unreachable"), false) {
		t.Fatal("expected ENETUNREACH classified as local network error even before healthyCnt hits 0")
	}
	if !isLocalNetworkError(errors.New("dial udp 1.2.3.4:1194: connect: network is down"), true) {
		t.Fatal("expected ENETDOWN classified as local network error")
	}
	if isLocalNetworkError(errors.New("dial tcp 1.2.3.4:443: connect: no route to host"), false) {
		t.Fatal("expected single-host EHOSTUNREACH NOT treated as global offline when healthy slots exist")
	}
	if !isLocalNetworkError(errors.New("dial tcp 1.2.3.4:443: connect: no route to host"), true) {
		t.Fatal("expected EHOSTUNREACH treated as local network error when zeroHealthy=true")
	}
	if isLocalNetworkError(errors.New("dial tcp 1.2.3.4:443: i/o timeout"), true) {
		t.Fatal("expected remote i/o timeout NOT treated as local network error")
	}

	p := New(Config{MaxSlots: 2, Blacklist: catalog.NewBlacklist("")})
	defer p.Close()
	if p.InLocalNetBackoff() {
		t.Fatal("expected new pool not in local net backoff")
	}
	p.recordLocalNetFailure(scanner.ProbedNode{ExitIP: "1.2.3.4"}, -1, errors.New("network is unreachable"))
	if !p.InLocalNetBackoff() {
		t.Fatal("expected local net backoff active immediately after ENETUNREACH")
	}
	p.SetDeviceOnline(true)
	if p.InLocalNetBackoff() {
		t.Fatal("expected SetDeviceOnline(true) to clear local net backoff immediately")
	}
}

func TestOfflineConnectSkipsCooldownAndOutcomePoisoning(t *testing.T) {
	outcomes := 0
	p := New(Config{
		MaxSlots:  2,
		Blacklist: catalog.NewBlacklist(""),
		OnSlotOutcome: func(cand catalog.Candidate, exitIP string, ok bool, latencyMs, speedKbps int) {
			outcomes++
		},
	})
	defer p.Close()

	gold := scanner.ProbedNode{
		Candidate:  catalog.Candidate{ID: "127.0.0.1:1", EntryIP: "127.0.0.1", Port: 1, Proto: "tcp"},
		ExitIP:     "10.99.0.1",
		Reputation: scanner.ReputationReport{Tier: "GOLD", CleanCount: 5},
	}
	p.SetDeviceOnline(false)
	ok := p.connectSlotOnce(0, gold, false, 0)
	if ok {
		t.Fatal("expected invalid local port dial to fail")
	}
	if outcomes != 0 {
		t.Fatalf("expected 0 OnSlotOutcome records while offline, got %d", outcomes)
	}
	p.mu.RLock()
	_, cooled := p.cooldowns[gold.Candidate.Endpoint()]
	queued := len(p.candidates)
	p.mu.RUnlock()
	if cooled {
		t.Fatal("expected GOLD node NOT placed on cooldown while offline")
	}
	if queued == 0 {
		t.Fatal("expected GOLD node returned back to candidate queue while offline")
	}
}

func TestDesiredFastSlotsAndPopReservesSpeedLane(t *testing.T) {
	if desiredFastSlots(2, true) != 0 || desiredFastSlots(3, true) != 1 || desiredFastSlots(4, true) != 1 ||
		desiredFastSlots(5, true) != 2 || desiredFastSlots(6, true) != 2 ||
		desiredFastSlots(7, true) != 3 || desiredFastSlots(8, true) != 3 || desiredFastSlots(8, false) != 0 {
		t.Fatal("unexpected desiredFastSlots quota")
	}
	p := New(Config{MaxSlots: 4, Blacklist: catalog.NewBlacklist(""), SmartTierRouting: true})
	defer p.Close()

	// Populate 2 active residential GOLD slots; slot 2 is empty and candidate queue has GOLD + faster FAST.
	for i := 0; i < 2; i++ {
		n := scanner.ProbedNode{
			Candidate:  catalog.Candidate{ID: "198.51.100.1:443", EntryIP: "198.51.100.1", Port: 443 + i, Proto: "tcp"},
			ExitIP:     "198.51.100." + string(rune('1'+i)),
			Reputation: scanner.ReputationReport{Tier: "GOLD", CleanCount: 5},
			SpeedKbps:  1200,
		}
		p.slots[i].mu.Lock()
		p.slots[i].node = &n
		p.slots[i].healthy = true
		p.slots[i].mu.Unlock()
	}
	slowGold := scanner.ProbedNode{
		Candidate:    catalog.Candidate{ID: "203.0.113.10:443", EntryIP: "203.0.113.10", Port: 443, Proto: "tcp"},
		ExitIP:       "203.0.113.10",
		Reputation:   scanner.ReputationReport{Tier: "GOLD", CleanCount: 5},
		SpeedKbps:    950,
		TargetPingMs: 280,
	}
	fastEU := scanner.ProbedNode{
		Candidate:    catalog.Candidate{ID: "203.0.113.20:1779", EntryIP: "203.0.113.20", Port: 1779, Proto: "udp"},
		ExitIP:       "203.0.113.20",
		Reputation:   scanner.ReputationReport{Tier: "FAST", CleanCount: 2},
		SpeedKbps:    6866,
		TargetPingMs: 111,
	}
	p.SeedCandidates([]scanner.ProbedNode{slowGold, fastEU})

	picked, ok := p.popNextCandidate()
	if !ok || picked.ExitIP != fastEU.ExitIP {
		t.Fatalf("expected popNextCandidate to reserve Speed/Media lane with FAST 6866 kbps, got ok=%v ip=%s tier=%s", ok, picked.ExitIP, picked.Reputation.Tier)
	}
}

func TestShouldProtectFastSlotFromResidentialAndBatchSize(t *testing.T) {
	if speedBenchmarkBatchSize < 2 || speedBenchmarkBatchSize > 4 {
		t.Fatalf("expected speedBenchmarkBatchSize in 2..4, got %d", speedBenchmarkBatchSize)
	}
	// Live TV 20:38 incident: FR FAST (141 ms, dipped to 1313 kbps during 8-slot contention) MUST NOT be evicted by VN GOLD (1582 ms).
	if !shouldProtectFastSlotFromResidential(true, 2, 3, 6, 1313, 141, 1800, 1582, false) {
		t.Fatal("expected low-ping (141 ms) FAST slot protected from >1000 ms (1582 ms) residential node")
	}
	// While live speed benchmark is running, freeze FAST -> residential eviction even with lower candidate ping.
	if !shouldProtectFastSlotFromResidential(true, 2, 3, 6, 1313, 220, 4000, 150, true) {
		t.Fatal("expected FAST slot protected during active speed benchmark")
	}
	// Within desiredFast quota, a slower residential node cannot evict a >=2500 kbps FAST pipe.
	if !shouldProtectFastSlotFromResidential(true, 3, 3, 5, 4500, 190, 2200, 230, false) {
		t.Fatal("expected fast >=2500 kbps lane protected from slower residential candidate")
	}
	// Must NOT protect when fewer than 2 clean residential slots exist or Smart Tier is disabled.
	if shouldProtectFastSlotFromResidential(true, 2, 3, 1, 5000, 90, 1200, 1500, false) {
		t.Fatal("must allow residential node when resSlots < 2")
	}
	if shouldProtectFastSlotFromResidential(false, 1, 0, 5, 5000, 90, 1200, 1500, true) {
		t.Fatal("must not protect FAST slot when SmartTierRouting is disabled")
	}
	// A genuinely fast, responsive GOLD (5500 kbps, 110 ms) MAY replace a degraded slow high-ping FAST (900 kbps, 320 ms).
	if shouldProtectFastSlotFromResidential(true, 2, 3, 6, 900, 320, 5500, 110, false) {
		t.Fatal("expected slow high-ping FAST slot eligible for replacement by faster low-ping GOLD")
	}
}
