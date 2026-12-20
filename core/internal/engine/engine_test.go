package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/pool"
	"resigate/core/internal/scanner"
)

// Verifies rapid Start/Stop/Start/Stop cycles never deadlock or panic and cleanly return to disconnected state.
func TestEngineRapidStartStopNoDeadlock(t *testing.T) {
	eng := New()
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.GatewayPort = 0 // ephemeral port for isolated test
	cfg.AutoRefreshMinutes = 0
	cfg.Filter.MirrorURLs = []string{"http://127.0.0.1:1/unreachable.csv"}

	for cycle := 0; cycle < 3; cycle++ {
		if err := eng.Start(cfg); err != nil {
			t.Fatalf("cycle %d Start failed: %v", cycle, err)
		}
		// Immediately query Snapshot concurrently while stopping (reproduces Android UI polling + Stop)
		doneSnap := make(chan struct{})
		go func() {
			for i := 0; i < 5; i++ {
				_ = eng.Snapshot()
				time.Sleep(15 * time.Millisecond)
			}
			close(doneSnap)
		}()

		stopDone := make(chan struct{})
		go func() {
			eng.Stop()
			close(stopDone)
		}()

		select {
		case <-stopDone:
		case <-time.After(3 * time.Second):
			t.Fatalf("cycle %d Stop() deadlocked!", cycle)
		}
		<-doneSnap

		snap := eng.Snapshot()
		if snap.Running || snap.ConnectionStage != "disconnected" {
			t.Fatalf("cycle %d expected clean disconnected snapshot, got running=%v stage=%q", cycle, snap.Running, snap.ConnectionStage)
		}
	}
}

func TestWarmCacheFiltersRejectedAndExpired(t *testing.T) {
	eng := New()
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	dummyOVPN := base64.StdEncoding.EncodeToString([]byte("client\ndev tun\nproto tcp\nremote 1.2.3.4 443\ncipher AES-128-CBC\nauth SHA1\n"))

	nodes := []scanner.ProbedNode{
		{
			Candidate:     catalog.Candidate{ID: "1.1.1.1:443", EntryIP: "1.1.1.1", Port: 443, OVPNBase64: dummyOVPN},
			ExitIP:        "10.0.0.1",
			ExitCountryCC: "JP",
			TargetPingMs:  120,
			Reputation:    scanner.ReputationReport{Tier: "GOLD", CleanCount: 5},
			ProbedAt:      time.Now(),
		},
		{
			Candidate:     catalog.Candidate{ID: "2.2.2.2:443", EntryIP: "2.2.2.2", Port: 443, OVPNBase64: dummyOVPN},
			ExitIP:        "10.0.0.2",
			ExitCountryCC: "KR",
			TargetPingMs:  90,
			Reputation:    scanner.ReputationReport{Tier: "REJECTED", CleanCount: 2, HardFlags: 2},
			ProbedAt:      time.Now(),
		},
		{
			Candidate:     catalog.Candidate{ID: "3.3.3.3:443", EntryIP: "3.3.3.3", Port: 443, OVPNBase64: dummyOVPN},
			ExitIP:        "10.0.0.3",
			ExitCountryCC: "US",
			TargetPingMs:  150,
			Reputation:    scanner.ReputationReport{Tier: "SILVER", CleanCount: 4},
			ProbedAt:      time.Now().Add(-5 * time.Hour), // expired (>3h TTL)
		},
	}

	eng.saveWarmNodes(cfg, nodes)
	loaded := eng.loadWarmNodes(cfg)
	if len(loaded) != 1 {
		t.Fatalf("expected exactly 1 fresh non-REJECTED cached node, got %d", len(loaded))
	}
	if loaded[0].ExitIP != "10.0.0.1" {
		t.Fatalf("unexpected cached node: %s", loaded[0].ExitIP)
	}
	// Emergency zero-healthy recovery ignores 3h TTL so long-running sessions never starve without candidates.
	emergency := eng.loadWarmNodesWithTTL(cfg, false)
	if len(emergency) != 2 {
		t.Fatalf("expected 2 non-REJECTED cached nodes in emergency recovery, got %d", len(emergency))
	}

	// Verify Snapshot strips heavy OVPNBase64 blobs while preserving internal node data.
	eng.mu.Lock()
	eng.probedNodes = nodes[:1]
	eng.mu.Unlock()
	snap := eng.Snapshot()
	if len(snap.ProbedNodes) != 1 || snap.ProbedNodes[0].Candidate.OVPNBase64 != "" {
		t.Fatalf("expected Snapshot to strip OVPNBase64 blob to avoid UI GC churn, got %q", snap.ProbedNodes[0].Candidate.OVPNBase64)
	}
	if eng.probedNodes[0].Candidate.OVPNBase64 == "" {
		t.Fatalf("expected internal probedNodes to retain OVPNBase64")
	}
}

func TestFilterOptionsChanged(t *testing.T) {
	a := catalog.FilterOptions{ExcludeTsukuba: true, AllowedCountries: []string{"JP", "KR"}}
	b := catalog.FilterOptions{ExcludeTsukuba: true, AllowedCountries: []string{"kr", "jp"}}
	if filterOptionsChanged(a, b) {
		t.Fatalf("expected case/order-insensitive country lists to be equal")
	}
	c := catalog.FilterOptions{ExcludeTsukuba: true, AllowedCountries: []string{"JP", "US"}}
	if !filterOptionsChanged(a, c) {
		t.Fatalf("expected different country lists to report changed")
	}
	d := a
	d.IncludeUDP = true
	if !filterOptionsChanged(a, d) {
		t.Fatalf("expected toggling IncludeUDP to report changed")
	}
}

func TestClassifyConnectionFailureAndYouTubeSnapshot(t *testing.T) {
	cat, status, hint := classifyConnectionFailure(false, "dial timeout", 0, 0)
	if cat != "no_internet" || status == "" || hint == "" {
		t.Fatalf("expected no_internet classification when offline, got %q / %q", cat, status)
	}
	cat, _, _ = classifyConnectionFailure(true, "all mirrors failed", 0, 0)
	if cat != "catalog_blocked" {
		t.Fatalf("expected catalog_blocked when online with 0 catalog, got %q", cat)
	}
	cat, _, _ = classifyConnectionFailure(true, "tcp probe timeout", 40, 0)
	if cat != "ports_blocked" {
		t.Fatalf("expected ports_blocked when online with 0 reachable, got %q", cat)
	}

	eng := New()
	snap := eng.Snapshot()
	if snap.YouTubeSlot != -1 {
		t.Fatalf("expected default YouTubeSlot=-1, got %d", snap.YouTubeSlot)
	}
}

func TestReliabilityStorePersistenceAndBoost(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node_stats.json")
	st := NewReliabilityStore(path)
	st.Record("1.1.1.1:443", "9.9.9.9", true, 220, 9500)
	st.Record("1.1.1.1:443", "9.9.9.9", true, 180, 11000)
	st.Record("2.2.2.2:995", "8.8.8.8", false, 0, 0)
	st.Record("2.2.2.2:995", "8.8.8.8", false, 0, 0)
	st.Save()

	reloaded := NewReliabilityStore(path)
	if reloaded.BoostScore("1.1.1.1:443") <= 0 {
		t.Fatalf("expected positive boost for reliable fast endpoint, got %d", reloaded.BoostScore("1.1.1.1:443"))
	}
	if reloaded.BoostScore("2.2.2.2:995") >= 0 {
		t.Fatalf("expected negative penalty for flaky endpoint, got %d", reloaded.BoostScore("2.2.2.2:995"))
	}
}

func TestPreStartNetworkSyncPreservesCarrierType(t *testing.T) {
	eng := New()
	eng.NotifyNetworkChanged("cellular")
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.GatewayPort = 0
	cfg.AutoRefreshMinutes = 0
	cfg.Filter.MirrorURLs = []string{"http://127.0.0.1:1/unreachable.csv"}

	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer eng.Stop()

	snap := eng.Snapshot()
	if snap.NetworkType != "cellular" || snap.DeviceProfile != "cellular" {
		t.Fatalf("expected pre-start cellular sync to stick, got network=%q profile=%q", snap.NetworkType, snap.DeviceProfile)
	}
}

func TestCountryFairCapPreservesRareCountriesAndNoExplorerLeak(t *testing.T) {
	// Flood with 220 JP GOLD nodes + 4 rare European FAST/SILVER nodes -> rare countries MUST survive the 180 cap.
	nodes := make([]scanner.ProbedNode, 0, 224)
	for i := 0; i < 220; i++ {
		nodes = append(nodes, scanner.ProbedNode{
			ExitIP:        fmt.Sprintf("10.10.%d.%d", i/250, i%250+1),
			ExitCountryCC: "JP",
			TargetPingMs:  50 + i,
			Reputation:    scanner.ReputationReport{Tier: "GOLD", CleanCount: 5},
		})
	}
	rareCCs := []string{"DE", "FR", "GB", "PL"}
	for idx, cc := range rareCCs {
		nodes = append(nodes, scanner.ProbedNode{
			ExitIP:        fmt.Sprintf("10.20.0.%d", idx+1),
			ExitCountryCC: cc,
			TargetPingMs:  200,
			Reputation:    scanner.ReputationReport{Tier: "FAST", CleanCount: 1, FunctionalOK: true},
		})
	}
	capped := capNodesCountryFair(nodes, 180, 3)
	if len(capped) != 180 {
		t.Fatalf("expected capNodesCountryFair len=180, got %d", len(capped))
	}
	found := make(map[string]bool)
	for _, n := range capped {
		found[n.ExitCountryCC] = true
	}
	for _, cc := range rareCCs {
		if !found[cc] {
			t.Fatalf("expected rare country %s to survive country-fair cap of 180", cc)
		}
	}

	// Goroutine leak check: launch Background Country Explorer with unreachable localhost candidates, Stop(), and verify exit.
	baseG := runtime.NumGoroutine()
	eng := New()
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.GatewayPort = 0
	cfg.AutoRefreshMinutes = 0
	cfg.Filter.MirrorURLs = []string{"http://127.0.0.1:1/unreachable.csv"}
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	rem := []catalog.Candidate{
		{ID: "127.0.0.1:1", EntryIP: "127.0.0.1", Port: 1, Proto: "tcp", CountryShort: "DE"},
		{ID: "127.0.0.1:2", EntryIP: "127.0.0.1", Port: 2, Proto: "tcp", CountryShort: "FR"},
	}
	eng.startBackgroundCountryExplorer(cfg, rem)
	time.Sleep(80 * time.Millisecond)
	eng.Stop()
	time.Sleep(250 * time.Millisecond)
	runtime.GC()
	afterG := runtime.NumGoroutine()
	if afterG > baseG+12 {
		t.Fatalf("possible goroutine leak after Engine.Stop(): before=%d after=%d", baseG, afterG)
	}
}

func TestWarmCacheHandlesUnknownTierAndFastToggleNoPanic(t *testing.T) {
	eng := New()
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	dummyOVPN := base64.StdEncoding.EncodeToString([]byte("client\ndev tun\nproto tcp\nremote 1.2.3.4 443\ncipher AES-128-CBC\nauth SHA1\n"))

	nodes := []scanner.ProbedNode{
		{
			Candidate:     catalog.Candidate{ID: "1.1.1.1:443", EntryIP: "1.1.1.1", Port: 443, OVPNBase64: dummyOVPN},
			ExitIP:        "10.1.0.1",
			ExitCountryCC: "JP",
			Reputation:    scanner.ReputationReport{Tier: "UNKNOWN", CleanCount: 0}, // used to panic byTier[4]
			ProbedAt:      time.Now(),
		},
		{
			Candidate:     catalog.Candidate{ID: "2.2.2.2:443", EntryIP: "2.2.2.2", Port: 443, OVPNBase64: dummyOVPN},
			ExitIP:        "10.1.0.2",
			ExitCountryCC: "DE",
			Reputation:    scanner.ReputationReport{Tier: "FAST", CleanCount: 1, FunctionalOK: true},
			ProbedAt:      time.Now(),
		},
		{
			Candidate:     catalog.Candidate{ID: "3.3.3.3:443", EntryIP: "3.3.3.3", Port: 443, OVPNBase64: dummyOVPN},
			ExitIP:        "10.1.0.3",
			ExitCountryCC: "NL",
			Reputation:    scanner.ReputationReport{Tier: "GOLD", CleanCount: 5},
			ProbedAt:      time.Now(),
		},
	}

	eng.saveWarmNodes(cfg, nodes)

	cfg.Routing.SmartTierRouting = false
	loadedStrict := eng.loadWarmNodes(cfg)
	if len(loadedStrict) != 2 {
		t.Fatalf("expected 2 nodes (GOLD + UNKNOWN, excluding FAST when SmartTierRouting=false), got %d", len(loadedStrict))
	}
	for _, n := range loadedStrict {
		if n.Reputation.Tier == "FAST" {
			t.Fatalf("FAST node should not load when SmartTierRouting=false")
		}
	}

	cfg.Routing.SmartTierRouting = true
	loadedAll := eng.loadWarmNodes(cfg)
	if len(loadedAll) != 3 {
		t.Fatalf("expected all 3 nodes when SmartTierRouting=true, got %d", len(loadedAll))
	}

	// Verify ReliabilityStore evicts oldest entries cleanly instead of wiping all >1024 records.
	relPath := filepath.Join(t.TempDir(), "rel.json")
	rel := NewReliabilityStore(relPath)
	for i := 0; i < 1030; i++ {
		rel.Record(fmt.Sprintf("10.0.%d.%d:443", i/256, i%256), "", true, 100, 5000)
	}
	rel.mu.Lock()
	remaining := len(rel.entries)
	rel.mu.Unlock()
	if remaining < 700 {
		t.Fatalf("expected ReliabilityStore incremental eviction to retain >=700 entries, got %d", remaining)
	}

	// Verify startup grace period suppresses premature recoverFromZeroHealthySlots right after Engine.Start().
	eng.mu.Lock()
	eng.running = true
	eng.startedAt = time.Now()
	eng.mu.Unlock()
	eng.lastZeroRecover.Store(0)
	eng.recoverFromZeroHealthySlots()
	if eng.lastZeroRecover.Load() != 0 {
		t.Fatalf("expected recoverFromZeroHealthySlots to honor 10s startup grace period")
	}
}

func TestHandleWarpSlotDiedCleansNodeDeletesAccountsAndDemotesEndpoint(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "warp_wg_account.json"), []byte(`{"id":"wg"}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "warp_account.json"), []byte(`{"id":"masque"}`), 0o600)

	eng := New()
	eng.cfg = DefaultConfig()
	eng.cfg.DataDir = dir
	eng.mu.Lock()
	eng.probedNodes = []scanner.ProbedNode{
		{
			Candidate:     catalog.Candidate{ID: "warp_awg:162.159.195.1:500", EntryIP: "162.159.195.1", Port: 500, Source: "warp_awg"},
			ExitIP:        "162.159.195.1:500",
			ExitCountryCC: "CF",
		},
		{
			Candidate:     catalog.Candidate{ID: "1.2.3.4:443", EntryIP: "1.2.3.4", Port: 443, Source: "vpngate"},
			ExitIP:        "1.2.3.4",
			ExitCountryCC: "DE",
		},
	}
	eng.mu.Unlock()

	// First ordinary tunnel_closed preserves cached WARP credentials (only removes dead probed node & demotes endpoint).
	eng.handleWarpSlotDied("162.159.195.1:500", "warp_awg", "tunnel_closed")

	if _, err := os.Stat(filepath.Join(dir, "warp_wg_account.json")); err != nil {
		t.Fatalf("expected warp_wg_account.json preserved on first tunnel_closed, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "warp_account.json")); err != nil {
		t.Fatalf("expected warp_account.json preserved on first tunnel_closed, err=%v", err)
	}
	eng.mu.RLock()
	remaining := len(eng.probedNodes)
	firstExit := eng.probedNodes[0].ExitIP
	eng.mu.RUnlock()
	if remaining != 1 || firstExit != "1.2.3.4" {
		t.Fatalf("expected dead WARP node removed and VPNGate node retained, got rem=%d first=%q", remaining, firstExit)
	}
	failed := eng.failedWarpEndpointsCopy()
	if len(failed) != 1 || failed[0] != "162.159.195.1:500" {
		t.Fatalf("expected failed WARP endpoint recorded, got %v", failed)
	}
	// auth_error (or streak >= 3) deletes cached WARP accounts cleanly.
	eng.handleWarpSlotDied("162.159.195.1:500", "warp_awg", "auth_error")
	if _, err := os.Stat(filepath.Join(dir, "warp_wg_account.json")); !os.IsNotExist(err) {
		t.Fatalf("expected warp_wg_account.json deleted on auth_error, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "warp_account.json")); !os.IsNotExist(err) {
		t.Fatalf("expected warp_account.json deleted on auth_error, err=%v", err)
	}
	if warpRegenBackoffSec(0) != 60 || warpRegenBackoffSec(1) != 300 || warpRegenBackoffSec(2) != 900 || warpRegenBackoffSec(3) != 1800 {
		t.Fatalf("unexpected warpRegenBackoffSec progression: %d %d %d %d",
			warpRegenBackoffSec(0), warpRegenBackoffSec(1), warpRegenBackoffSec(2), warpRegenBackoffSec(3))
	}
}

func TestYouTube4KBlocksShadowCacheAndAdFreePingCap(t *testing.T) {
	if got := maxHealthyAdFreeShadowPingMs(5000); got != 1200 {
		t.Fatalf("expected 1200ms ping cap when main pool >= 2200 kbps, got %d", got)
	}
	if got := maxHealthyAdFreeShadowPingMs(1200); got != 1800 {
		t.Fatalf("expected 1800ms ping cap when main pool < 2200 kbps, got %d", got)
	}

	eng := New()
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.Routing.YouTubeNoAds = false // explicit 4K mode
	if eng.tryActivateShadowCache(context.Background(), cfg, nil, nil, nil, "", "mobile", 3*time.Second, nil, "", false) {
		t.Fatalf("expected tryActivateShadowCache to return false in explicit 4K mode")
	}
}

func TestLoadSignedIndexLogsBothOpenVPNAndCommunityCounts(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 keygen: %v", err)
	}
	now := time.Now().Unix()
	idx := &catalog.SignedIndexV1{
		Version:         catalog.IndexVersion1,
		GeneratedAtUnix: now,
		ExpiresAtUnix:   now + 3600,
		Nodes: []catalog.IndexNode{
			{
				ID:           "76.91.148.144:1810",
				IP:           "76.91.148.144",
				Port:         1810,
				Proto:        "tcp",
				CC:           "US",
				Tier:         "GOLD",
				CleanOracles: 5,
				PingMs:       120,
				SpeedKbps:    20000,
				PKIRef:       catalog.PKIRefVPNGateDefault,
			},
			{
				ID:            "vless-test-1",
				IP:            "198.51.100.10",
				Port:          443,
				Proto:         "VLESS-WS",
				CC:            "DE",
				Tier:          "FAST",
				TransportKind: "vless_xhttp",
				URI:           "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?encryption=none&security=tls&type=ws&path=%2Fws#de-ws",
			},
		},
		RUBypassPackages: []string{"ru.sberbankmobile"},
	}
	if err := catalog.SignIndex(idx, priv); err != nil {
		t.Fatalf("SignIndex: %v", err)
	}
	gz, err := catalog.MarshalSignedIndexGzip(idx)
	if err != nil {
		t.Fatalf("MarshalSignedIndexGzip: %v", err)
	}
	dir := t.TempDir()
	idxPath := filepath.Join(dir, "test_index.json.gz")
	if err := os.WriteFile(idxPath, gz, 0o600); err != nil {
		t.Fatalf("write index: %v", err)
	}

	eng := New()
	cfg := DefaultConfig()
	cfg.DataDir = dir
	cfg.Filter.IndexPath = idxPath
	cfg.Filter.IndexPublicKeyHex = hex.EncodeToString(pub)

	nodes := eng.loadSignedIndexNodes(cfg)
	if len(nodes) != 1 {
		t.Fatalf("expected 1 OpenVPN node, got %d", len(nodes))
	}
	eng.mu.RLock()
	commCnt := len(eng.indexCommunityURIs)
	eng.mu.RUnlock()
	if commCnt != 1 {
		t.Fatalf("expected 1 indexCommunityURI, got %d", commCnt)
	}
	eng.logMu.Lock()
	var found bool
	for _, l := range eng.logs {
		if strings.Contains(l.Message, "1 OpenVPN + 1 VLESS/HY2") {
			found = true
			break
		}
	}
	eng.logMu.Unlock()
	if !found {
		t.Fatalf("expected catalog log to report both OpenVPN and VLESS/HY2 counts")
	}
}

func TestYouTubeHuntMinIntervalBackoffAndDeepWakeFlag(t *testing.T) {
	// Normal device backoff progression: 45s -> 180s -> 360s -> 600s
	if got := youtubeHuntMinIntervalSec(false, 0); got != 45 {
		t.Fatalf("expected 45s for normal streak=0, got %d", got)
	}
	if got := youtubeHuntMinIntervalSec(false, 1); got != 180 {
		t.Fatalf("expected 180s for normal streak=1, got %d", got)
	}
	if got := youtubeHuntMinIntervalSec(false, 2); got != 360 {
		t.Fatalf("expected 360s for normal streak=2, got %d", got)
	}
	if got := youtubeHuntMinIntervalSec(false, 5); got != 600 {
		t.Fatalf("expected 600s for normal streak=5, got %d", got)
	}
	// LowRAM TV backoff progression: 45s -> 240s -> 600s -> 900s
	if got := youtubeHuntMinIntervalSec(true, 1); got != 240 {
		t.Fatalf("expected 240s for lowRam streak=1, got %d", got)
	}
	if got := youtubeHuntMinIntervalSec(true, 2); got != 600 {
		t.Fatalf("expected 600s for lowRam streak=2, got %d", got)
	}
	if got := youtubeHuntMinIntervalSec(true, 14); got != 900 {
		t.Fatalf("expected 900s for lowRam streak=14, got %d", got)
	}

	// Verify SetPowerState records screenOffUnix and arms deepWakeFlag after >=10min sleep,
	// and Stop() cleanly resets both fields.
	eng := New()
	eng.mu.Lock()
	eng.running = true
	eng.screenOn = true
	eng.mu.Unlock()

	eng.SetPowerState("wifi", false)
	if eng.screenOffUnix.Load() == 0 {
		t.Fatal("expected screenOffUnix to be recorded on screen off")
	}
	// Simulate 15-minute overnight sleep.
	eng.screenOffUnix.Store(time.Now().Unix() - 900)
	eng.SetPowerState("wifi", true)
	// NotifyWakeup returns early when pool==nil, so deepWakeFlag remains armed for inspection.
	if !eng.deepWakeFlag.Load() {
		t.Fatal("expected deepWakeFlag to be set after >=10min screen-off wakeup")
	}
	eng.Stop()
	if eng.screenOffUnix.Load() != 0 || eng.deepWakeFlag.Load() {
		t.Fatalf("expected Stop() to clear sleep flags, got off=%d deep=%v",
			eng.screenOffUnix.Load(), eng.deepWakeFlag.Load())
	}
}

func TestYouTubeTripleEngineRUIsolationCacheAndHonestStatus(t *testing.T) {
	// 1. SignedIndexV1 with RU AdFreeYT OpenVPN + VLESS MUST stay isolated in shadow lists only.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 keygen: %v", err)
	}
	now := time.Now().Unix()
	idx := &catalog.SignedIndexV1{
		Version:         catalog.IndexVersion1,
		GeneratedAtUnix: now,
		ExpiresAtUnix:   now + 3600,
		Nodes: []catalog.IndexNode{
			{
				ID:           "198.51.100.2:443",
				IP:           "198.51.100.2",
				Port:         443,
				Proto:        "tcp",
				CC:           "DE",
				Tier:         "GOLD",
				CleanOracles: 5,
				PingMs:       60,
				SpeedKbps:    25000,
				PKIRef:       catalog.PKIRefVPNGateDefault,
			},
			{
				ID:           "198.51.100.99:443",
				IP:           "198.51.100.99",
				Port:         443,
				Proto:        "tcp",
				CC:           "RU",
				Tier:         "FAST",
				PingMs:       35,
				SpeedKbps:    15000,
				AdFreeYT:     true,
				PKIRef:       catalog.PKIRefVPNGateDefault,
			},
			{
				ID:            "vless-ru-shadow",
				IP:            "198.51.100.77",
				Port:          443,
				Proto:         "VLESS-WS",
				CC:            "RU",
				Tier:          "FAST",
				AdFreeYT:      true,
				TransportKind: "vless_xhttp",
				URI:           "vless://22222222-2222-2222-2222-222222222222@198.51.100.77:443?encryption=none&security=tls&type=ws&path=%2Fws#ru-yt",
			},
		},
	}
	if err := catalog.SignIndex(idx, priv); err != nil {
		t.Fatalf("SignIndex: %v", err)
	}
	gz, err := catalog.MarshalSignedIndexGzip(idx)
	if err != nil {
		t.Fatalf("MarshalSignedIndexGzip: %v", err)
	}
	dir := t.TempDir()
	idxPath := filepath.Join(dir, "ru_iso_index.json.gz")
	if err := os.WriteFile(idxPath, gz, 0o600); err != nil {
		t.Fatalf("write index: %v", err)
	}

	eng := New()
	cfg := DefaultConfig()
	cfg.DataDir = dir
	cfg.Filter.IndexPath = idxPath
	cfg.Filter.IndexPublicKeyHex = hex.EncodeToString(pub)

	generalNodes := eng.loadSignedIndexNodes(cfg)
	if len(generalNodes) != 1 || generalNodes[0].ExitCountryCC != "DE" {
		t.Fatalf("expected ONLY DE node in general index load, got %d nodes", len(generalNodes))
	}
	eng.mu.RLock()
	commLen := len(eng.indexCommunityURIs)
	shOVPNLen := len(eng.indexShadowYTOvpn)
	shProxyLen := len(eng.indexShadowYTProxies)
	eng.mu.RUnlock()
	if commLen != 0 {
		t.Fatalf("RU VLESS node leaked into indexCommunityURIs (len=%d)", commLen)
	}
	if shOVPNLen != 1 || shProxyLen != 1 {
		t.Fatalf("expected 1 RU shadow OVPN + 1 RU shadow Proxy, got ovpn=%d proxy=%d", shOVPNLen, shProxyLen)
	}

	// 2. Modular ProxyURI shadow cache round-trip + auto-purge of stale BY/MD entries.
	validVLESS := scanner.ProbedNode{
		Candidate: catalog.Candidate{
			ID:           "vless:198.51.100.55:443",
			EntryIP:      "198.51.100.55",
			Port:         443,
			Proto:        "VLESS-WS",
			Source:       "community",
			CountryShort: "AL",
			ProxyURI:     "vless://33333333-3333-3333-3333-333333333333@198.51.100.55:443?encryption=none&security=tls&type=ws#al-yt",
		},
		ExitIP:        "198.51.100.55",
		ExitCountryCC: "AL",
		SpeedKbps:     9500,
		AdFreeYT:      true,
		ProbedAt:      time.Now(),
	}
	staleBY := validVLESS
	staleBY.ExitIP = "198.51.100.66"
	staleBY.ExitCountryCC = "BY"
	staleBY.Candidate.EntryIP = "198.51.100.66"
	staleBY.Candidate.ProxyURI = "vless://44444444-4444-4444-4444-444444444444@198.51.100.66:443?encryption=none&security=tls&type=ws#by-yt"
	eng.saveShadowYouTubeCache(cfg, staleBY)
	eng.saveShadowYouTubeCache(cfg, validVLESS)
	loaded := eng.loadShadowYouTubeCache(cfg, nil)
	if len(loaded) != 1 || loaded[0].ExitCountryCC != "AL" || loaded[0].Candidate.ProxyURI == "" {
		t.Fatalf("expected only AL ProxyURI cached (BY purged), got %+v", loaded)
	}

	// 3. Honest Snapshot().YouTubeStatus: "no_adfree_found" when YouTubeNoAds=true and no ad-free shadow is active.
	p := pool.New(pool.Config{MaxSlots: 2})
	defer p.Close()
	mainTun := &fakeEngineSlot{id: 1, ep: "198.51.100.2:443", proto: "TCP", alive: true}
	p.AttachExternalSlot(generalNodes[0], mainTun, true)
	p.PinBestExistingYouTubeSlot(true)

	eng.mu.Lock()
	eng.running = true
	eng.cfg.Routing.YouTubeNoAds = true
	eng.pool = p
	eng.mu.Unlock()
	snap := eng.Snapshot()
	if snap.YouTubeStatus != "no_adfree_found" {
		t.Fatalf("expected honest youtubeStatus=no_adfree_found without ad-free shadow, got %q", snap.YouTubeStatus)
	}
	shTun := &fakeEngineSlot{id: 2, ep: "198.51.100.77:443", proto: "VLESS-WS", alive: true}
	p.AdoptYouTubeTunnel(validVLESS, shTun)
	snap2 := eng.Snapshot()
	if snap2.YouTubeStatus != "ad_free" || !snap2.YouTubeShadow || snap2.YouTubeProto != "VLESS-WS" {
		t.Fatalf("expected youtubeStatus=ad_free shadow=true proto=VLESS-WS, got status=%q shadow=%v proto=%q",
			snap2.YouTubeStatus, snap2.YouTubeShadow, snap2.YouTubeProto)
	}
}

type fakeEngineSlot struct {
	id    uint64
	ep    string
	proto string
	alive bool
}

func (f *fakeEngineSlot) ID() uint64                                         { return f.id }
func (f *fakeEngineSlot) Endpoint() string                                   { return f.ep }
func (f *fakeEngineSlot) MTU() int                                           { return 1400 }
func (f *fakeEngineSlot) ProtocolBadge() string                              { return f.proto }
func (f *fakeEngineSlot) TransportKind() string                              { return "community" }
func (f *fakeEngineSlot) Stats() (uint64, uint64)                            { return 0, 0 }
func (f *fakeEngineSlot) Alive() bool                                        { return f.alive }
func (f *fakeEngineSlot) Done() <-chan struct{}                              { return make(chan struct{}) }
func (f *fakeEngineSlot) SetPowerIdle(bool)                                  {}
func (f *fakeEngineSlot) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, context.Canceled
}
func (f *fakeEngineSlot) LookupHost(context.Context, string) ([]string, error) { return nil, context.Canceled }
func (f *fakeEngineSlot) LookupIPv4Cached(string) ([4]byte, bool)                { return [4]byte{}, false }
func (f *fakeEngineSlot) ProbeHealth(context.Context, []netip.Addr) (int, error) { return 42, nil }
func (f *fakeEngineSlot) Close() error                                       { f.alive = false; return nil }
