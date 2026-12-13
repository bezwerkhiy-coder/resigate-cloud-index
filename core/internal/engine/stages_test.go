package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"resigate/core/internal/pool"
)

func TestLegacyConfigJSONPreservesStageDefaults(t *testing.T) {
	legacy := `{"gatewayPort":18000,"maxSlots":4,"killSwitch":false}`
	cfg := DefaultConfig()
	if err := json.Unmarshal([]byte(legacy), &cfg); err != nil {
		t.Fatalf("unmarshal legacy: %v", err)
	}
	if cfg.GatewayPort != 18000 || cfg.MaxSlots != 4 || cfg.KillSwitch {
		t.Fatalf("legacy fields not applied: %+v", cfg)
	}
	if !cfg.DeadPeerDetection || !cfg.ShadowYTAutoHeal || !cfg.DNSStripHTTPSECH ||
		!cfg.DNSHedgedRace || !cfg.DNSUseDHCPForDirect || !cfg.PreferUDPForVoiceGames ||
		!cfg.EarlyByteFailover || !cfg.LiveSpeedEWMA || !cfg.InSessionRekey ||
		!cfg.UseFakeIP || !cfg.SoftEtherSSLVPN || !cfg.SoftEtherUDPAccel || !cfg.TunFastPathNAT || !cfg.NewTspuBypass {
		t.Fatalf("expected all default-on stage toggles true: %+v", cfg)
	}
	if cfg.DPIDirectFastLane {
		t.Fatal("dpiDirectFastLane MUST default to false")
	}
	if cfg.SoftEtherMultiTCP != 4 {
		t.Fatalf("expected default softetherMultiTcp=4, got %d", cfg.SoftEtherMultiTCP)
	}

	// Explicit false overrides & clamping checks.
	over := `{"softetherSslVpn":false,"softetherUdpAccel":false,"newTspuBypass":false,"dpiDirectFastLane":true,"softetherMultiTcp":99}`
	if err := json.Unmarshal([]byte(over), &cfg); err != nil {
		t.Fatalf("unmarshal override: %v", err)
	}
	cfg = normalizeConfig(cfg)
	if cfg.SoftEtherSSLVPN || cfg.SoftEtherUDPAccel || cfg.NewTspuBypass || !cfg.DPIDirectFastLane || cfg.SoftEtherMultiTCP != 8 {
		t.Fatalf("unexpected normalized overrides: se=%v udp=%v tspu=%v dpi=%v multi=%d", cfg.SoftEtherSSLVPN, cfg.SoftEtherUDPAccel, cfg.NewTspuBypass, cfg.DPIDirectFastLane, cfg.SoftEtherMultiTCP)
	}
	cfg.SoftEtherMultiTCP = 0
	if got := normalizeConfig(cfg).SoftEtherMultiTCP; got != 4 {
		t.Fatalf("expected 0 clamped to default 4, got %d", got)
	}
}

func TestReliabilityStoreV2CompatAndSubnetBias(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node_stats.json")
	legacyJSON, _ := json.Marshal([]map[string]any{{
		"endpoint":      "87.210.141.10:443",
		"exitIp":        "87.210.141.10",
		"successes":     4,
		"failures":      0,
		"avgLatencyMs":  120,
		"lastSpeedKbps": 8000,
		"lastSeenUnix":  time.Now().Unix(),
	}})
	if err := os.WriteFile(path, legacyJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	st := NewReliabilityStore(path)
	// Sibling in the same /24 subnet receives positive bias even before its own first probe.
	if b := st.BoostScore("87.210.141.57:443"); b <= 0 {
		t.Fatalf("expected positive /24 subnet bias, got %d", b)
	}
	st.RecordWithDPI("87.210.141.57:443", "87.210.141.57", true, 95, 9500, "se_multi4")
	st.RecordSessionUptime("87.210.141.57:443", 1200)
	if dpi := st.LastDPIStrategyFor("87.210.141.57:443"); dpi != "se_multi4" {
		t.Fatalf("expected lastDpiStrategy=se_multi4, got %q", dpi)
	}
	st.Save()

	reloaded := NewReliabilityStore(path)
	if reloaded.LastDPIStrategyFor("87.210.141.57:443") != "se_multi4" {
		t.Fatal("v2 LastDPIStrategy did not persist across Save/Load")
	}
}

func TestLowRAMNormalizationShadowThresholdsAndCompactSummary(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LowRAMMode = true
	cfg.MaxSlots = 8
	cfg.SoftEtherMultiTCP = 8
	cfg.AutoRefreshMinutes = 45
	norm := normalizeConfig(cfg)
	if norm.MaxSlots != 8 {
		t.Fatalf("expected LowRAMMode to honor user-selected MaxSlots=8, got %d", norm.MaxSlots)
	}
	if norm.SoftEtherMultiTCP != 8 {
		t.Fatalf("expected LowRAMMode to honor user-selected SoftEtherMultiTCP=8, got %d", norm.SoftEtherMultiTCP)
	}
	cfg.MaxSlots = 4
	cfg.SoftEtherMultiTCP = 4
	norm4 := normalizeConfig(cfg)
	if norm4.MaxSlots != 4 || norm4.SoftEtherMultiTCP != 4 {
		t.Fatalf("expected LowRAMMode to preserve 4/4, got %d/%d", norm4.MaxSlots, norm4.SoftEtherMultiTCP)
	}
	if norm.AutoRefreshMinutes != 90 {
		t.Fatalf("expected LowRAMMode AutoRefreshMinutes raised to 90, got %d", norm.AutoRefreshMinutes)
	}
	// Disabled auto-refresh (0) must remain disabled.
	cfg.AutoRefreshMinutes = 0
	if got := normalizeConfig(cfg).AutoRefreshMinutes; got != 0 {
		t.Fatalf("expected AutoRefreshMinutes=0 preserved under LowRAMMode, got %d", got)
	}

	if minHealthyShadowKbps("tv") != 4500 {
		t.Fatalf("expected TV shadow threshold 4500 (when explicit No-Ads mode is selected), got %d", minHealthyShadowKbps("tv"))
	}
	if !shouldAcceptCachedShadowKbps("tv", 4600, 25000) {
		t.Fatal("expected TV 4600 kbps ad-free cached shadow accepted even when 25 Mbps WARP is in pool")
	}
	if minHealthyShadowKbps("wifi") != 2200 || minHealthyShadowKbps("cellular") != 2200 {
		t.Fatalf("expected mobile/wifi shadow threshold 2200")
	}
	// Adaptive cache acceptance: TV 4200 vs 2957 passes; 2868 vs 7777 fails; phone 774 fails.
	if !shouldAcceptCachedShadowKbps("tv", 4200, 2957) {
		t.Fatal("expected TV 4200 kbps cached shadow accepted when faster than main slot (2957 kbps)")
	}
	if shouldAcceptCachedShadowKbps("tv", 2868, 7777) {
		t.Fatal("expected TV 2868 kbps cached shadow rejected when main slot is 7777 kbps")
	}
	if !shouldAcceptCachedShadowKbps("tv", 10500, 12000) {
		t.Fatal("expected TV 10500 kbps cached shadow accepted (>= 10000 kbps target)")
	}
	if shouldAcceptCachedShadowKbps("wifi", 774, 500) {
		t.Fatal("expected phone 774 kbps cached shadow rejected below hard floor 1400 kbps")
	}

	e := New()
	sum := e.NotificationSummary()
	raw, err := json.Marshal(sum)
	if err != nil {
		t.Fatalf("marshal NotificationSummary: %v", err)
	}
	if len(raw) > 512 {
		t.Fatalf("expected compact NotificationSummary <= 512 bytes, got %d: %s", len(raw), raw)
	}
}

func TestShadowBackoffDegradedPoolAndReliabilitySelfHeal(t *testing.T) {
	// Exponential backoff for repeated empty YouTube hunts (up to 45m on repeated misses).
	wantNorm := []int64{90, 240, 900, 1800, 2700}
	for i, want := range wantNorm {
		if got := shadowHealCooldownSec(false, int32(i)); got != want {
			t.Fatalf("normal streak=%d: got %d want %d", i, got, want)
		}
	}
	wantLow := []int64{240, 480, 900, 1800, 2700}
	for i, want := range wantLow {
		if got := shadowHealCooldownSec(true, int32(i)); got != want {
			t.Fatalf("lowRam streak=%d: got %d want %d", i, got, want)
		}
	}

	// Exact phone incident: 6/6 healthy BRONZE slots at 269-1490 kbps / 1061-3161 ms -> MUST flag degraded.
	bronzeOnly := []pool.SlotState{
		{Index: 0, Healthy: true, Tier: "BRONZE", SpeedKbps: 371, LatencyMs: 1469},
		{Index: 1, Healthy: true, Tier: "BRONZE", SpeedKbps: 1490, LatencyMs: 2557},
	}
	if deg, _ := isPoolQualityDegraded(bronzeOnly); !deg {
		t.Fatal("expected all-BRONZE pool to be flagged as degraded")
	}
	healthyGold := []pool.SlotState{
		{Index: 0, Healthy: true, Tier: "GOLD", SpeedKbps: 3200, LatencyMs: 240},
		{Index: 1, Healthy: true, Tier: "BRONZE", SpeedKbps: 800, LatencyMs: 1500},
	}
	if deg, reason := isPoolQualityDegraded(healthyGold); deg {
		t.Fatalf("expected healthy GOLD pool NOT degraded, got reason=%q", reason)
	}
	highPingGold := []pool.SlotState{
		{Index: 0, Healthy: true, Tier: "GOLD", SpeedKbps: 3000, LatencyMs: 1400},
	}
	if deg, _ := isPoolQualityDegraded(highPingGold); !deg {
		t.Fatal("expected all >900ms pool to be flagged as degraded")
	}
	if deg, _ := isPoolQualityDegraded(nil); deg {
		t.Fatal("expected empty pool not flagged as degraded (handled by zero-slot recovery)")
	}

	// Self-healing legacy offline-poisoned node_stats.json while preserving truly dead endpoints.
	dir := t.TempDir()
	path := filepath.Join(dir, "node_stats.json")
	poisoned, _ := json.Marshal([]map[string]any{
		{
			"endpoint":      "58.120.95.249:995",
			"exitIp":        "58.120.95.244",
			"successes":     8,
			"failures":      51, // poisoned during offline storm
			"avgLatencyMs":  350,
			"lastSpeedKbps": 4200,
			"lastSeenUnix":  time.Now().Unix(),
		},
		{
			"endpoint":      "70.79.233.9:995",
			"exitIp":        "70.79.230.222",
			"successes":     83,
			"failures":      105,
			"avgLatencyMs":  400,
			"lastSpeedKbps": 3500,
			"lastSeenUnix":  time.Now().Unix(),
		},
		{
			"endpoint":     "9.9.9.1:995",
			"exitIp":       "9.9.9.1",
			"successes":    0,
			"failures":     6, // truly dead endpoint (0 successes)
			"lastSeenUnix": time.Now().Unix(),
		},
	})
	if err := os.WriteFile(path, poisoned, 0o600); err != nil {
		t.Fatal(err)
	}
	rs := NewReliabilityStore(path)
	rs.mu.Lock()
	e1 := rs.entries["58.120.95.249:995"]
	e2 := rs.entries["70.79.233.9:995"]
	rs.mu.Unlock()
	if e1.Successes+e1.Failures > 24 || e1.Failures > e1.Successes {
		t.Fatalf("expected poisoned GOLD 58.120.95.249 healed, got ok=%d fail=%d", e1.Successes, e1.Failures)
	}
	if e2.Successes+e2.Failures > 24 {
		t.Fatalf("expected 70.79.233.9 compressed into <=24 window, got ok=%d fail=%d", e2.Successes, e2.Failures)
	}
	if rs.BoostScore("9.9.9.1:995") >= 0 {
		t.Fatalf("expected never-connected 0-success node to stay negative, got %d", rs.BoostScore("9.9.9.1:995"))
	}
	// A few fresh successes quickly bring a healed GOLD node positive.
	for i := 0; i < 4; i++ {
		rs.Record("58.120.95.249:995", "58.120.95.244", true, 280, 4500)
	}
	if sc := rs.BoostScore("58.120.95.249:995"); sc <= 0 {
		t.Fatalf("expected recovering GOLD node to rebound to positive BoostScore, got %d", sc)
	}
}
