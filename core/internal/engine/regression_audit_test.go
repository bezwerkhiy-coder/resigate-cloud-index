package engine

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/scanner"
	"resigate/core/internal/split"
	"resigate/core/internal/transport"
)

func TestEngineStopUnder500ms(t *testing.T) {
	e := New()
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.GatewayPort = 0
	cfg.SlotBasePort = 0
	cfg.AllowLANShare = false
	cfg.TVRemoteEnabled = false
	cfg.EnableCommunityAutoScan = false
	cfg.EnableWarpFastLayer = false
	cfg.Routing.BlockAds = false
	cfg.Routing.YouTubeNoAds = false
	cfg.AutoRefreshMinutes = 0

	if err := e.Start(cfg); err != nil {
		t.Fatalf("engine start failed: %v", err)
	}

	var wg sync.WaitGroup
	stopCh := make(chan struct{})
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for {
				select {
				case <-stopCh:
					return
				default:
					c := cfg
					c.EnableOracleCheck = idx%2 == 0
					_ = e.UpdateConfig(c)
					time.Sleep(5 * time.Millisecond)
				}
			}
		}(i)
	}

	time.Sleep(40 * time.Millisecond)
	t0 := time.Now()
	e.Stop()
	elapsed := time.Since(t0)
	close(stopCh)
	wg.Wait()

	if elapsed >= 500*time.Millisecond {
		t.Fatalf("Engine.Stop took %v (expected < 500ms)", elapsed)
	}
}

func TestDisableOracleCheckConfigAndDefaults(t *testing.T) {
	def := DefaultConfig()
	if !def.EnableOracleCheck {
		t.Fatal("expected DefaultConfig().EnableOracleCheck == true")
	}
	if def.MaxSlots != 8 {
		t.Fatalf("expected DefaultConfig().MaxSlots == 8, got %d", def.MaxSlots)
	}
	def.EnableOracleCheck = false
	norm := normalizeConfig(def)
	if norm.EnableOracleCheck {
		t.Fatal("expected normalizeConfig to preserve EnableOracleCheck == false")
	}
}

func TestWarmNodesPersistAllProtocols(t *testing.T) {
	e := New()
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.Routing.SmartTierRouting = true
	cfg.Filter.AllowedCountries = nil
	cfg.Filter.ExcludedCountries = nil

	dummyOVPN := []byte("client\ndev tun\nproto tcp\nremote 198.51.100.10 443\nresolv-retry infinite\nnobind\n")
	nodes := []scanner.ProbedNode{
		{
			Candidate: catalog.Candidate{
				ID:           "198.51.100.10:443",
				EntryIP:      "198.51.100.10",
				Port:         443,
				Proto:        "tcp",
				CountryShort: "DE",
				OVPNRaw:      dummyOVPN,
			},
			ExitIP:        "198.51.100.10",
			ExitCountryCC: "DE",
			SpeedKbps:     5000,
			TargetPingMs:  80,
			ProbedAt:      time.Now(),
			Reputation:    scanner.ReputationReport{ExitIP: "198.51.100.10", Tier: "GOLD", CleanCount: 5, TotalCount: 5, FunctionalOK: true},
		},
		{
			Candidate: catalog.Candidate{
				ID:           "vless:203.0.113.20:443",
				EntryIP:      "203.0.113.20",
				Port:         443,
				Proto:        "VLESS-TLS",
				Source:       "community",
				CountryShort: "NL",
				ProxyURI:     "vless://11111111-1111-1111-1111-111111111111@203.0.113.20:443?security=tls&type=tcp#NL",
			},
			ExitIP:        "203.0.113.20",
			ExitCountryCC: "NL",
			SpeedKbps:     9000,
			TargetPingMs:  95,
			ProbedAt:      time.Now(),
			Reputation:    scanner.ReputationReport{ExitIP: "203.0.113.20", Tier: "FAST", TotalCount: 0, FunctionalOK: true},
		},
		{
			Candidate: catalog.Candidate{
				ID:           "warp_awg:162.159.195.1:2408",
				EntryIP:      "162.159.195.1",
				Port:         2408,
				Proto:        "WARP-AWG",
				Source:       "warp_awg",
				CountryShort: "CF",
			},
			ExitIP:        "162.159.195.1:2408",
			ExitCountryCC: "CF",
			SpeedKbps:     6500,
			TargetPingMs:  160,
			ProbedAt:      time.Now(),
			Reputation:    scanner.ReputationReport{ExitIP: "162.159.195.1:2408", Tier: "FAST", TotalCount: 0, FunctionalOK: true},
		},
	}

	e.saveWarmNodes(cfg, nodes)
	ovpnWarm := e.loadWarmNodes(cfg)
	if len(ovpnWarm) != 1 || ovpnWarm[0].ExitIP != "198.51.100.10" {
		t.Fatalf("expected 1 OVPN warm node, got %d (%+v)", len(ovpnWarm), ovpnWarm)
	}
	modWarm := e.loadWarmModularNodes(cfg)
	if len(modWarm) != 2 {
		t.Fatalf("expected 2 modular warm nodes (VLESS + WARP), got %d", len(modWarm))
	}
	foundVLESS, foundWARP := false, false
	for _, n := range modWarm {
		if n.Candidate.ProxyURI != "" {
			foundVLESS = true
		}
		if n.Candidate.Source == "warp_awg" {
			foundWARP = true
		}
	}
	if !foundVLESS || !foundWARP {
		t.Fatalf("missing persisted protocols: vless=%v warp=%v", foundVLESS, foundWARP)
	}
}

func TestAdWaterfallDoesNotBlockBenignGameDomains(t *testing.T) {
	now := time.Now()
	benign := []string{
		"api.supercell.com",
		"cdn.game-assets.net",
		"login.mygame.io",
	}
	for _, host := range benign {
		if split.ObserveAdWaterfall(host, "com.supercell.brawlstars", now) {
			t.Fatalf("benign game host %s should NOT be blocked by AdWaterfall", host)
		}
	}
	for _, host := range benign {
		if split.IsAdWaterfallBlocked(host, now) {
			t.Fatalf("benign game host %s unexpectedly marked blocked", host)
		}
	}
}

func TestHandleWarpSlotDiedHealthEvictSkipsWipeDuringCooldown(t *testing.T) {
	dir := t.TempDir()
	wgAcct := filepath.Join(dir, "warp_wg_account.json")
	masqueAcct := filepath.Join(dir, "warp_account.json")
	if err := os.WriteFile(wgAcct, []byte(`{"id":"wg"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(masqueAcct, []byte(`{"id":"masque"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	e := New()
	e.cfg = DefaultConfig()
	e.cfg.DataDir = dir
	e.cfg.EnableWarpFastLayer = true

	transport.SetWarpSkipCooldown(time.Now())
	defer transport.ResetWarpSkipCooldown()

	e.handleWarpSlotDied("162.159.195.1:2408", "warp_awg", "health_evict")
	if _, err := os.Stat(wgAcct); err != nil {
		t.Fatalf("expected warp_wg_account.json preserved on health_evict during cooldown, err=%v", err)
	}
	if _, err := os.Stat(masqueAcct); err != nil {
		t.Fatalf("expected warp_account.json preserved on health_evict during cooldown, err=%v", err)
	}
}
