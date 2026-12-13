package engine

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"resigate/core/internal/gateway"
	"resigate/core/internal/split"
	"resigate/core/internal/tunbridge"
)

func TestPrivacyScore100AndBalanced(t *testing.T) {
	// 1. "Приват 100%" full configuration + live Multi-Hop different-country GOLD exit -> strictly 100/100!
	privCfg := DefaultConfig()
	privCfg.KillSwitch = true
	privCfg.BlockQUIC = true
	privCfg.MultiHop = true
	privCfg.StrictMultiHop = true
	privCfg.StrictEncryptedDNS = true
	privCfg.GeoMatchedDNS = true
	privCfg.BlockWebRTCStun = true
	privCfg.BlockLocalProbes = true
	privCfg.StrictGoldExitOnly = true
	privCfg.TransportMasking = true
	privCfg.StealthTCPFingerprint = true
	privCfg.SanitizeProxyHeaders = true
	privCfg.DpiTlsRecordSplit = true
	privCfg.DPIDirectFastLane = false
	privCfg.DNSUseDHCPForDirect = false
	privCfg.Routing.Mode = split.ModeGlobal
	privCfg.Routing.LoadBalanceMode = split.LoadBalanceIsolated
	privCfg.Routing.BypassRUDomains = false
	privCfg.Routing.YouTubeNoAds = false
	privCfg.Routing.BlockAds = true
	privCfg.Routing.PrivacyTelemetryShield = true

	full := ComputePrivacyScore(PrivacyEvalInput{
		Cfg:                  privCfg,
		HealthySlots:         4,
		MultiHopActive:       true,
		MultiHopDiffCountry:  true,
		HopChain:             "JP -> CH",
		ExitTier:             "GOLD",
		EncryptedDNSVerified: true,
		VerifiedDoTSNI:       "dns.mullvad.net",
		ExitPTR:              "cpe-192-0-2-1.swisscom.ch",
		PTRSuspicious:        false,
		OpenVPNPortsChecked:  true,
		OpenVPNPorts:         nil,
		TunnelMTU:            1500,
	})
	if full.Score != 100 || full.Grade != "100% МАКС. ПРИВАТ" {
		t.Fatalf("expected 100/100 in full Private Multi-Hop, got %d (%s): %+v", full.Score, full.Grade, full.Checks)
	}

	// 2. Honest downgrade when open VPN ports or suspicious PTR detected on live Exit.
	exposed := ComputePrivacyScore(PrivacyEvalInput{
		Cfg:                  privCfg,
		HealthySlots:         4,
		MultiHopActive:       true,
		MultiHopDiffCountry:  true,
		HopChain:             "JP -> CH",
		ExitTier:             "GOLD",
		EncryptedDNSVerified: true,
		VerifiedDoTSNI:       "dns.mullvad.net",
		ExitPTR:              "public-vpn-99.opengw.net",
		PTRSuspicious:        true,
		OpenVPNPortsChecked:  true,
		OpenVPNPorts:         []int{5555},
		TunnelMTU:            1500,
	})
	if exposed.Score != 97 {
		t.Fatalf("expected honest 97/100 when open port 5555 + opengw PTR detected, got %d", exposed.Score)
	}

	// 3. Honest downgrade if Multi-Hop is NOT active (never fakes 100%).
	single := ComputePrivacyScore(PrivacyEvalInput{
		Cfg:                  privCfg,
		HealthySlots:         4,
		MultiHopActive:       false,
		ExitTier:             "GOLD",
		EncryptedDNSVerified: true,
		VerifiedDoTSNI:       "dns.quad9.net",
	})
	if single.Score >= 95 {
		t.Fatalf("expected honest downgrade below 95 when Multi-Hop inactive, got %d", single.Score)
	}

	// 4. "Баланс" preset keeps WebRTC STUN blocked + balanced load mode (~65-82/100)!
	balCfg := DefaultConfig()
	balCfg.BlockWebRTCStun = true
	balCfg.Routing.LoadBalanceMode = split.LoadBalanceBalanced
	bal := ComputePrivacyScore(PrivacyEvalInput{
		Cfg:                  balCfg,
		HealthySlots:         6,
		MultiHopActive:       false,
		ExitTier:             "GOLD",
		EncryptedDNSVerified: true,
		VerifiedDoTSNI:       "cloudflare-dns.com",
		TunnelMTU:            1500,
	})
	if bal.Score < 65 || bal.Score > 82 {
		t.Fatalf("expected Balanced score in 65..82 sweet spot, got %d (%s)", bal.Score, bal.Grade)
	}

	// 5. Speed-first DefaultConfig (8 slots, aggressive, calls-friendly WebRTC, UDP Accel on) scores honestly.
	defCfg := DefaultConfig()
	if defCfg.MaxSlots != 8 || defCfg.Routing.LoadBalanceMode != split.LoadBalanceAggressive ||
		defCfg.BlockWebRTCStun || !defCfg.SoftEtherUDPAccel {
		t.Fatalf("unexpected DefaultConfig speed defaults: maxSlots=%d lb=%s stun=%v udpAccel=%v",
			defCfg.MaxSlots, defCfg.Routing.LoadBalanceMode, defCfg.BlockWebRTCStun, defCfg.SoftEtherUDPAccel)
	}
	defScore := ComputePrivacyScore(PrivacyEvalInput{
		Cfg:                  defCfg,
		HealthySlots:         8,
		MultiHopActive:       false,
		ExitTier:             "GOLD",
		EncryptedDNSVerified: true,
		VerifiedDoTSNI:       "cloudflare-dns.com",
		TunnelMTU:            1500,
	})
	if defScore.Score < 55 || defScore.Score > 80 {
		t.Fatalf("expected honest DefaultConfig score in 55..80, got %d (%s)", defScore.Score, defScore.Grade)
	}

	// 6. NetProbe must be strictly skipped in Multi-Hop / StrictMultiHop / Global privacy modes.
	if isPrivacyNetProbeBlocked(defCfg) {
		t.Fatal("NetProbe should be allowed in default SmartSplit mode")
	}
	if !isPrivacyNetProbeBlocked(privCfg) {
		t.Fatal("NetProbe must be blocked in Privacy 100% preset")
	}
	mhOnly := defCfg
	mhOnly.MultiHop = true
	if !isPrivacyNetProbeBlocked(mhOnly) {
		t.Fatal("NetProbe must be blocked when MultiHop is enabled")
	}
	globOnly := defCfg
	globOnly.Routing.Mode = split.ModeGlobal
	if !isPrivacyNetProbeBlocked(globOnly) {
		t.Fatal("NetProbe must be blocked in Global routing mode")
	}
	eng := New()
	eng.deviceOnline.Store(true)
	eng.launchNetProbeAsync(context.Background(), privCfg, "wifi", nil, true)
	if got := eng.currentNetProbeCopy(privCfg); got != nil {
		t.Fatalf("expected nil NetProbe copy under Privacy mode, got %+v", got)
	}
	eng.netProbeMu.RLock()
	skipped := eng.lastNetProbe.SkippedPrivacy
	eng.netProbeMu.RUnlock()
	if !skipped {
		t.Fatal("expected lastNetProbe.SkippedPrivacy=true after launch in Privacy mode")
	}
}

func TestStripEDNSClientSubnetAndGeoMatchedDoT(t *testing.T) {
	// Build a DNS query containing RFC 7871 EDNS0 Client Subnet (option code 8) + harmless padding (code 12).
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName("ipleak.net."),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
		Additionals: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{
				Name:  dnsmessage.MustNewName("."),
				Type:  dnsmessage.TypeOPT,
				Class: dnsmessage.Class(4096),
			},
			Body: &dnsmessage.OPTResource{
				Options: []dnsmessage.Option{
					{Code: 8, Data: []byte{0x00, 0x01, 24, 0, 95, 108, 213}}, // ECS IPv4 /24
					{Code: 12, Data: []byte{0, 0, 0, 0}},                    // Padding
				},
			},
		}},
	}
	raw, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack dns with ECS: %v", err)
	}
	stripped := tunbridge.StripEDNSClientSubnet(raw)
	var out dnsmessage.Message
	if err := out.Unpack(stripped); err != nil {
		t.Fatalf("unpack stripped dns: %v", err)
	}
	if len(out.Additionals) != 1 {
		t.Fatalf("expected OPT record kept, got %d additionals", len(out.Additionals))
	}
	opt, ok := out.Additionals[0].Body.(*dnsmessage.OPTResource)
	if !ok {
		t.Fatalf("expected OPTResource")
	}
	for _, o := range opt.Options {
		if o.Code == 8 {
			t.Fatalf("ECS option code 8 was NOT stripped!")
		}
	}
	if len(opt.Options) != 1 || opt.Options[0].Code != 12 {
		t.Fatalf("expected non-ECS option 12 preserved, got %+v", opt.Options)
	}

	// Verify GeoMatchedDoTServers picks Mullvad for Europe and Cloudflare Anycast for JP/US.
	eu := tunbridge.GeoMatchedDoTServers("DE", []string{"8.8.8.8"})
	if len(eu) == 0 || eu[0] != "194.242.2.2:53" {
		t.Fatalf("expected Mullvad first for DE, got %v", eu)
	}
	jp := tunbridge.GeoMatchedDoTServers("JP", []string{"194.242.2.2"})
	if len(jp) == 0 || jp[0] != "1.1.1.1:53" {
		t.Fatalf("expected Cloudflare Anycast first for JP, got %v", jp)
	}
}

func TestClassifyRDNSAndSanitizeProxyHeaders(t *testing.T) {
	if _, susp := ClassifyRDNS("public-vpn-204.opengw.net"); !susp {
		t.Fatalf("expected opengw.net PTR to be flagged suspicious")
	}
	if _, susp := ClassifyRDNS("p3014-ipngn2002marunouchi.tokyo.ocn.ne.jp"); susp {
		t.Fatalf("expected residential OCN PTR to be clean")
	}
	if _, susp := ClassifyRDNS(""); susp {
		t.Fatalf("expected empty PTR to be neutral")
	}

	h := http.Header{}
	h.Set("Via", "1.1 proxy")
	h.Set("X-Forwarded-For", "1.2.3.4")
	h.Set("Forwarded", "for=1.2.3.4")
	h.Set("Proxy-Connection", "keep-alive")
	h.Set("User-Agent", "Mozilla/5.0")
	gateway.SanitizeHTTPProxyHeaders(h)
	for _, bad := range []string{"Via", "X-Forwarded-For", "Forwarded", "Proxy-Connection"} {
		if h.Get(bad) != "" {
			t.Fatalf("expected %s stripped", bad)
		}
	}
	if h.Get("User-Agent") != "Mozilla/5.0" {
		t.Fatalf("expected User-Agent preserved")
	}
}

func TestSTUNPayloadDetectionAndPrivacyTelemetryRouter(t *testing.T) {
	// Valid RFC 5389 STUN Binding Request
	stun := make([]byte, 20)
	binary.BigEndian.PutUint16(stun[0:2], 0x0001)
	binary.BigEndian.PutUint32(stun[4:8], 0x2112A442)
	if !tunbridge.IsSTUNPayload(stun) {
		t.Fatalf("expected valid STUN packet to be detected")
	}

	// Normal DNS / QUIC packet must NOT be misclassified as STUN
	quic := make([]byte, 64)
	quic[0] = 0xC3
	binary.BigEndian.PutUint32(quic[4:8], 0x2112A442) // top 2 bits != 0 -> not STUN!
	if tunbridge.IsSTUNPayload(quic) {
		t.Fatalf("QUIC long header must not trigger STUN detection")
	}

	r := split.NewRouter(split.Config{
		Mode:                   split.ModeSmartSplit,
		BlockAds:               true,
		PrivacyTelemetryShield: true,
		BypassLAN:              true,
	})
	if r.Decide("vortex.data.microsoft.com", "") != split.ActionBlock {
		t.Fatalf("expected Microsoft telemetry blocked under PrivacyTelemetryShield")
	}
	if r.Decide("dns.nextdns.io", "") != split.ActionBlock {
		t.Fatalf("expected third-party DoH dns.nextdns.io blocked under BlockAds")
	}
	if r.Decide("www.youtube.com", "") != split.ActionProxy {
		t.Fatalf("expected youtube.com still proxied")
	}
}

func TestLiveBlockCheckQuick(t *testing.T) {
	if os.Getenv("RESIGATE_LIVE_AUDIT") != "1" {
		t.Skip("set RESIGATE_LIVE_AUDIT=1 to run live BlockCheck")
	}
	eng := New()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rep := eng.RunBlockCheck(ctx)
	b, _ := json.Marshal(rep)
	t.Logf("BLOCKCHECK_QUICK=%s", string(b))
	if !rep.Success {
		t.Fatalf("BlockCheck failed: %s", rep.Error)
	}
}

func TestLiveE2EPrivacyAndSpeed(t *testing.T) {
	if os.Getenv("RESIGATE_LIVE_AUDIT") != "1" {
		t.Skip("set RESIGATE_LIVE_AUDIT=1 to run live network E2E audit")
	}
	tmpDir := t.TempDir()
	eng := New()
	cfg := DefaultConfig()
	cfg.DataDir = tmpDir
	cfg.GatewayPort = 0
	cfg.SlotBasePort = 27891
	cfg.MaxSlots = 4
	cfg.DeviceProfile = "wifi"

	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer eng.Stop()

	ready := false
	for i := 0; i < 45; i++ {
		time.Sleep(2 * time.Second)
		snap := eng.Snapshot()
		if i%3 == 0 {
			t.Logf("WAIT t=%ds stage=%s healthy=%d/%d probed=%d gold=%d desync=%s pScore=%d",
				(i+1)*2, snap.ConnectionStage, snap.HealthySlots, snap.MaxSlots, snap.ProbedCount, snap.GoldCount, snap.DpiDesyncStrategy, snap.PrivacyScore)
		}
		if snap.HealthySlots >= 2 && snap.GoldCount >= 2 {
			ready = true
			break
		}
		if i >= 18 && snap.HealthySlots >= 2 {
			ready = true
			break
		}
	}
	if !ready {
		snap := eng.Snapshot()
		for _, l := range snap.Logs {
			t.Logf("LOG [%s/%s] %s", l.Level, l.Component, l.Message)
		}
		t.Fatalf("engine did not reach >=2 healthy slots (stage=%s healthy=%d err=%s)", snap.ConnectionStage, snap.HealthySlots, snap.LastError)
	}

	// 1. BlockCheck
	bcCtx, bcCancel := context.WithTimeout(context.Background(), 12*time.Second)
	bc := eng.RunBlockCheck(bcCtx)
	bcCancel()
	bJSON, _ := json.Marshal(bc)
	t.Logf("BLOCKCHECK=%s", string(bJSON))

	// 2. Balanced Mode LeakTest + SpeedTest
	ltCtx, ltCancel := context.WithTimeout(context.Background(), 22*time.Second)
	ltBal := eng.RunLeakTest(ltCtx)
	ltCancel()
	lbJSON, _ := json.Marshal(ltBal)
	t.Logf("BAL_LEAK=%s", string(lbJSON))

	spCtx, spCancel := context.WithTimeout(context.Background(), 18*time.Second)
	spBal := eng.RunSpeedTest(spCtx)
	spCancel()
	sbJSON, _ := json.Marshal(spBal)
	t.Logf("BAL_SPEED=%s", string(sbJSON))

	// 3. Privacy 100% Mode (Multi-Hop + Zero-Leak + Strict Geo-Matched DoT + Stealth TCP + Isolation)
	pCfg := eng.GetConfig()
	pCfg.KillSwitch = true
	pCfg.BlockQUIC = true
	pCfg.MultiHop = true
	pCfg.StrictMultiHop = true
	pCfg.StrictEncryptedDNS = true
	pCfg.GeoMatchedDNS = true
	pCfg.BlockWebRTCStun = true
	pCfg.BlockLocalProbes = true
	pCfg.AutoRotateMinutes = 20
	pCfg.StrictGoldExitOnly = true
	pCfg.TransportMasking = true
	pCfg.StealthTCPFingerprint = true
	pCfg.SanitizeProxyHeaders = true
	pCfg.DpiTlsRecordSplit = true
	pCfg.DpiCircularOrchestrator = true
	pCfg.DpiWssizeHandshake = true
	pCfg.DpiUdpBlobs = true
	pCfg.DPIDirectFastLane = false
	pCfg.DNSUseDHCPForDirect = false
	pCfg.DNSServers = []string{"1.1.1.1", "9.9.9.9", "194.242.2.2"}
	pCfg.Routing.Mode = split.ModeGlobal
	pCfg.Routing.LoadBalanceMode = split.LoadBalanceIsolated
	pCfg.Routing.BypassRUDomains = false
	pCfg.Routing.YouTubeNoAds = false
	pCfg.Routing.BlockAds = true
	pCfg.Routing.PrivacyTelemetryShield = true
	if err := eng.UpdateConfig(pCfg); err != nil {
		t.Fatalf("UpdateConfig privacy: %v", err)
	}

	mhReady := false
	for j := 0; j < 20; j++ {
		time.Sleep(2 * time.Second)
		s := eng.Snapshot()
		if s.MultiHopActive {
			mhJSON, _ := json.Marshal(s.MultiHopCircuits)
			t.Logf("MH_UP t=%ds pScore=%d grade=%q circuits=%s", (j+1)*2, s.PrivacyScore, s.PrivacyGrade, string(mhJSON))
			mhReady = true
			break
		}
	}
	if !mhReady {
		s := eng.Snapshot()
		mhJSON, _ := json.Marshal(s.MultiHopCircuits)
		t.Logf("MH_TIMEOUT circuits=%s", string(mhJSON))
	}

	lt2Ctx, lt2Cancel := context.WithTimeout(context.Background(), 25*time.Second)
	ltPriv := eng.RunLeakTest(lt2Ctx)
	lt2Cancel()
	lpJSON, _ := json.Marshal(ltPriv)
	t.Logf("PRIV_LEAK=%s", string(lpJSON))

	rotDesc, rotErr := eng.RotateIdentity()
	t.Logf("ROTATE_IDENTITY desc=%q err=%v", rotDesc, rotErr)

	snap := eng.Snapshot()
	start := len(snap.Logs) - 25
	if start < 0 {
		start = 0
	}
	for _, l := range snap.Logs[start:] {
		t.Logf("LOG [%s/%s] %s", l.Level, l.Component, l.Message)
	}
}
