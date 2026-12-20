package engine

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/pool"
	"resigate/core/internal/scanner"
)

func TestCapNodesCountryFairPreservesFastCommunityProtocols(t *testing.T) {
	nodes := make([]scanner.ProbedNode, 0, 320)
	// 260 GOLD OpenVPN nodes in JP/KR (rank 0)
	for i := 0; i < 260; i++ {
		cc := "JP"
		if i%2 == 1 {
			cc = "KR"
		}
		nodes = append(nodes, scanner.ProbedNode{
			Candidate:     catalog.Candidate{ID: fmt.Sprintf("ovpn-%d", i), Proto: "SE", CountryShort: cc},
			ExitIP:        fmt.Sprintf("198.51.%d.%d", i/250, (i%250)+1),
			ExitCountryCC: cc,
			TargetPingMs:  40 + i%50,
			Reputation:    scanner.ReputationReport{Tier: "GOLD", CleanCount: 5},
		})
	}
	// 15 FAST VLESS, 10 FAST HY2, 5 FAST Trojan, 2 WARP (rank 3 — placed at tail!)
	for i := 0; i < 15; i++ {
		nodes = append(nodes, scanner.ProbedNode{
			Candidate:     catalog.Candidate{ID: fmt.Sprintf("vless-%d", i), Proto: "VLESS-REALITY", Source: "community", CountryShort: "DE"},
			ExitIP:        fmt.Sprintf("203.0.113.%d", i+1),
			ExitCountryCC: "DE",
			TargetPingMs:  35,
			Reputation:    scanner.ReputationReport{Tier: "FAST"},
		})
	}
	for i := 0; i < 10; i++ {
		nodes = append(nodes, scanner.ProbedNode{
			Candidate:     catalog.Candidate{ID: fmt.Sprintf("hy2-%d", i), Proto: "HY2", Source: "community", CountryShort: "NL"},
			ExitIP:        fmt.Sprintf("203.0.113.%d", 40+i),
			ExitCountryCC: "NL",
			TargetPingMs:  30,
			Reputation:    scanner.ReputationReport{Tier: "FAST"},
		})
	}
	for i := 0; i < 2; i++ {
		nodes = append(nodes, scanner.ProbedNode{
			Candidate:     catalog.Candidate{ID: fmt.Sprintf("warp-%d", i), Proto: "WARP-AWG", Source: "warp_awg", CountryShort: "CF"},
			ExitIP:        fmt.Sprintf("162.159.195.%d:500", i+1),
			ExitCountryCC: "CF",
			TargetPingMs:  22,
			Reputation:    scanner.ReputationReport{Tier: "FAST"},
		})
	}

	capped := capNodesCountryFair(nodes, 180, 3)
	if len(capped) != 180 {
		t.Fatalf("expected 180 nodes, got %d", len(capped))
	}
	var gotVless, gotHy2, gotWarp int
	for _, n := range capped {
		switch scanner.ClassifyProtocolBucket(n.Candidate.Proto, "", n.Candidate.Source) {
		case "vless":
			gotVless++
		case "hysteria2":
			gotHy2++
		case "warp":
			gotWarp++
		}
	}
	if gotVless != 15 || gotHy2 != 10 || gotWarp != 2 {
		t.Fatalf("expected FAST protocols preserved (vless=15 hy2=10 warp=2), got vless=%d hy2=%d warp=%d", gotVless, gotHy2, gotWarp)
	}
}

func TestPoolInventoryCountsAndRemarkCountryHint(t *testing.T) {
	if cc, name := scanner.ParseCountryHintFromRemark("🇩🇪 Frankfurt-01"); cc != "DE" || name != "Germany" {
		t.Fatalf("emoji remark failed: cc=%q name=%q", cc, name)
	}
	if cc, _ := scanner.ParseCountryHintFromRemark("[NL] Fast Reality"); cc != "NL" {
		t.Fatalf("token remark failed: cc=%q", cc)
	}

	eng := New()
	eng.rawCommVLESS.Store(120)
	eng.rawCommHY2.Store(45)
	eng.rawCommExtra.Store(20)
	probed := []scanner.ProbedNode{
		{Candidate: catalog.Candidate{Proto: "VLESS-REALITY", Source: "community"}, ExitIP: "1.1.1.1", Reputation: scanner.ReputationReport{Tier: "FAST"}},
		{Candidate: catalog.Candidate{Proto: "HY2", Source: "community"}, ExitIP: "1.1.1.2", Reputation: scanner.ReputationReport{Tier: "FAST"}},
		{Candidate: catalog.Candidate{Proto: "WARP-AWG", Source: "warp_awg"}, ExitIP: "162.159.195.1:500", Reputation: scanner.ReputationReport{Tier: "FAST"}},
		{Candidate: catalog.Candidate{Proto: "SE", Source: "vpngate"}, ExitIP: "1.1.1.3", Reputation: scanner.ReputationReport{Tier: "GOLD"}},
		{Candidate: catalog.Candidate{Proto: "TROJAN", Source: "community"}, ExitIP: "1.1.1.4", Reputation: scanner.ReputationReport{Tier: "FAST"}},
	}
	slots := []pool.SlotState{
		{Healthy: true, Proto: "VLESS-REALITY", TransportKind: "vless_xhttp"},
		{Healthy: true, Proto: "WARP-AWG", TransportKind: "warp_awg"},
		{Healthy: true, Proto: "SE", TransportKind: "softether"},
	}
	inv := eng.computePoolInventory(DefaultConfig(), slots, probed, 300)
	if inv.VLESS.Verified != 1 || inv.VLESS.ActiveSlots != 1 || inv.VLESS.CatalogTotal != 120 {
		t.Fatalf("unexpected VLESS inventory: %+v", inv.VLESS)
	}
	if inv.WARP.Verified != 1 || inv.WARP.ActiveSlots != 1 || inv.WARP.CatalogTotal < 40 {
		t.Fatalf("unexpected WARP inventory: %+v", inv.WARP)
	}
	if inv.Hysteria2.Verified != 1 || inv.Hysteria2.CatalogTotal != 45 {
		t.Fatalf("unexpected HY2 inventory: %+v", inv.Hysteria2)
	}
	if inv.Standard.Verified != 1 || inv.Standard.ActiveSlots != 1 || inv.Standard.CatalogTotal != 300 {
		t.Fatalf("unexpected Standard inventory: %+v", inv.Standard)
	}
	if inv.Extra.Verified != 1 || inv.Extra.CatalogTotal != 20 {
		t.Fatalf("unexpected Extra inventory: %+v", inv.Extra)
	}
}

func TestSignedIndexBackwardCompatibleEd25519Verify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	// Simulate legacy SignedIndexV1 JSON without WarpEndpoints or CatalogSummary.
	type legacyIndex struct {
		Version         int                 `json:"version"`
		GeneratedAtUnix int64               `json:"generatedAtUnix"`
		ExpiresAtUnix   int64               `json:"expiresAtUnix"`
		Nodes           []catalog.IndexNode `json:"nodes"`
		SignatureBase64 string              `json:"signature"`
	}
	leg := legacyIndex{
		Version:         catalog.IndexVersion1,
		GeneratedAtUnix: now,
		ExpiresAtUnix:   now + 3600,
		Nodes:           []catalog.IndexNode{{ID: "198.51.100.1:443", IP: "198.51.100.1", Port: 443, CC: "DE"}},
	}
	canon, err := json.Marshal(&leg)
	if err != nil {
		t.Fatal(err)
	}
	leg.SignatureBase64 = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canon))
	wire, err := json.Marshal(&leg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.VerifyAndDecodeIndex(wire, []ed25519.PublicKey{pub}, now); err != nil {
		t.Fatalf("backward-compat SignedIndexV1 verification failed: %v", err)
	}
}

func TestCDNSubnetDedupAndTrojanSubscriptionParse(t *testing.T) {
	var uris []string
	// 8 distinct Cloudflare CDN VLESS-WS entries sharing one /24 IP -> must ALL survive (cap=12 for CDN)
	for i := 0; i < 8; i++ {
		uris = append(uris, fmt.Sprintf("vless://11111111-2222-3333-4444-55555555550%d@104.21.10.%d:443?security=tls&type=ws&path=/ws%d&host=worker%d.example.com&sni=worker%d.example.com", i, i+1, i, i, i))
	}
	// 1 Trojan URI -> must parse cleanly
	uris = append(uris, "trojan://secretpass@198.51.100.55:443?sni=edge.example.com&type=tcp#DE-Trojan")
	cands, total := catalog.FilterAndDedupeProxyURIs(uris, "test_feed", false, false)
	if total != 9 || len(cands) != 9 {
		t.Fatalf("expected 9/9 CDN+Trojan candidates kept, got %d/%d", len(cands), total)
	}
}
