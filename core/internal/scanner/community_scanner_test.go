package scanner

import (
	"context"
	"testing"
	"time"

	"resigate/core/internal/catalog"
)

func TestCommunityCandidatePriorityAndPauseGuard(t *testing.T) {
	trusted := catalog.ProxyCandidate{Protocol: "vless", Security: "tls", TransportType: "ws", Port: 443, Trusted: true}
	hy2 := catalog.ProxyCandidate{Protocol: "hysteria2", Security: "quic", TransportType: "quic", Port: 443}
	reality := catalog.ProxyCandidate{Protocol: "vless", Security: "reality", TransportType: "xhttp", Port: 443}
	plainTCP := catalog.ProxyCandidate{Protocol: "vless", Security: "none", TransportType: "tcp", Port: 12345}

	if communityCandidatePriority(trusted) <= communityCandidatePriority(hy2) {
		t.Fatalf("trusted candidate must always outrank untrusted community candidate")
	}
	if communityCandidatePriority(reality) <= communityCandidatePriority(plainTCP) {
		t.Fatalf("REALITY+XHTTP on :443 must outrank plain non-TLS on high port")
	}
	warmNode := catalog.ProxyCandidate{Protocol: "vless", Security: "reality", TransportType: "tcp", Port: 443, SourceName: "warm_cache"}
	cloudNode := catalog.ProxyCandidate{Protocol: "vless", Security: "tls", TransportType: "ws", Port: 443, SourceName: "cloud_index"}
	rawFeedNode := catalog.ProxyCandidate{Protocol: "vless", Security: "reality", TransportType: "xhttp", Port: 443, WhitelistFeed: true}
	if communityCandidatePriorityWithMode(cloudNode, true) <= communityCandidatePriorityWithMode(rawFeedNode, true) {
		t.Fatalf("cloud_index pre-verified node must outrank raw whitelist feed so maxProbes never starves index nodes")
	}
	if communityCandidatePriorityWithMode(warmNode, true) <= communityCandidatePriorityWithMode(cloudNode, true) {
		t.Fatalf("warm_cache node should outrank cloud_index cold node")
	}
	if communityCandidatePriorityWithMode(hy2, true) >= communityCandidatePriorityWithMode(hy2, false) {
		t.Fatalf("PreferTCP mode must demote UDP/QUIC hysteria2 priority")
	}

	if !hasPublicResolvedIP([]string{"142.250.74.196"}) {
		t.Fatalf("expected public Google IP to pass DNS sanity check")
	}
	if hasPublicResolvedIP([]string{"127.0.0.1", "0.0.0.0", "192.168.1.1"}) {
		t.Fatalf("expected loopback/private DNS responses to fail sanity check")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if waitWhilePaused(ctx, func() bool { return true }) {
		t.Fatalf("expected waitWhilePaused to return false when context expires while paused")
	}
}

func TestSelectProtocolQuotaCandidatesAndDeadSourceEarlySkip(t *testing.T) {
	var all []catalog.ProxyCandidate
	// 200 VLESS, 100 HY2, 50 Trojan, 40 RU-Whitelist, plus 10 cloud_index priority items.
	for i := 0; i < 10; i++ {
		all = append(all, catalog.ProxyCandidate{Protocol: "vless", Host: "198.51.100.1", Port: 443 + i, SourceName: "cloud_index"})
	}
	for i := 0; i < 200; i++ {
		all = append(all, catalog.ProxyCandidate{Protocol: "vless", Host: "198.51.101.1", Port: 1000 + i, SourceName: "vless_feed"})
	}
	for i := 0; i < 100; i++ {
		all = append(all, catalog.ProxyCandidate{Protocol: "hysteria2", Host: "198.51.102.1", Port: 2000 + i, SourceName: "hy2_feed"})
	}
	for i := 0; i < 50; i++ {
		all = append(all, catalog.ProxyCandidate{Protocol: "trojan", Host: "198.51.103.1", Port: 3000 + i, SourceName: "trojan_feed"})
	}
	for i := 0; i < 40; i++ {
		all = append(all, catalog.ProxyCandidate{Protocol: "vless", Host: "198.51.104.1", Port: 4000 + i, SourceName: "wl_feed", WhitelistFeed: true})
	}

	// Normal UDP-healthy mode (preferTCP=false) with budget 110 (10 priority + 100 public -> 35/25/15/25).
	sel := selectProtocolQuotaCandidates(all, 110, false)
	if len(sel) != 110 {
		t.Fatalf("expected 110 selected candidates, got %d", len(sel))
	}
	var cntPrio, cntVless, cntHY2, cntTrojan, cntWL int
	for _, c := range sel {
		switch {
		case c.SourceName == "cloud_index":
			cntPrio++
		case c.WhitelistFeed:
			cntWL++
		case c.Protocol == "hysteria2":
			cntHY2++
		case c.Protocol == "trojan":
			cntTrojan++
		default:
			cntVless++
		}
	}
	if cntPrio != 10 || cntVless != 35 || cntHY2 != 25 || cntTrojan != 15 || cntWL != 25 {
		t.Fatalf("unexpected protocol quota breakdown: prio=%d vless=%d hy2=%d trojan=%d wl=%d",
			cntPrio, cntVless, cntHY2, cntTrojan, cntWL)
	}

	// Dead-source early skip must skip untrusted dead feeds after threshold, never skip trusted/cloud_index,
	// and never skip a feed that already produced >=1 live node.
	tr := newSourceHealthTracker(12)
	deadCand := catalog.ProxyCandidate{Protocol: "vless", SourceName: "dead_feed"}
	for i := 0; i < 11; i++ {
		tr.recordFailure(deadCand)
	}
	if tr.shouldSkip(deadCand) {
		t.Fatal("should not skip before reaching consecutive failure threshold")
	}
	tr.recordFailure(deadCand)
	if !tr.shouldSkip(deadCand) {
		t.Fatal("expected dead_feed to be skipped after 12 consecutive failures with 0 verified")
	}

	goodCand := catalog.ProxyCandidate{Protocol: "hysteria2", SourceName: "live_hy2"}
	tr.recordSuccess(goodCand)
	for i := 0; i < 20; i++ {
		tr.recordFailure(goodCand)
	}
	if tr.shouldSkip(goodCand) {
		t.Fatal("feed with >=1 verified live node must not be skipped")
	}

	trustedCand := catalog.ProxyCandidate{Protocol: "vless", SourceName: "user_sub", Trusted: true}
	for i := 0; i < 20; i++ {
		tr.recordFailure(trustedCand)
	}
	if tr.shouldSkip(trustedCand) {
		t.Fatal("trusted user subscription must never be early-skipped")
	}
}
