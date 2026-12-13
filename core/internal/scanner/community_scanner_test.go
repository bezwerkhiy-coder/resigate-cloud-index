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
