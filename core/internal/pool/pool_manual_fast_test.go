package pool

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"resigate/core/internal/catalog"
	"resigate/core/internal/scanner"
	"resigate/core/internal/transport"
)

type stubManualSlot struct {
	id    uint64
	ep    string
	kind  string
	proto string
	alive atomic.Bool
	done  chan struct{}
}

func newStubManualSlot(ep, kind, proto string) *stubManualSlot {
	s := &stubManualSlot{id: transport.NextSlotID(), ep: ep, kind: kind, proto: proto, done: make(chan struct{})}
	s.alive.Store(true)
	return s
}

func (s *stubManualSlot) ID() uint64                                                  { return s.id }
func (s *stubManualSlot) Endpoint() string                                            { return s.ep }
func (s *stubManualSlot) MTU() int                                                    { return 1400 }
func (s *stubManualSlot) TransportKind() string                                       { return s.kind }
func (s *stubManualSlot) ProtocolBadge() string                                       { return s.proto }
func (s *stubManualSlot) DialContext(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }
func (s *stubManualSlot) LookupHost(context.Context, string) ([]string, error)        { return nil, nil }
func (s *stubManualSlot) LookupIPv4Cached(string) ([4]byte, bool)                     { return [4]byte{}, false }
func (s *stubManualSlot) ProbeHealth(context.Context, []netip.Addr) (int, error)      { return 50, nil }
func (s *stubManualSlot) Stats() (uint64, uint64)                                     { return 0, 0 }
func (s *stubManualSlot) Alive() bool                                                 { return s.alive.Load() }
func (s *stubManualSlot) Done() <-chan struct{}                                       { return s.done }
func (s *stubManualSlot) Close() error {
	if s.alive.Swap(false) {
		close(s.done)
	}
	return nil
}

func TestAttachManualSlotFullPoolAndSwitchExisting(t *testing.T) {
	p := New(Config{MaxSlots: 3, Blacklist: catalog.NewBlacklist("")})
	defer p.Close()

	for i := 0; i < 3; i++ {
		ep := "10.0.0." + string(rune('1'+i)) + ":443"
		n := scanner.ProbedNode{
			Candidate:     catalog.Candidate{ID: ep, EntryIP: "10.0.0." + string(rune('1'+i)), Port: 443, Proto: "tcp"},
			ExitIP:        "10.0.0." + string(rune('1'+i)),
			ExitCountryCC: "DE",
			SpeedKbps:     5000,
			TargetPingMs:  90,
			Reputation:    scanner.ReputationReport{Tier: "GOLD", CleanCount: 5},
		}
		if !p.AttachExternalSlot(n, newStubManualSlot(ep, "openvpn", "tcp"), true) {
			t.Fatalf("failed to seed slot %d", i)
		}
	}

	// Switching to an already-active slot must close the redundant dial and switch primaryIdx.
	dupSlot := newStubManualSlot("10.0.0.3:443", "openvpn", "tcp")
	dupNode := scanner.ProbedNode{
		Candidate: catalog.Candidate{ID: "10.0.0.3:443", EntryIP: "10.0.0.3", Port: 443, Proto: "tcp"},
		ExitIP:    "10.0.0.3",
	}
	if idx := p.AttachManualSlot(dupNode, dupSlot); idx != 2 {
		t.Fatalf("expected existing slot 2, got %d", idx)
	}
	if p.primaryIdx != 2 {
		t.Fatalf("expected primaryIdx=2, got %d", p.primaryIdx)
	}

	// Attaching a brand-new VLESS node on a full 3/3 pool must evict a non-primary slot and become primary.
	vlNode := scanner.ProbedNode{
		Candidate:     catalog.Candidate{ID: "vless:20.0.0.1:443", EntryIP: "20.0.0.1", Port: 443, Proto: "VLESS-REALITY", Source: "community", ProxyURI: "vless://test@20.0.0.1:443"},
		ExitIP:        "20.0.0.1",
		ExitCountryCC: "NL",
		SpeedKbps:     12000,
		TargetPingMs:  60,
		Reputation:    scanner.ReputationReport{Tier: "FAST"},
	}
	vlSlot := newStubManualSlot("20.0.0.1:443", "vless_xhttp", "VLESS-REALITY")
	idx := p.AttachManualSlot(vlNode, vlSlot)
	if idx < 0 || idx == 2 {
		t.Fatalf("expected non-primary eviction on full pool, got idx=%d", idx)
	}
	if p.primaryIdx != idx {
		t.Fatalf("expected primaryIdx=%d after manual attach, got %d", idx, p.primaryIdx)
	}
}

func TestAdoptTunnelFastCommunityReplacesLaggyFreshOVPN(t *testing.T) {
	p := New(Config{MaxSlots: 6, SmartTierRouting: true, Blacklist: catalog.NewBlacklist("")})
	defer p.Close()

	// Fill all 6 slots with fresh OpenVPN nodes: 4 GOLD clean + 2 slow/laggy BRONZE/GOLD (882ms KR).
	for i := 0; i < 6; i++ {
		tier := "GOLD"
		ping := 95
		spd := 7000
		if i >= 4 {
			tier = "BRONZE"
			ping = 882
			spd = 2500
		}
		ep := "30.0.0." + string(rune('1'+i)) + ":443"
		n := scanner.ProbedNode{
			Candidate:     catalog.Candidate{ID: ep, EntryIP: "30.0.0." + string(rune('1'+i)), Port: 443, Proto: "tcp"},
			ExitIP:        "30.0.0." + string(rune('1'+i)),
			ExitCountryCC: "KR",
			SpeedKbps:     spd,
			TargetPingMs:  ping,
			Reputation:    scanner.ReputationReport{Tier: tier, CleanCount: 5},
		}
		if !p.AttachExternalSlot(n, newStubManualSlot(ep, "openvpn", "tcp"), true) {
			t.Fatalf("seed slot %d failed", i)
		}
	}

	// Immediately after cold start (t=0s, all slots fresh <45s!), a verified low-RTT VLESS node
	// MUST displace a laggy 882ms non-primary slot while preserving all 4 clean GOLD slots!
	vlNode := scanner.ProbedNode{
		Candidate:     catalog.Candidate{ID: "vless:40.0.0.1:443", EntryIP: "40.0.0.1", Port: 443, Proto: "VLESS-REALITY", Source: "community", ProxyURI: "vless://ok@40.0.0.1:443"},
		ExitIP:        "40.0.0.1",
		ExitCountryCC: "DE",
		SpeedKbps:     6500,
		TargetPingMs:  195,
		Reputation:    scanner.ReputationReport{Tier: "FAST"},
	}
	if !p.AttachExternalSlot(vlNode, newStubManualSlot("40.0.0.1:443", "vless_xhttp", "VLESS-REALITY"), true) {
		t.Fatalf("expected fast 195ms VLESS node to replace fresh laggy 882ms slot under needFastLane")
	}
	goldCnt := 0
	vlCnt := 0
	states, _, _, _, _, _ := p.Snapshot()
	for _, st := range states {
		if st.Healthy && st.Tier == "GOLD" {
			goldCnt++
		}
		if st.Healthy && st.TransportKind == "vless_xhttp" {
			vlCnt++
		}
	}
	if goldCnt < 2 || vlCnt != 1 {
		t.Fatalf("expected >=2 GOLD preserved and 1 VLESS active, got gold=%d vless=%d", goldCnt, vlCnt)
	}
}

func TestConnectSlotOnceUsesDialProxyFnForQueuedModularNode(t *testing.T) {
	var dialed atomic.Int32
	p := New(Config{
		MaxSlots:  2,
		Blacklist: catalog.NewBlacklist(""),
		DialProxyFn: func(_ context.Context, node scanner.ProbedNode) (transport.TransportSlot, error) {
			dialed.Add(1)
			return newStubManualSlot(node.Candidate.Endpoint(), "vless_xhttp", "VLESS-WS"), nil
		},
	})
	defer p.Close()

	node := scanner.ProbedNode{
		Candidate: catalog.Candidate{
			ID:       "vless:50.0.0.1:443",
			EntryIP:  "50.0.0.1",
			Port:     443,
			Proto:    "VLESS-WS",
			Source:   "community",
			ProxyURI: "vless://uuid@50.0.0.1:443?type=ws",
		},
		ExitIP:        "50.0.0.1",
		ExitCountryCC: "NL",
		SpeedKbps:     9000,
		TargetPingMs:  80,
		Reputation:    scanner.ReputationReport{Tier: "FAST"},
	}
	if !p.connectSlotOnce(0, node, false, 0) {
		t.Fatalf("expected connectSlotOnce to dial queued ProxyURI node via DialProxyFn")
	}
	if dialed.Load() != 1 {
		t.Fatalf("expected DialProxyFn called once, got %d", dialed.Load())
	}
}

func TestDialAndAttachManualNodeMakeBeforeBreak(t *testing.T) {
	var failDial atomic.Bool
	failDial.Store(true)
	p := New(Config{
		MaxSlots:  2,
		Blacklist: catalog.NewBlacklist(""),
		DialProxyFn: func(_ context.Context, node scanner.ProbedNode) (transport.TransportSlot, error) {
			if failDial.Load() {
				return nil, errors.New("no route to host")
			}
			return newStubManualSlot(node.Candidate.Endpoint(), "vless_xhttp", "VLESS-REALITY"), nil
		},
	})
	defer p.Close()

	// Seed 2 healthy OpenVPN slots.
	for i := 0; i < 2; i++ {
		ep := "60.0.0." + string(rune('1'+i)) + ":443"
		n := scanner.ProbedNode{
			Candidate:     catalog.Candidate{ID: ep, EntryIP: "60.0.0." + string(rune('1'+i)), Port: 443, Proto: "tcp"},
			ExitIP:        "60.0.0." + string(rune('1'+i)),
			ExitCountryCC: "KR",
			SpeedKbps:     5000,
			TargetPingMs:  120,
			Reputation:    scanner.ReputationReport{Tier: "GOLD", CleanCount: 5},
		}
		if !p.AttachExternalSlot(n, newStubManualSlot(ep, "openvpn", "tcp"), true) {
			t.Fatalf("seed slot %d failed", i)
		}
	}

	deadNode := scanner.ProbedNode{
		Candidate: catalog.Candidate{ID: "vless:70.0.0.1:443", EntryIP: "70.0.0.1", Port: 443, Proto: "VLESS-REALITY", Source: "community", ProxyURI: "vless://bad@70.0.0.1:443"},
		ExitIP:    "70.0.0.1",
	}
	if idx, err := p.DialAndAttachManualNode(context.Background(), deadNode); err == nil || idx >= 0 {
		t.Fatalf("expected error on dead manual node, got idx=%d err=%v", idx, err)
	}
	// Both original healthy slots MUST survive untouched!
	_, _, healthy, _, _, _ := p.Snapshot()
	if healthy != 2 {
		t.Fatalf("Make-Before-Break violated: expected 2 healthy slots preserved after manual dial fail, got %d", healthy)
	}

	// Now succeed -> attaches to non-primary slot and switches primaryIdx to it.
	failDial.Store(false)
	goodIdx, err := p.DialAndAttachManualNode(context.Background(), deadNode)
	if err != nil || goodIdx < 0 {
		t.Fatalf("expected manual connect success, got idx=%d err=%v", goodIdx, err)
	}
	if p.primaryIdx != goodIdx {
		t.Fatalf("expected primaryIdx=%d, got %d", goodIdx, p.primaryIdx)
	}
}
