package pool

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/scanner"
	"resigate/core/internal/split"
)

type adaptiveStubSlot struct {
	id    uint64
	ep    string
	kind  string
	badge string
	done  chan struct{}
}

func newAdaptiveStubSlot(id uint64, ep, kind, badge string) *adaptiveStubSlot {
	return &adaptiveStubSlot{id: id, ep: ep, kind: kind, badge: badge, done: make(chan struct{})}
}

func (s *adaptiveStubSlot) ID() uint64                                                 { return s.id }
func (s *adaptiveStubSlot) Endpoint() string                                           { return s.ep }
func (s *adaptiveStubSlot) MTU() int                                                   { return 1400 }
func (s *adaptiveStubSlot) ProtocolBadge() string                                      { return s.badge }
func (s *adaptiveStubSlot) TransportKind() string                                      { return s.kind }
func (s *adaptiveStubSlot) DialContext(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }
func (s *adaptiveStubSlot) LookupHost(context.Context, string) ([]string, error)       { return nil, net.ErrClosed }
func (s *adaptiveStubSlot) LookupIPv4Cached(string) ([4]byte, bool)                    { return [4]byte{}, false }
func (s *adaptiveStubSlot) ProbeHealth(context.Context, []netip.Addr) (int, error)     { return 40, nil }
func (s *adaptiveStubSlot) Stats() (uint64, uint64)                                    { return 0, 0 }
func (s *adaptiveStubSlot) Alive() bool                                                { return true }
func (s *adaptiveStubSlot) Done() <-chan struct{}                                      { return s.done }
func (s *adaptiveStubSlot) Close() error                                               { return nil }

func attachTestSlot(p *Pool, id uint64, exitIP, cc, tier, proto, kind string, pingMs, speedKbps int) {
	node := scanner.ProbedNode{
		Candidate: catalog.Candidate{
			ID:           exitIP + ":443",
			EntryIP:      exitIP,
			Port:         443,
			Proto:        proto,
			CountryShort: cc,
		},
		ExitIP:        exitIP,
		ExitCountryCC: cc,
		TargetPingMs:  pingMs,
		SpeedKbps:     speedKbps,
		Reputation:    scanner.ReputationReport{ExitIP: exitIP, Tier: tier, CleanCount: 5, TotalCount: 5, FunctionalOK: true},
	}
	p.AdoptLiveTunnel(node, newAdaptiveStubSlot(id, exitIP+":443", kind, proto))
}

func TestAdaptiveEngineQueueDelayCongestionAndGeoVideo(t *testing.T) {
	p := New(Config{MaxSlots: 4, SmartTierRouting: true})
	defer p.Close()

	// Slot 0: DE FAST 20 Mbps, 55 ms
	attachTestSlot(p, 1001, "10.0.1.1", "DE", "FAST", "udp", "ovpn", 55, 20000)
	// Slot 1: NL GOLD 12 Mbps, 65 ms (interactive hero)
	attachTestSlot(p, 1002, "10.0.1.2", "NL", "GOLD", "udp", "ovpn", 65, 12000)
	// Slot 2: DE GOLD 14 Mbps, 75 ms (same country as Slot 0 for geo-consistent video!)
	attachTestSlot(p, 1003, "10.0.1.3", "DE", "GOLD", "tcp", "ovpn", 75, 14000)
	// Slot 3: US FAST 18 Mbps, 180 ms (fast different country)
	attachTestSlot(p, 1004, "10.0.1.4", "US", "FAST", "tcp", "ovpn", 180, 18000)

	// 1. Geo-Consistent Video Affinity: DE slots (0 and 2) must group at the front before US (3)!
	vidOrder := p.OrderedSlotsForClass("video.twitch.tv", split.ClassVideoStream, split.LoadBalanceAggressive)
	if len(vidOrder) < 4 {
		t.Fatalf("expected 4 healthy slots, got %v", vidOrder)
	}
	if vidOrder[0] != 0 || vidOrder[1] != 2 {
		t.Fatalf("expected geo-consistent DE video pair [0, 2] first, got %v", vidOrder)
	}

	// 2. Mid-stream congestion on Slot 0 demotes it cleanly for next video segment.
	p.RecordSlotCongestion(0, 25*time.Second)
	vidAfterStall := p.OrderedSlotsForClass("video.twitch.tv", split.ClassVideoStream, split.LoadBalanceAggressive)
	if vidAfterStall[0] == 0 {
		t.Fatalf("expected congested slot 0 demoted from video front, got %v", vidAfterStall)
	}

	// Clear congestion for subsequent checks.
	p.slots[0].congestedUntilUnix.Store(0)

	// 3. Bufferbloat RTT-inflation check: Slot 0 baseline 50ms -> spikes to 220ms (+170ms queue delay).
	recordRTTJitter(p.slots[0], 50)
	recordRTTJitter(p.slots[0], 220)
	if qd := p.SlotQueueDelayMs(0); qd != 170 {
		t.Fatalf("expected 170ms queue delay on slot 0, got %d", qd)
	}
	recordRTTJitter(p.slots[1], 65)
	recordRTTJitter(p.slots[1], 68)
	socialOrder := p.OrderedSlotsForClass("cdninstagram.com", split.ClassSocialBurst, split.LoadBalanceAggressive)
	if socialOrder[0] != 1 {
		t.Fatalf("expected uncongested low-queue-delay slot 1 for ClassSocialBurst, got %v", socialOrder)
	}

	// 4. Bulk download isolation: mark Slot 1 bulk -> Voice/Game & Social must dodge Slot 1!
	p.MarkSlotBulk(1, true)
	defer p.MarkSlotBulk(1, false)
	recordRTTJitter(p.slots[0], 52) // Slot 0 recovered
	voiceOrder := p.OrderedUDPVoiceSlots()
	if voiceOrder[0] == 1 {
		t.Fatalf("expected OrderedUDPVoiceSlots to avoid bulk-occupied slot 1, got %v", voiceOrder)
	}

	// 5. OrderedSlotsForDownload reserves the single lowest-RTT non-bulk slot at the tail when >=3 slots exist.
	p.MarkSlotBulk(1, false)
	p.slots[0].liveLatencyMs.Store(140)
	p.slots[1].liveLatencyMs.Store(45) // lowest-RTT interactive slot
	p.slots[2].liveLatencyMs.Store(90)
	p.slots[3].liveLatencyMs.Store(160)
	dlOrder := p.OrderedSlotsForDownload()
	if len(dlOrder) != 4 || dlOrder[len(dlOrder)-1] != 1 {
		t.Fatalf("expected lowest-RTT interactive slot 1 reserved at tail of OrderedSlotsForDownload, got %v", dlOrder)
	}
}
