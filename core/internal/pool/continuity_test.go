package pool

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/scanner"
	"resigate/core/internal/split"
	"resigate/core/internal/transport"
)

type fakeDrainTun struct {
	id         uint64
	kind       string
	alive      atomic.Bool
	doneCh     chan struct{}
	tx, rx     atomic.Uint64
	closed     atomic.Bool
	probeErr   atomic.Value // error
	probeRTTMs atomic.Int32
	closeFn    func()
}

func newFakeDrainTun(id uint64, kind string) *fakeDrainTun {
	ft := &fakeDrainTun{
		id:     id,
		kind:   kind,
		doneCh: make(chan struct{}),
	}
	ft.alive.Store(true)
	ft.probeRTTMs.Store(45)
	return ft
}

func (f *fakeDrainTun) ID() uint64            { return f.id }
func (f *fakeDrainTun) Endpoint() string      { return "198.51.100.1:443" }
func (f *fakeDrainTun) MTU() int              { return 1400 }
func (f *fakeDrainTun) TransportKind() string { return f.kind }
func (f *fakeDrainTun) ProtocolBadge() string { return f.kind }
func (f *fakeDrainTun) Stats() (uint64, uint64) { return f.tx.Load(), f.rx.Load() }
func (f *fakeDrainTun) Alive() bool           { return f.alive.Load() }
func (f *fakeDrainTun) Done() <-chan struct{} { return f.doneCh }
func (f *fakeDrainTun) LocalIPv4() [4]byte    { return [4]byte{10, 8, 0, 2} }
func (f *fakeDrainTun) SetNATDemux(func([]byte) bool) {}
func (f *fakeDrainTun) SendRawIP([]byte) bool { return f.alive.Load() }
func (f *fakeDrainTun) LookupHost(context.Context, string) ([]string, error) {
	return []string{"93.184.216.34"}, nil
}
func (f *fakeDrainTun) LookupIPv4Cached(string) ([4]byte, bool) { return [4]byte{93, 184, 216, 34}, true }
func (f *fakeDrainTun) DialContext(context.Context, string, string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}
func (f *fakeDrainTun) ProbeHealth(context.Context, []netip.Addr) (int, error) {
	if v := f.probeErr.Load(); v != nil {
		if err, ok := v.(error); ok && err != nil {
			return 0, err
		}
	}
	return int(f.probeRTTMs.Load()), nil
}
func (f *fakeDrainTun) Close() error {
	if f.closed.CompareAndSwap(false, true) {
		f.alive.Store(false)
		close(f.doneCh)
		if f.closeFn != nil {
			f.closeFn()
		}
	}
	return nil
}

func makeTestNode(ip, cc, tier string, speed, ping int) scanner.ProbedNode {
	return scanner.ProbedNode{
		Candidate: catalog.Candidate{
			ID:           ip + ":443",
			EntryIP:      ip,
			Port:         443,
			Proto:        "tcp",
			CountryShort: cc,
			SpeedBps:     int64(speed) * 1000,
		},
		ExitIP:        ip,
		ExitCountryCC: cc,
		SpeedKbps:     speed,
		TargetPingMs:  ping,
		Reputation: scanner.ReputationReport{
			ExitIP:       ip,
			Tier:         tier,
			CleanCount:   5,
			TotalCount:   5,
			FunctionalOK: true,
		},
	}
}

func attachFakeSlot(p *Pool, idx int, node scanner.ProbedNode, tun transport.TransportSlot) {
	p.mu.Lock()
	s := p.slots[idx]
	s.mu.Lock()
	s.tun = tun
	nCopy := node
	s.node = &nCopy
	s.healthy = true
	s.connecting = false
	s.connectedAt = time.Now().Add(-time.Minute)
	s.liveSpeedKbps.Store(int32(node.SpeedKbps))
	s.liveLatencyMs.Store(int32(node.TargetPingMs))
	s.mu.Unlock()
	p.usedExitIPs[node.ExitIP] = true
	p.usedEndpoints[node.Candidate.Endpoint()] = true
	p.mu.Unlock()
}

func TestStallHealerPreservesHealthySlotOnSingleHostBlackhole(t *testing.T) {
	p := New(Config{MaxSlots: 3, DNSServers: []netip.Addr{netip.MustParseAddr("1.1.1.1")}})
	defer p.Close()

	tun0 := newFakeDrainTun(1, "openvpn")
	tun1 := newFakeDrainTun(2, "openvpn")
	attachFakeSlot(p, 0, makeTestNode("203.0.113.10", "DE", "GOLD", 12000, 45), tun0)
	attachFakeSlot(p, 1, makeTestNode("203.0.113.11", "NL", "GOLD", 10000, 55), tun1)

	// Trigger 3 consecutive stalls for the SAME host while ProbeHealth passes!
	for i := 0; i < 3; i++ {
		p.RecordSlotStallForHost(0, "l3nat_blackhole", "blocked.example.com")
		time.Sleep(80 * time.Millisecond)
	}
	if !tun0.Alive() || !p.IsSlotAlive(0) {
		t.Fatalf("healthy slot 0 was falsely evicted on single-host blackhole!")
	}
}

func TestStallHealerEvictsDeadTunnelAndSetsShadowCooldown(t *testing.T) {
	p := New(Config{MaxSlots: 2, DNSServers: []netip.Addr{netip.MustParseAddr("1.1.1.1")}})
	defer p.Close()

	shTun := newFakeDrainTun(99, "openvpn")
	shTun.probeErr.Store(net.ErrClosed)
	shNode := makeTestNode("5.206.24.249", "RU", "FAST", 4000, 180)
	shNode.AdFreeYT = true
	p.AdoptYouTubeTunnel(shNode, shTun)

	p.RecordSlotStallForHost(ShadowSlotIndex, "l3nat_blackhole", "rr1.googlevideo.com")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !shTun.Alive() && p.IsShadowInCooldown("5.206.24.249", "5.206.24.249:443") {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected dead shadow tunnel closed and placed in negative cooldown (alive=%v cooldown=%v)",
		shTun.Alive(), p.IsShadowInCooldown("5.206.24.249", "5.206.24.249:443"))
}

func TestGracefulTunnelDrainZeroDropAndEarlyIdleExit(t *testing.T) {
	p := New(Config{MaxSlots: 2})
	defer p.Close()

	drainedCh := make(chan uint64, 2)
	p.SetOnTunnelDrained(func(tunID uint64) {
		drainedCh <- tunID
	})

	tun := newFakeDrainTun(701, "openvpn")
	tun.rx.Store(1024)
	p.closeTunnelAfterDrain(tun, 1500*time.Millisecond)

	// Immediately after initiating drain, GetRawL3ByID MUST still return the live draining tunnel!
	if raw, ok := p.GetRawL3ByID(0, 701); !ok || raw.ID() != 701 {
		t.Fatalf("expected draining tunnel 701 reachable via GetRawL3ByID during grace window")
	}

	// Because stats stop changing, it should exit early well before maxDrain (or at maxDrain) and notify callback.
	select {
	case id := <-drainedCh:
		if id != 701 {
			t.Fatalf("unexpected drained tunID: %d", id)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for drained tunnel cleanup callback")
	}
	if _, ok := p.GetRawL3ByID(0, 701); ok {
		t.Fatal("expected draining tunnel 701 removed after close")
	}
}

func TestGracefulTunnelDrainLowRamCapAndImmediatePoolClose(t *testing.T) {
	p := New(Config{MaxSlots: 2, LowRAMMode: true})
	t1 := newFakeDrainTun(801, "openvpn")
	t2 := newFakeDrainTun(802, "openvpn")
	t3 := newFakeDrainTun(803, "openvpn")
	p.closeTunnelAfterDrain(t1, 30*time.Second)
	p.closeTunnelAfterDrain(t2, 30*time.Second)
	// LowRAM cap is 2: inserting t3 must immediately evict oldest t1!
	p.closeTunnelAfterDrain(t3, 30*time.Second)
	time.Sleep(80 * time.Millisecond)
	if t1.Alive() {
		t.Fatal("expected oldest draining tunnel t1 evicted immediately under LowRAM cap=2")
	}
	_ = p.Close()
	if t2.Alive() || t3.Alive() {
		t.Fatal("expected Pool.Close() to immediately close all draining tunnels")
	}
}

func TestVideoStickyAffinityAndHysteresisTolerance(t *testing.T) {
	p := New(Config{MaxSlots: 3, SmartTierRouting: true})
	defer p.Close()

	attachFakeSlot(p, 0, makeTestNode("203.0.113.1", "DE", "FAST", 9000, 90), newFakeDrainTun(11, "openvpn"))
	attachFakeSlot(p, 1, makeTestNode("203.0.113.2", "NL", "FAST", 9500, 85), newFakeDrainTun(12, "openvpn"))
	attachFakeSlot(p, 2, makeTestNode("203.0.113.3", "NL", "FAST", 8500, 95), newFakeDrainTun(13, "openvpn"))

	first := p.OrderedSlotsForClass("cdn1.twitch.tv", split.ClassVideoStream, split.LoadBalanceBalanced)
	if len(first) < 2 {
		t.Fatalf("expected >=2 slots, got %v", first)
	}
	pinned := first[0]

	// Slightly bump a competing slot's speed (+15%): sticky hysteresis MUST keep pinned slot!
	comp := 0
	if pinned == 0 {
		comp = 1
	}
	p.slots[comp].liveSpeedKbps.Store(11000)
	second := p.OrderedSlotsForClass("cdn1.twitch.tv", split.ClassVideoStream, split.LoadBalanceBalanced)
	if second[0] != pinned {
		t.Fatalf("expected video stream pinned to %d within hysteresis band, jumped to %d", pinned, second[0])
	}

	// Degrade pinned slot severely (<1500 kbps while sibling >=2x faster): MUST unpin!
	p.slots[pinned].liveSpeedKbps.Store(900)
	third := p.OrderedSlotsForClass("cdn1.twitch.tv", split.ClassVideoStream, split.LoadBalanceBalanced)
	if third[0] == pinned {
		t.Fatalf("expected severely degraded video slot %d to unpin", pinned)
	}
}

func TestRecordAdaptationPriorityDoesNotOverwriteActiveVideo(t *testing.T) {
	p := New(Config{MaxSlots: 2})
	defer p.Close()
	attachFakeSlot(p, 0, makeTestNode("203.0.113.1", "DE", "FAST", 12400, 50), newFakeDrainTun(21, "openvpn"))
	attachFakeSlot(p, 1, makeTestNode("203.0.113.2", "FI", "GOLD", 6000, 70), newFakeDrainTun(22, "openvpn"))

	p.BeginVideoStream(0)
	p.RecordAdaptation(split.ClassVideoStream, 0)
	p.RecordAdaptation(split.ClassStrictClean, 1)
	got := p.ActiveAdaptationSummary()
	if got != "Видео • 12.4 Мбит/с" {
		t.Fatalf("expected active video banner preserved, got %q", got)
	}
}

func TestWarpCannotTakeoverPrimarySlot(t *testing.T) {
	p := New(Config{MaxSlots: 2, SmartTierRouting: true})
	defer p.Close()

	attachFakeSlot(p, 0, makeTestNode("203.0.113.1", "DE", "SILVER", 4000, 80), newFakeDrainTun(31, "openvpn"))
	attachFakeSlot(p, 1, makeTestNode("203.0.113.2", "FI", "GOLD", 5000, 70), newFakeDrainTun(32, "openvpn"))
	p.mu.Lock()
	p.primaryIdx = 0
	p.mu.Unlock()

	warpNode := makeTestNode("162.159.195.1", "CF", "FAST", 20000, 40)
	warpNode.Candidate.Source = "warp_awg"
	warpTun := newFakeDrainTun(33, "warp_awg")
	if p.AdoptLiveTunnel(warpNode, warpTun) {
		if p.GetTunnel(0).ID() == 33 {
			t.Fatal("WARP slot must never take over primary slot 0")
		}
	}
}

func BenchmarkOrderedSlotsForClassVideoSticky(b *testing.B) {
	p := New(Config{MaxSlots: 6, SmartTierRouting: true})
	defer p.Close()
	for i := 0; i < 6; i++ {
		attachFakeSlot(p, i, makeTestNode("203.0.113."+string(rune('1'+i)), "DE", "FAST", 10000+i*500, 60+i*5), newFakeDrainTun(uint64(100+i), "openvpn"))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = p.OrderedSlotsForClass("video.twitch.tv", split.ClassVideoStream, split.LoadBalanceBalanced)
	}
}

func BenchmarkRecordAdaptation(b *testing.B) {
	p := New(Config{MaxSlots: 2})
	defer p.Close()
	attachFakeSlot(p, 0, makeTestNode("203.0.113.1", "DE", "FAST", 12400, 50), newFakeDrainTun(21, "openvpn"))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p.RecordAdaptation(split.ClassVideoStream, 0)
	}
}
