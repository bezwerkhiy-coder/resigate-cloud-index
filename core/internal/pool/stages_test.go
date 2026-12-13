package pool

import "testing"

func TestNextCyclicSlotNoPingPong(t *testing.T) {
	healthy := []int{0, 1, 2, 3}
	got := []int{
		NextCyclicSlot(0, healthy),
		NextCyclicSlot(1, healthy),
		NextCyclicSlot(2, healthy),
		NextCyclicSlot(3, healthy),
	}
	want := []int{1, 2, 3, 0}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("cycle step %d: got %d want %d (full=%v)", i, got[i], want[i], got)
		}
	}
	if n := NextCyclicSlot(2, []int{1, 4, 7}); n != 4 {
		t.Fatalf("expected 4 for gap slice, got %d", n)
	}
	if n := NextCyclicSlot(7, []int{1, 4, 7}); n != 1 {
		t.Fatalf("expected wrap to 1, got %d", n)
	}
	if n := NextCyclicSlot(0, nil); n != -1 {
		t.Fatalf("expected -1 for empty slice, got %d", n)
	}
}

func TestLiveThroughputEWMAAndJitter(t *testing.T) {
	p := New(Config{MaxSlots: 2})
	defer p.Close()

	// Ignore idle traffic < 48 KiB/s.
	p.UpdateLiveThroughputSample(0, 16*1024)
	if v := p.slots[0].liveSpeedKbps.Load(); v != 0 {
		t.Fatalf("expected 0 for sub-threshold burst, got %d", v)
	}
	// First valid sample: 500_000 B/s = 4000 kbps.
	p.UpdateLiveThroughputSample(0, 500_000)
	if v := p.slots[0].liveSpeedKbps.Load(); v != 4000 {
		t.Fatalf("expected initial 4000 kbps, got %d", v)
	}
	// Fast upward ramp toward 10000 kbps: (4000 + 20000)/3 = 8000.
	p.UpdateLiveThroughputSample(0, 1_250_000)
	if v := p.slots[0].liveSpeedKbps.Load(); v != 8000 {
		t.Fatalf("expected fast ramp 8000 kbps, got %d", v)
	}
	// Disabled toggle must freeze value.
	p.SetFeatureFlags(false, true, true)
	p.UpdateLiveThroughputSample(0, 2_000_000)
	if v := p.slots[0].liveSpeedKbps.Load(); v != 8000 {
		t.Fatalf("expected unchanged 8000 kbps when EWMA disabled, got %d", v)
	}

	// RTT jitter EWMA: first live DNS probe must NOT diff against pre-seeded HTTPS TargetPingMs.
	sl := p.slots[0]
	sl.liveLatencyMs.Store(780) // scanner HTTPS TargetPingMs
	sl.liveProbeCount.Store(0)
	sl.liveJitterMs.Store(0)
	recordRTTJitter(sl, 100) // probe #1 -> establishes DNS baseline, jitter stays 0
	if j := sl.liveJitterMs.Load(); j != 0 {
		t.Fatalf("expected 0 jitter on first DNS probe after HTTPS baseline, got %d", j)
	}
	recordRTTJitter(sl, 140) // probe #2 -> diff = 40
	if j := sl.liveJitterMs.Load(); j != 40 {
		t.Fatalf("expected initial jitter 40, got %d", j)
	}
	recordRTTJitter(sl, 120) // probe #3 -> diff = 20 -> (40*3 + 20)/4 = 35
	if j := sl.liveJitterMs.Load(); j != 35 {
		t.Fatalf("expected smoothed jitter 35, got %d", j)
	}
}
