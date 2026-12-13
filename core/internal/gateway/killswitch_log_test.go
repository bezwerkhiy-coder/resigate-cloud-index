package gateway

import (
	"sync"
	"sync/atomic"
	"testing"

	"resigate/core/internal/pool"
	"resigate/core/internal/split"
)

func TestKillSwitchLogThrottleCoalescesBurst(t *testing.T) {
	var emitted atomic.Int32
	p := pool.New(pool.Config{MaxSlots: 1})
	defer p.Close()
	g := New(Config{
		Pool:       p,
		Router:     split.NewRouter(split.Config{Mode: split.ModeSmartSplit}),
		KillSwitch: true,
		OnLog: func(level, comp, msg string) {
			emitted.Add(1)
		},
	})
	defer g.Close()

	// Simulate 60 concurrent Telegram blocked packets during LTE handoff (22:36:51 incident).
	var wg sync.WaitGroup
	for i := 0; i < 60; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g.logKillSwitchBlocked("149.154.167.151:443")
		}()
	}
	wg.Wait()

	if got := emitted.Load(); got != 1 {
		t.Fatalf("expected exactly 1 throttled WARN line for 60 rapid blocked packets, got %d", got)
	}
	if sup := g.ksSuppressed.Load(); sup != 59 {
		t.Fatalf("expected 59 suppressed counter, got %d", sup)
	}
}
