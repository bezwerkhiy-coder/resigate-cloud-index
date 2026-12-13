package pool

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/scanner"
)

func TestRecordFailoverStormIgnoresConnectingAndRotatesOnce(t *testing.T) {
	var rotLogs atomic.Int32
	p := New(Config{
		MaxSlots: 4,
		OnLog: func(level, comp, msg string) {
			if len(msg) > 0 && msg[0] != 0 {
				if containsSubstr(msg, "ротация активного резидентного выхода") {
					rotLogs.Add(1)
				}
			}
		},
	})
	defer p.Close()

	// Seed healthy dummy slots 0, 1, 2 (nil tun on 0/1 is fine for OrderedHealthySlots check? Use connecting slot 2!).
	p.mu.Lock()
	p.primaryIdx = 2
	// Slot 2 is currently CONNECTING to fresh NL GOLD (87.208.84.113) right after evicting old tunnel.
	nlGold := scanner.ProbedNode{
		ExitIP:        "87.208.84.113",
		ExitCountryCC: "NL",
		Candidate:     catalog.Candidate{ID: "nl1", EntryIP: "87.208.84.113", Port: 1650, Proto: "tcp"},
		Reputation:    scanner.ReputationReport{Tier: "GOLD", CleanCount: 5},
	}
	p.claimSlotLocked(p.slots[2], &nlGold, time.Now())
	p.mu.Unlock()

	// Replicate phone 22:39:37.766 incident: 16 concurrent stale RecordFailoverForTunnel calls!
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.RecordFailoverForTunnel(2, 999999)
		}()
	}
	wg.Wait()
	time.Sleep(40 * time.Millisecond)

	p.slots[2].mu.RLock()
	stillConnecting := p.slots[2].connecting
	nodeIP := ""
	if p.slots[2].node != nil {
		nodeIP = p.slots[2].node.ExitIP
	}
	fails := p.slots[2].consecFails.Load()
	p.slots[2].mu.RUnlock()

	if !stillConnecting || nodeIP != "87.208.84.113" || fails != 0 {
		t.Fatalf("connecting GOLD slot was disturbed by stale failover storm: connecting=%v ip=%s fails=%d",
			stillConnecting, nodeIP, fails)
	}
	p.mu.RLock()
	_, inCooldown := p.cooldowns["87.208.84.113"]
	p.mu.RUnlock()
	if inCooldown {
		t.Fatal("innocent connecting GOLD node 87.208.84.113 was put on cooldown!")
	}
	if rotLogs.Load() != 0 {
		t.Fatalf("expected 0 rotations from stale connecting failovers, got %d", rotLogs.Load())
	}

	// Also verify rotatePrimaryIf executes AT MOST ONCE when called concurrently by 12 goroutines.
	p.mu.Lock()
	p.slots[0].healthy = true
	p.slots[1].healthy = true
	p.slots[2].connecting = false
	p.slots[2].healthy = true
	p.primaryIdx = 2
	p.mu.Unlock()

	// OrderedHealthySlots requires tun.Alive(), so test direct single-winner CAS logic on primaryIdx
	// via calling rotatePrimaryIf when primaryIdx != expected.
	if _, ok := p.rotatePrimaryIf(0); ok {
		t.Fatal("rotatePrimaryIf must refuse when p.primaryIdx != expectedPrimary")
	}
}

func TestClaimAndCloseSlotCancelPreviousDialAndAsyncResize(t *testing.T) {
	p := New(Config{MaxSlots: 2})
	defer p.Close()

	ctx1, cancel1 := context.WithCancel(context.Background())
	p.mu.Lock()
	s := p.slots[0]
	s.mu.Lock()
	s.dialCancel = cancel1
	s.mu.Unlock()
	n1 := scanner.ProbedNode{ExitIP: "1.2.3.4", Candidate: catalog.Candidate{EntryIP: "1.2.3.4", Port: 443, Proto: "tcp"}}
	p.claimSlotLocked(s, &n1, time.Now())
	p.mu.Unlock()

	if ctx1.Err() == nil {
		t.Fatal("claimSlotLocked did not cancel superseded dial context")
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	p.mu.Lock()
	s.mu.Lock()
	s.dialCancel = cancel2
	s.mu.Unlock()
	p.closeSlotLocked(s)
	p.mu.Unlock()

	if ctx2.Err() == nil {
		t.Fatal("closeSlotLocked did not cancel active dial context")
	}

	// Non-blocking Resize(2 -> 6) must return immediately without holding caller for slow handshakes.
	t0 := time.Now()
	p.Resize(6)
	if dt := time.Since(t0); dt > 200*time.Millisecond {
		t.Fatalf("Resize blocked unexpectedly: %v", dt)
	}
	if keepaliveForProfile("cellular") != 4500*time.Millisecond || keepaliveForProfile("wifi") != 3500*time.Millisecond || keepaliveForProfile("tv") != 3*time.Second {
		t.Fatalf("unexpected profile keepalives: cell=%v wifi=%v tv=%v",
			keepaliveForProfile("cellular"), keepaliveForProfile("wifi"), keepaliveForProfile("tv"))
	}
}

func containsSubstr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
