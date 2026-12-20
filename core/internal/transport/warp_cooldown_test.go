package transport

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestWarpDirectSkipCooldown60MinAndNotResetByTier4(t *testing.T) {
	t.Cleanup(ResetWarpSkipCooldown)

	now := time.Now()
	until := SetWarpSkipCooldown(now)
	if until.Sub(now) < 59*time.Minute {
		t.Fatalf("expected >= 59m direct WARP cooldown, got %v", until.Sub(now))
	}
	if !IsWarpSkipped(now.Add(59 * time.Minute)) {
		t.Fatal("expected IsWarpSkipped true at +59m")
	}
	if !IsWarpDirectSkipped(now.Add(59 * time.Minute)) {
		t.Fatal("expected IsWarpDirectSkipped true at +59m")
	}
	if IsWarpDirectSkipped(now.Add(61 * time.Minute)) {
		t.Fatal("expected IsWarpDirectSkipped false at +61m")
	}

	// Simulate Tier-4 relayed calls failing/succeeding: direct cooldown MUST remain intact.
	mockDial := func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dial fail")
	}
	_, _ = ProbeWarpAWGViaDialer(context.Background(), &WarpWGAccount{}, nil, mockDial)
	_ = ProbeWarpMASQUEViaDialer(context.Background(), []string{"162.159.198.1:443"}, "consumer-masque.cloudflareclient.com", mockDial)

	if !IsWarpDirectSkipped(now.Add(10 * time.Minute)) {
		t.Fatal("Tier-4 relay probe must NOT reset direct Cloudflare skip cooldown")
	}
}
