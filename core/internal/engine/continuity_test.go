package engine

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/pool"
	"resigate/core/internal/scanner"
	"resigate/core/internal/transport"
)

func TestSelectDiverseEUCarrierSlotsDeduplicatesNonEU(t *testing.T) {
	p := pool.New(pool.Config{MaxSlots: 3, DNSServers: []netip.Addr{netip.MustParseAddr("1.1.1.1")}})
	defer p.Close()

	makeNode := func(ip, cc string) scanner.ProbedNode {
		return scanner.ProbedNode{
			Candidate:     catalog.Candidate{ID: ip + ":443", EntryIP: ip, Port: 443, Proto: "tcp", CountryShort: cc},
			ExitIP:        ip,
			ExitCountryCC: cc,
			SpeedKbps:     5000,
			TargetPingMs:  80,
			Reputation:    scanner.ReputationReport{Tier: "GOLD", CleanCount: 5, TotalCount: 5, FunctionalOK: true},
		}
	}
	p.AdoptIdleTunnel(makeNode("203.0.113.1", "JP"), newStubTransport(1, "openvpn"))
	p.AdoptIdleTunnel(makeNode("203.0.113.2", "JP"), newStubTransport(2, "openvpn"))
	p.AdoptIdleTunnel(makeNode("203.0.113.3", "KR"), newStubTransport(3, "openvpn"))

	got := selectDiverseEUCarrierSlots(p, 2)
	if len(got) != 2 {
		t.Fatalf("expected 2 distinct non-EU carriers, got %v", got)
	}
	states, _, _, _, _, _ := p.Snapshot()
	cc0 := states[got[0]].CountryCode
	cc1 := states[got[1]].CountryCode
	if cc0 == cc1 {
		t.Fatalf("expected deduplicated non-EU countries, got duplicate %q (%v)", cc0, got)
	}
}

func TestWakeupDebounceSuppressesDoubleFireWithin5s(t *testing.T) {
	p := pool.New(pool.Config{MaxSlots: 2})
	defer p.Close()
	e := New()
	e.mu.Lock()
	e.running = true
	e.pool = p
	e.ctx = context.Background()
	e.mu.Unlock()

	e.NotifyWakeup()
	first := e.lastWakeupMs.Load()
	time.Sleep(100 * time.Millisecond)
	e.NotifyWakeup()
	second := e.lastWakeupMs.Load()
	if second != first {
		t.Fatalf("expected second NotifyWakeup within 5s debounced (first=%d second=%d)", first, second)
	}
	e.Stop()
}

type stubTransport struct {
	id     uint64
	kind   string
	doneCh chan struct{}
	closed bool
}

func newStubTransport(id uint64, kind string) transport.TransportSlot {
	return &stubTransport{id: id, kind: kind, doneCh: make(chan struct{})}
}
func (s *stubTransport) ID() uint64                                    { return s.id }
func (s *stubTransport) Endpoint() string                              { return "203.0.113.1:443" }
func (s *stubTransport) MTU() int                                      { return 1400 }
func (s *stubTransport) TransportKind() string                         { return s.kind }
func (s *stubTransport) ProtocolBadge() string                         { return s.kind }
func (s *stubTransport) Stats() (uint64, uint64)                       { return 0, 0 }
func (s *stubTransport) Alive() bool                                   { return !s.closed }
func (s *stubTransport) Done() <-chan struct{}                         { return s.doneCh }
func (s *stubTransport) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (s *stubTransport) LookupHost(context.Context, string) ([]string, error) {
	return nil, net.ErrClosed
}
func (s *stubTransport) LookupIPv4Cached(string) ([4]byte, bool) { return [4]byte{}, false }
func (s *stubTransport) ProbeHealth(context.Context, []netip.Addr) (int, error) {
	return 50, nil
}
func (s *stubTransport) Close() error {
	if !s.closed {
		s.closed = true
		close(s.doneCh)
	}
	return nil
}
