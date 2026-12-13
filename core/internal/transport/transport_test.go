package transport_test

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"resigate/core/internal/ovpn"
	"resigate/core/internal/transport"
)

// Compile-time assertions: *ovpn.Tunnel must satisfy all three split interfaces.
var (
	_ transport.TransportSlot = (*ovpn.Tunnel)(nil)
	_ transport.RawL3Transport = (*ovpn.Tunnel)(nil)
	_ transport.SlotTelemetry  = (*ovpn.Tunnel)(nil)
)

type mockL4Slot struct {
	id     uint64
	doneCh chan struct{}
}

func (m *mockL4Slot) ID() uint64 { return m.id }
func (m *mockL4Slot) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, net.ErrClosed
}
func (m *mockL4Slot) LookupHost(context.Context, string) ([]string, error) {
	return []string{"1.1.1.1"}, nil
}
func (m *mockL4Slot) LookupIPv4Cached(string) ([4]byte, bool) { return [4]byte{}, false }
func (m *mockL4Slot) ProbeHealth(context.Context, []netip.Addr) (int, error) {
	return 42, nil
}
func (m *mockL4Slot) MTU() int              { return 1380 }
func (m *mockL4Slot) ProtocolBadge() string { return "vless+xhttp" }
func (m *mockL4Slot) TransportKind() string { return "vless_xhttp" }
func (m *mockL4Slot) Endpoint() string      { return "203.0.113.5:443" }
func (m *mockL4Slot) Stats() (uint64, uint64) { return 10, 20 }
func (m *mockL4Slot) Alive() bool           { return true }
func (m *mockL4Slot) Done() <-chan struct{} { return m.doneCh }
func (m *mockL4Slot) Close() error          { return nil }

func TestSplitTransportInterfacesAndTypedNilSafety(t *testing.T) {
	var typedNil *ovpn.Tunnel
	var asInterface transport.TransportSlot = typedNil
	if !transport.IsNil(asInterface) {
		t.Fatal("IsNil must detect typed-nil *ovpn.Tunnel wrapped in interface")
	}
	if _, ok := transport.AsRawL3(asInterface); ok {
		t.Fatal("AsRawL3 must return false for typed-nil slot")
	}

	l4 := &mockL4Slot{id: 77, doneCh: make(chan struct{})}
	if _, ok := transport.AsRawL3(l4); ok {
		t.Fatal("mock L4 transport must NOT implement RawL3Transport")
	}
	if _, ok := transport.AsTelemetry(l4); ok {
		t.Fatal("mock L4 transport must NOT require SlotTelemetry")
	}
	if got := transport.LocalIPString(l4); got != "" {
		t.Fatalf("expected empty local IP for L4 transport, got %q", got)
	}
}
