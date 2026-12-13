package transport

import (
	"context"
	"net"
	"net/netip"
	"reflect"
)

// TransportSlot is the unified transport abstraction consumed by Pool, Gateway, TunBridge, and MultiHop.
// L3 packet tunnels (OpenVPN, SoftEther, WARP/MASQUE) and modular L4 plugins (VLESS+XHTTP, Hysteria2,
// WebTunnel, TURN, DNSTT) implement this interface so upper layers stay transport-agnostic.
type TransportSlot interface {
	ID() uint64
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupIPv4Cached(host string) ([4]byte, bool)
	ProbeHealth(ctx context.Context, dnsAddrs []netip.Addr) (int, error)
	MTU() int
	ProtocolBadge() string
	TransportKind() string // "openvpn" | "softether" | "warp_masque" | "vless_xhttp" | "hysteria2" | "webtunnel" | "turn" | "dnstt"
	Endpoint() string
	Stats() (tx, rx uint64)
	Alive() bool
	Done() <-chan struct{}
	Close() error
}

// RawL3Transport is an optional sub-interface implemented by L3 IP-level tunnels
// that support raw IPv4 fast-path bypass (L3 NAT Fast-Path). L4 plugins do not implement
// it and transparently route via Smart-Path without errors.
type RawL3Transport interface {
	TransportSlot
	LocalIPv4() [4]byte
	SendRawIP(pkt []byte) bool
	SetNATDemux(fn func([]byte) bool)
}

// SlotTelemetry is an optional sub-interface for transports exposing multi-TCP channel counts,
// UDP Acceleration status, server rekey requests, and negotiated DPI bypass descriptors.
type SlotTelemetry interface {
	TransportSlot
	ActiveMultiTCP() int
	UDPAccelReady() bool
	RekeyRequested() bool
	UsedDPI() string
}

// PowerIdleController is an optional sub-interface for transports supporting low-power screen-off tuning.
type PowerIdleController interface {
	SetPowerIdle(idle bool)
}

// IsNil returns true if s is nil or wraps a typed nil pointer.
func IsNil(s TransportSlot) bool {
	if s == nil {
		return true
	}
	v := reflect.ValueOf(s)
	switch v.Kind() {
	case reflect.Ptr, reflect.Interface, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

// AsRawL3 returns the RawL3Transport view if supported by slot, or (nil, false) for L4 transports.
func AsRawL3(s TransportSlot) (RawL3Transport, bool) {
	if IsNil(s) {
		return nil, false
	}
	r, ok := s.(RawL3Transport)
	return r, ok
}

// AsTelemetry returns the SlotTelemetry view if supported by slot.
func AsTelemetry(s TransportSlot) (SlotTelemetry, bool) {
	if IsNil(s) {
		return nil, false
	}
	t, ok := s.(SlotTelemetry)
	return t, ok
}

// LocalIPString returns a readable tunnel IPv4 string if exposed by the slot or its RawL3 view.
func LocalIPString(s TransportSlot) string {
	if IsNil(s) {
		return ""
	}
	if li, ok := s.(interface{ LocalIP() string }); ok {
		return li.LocalIP()
	}
	if raw, ok := AsRawL3(s); ok {
		ip4 := raw.LocalIPv4()
		if ip4 != ([4]byte{}) {
			return netip.AddrFrom4(ip4).String()
		}
	}
	return ""
}
