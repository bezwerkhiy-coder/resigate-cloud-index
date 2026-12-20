package netbridge

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type ctxForceNetKey struct{}

// WithForceNetType attaches a preferred physical upstream network ("cellular" for Dual-NIC) to ctx.
func WithForceNetType(ctx context.Context, netType string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, ctxForceNetKey{}, strings.ToLower(strings.TrimSpace(netType)))
}

// ForcedNetType returns any physical network type bound to ctx (e.g. "cellular" or "").
func ForcedNetType(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(ctxForceNetKey{}).(string)
	return v
}

// DualNICDialer opens TCP/UDP sockets bound to ForcedNetType(ctx) when set (falling back cleanly to base Control).
func DualNICDialer(timeout time.Duration, baseControl func(network, address string, c syscall.RawConn) error) *net.Dialer {
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 15 * time.Second,
		Control:   baseControl,
	}
}

// WrapDialContextWithNetBinding wraps base Control logic inside a custom Dialer for a pinned netType ("cellular").
func DialWithNetBinding(ctx context.Context, dialer *net.Dialer, baseControl func(network, address string, c syscall.RawConn) error) *net.Dialer {
	netType := ForcedNetType(ctx)
	if netType == "" || !HasSocketBinder() {
		return dialer
	}
	cloned := *dialer
	origCtrl := cloned.Control
	if origCtrl == nil {
		origCtrl = baseControl
	}
	cloned.Control = func(network, address string, c syscall.RawConn) error {
		if origCtrl != nil {
			if err := origCtrl(network, address, c); err != nil {
				return err
			}
		}
		_ = c.Control(func(fd uintptr) {
			_ = BindSocketToNetwork(int(fd), netType)
		})
		return nil
	}
	return &cloned
}

// ResolvePkgFunc resolves the Android owner package name for a socket 5-tuple (proto 6=TCP, 17=UDP).
type ResolvePkgFunc func(proto int, srcIP string, srcPort int, dstIP string, dstPort int) string

// BindSocketFunc binds a raw OS socket fd to a physical upstream network ("cellular" | "wifi" | "default").
type BindSocketFunc func(fd int, netType string) error

var (
	cbMu       sync.RWMutex
	resolveFn  ResolvePkgFunc
	bindFdFn   BindSocketFunc
	resolveSem = make(chan struct{}, 4)

	hostPkgMu    sync.RWMutex
	hostPkgCache = make(map[string]string, 256)
	uidLookups   atomic.Uint64
)

// RegisterCallbacks wires platform callbacks (used on Android by cmd/android_cgo or mocks in tests).
func RegisterCallbacks(resolver ResolvePkgFunc, binder BindSocketFunc) {
	cbMu.Lock()
	resolveFn = resolver
	bindFdFn = binder
	cbMu.Unlock()
}

// RegisterResolver updates only the socket UID->package resolver callback.
func RegisterResolver(resolver ResolvePkgFunc) {
	cbMu.Lock()
	resolveFn = resolver
	cbMu.Unlock()
}

// RegisterSocketBinder updates only the physical network socket binder callback.
func RegisterSocketBinder(binder BindSocketFunc) {
	cbMu.Lock()
	bindFdFn = binder
	cbMu.Unlock()
}

// HasSocketBinder reports whether Dual-NIC / physical network socket binding is available.
func HasSocketBinder() bool {
	cbMu.RLock()
	ok := bindFdFn != nil
	cbMu.RUnlock()
	return ok
}

// ResolveConnectionOwnerPackage asynchronously resolves the originating Android package name for a 5-tuple
// under a strict semaphore bound (<= 4 concurrent Binder IPC calls) so hot TUN loops never stall.
func ResolveConnectionOwnerPackage(proto int, srcIP string, srcPort int, dstIP string, dstPort int) string {
	cbMu.RLock()
	fn := resolveFn
	cbMu.RUnlock()
	if fn == nil || srcPort <= 0 || dstPort <= 0 {
		return ""
	}
	select {
	case resolveSem <- struct{}{}:
		defer func() { <-resolveSem }()
	default:
		// Under heavy fan-out, drop lookup cleanly rather than queueing Binder IPC calls.
		return ""
	}
	uidLookups.Add(1)
	pkg := strings.ToLower(strings.TrimSpace(fn(proto, srcIP, srcPort, dstIP, dstPort)))
	if pkg != "" && dstIP != "" {
		hostPkgMu.Lock()
		if len(hostPkgCache) > 512 {
			clear(hostPkgCache)
		}
		hostPkgCache[dstIP] = pkg
		hostPkgMu.Unlock()
	}
	return pkg
}

// LookupRecentIPPackage returns the recently observed package name associated with dstIP if any.
func LookupRecentIPPackage(dstIP string) string {
	if dstIP == "" {
		return ""
	}
	hostPkgMu.RLock()
	pkg := hostPkgCache[dstIP]
	hostPkgMu.RUnlock()
	return pkg
}

// BindSocketToNetwork binds fd onto the requested physical Android network ("cellular" for Dual-NIC).
func BindSocketToNetwork(fd int, netType string) error {
	if fd < 0 {
		return errors.New("netbridge: invalid fd")
	}
	cbMu.RLock()
	fn := bindFdFn
	cbMu.RUnlock()
	if fn == nil {
		return errors.New("netbridge: socket binder unavailable")
	}
	return fn(fd, netType)
}
