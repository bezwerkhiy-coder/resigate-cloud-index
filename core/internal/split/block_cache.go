package split

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DomainBlockState represents the cached direct-reachability verdict for an unknown hostname.
type DomainBlockState uint8

const (
	BlockUnknown DomainBlockState = iota
	BlockOpenDirect
	BlockNeedsVPN
)

type blockCacheEntry struct {
	state     DomainBlockState
	expiresAt time.Time
}

// DomainBlockCache implements the opt-in 2-step block auto-detector:
//   - Always OFF by default and hard-disabled in Global / Multi-Hop modes.
//   - Known .ru / banks go direct; known blocked / sensitive / AI / media / social always use VPN.
//   - Step A: quick 850ms direct TCP handshake / stub-IP check.
//   - Step B: passive 10-48 KB stall watchdog on live direct flows.
type DomainBlockCache struct {
	enabled atomic.Bool
	mu      sync.RWMutex
	entries map[string]blockCacheEntry
}

// NewDomainBlockCache constructs an opt-in DomainBlockCache (disabled by default).
func NewDomainBlockCache() *DomainBlockCache {
	return &DomainBlockCache{
		entries: make(map[string]blockCacheEntry, 256),
	}
}

func (d *DomainBlockCache) SetEnabled(enabled bool) {
	if d == nil {
		return
	}
	prev := d.enabled.Swap(enabled)
	if prev && !enabled {
		d.Clear()
	}
}

func (d *DomainBlockCache) IsEnabled() bool {
	return d != nil && d.enabled.Load()
}

// Clear removes all cached verdicts (called on every network Wi-Fi <-> LTE change).
func (d *DomainBlockCache) Clear() {
	if d == nil {
		return
	}
	d.mu.Lock()
	clear(d.entries)
	d.mu.Unlock()
}

// IsProbeEligible returns true ONLY when opt-in auto-detect is enabled, routing is NOT Global/MultiHop,
// and host is neither already direct nor a sensitive/preset service that must never touch direct ISP SNI.
func (d *DomainBlockCache) IsProbeEligible(host string, rtr *Router, multiHop bool) bool {
	if !d.IsEnabled() || multiHop || rtr == nil {
		return false
	}
	if rtr.Mode() != ModeSmartSplit {
		return false
	}
	h := normalizeHostForRole(host)
	if h == "" || net.ParseIP(h) != nil {
		return false
	}
	if rtr.Decide(h, "") != ActionProxy {
		return false
	}
	if IsStrictCleanHost(h) || IsYouTubeHost(h) || IsMediaOrBulkHost(h) || IsTelegramIP(h) || ClassifyStaticHost(h) != ClassDefault {
		return false
	}
	return true
}

// Lookup returns a cached verdict (BlockUnknown if expired or uncached).
func (d *DomainBlockCache) Lookup(host string) DomainBlockState {
	if !d.IsEnabled() {
		return BlockUnknown
	}
	h := normalizeHostForRole(host)
	if h == "" {
		return BlockUnknown
	}
	now := time.Now()
	d.mu.RLock()
	ent, ok := d.entries[h]
	d.mu.RUnlock()
	if !ok {
		return BlockUnknown
	}
	if now.After(ent.expiresAt) {
		d.mu.Lock()
		if cur, still := d.entries[h]; still && now.After(cur.expiresAt) {
			delete(d.entries, h)
		}
		d.mu.Unlock()
		return BlockUnknown
	}
	return ent.state
}

// MarkNeedsVPN caches host as requiring VPN for 60 minutes.
func (d *DomainBlockCache) MarkNeedsVPN(host string) {
	d.set(host, BlockNeedsVPN, 60*time.Minute)
}

// MarkOpenDirect caches host as directly reachable without VPN for 30 minutes.
func (d *DomainBlockCache) MarkOpenDirect(host string) {
	d.set(host, BlockOpenDirect, 30*time.Minute)
}

// RecordDirectTransfer applies Step B passive 16KB watchdog rules to a live direct connection:
// stall/RST inside 10-48 KB bans to VPN (60m); clean transfer > 48 KB caches OpenDirect (30m).
func (d *DomainBlockCache) RecordDirectTransfer(host string, transferred uint64, stalledOrRST bool) DomainBlockState {
	if !d.IsEnabled() {
		return BlockUnknown
	}
	if stalledOrRST && transferred <= 64*1024 {
		d.MarkNeedsVPN(host)
		return BlockNeedsVPN
	}
	if !stalledOrRST && transferred > 48*1024 {
		d.MarkOpenDirect(host)
		return BlockOpenDirect
	}
	return BlockUnknown
}

func (d *DomainBlockCache) set(host string, state DomainBlockState, ttl time.Duration) {
	if !d.IsEnabled() {
		return
	}
	h := normalizeHostForRole(host)
	if h == "" {
		return
	}
	d.mu.Lock()
	if len(d.entries) >= 1024 {
		clear(d.entries)
	}
	d.entries[h] = blockCacheEntry{state: state, expiresAt: time.Now().Add(ttl)}
	d.mu.Unlock()
}

// IsLikelyBlockStubIP checks whether a direct DNS answer matches well-known ISP block-page / sinkhole IPs.
func IsLikelyBlockStubIP(ipStr string) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() {
		return true
	}
	switch a.String() {
	case "195.82.146.214", "195.210.46.7", "80.249.191.191":
		return true
	}
	return false
}

// ProbeDirectFast performs Step A (<850ms): verifies DNS + direct TCP connect on port.
// dialDirect may be nil to use standard net.Dialer (tests can pass a custom loopback/mock dialer).
func ProbeDirectFast(ctx context.Context, host, targetAddr string, resolveIP func(context.Context, string) (string, error), dialDirect func(context.Context, string) (net.Conn, error)) DomainBlockState {
	pCtx, cancel := context.WithTimeout(ctx, 850*time.Millisecond)
	defer cancel()

	dialTarget := targetAddr
	if resolveIP != nil {
		resolvedIP, err := resolveIP(pCtx, host)
		if err != nil || IsLikelyBlockStubIP(resolvedIP) {
			return BlockNeedsVPN
		}
		if _, port, perr := net.SplitHostPort(targetAddr); perr == nil && port != "" {
			dialTarget = net.JoinHostPort(resolvedIP, port)
		}
	}

	if dialDirect == nil {
		d := net.Dialer{Timeout: 850 * time.Millisecond}
		dialDirect = func(c context.Context, addr string) (net.Conn, error) {
			return d.DialContext(c, "tcp", addr)
		}
	}
	conn, err := dialDirect(pCtx, dialTarget)
	if err != nil {
		return BlockNeedsVPN
	}
	_ = conn.Close()
	return BlockUnknown // TCP open; verify full 48KB body via passive Step B watchdog!
}
