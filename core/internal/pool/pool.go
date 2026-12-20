package pool

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/netbridge"
	"resigate/core/internal/ovpn"
	"resigate/core/internal/scanner"
	"resigate/core/internal/split"
	"resigate/core/internal/transport"
)

// ShadowSlotIndex identifies the isolated background YouTube-only slot (never used for general traffic).
const ShadowSlotIndex = 99

// SlotState describes a live slot in the multi-slot residential pool (1..8).
type SlotState struct {
	Index           int                     `json:"index"`
	LocalPort       int                     `json:"localPort"` // 17891..17898
	Healthy         bool                    `json:"healthy"`
	Active          bool                    `json:"active"`
	Connecting      bool                    `json:"connecting"`
	EntryIP         string                  `json:"entryIp"`
	EntryPort       int                     `json:"entryPort"`
	Proto           string                  `json:"proto,omitempty"`
	TransportKind   string                  `json:"transportKind,omitempty"`
	SlotRole        string                  `json:"slotRole,omitempty"`
	TunnelIP        string                  `json:"tunnelIp"`
	ExitIP          string                  `json:"exitIp"`
	Country         string                  `json:"country"`
	CountryCode     string                  `json:"countryCode"`
	City            string                  `json:"city"`
	ISP             string                  `json:"isp"`
	ASN             string                  `json:"asn"`
	Tier            string                  `json:"tier"`
	CleanOracles    int                     `json:"cleanOracles"`
	Oracles         []scanner.OracleVerdict `json:"oracles"`
	LatencyMs       int                     `json:"latencyMs"`
	JitterMs        int                     `json:"jitterMs,omitempty"`
	SpeedKbps       int                     `json:"speedKbps,omitempty"`
	MultiTCPConns   int                     `json:"multiTcpConns,omitempty"`
	ActiveStreams   int64                   `json:"activeStreams,omitempty"`
	IsYouTubeSlot   bool                    `json:"isYouTubeSlot,omitempty"`
	TxBytes         uint64                  `json:"txBytes"`
	RxBytes         uint64                  `json:"rxBytes"`
	FailoverCount   uint64                  `json:"failoverCount"`
	ConnectedAtUnix int64                   `json:"connectedAtUnix"`
	LastError       string                  `json:"lastError,omitempty"`
}

// SlotSpeedResult reports live per-slot speed benchmark telemetry for Diagnostics UI.
type SlotSpeedResult struct {
	SlotIndex   int    `json:"slotIndex"`
	ExitIP      string `json:"exitIp"`
	CountryCode string `json:"countryCode"`
	Tier        string `json:"tier"`
	SpeedKbps   int    `json:"speedKbps"`
	LatencyMs   int    `json:"latencyMs"`
	Ok          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
}

type stickyEntry struct {
	slotIdx  int
	lastUsed time.Time
}

type slot struct {
	mu              sync.RWMutex
	index           int
	localPort       int
	node            *scanner.ProbedNode
	tun             transport.TransportSlot
	connecting      bool
	connectingSince time.Time
	healthy         bool
	connectedAt     time.Time
	lastError       string
	failovers       atomic.Uint64
	consecFails     atomic.Int32
	liveHealthFails    atomic.Int32
	liveLatencyMs      atomic.Int32
	minLatencyMs       atomic.Int32
	liveJitterMs       atomic.Int32
	liveProbeCount     atomic.Int32
	liveSpeedKbps      atomic.Int32
	liveFailPenalty    atomic.Int32
	liveDialTTFBMs     atomic.Int32
	congestedUntilUnix atomic.Int64
	stallWindowStart   atomic.Int64
	stallCount         atomic.Int32
	stallProbing       atomic.Bool
	stallHosts         map[string]time.Time
	activeStreams      atomic.Int64
	hasActiveBulk      atomic.Bool
	bulkFlows          atomic.Int32
	videoFlows         atomic.Int32
	connectGen      uint64
	dialCancel      context.CancelFunc
	proxyLn         net.Listener
}

// Pool manages up to 8 concurrent in-memory user-space OpenVPN tunnels with
// live tunnel handoff, hot failover, multipath balancing, active RTT watchdog, tier auto-upgrade, and auto-healing.
type Pool struct {
	mu             sync.RWMutex
	slots          []*slot
	shadowYTSlot   *slot
	primaryIdx     int
	youtubeSlotIdx int
	basePort       int
	maxSlots      int
	dnsServers    []netip.Addr
	candidates    []scanner.ProbedNode
	usedExitIPs   map[string]bool
	usedEndpoints map[string]bool
	cooldowns     map[string]time.Time
	blacklist     *catalog.Blacklist
	onLog         func(level, component, msg string)
	onSlotProxy   func(ln net.Listener, slotIdx int)
	onSlotOutcome func(cand catalog.Candidate, exitIP string, ok bool, latencyMs, speedKbps int)
	onSlotUptime   func(endpoint string, uptimeSecs uint64)
	onSlotClosed   func(slotIdx int)
	onTunnelDrained func(tunID uint64)
	onWarpSlotDied func(endpoint, transportKind, reason string)
	onZeroHealthy  func()
	dialProxyFn    func(ctx context.Context, node scanner.ProbedNode) (transport.TransportSlot, error)
	lastZeroFire  atomic.Int64

	drainMu         sync.RWMutex
	drainingTuns    map[uint64]transport.TransportSlot
	drainingOrder   []uint64
	shadowCoolMu    sync.Mutex
	shadowCooldowns map[string]time.Time

	stickyMu               sync.Mutex
	stickyMap              map[string]stickyEntry
	rrCounter              atomic.Uint64
	liveProbeMu            sync.Mutex
	lastHealthProbe        atomic.Int64
	lastProactiveRefresh   atomic.Int64
	speedTestRunning       atomic.Bool
	deviceProfile          atomic.Value // "tv" | "wifi" | "cellular"
	lowRamMode             atomic.Bool
	deviceOnline           atomic.Bool
	localNetBackoffUntil   atomic.Int64
	localNetErrCount       atomic.Int64
	screenOn               atomic.Bool
	youtubeNoAds           atomic.Bool
	smartTierRouting       atomic.Bool
	liveSpeedEWMA          atomic.Bool
	preferUDPForVoiceGames atomic.Bool
	deadPeerDetection      atomic.Bool
	speedPriority          atomic.Bool
	dualNic                atomic.Bool
	lastActivityUnix       atomic.Int64
	multiHop               atomic.Bool
	strictMultiHop         atomic.Bool
	strictGoldExitOnly     atomic.Bool
	identityEpoch          atomic.Uint64
	multiHopMu             sync.Mutex
	multiHopCircuits       []*multiHopCircuit

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	totalFailovers   atomic.Uint64
	stallHealCount   atomic.Int64
	retiredShadowTx  atomic.Uint64
	retiredShadowRx  atomic.Uint64
	totalVideoFlows  atomic.Int32
	lastAdaptMu      sync.RWMutex
	lastAdaptLabel   string
	lastAdaptClass   split.TrafficClass
	lastAdaptUpdated time.Time
}

// Config configures the multi-slot pool.
type Config struct {
	MaxSlots         int // 1..8 (default 6)
	BasePort         int // default 17891
	DNSServers       []netip.Addr
	Blacklist        *catalog.Blacklist
	DeviceProfile    string
	LowRAMMode       bool
	ScreenOn         bool
	YouTubeNoAds     bool
	SmartTierRouting bool
	OnLog            func(level, component, msg string)
	OnSlotProxy   func(ln net.Listener, slotIdx int)
	OnSlotOutcome func(cand catalog.Candidate, exitIP string, ok bool, latencyMs, speedKbps int)
	OnSlotUptime   func(endpoint string, uptimeSecs uint64)
	OnSlotClosed   func(slotIdx int)
	OnWarpSlotDied func(endpoint, transportKind, reason string)
	OnZeroHealthy  func()
	DialProxyFn    func(ctx context.Context, node scanner.ProbedNode) (transport.TransportSlot, error)
}

// New creates a new multi-slot residential tunnel pool.
func New(cfg Config) *Pool {
	maxSlots := cfg.MaxSlots
	if maxSlots <= 0 {
		maxSlots = 6
	}
	if maxSlots > 8 {
		maxSlots = 8
	}
	basePort := cfg.BasePort
	if basePort <= 0 {
		basePort = 17891
	}

	ctx, cancel := context.WithCancel(context.Background())
	p := &Pool{
		slots:          make([]*slot, maxSlots),
		shadowYTSlot:   &slot{index: ShadowSlotIndex},
		primaryIdx:     0,
		youtubeSlotIdx: -1,
		basePort:       basePort,
		maxSlots:       maxSlots,
		dnsServers:     append([]netip.Addr(nil), cfg.DNSServers...),
		usedExitIPs:    make(map[string]bool),
		usedEndpoints:  make(map[string]bool),
		cooldowns:       make(map[string]time.Time),
		drainingTuns:    make(map[uint64]transport.TransportSlot),
		shadowCooldowns: make(map[string]time.Time),
		stickyMap:       make(map[string]stickyEntry),
		blacklist:      cfg.Blacklist,
		onLog:          cfg.OnLog,
		onSlotProxy:    cfg.OnSlotProxy,
		onSlotOutcome:  cfg.OnSlotOutcome,
		onSlotUptime:   cfg.OnSlotUptime,
		onSlotClosed:   cfg.OnSlotClosed,
		onWarpSlotDied: cfg.OnWarpSlotDied,
		onZeroHealthy:  cfg.OnZeroHealthy,
		dialProxyFn:    cfg.DialProxyFn,
		ctx:            ctx,
		cancel:         cancel,
	}
	profile := strings.ToLower(strings.TrimSpace(cfg.DeviceProfile))
	if profile == "" {
		profile = "wifi"
	}
	p.deviceProfile.Store(profile)
	p.lowRamMode.Store(cfg.LowRAMMode)
	p.deviceOnline.Store(true)
	p.screenOn.Store(true)
	p.youtubeNoAds.Store(cfg.YouTubeNoAds)
	p.smartTierRouting.Store(cfg.SmartTierRouting)
	p.liveSpeedEWMA.Store(true)
	p.preferUDPForVoiceGames.Store(true)
	p.deadPeerDetection.Store(true)
	p.lastActivityUnix.Store(time.Now().Unix())
	for i := 0; i < maxSlots; i++ {
		p.slots[i] = &slot{
			index:     i,
			localPort: basePort + i,
		}
	}
	p.multiHopCircuits = make([]*multiHopCircuit, MaxMultiHopCircuits)
	for i := 0; i < MaxMultiHopCircuits; i++ {
		p.multiHopCircuits[i] = &multiHopCircuit{
			index:        i,
			slotIndex:    MultiHopSlotBase + i,
			entrySlotIdx: -1,
		}
	}
	return p
}

// IdleSeconds returns seconds elapsed since last user/gateway traffic activity inside the pool.
func (p *Pool) IdleSeconds() int64 {
	if p == nil {
		return 0
	}
	last := p.lastActivityUnix.Load()
	if last <= 0 {
		return 0
	}
	d := time.Now().Unix() - last
	if d < 0 {
		return 0
	}
	return d
}

// SetPowerProfile adapts OpenVPN keepalives and idle probing cadence for TV, Wi-Fi, or Cellular.
func (p *Pool) SetPowerProfile(deviceProfile string, screenOn bool) {
	prof := strings.ToLower(strings.TrimSpace(deviceProfile))
	if prof == "" {
		prof = "wifi"
	}
	p.deviceProfile.Store(prof)
	p.screenOn.Store(screenOn)
	if screenOn {
		p.lastActivityUnix.Store(time.Now().Unix())
	}
	idleHint := !screenOn && prof != "tv"
	p.mu.RLock()
	slots := append([]*slot(nil), p.slots...)
	if p.shadowYTSlot != nil {
		slots = append(slots, p.shadowYTSlot)
	}
	p.mu.RUnlock()
	for _, s := range slots {
		s.mu.RLock()
		tun := s.tun
		s.mu.RUnlock()
		if pc, ok := tun.(transport.PowerIdleController); ok {
			pc.SetPowerIdle(idleHint)
		}
	}
}

// SetLowRAMMode reduces background probe cadence and slot upgrade churn on <=2 GB Android TVs.
func (p *Pool) SetLowRAMMode(enabled bool) {
	p.lowRamMode.Store(enabled)
}

// SetDeviceOnline records physical connectivity inside the pool so offline gaps never
// burn GOLD/SILVER candidate queues, trigger cooldowns, or poison reliability stats.
func (p *Pool) SetDeviceOnline(online bool) {
	p.deviceOnline.Store(online)
	if online {
		p.localNetBackoffUntil.Store(0)
		p.localNetErrCount.Store(0)
	}
}

// InLocalNetBackoff reports whether recent dials failed with local routing errors (e.g. ENETUNREACH).
func (p *Pool) InLocalNetBackoff() bool {
	return time.Now().Unix() < p.localNetBackoffUntil.Load()
}

// ResetLocalNetBackoff clears any transient ENETUNREACH backoff immediately upon device wakeup or network recovery.
func (p *Pool) ResetLocalNetBackoff() {
	p.localNetBackoffUntil.Store(0)
	p.localNetErrCount.Store(0)
}

// isLocalNetworkError detects OS-level missing-route / offline socket errors portably across
// Android, Linux, macOS, and Windows so remote VPN servers are never penalized for local Wi-Fi drops.
func isLocalNetworkError(err error, zeroHealthy bool) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "network is unreachable") ||
		strings.Contains(msg, "network is down") ||
		strings.Contains(msg, "cannot assign requested address") ||
		strings.Contains(msg, "unreachable network") ||
		strings.Contains(msg, "address family not supported") {
		return true
	}
	if zeroHealthy && strings.Contains(msg, "no route to host") {
		return true
	}
	return false
}

func (p *Pool) recordLocalNetFailure(node scanner.ProbedNode, slotIdx int, err error) {
	p.localNetBackoffUntil.Store(time.Now().Unix() + 5)
	cnt := p.localNetErrCount.Add(1)
	if cnt == 1 || cnt%25 == 0 {
		where := fmt.Sprintf("слот %d", slotIdx+1)
		if slotIdx < 0 {
			where = "гонка кэша"
		}
		p.logf("WARN", "локальная сеть недоступна (%s, %s): %v — пауза без штрафа узлам (#%d)", where, node.ExitIP, err, cnt)
	}
}

func (p *Pool) healthyCountApprox() int {
	p.mu.RLock()
	hc := p.healthyCountLocked(p.maxSlots)
	p.mu.RUnlock()
	return hc
}

// SetYouTubeNoAds toggles regional ad-free routing preference for YouTube hosts.
func (p *Pool) SetYouTubeNoAds(enabled bool) {
	p.youtubeNoAds.Store(enabled)
}

// SetSpeedPriority toggles bandwidth-first candidate sorting and fast-slot promotion
// (used by "Максимум скорости" / aggressive load balancing for 1440p/4K streaming).
func (p *Pool) SetSpeedPriority(enabled bool) {
	prev := p.speedPriority.Swap(enabled)
	if prev == enabled {
		return
	}
	p.mu.Lock()
	if len(p.candidates) > 1 {
		sortCandidatesForMode(p.candidates, enabled)
	}
	p.mu.Unlock()
}

// StallHealCount returns the total number of traffic-freeze incidents healed across the data plane.
func (p *Pool) StallHealCount() int {
	if p == nil {
		return 0
	}
	return int(p.stallHealCount.Load())
}

// HasTransportKind reports whether any active healthy slot currently uses the specified transport kind (e.g. "warp_masque").
func (p *Pool) HasTransportKind(kind string) bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	slots := append([]*slot(nil), p.slots[:target]...)
	p.mu.RUnlock()
	for _, s := range slots {
		s.mu.RLock()
		match := s.healthy && s.tun != nil && s.tun.Alive() && strings.EqualFold(s.tun.TransportKind(), kind)
		s.mu.RUnlock()
		if match {
			return true
		}
	}
	return false
}

// WarpSlotCount returns the number of healthy WARP slots ("warp_awg" or "warp_masque") in the pool.
func (p *Pool) WarpSlotCount() int {
	if p == nil {
		return 0
	}
	p.mu.RLock()
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	cnt := p.warpSlotCountLocked(target)
	p.mu.RUnlock()
	return cnt
}

// HasAnyWarpSlot reports whether the pool currently has any healthy WARP slot ("warp_awg" or "warp_masque").
func (p *Pool) HasAnyWarpSlot() bool {
	return p.WarpSlotCount() > 0
}

func (p *Pool) hasAnyWarpSlotLocked(target int) bool {
	return p.warpSlotCountLocked(target) > 0
}

func (p *Pool) warpSlotCountLocked(target int) int {
	if target > len(p.slots) {
		target = len(p.slots)
	}
	cnt := 0
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.RLock()
		match := s.healthy && s.tun != nil && s.tun.Alive() && isWarpTransportKind(s.tun.TransportKind())
		s.mu.RUnlock()
		if match {
			cnt++
		}
	}
	return cnt
}

// HasEndpoint reports whether any healthy or connecting slot is already bound to endpoint.
func (p *Pool) HasEndpoint(ep string) bool {
	if p == nil || strings.TrimSpace(ep) == "" {
		return false
	}
	p.mu.RLock()
	used := p.usedEndpoints[ep]
	p.mu.RUnlock()
	return used
}

// SelectSlotByExitOrEndpoint switches primaryIdx to an already-healthy slot matching ExitIP or Endpoint.
func (p *Pool) SelectSlotByExitOrEndpoint(exitOrEP string) bool {
	if p == nil || strings.TrimSpace(exitOrEP) == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.RLock()
		match := s.healthy && s.tun != nil && s.tun.Alive() && s.node != nil &&
			(s.node.ExitIP == exitOrEP || s.node.Candidate.Endpoint() == exitOrEP || s.tun.Endpoint() == exitOrEP)
		s.mu.RUnlock()
		if match {
			p.primaryIdx = i
			p.logf("INFO", "основной слот переключён на уже активный слот %d (%s)", i+1, exitOrEP)
			return true
		}
	}
	return false
}

// CloseCustomSlotsNotIn closes healthy/connecting slots whose Candidate.Source == sourceTag
// and whose Endpoint is no longer present in keepEndpoints (e.g. removed custom URI or WG .conf).
func (p *Pool) CloseCustomSlotsNotIn(sourceTag string, keepEndpoints map[string]bool) int {
	if p == nil || strings.TrimSpace(sourceTag) == "" {
		return 0
	}
	p.mu.Lock()
	closed := 0
	for _, s := range p.slots {
		s.mu.RLock()
		match := (s.healthy || s.connecting || s.tun != nil) && s.node != nil &&
			strings.EqualFold(s.node.Candidate.Source, sourceTag)
		var ep string
		if match {
			ep = s.node.Candidate.Endpoint()
			if ep == "" && s.tun != nil {
				ep = s.tun.Endpoint()
			}
		}
		s.mu.RUnlock()
		if match && !keepEndpoints[ep] {
			p.closeSlotLocked(s)
			closed++
		}
	}
	p.mu.Unlock()
	if closed > 0 {
		p.ensureHealthyPrimary()
	}
	return closed
}

// SetFeatureFlags atomically updates live EWMA throughput tracking, UDP-first voice/game
// ranking, and dead-peer-detection eviction behavior without touching open tunnels.
func (p *Pool) SetFeatureFlags(liveSpeedEWMA, preferUDPForVoiceGames, deadPeerDetection bool) {
	p.liveSpeedEWMA.Store(liveSpeedEWMA)
	p.preferUDPForVoiceGames.Store(preferUDPForVoiceGames)
	p.deadPeerDetection.Store(deadPeerDetection)
}

func recordRTTJitter(sl *slot, newRTT int) {
	if sl == nil || newRTT <= 0 {
		return
	}
	prev := int(sl.liveLatencyMs.Swap(int32(newRTT)))
	cnt := sl.liveProbeCount.Add(1)
	if cnt <= 1 || prev <= 0 {
		// First live DNS probe establishes the true DNS-RTT baseline (never diff against HTTPS TargetPingMs).
		sl.minLatencyMs.Store(int32(newRTT))
		return
	}
	// Track standing minimum RTT baseline (CoDel-inspired queueing delay estimator):
	// drop immediately on lower RTT, gently relax +2% every 10 probes to follow real route changes.
	curMin := int(sl.minLatencyMs.Load())
	if curMin <= 0 || newRTT < curMin {
		sl.minLatencyMs.Store(int32(newRTT))
	} else if cnt%10 == 0 && newRTT > curMin {
		step := curMin / 50
		if step < 1 {
			step = 1
		}
		nextMin := curMin + step
		if nextMin > newRTT {
			nextMin = newRTT
		}
		sl.minLatencyMs.Store(int32(nextMin))
	}
	diff := newRTT - prev
	if diff < 0 {
		diff = -diff
	}
	pj := int(sl.liveJitterMs.Load())
	if pj <= 0 {
		sl.liveJitterMs.Store(int32(diff))
	} else {
		sl.liveJitterMs.Store(int32((pj*3 + diff) / 4))
	}
}

func slotQueueDelayMs(sl *slot) int {
	if sl == nil {
		return 0
	}
	cur := int(sl.liveLatencyMs.Load())
	minLat := int(sl.minLatencyMs.Load())
	if cur <= 0 || minLat <= 0 || cur <= minLat {
		return 0
	}
	return cur - minLat
}

// SlotQueueDelayMs returns the estimated live bufferbloat queueing delay (liveRTT - minRTT) for slotIdx.
func (p *Pool) SlotQueueDelayMs(slotIdx int) int {
	if p == nil {
		return 0
	}
	p.mu.RLock()
	s := p.slotLocked(slotIdx)
	p.mu.RUnlock()
	return slotQueueDelayMs(s)
}

// RecordSlotCongestion temporarily demotes slotIdx in adaptive video/social/bulk ranking (without evicting it)
// when a live flow stalls mid-stream, allowing subsequent segments/requests to steer cleanly to healthier siblings.
func (p *Pool) RecordSlotCongestion(slotIdx int, dur time.Duration) {
	if p == nil || dur <= 0 || slotIdx >= MultiHopSlotBase {
		return
	}
	p.mu.RLock()
	s := p.slotLocked(slotIdx)
	p.mu.RUnlock()
	if s == nil {
		return
	}
	until := time.Now().Add(dur).Unix()
	for {
		cur := s.congestedUntilUnix.Load()
		if cur >= until {
			return
		}
		if s.congestedUntilUnix.CompareAndSwap(cur, until) {
			return
		}
	}
}

// UpdateLiveThroughputSample feeds a 1-second RX byte delta into a slot's passive EWMA speed gauge.
// Ignores idle/small bursts (<48 KiB/s; or <24 KiB/s on an actively streaming Shadow YouTube slot)
// so background browsing never drags down a fast tunnel's score while congested video streams still decay accurately.
func (p *Pool) UpdateLiveThroughputSample(slotIdx int, rxDeltaBytes uint64) {
	if p == nil || !p.liveSpeedEWMA.Load() || rxDeltaBytes < 24*1024 {
		return
	}
	p.mu.RLock()
	s := p.slotLocked(slotIdx)
	p.mu.RUnlock()
	if s == nil {
		return
	}
	minDelta := uint64(48 * 1024)
	if slotIdx == ShadowSlotIndex && s.activeStreams.Load() > 0 {
		minDelta = 24 * 1024
	}
	if rxDeltaBytes < minDelta {
		return
	}
	sampleKbps := int((rxDeltaBytes * 8) / 1000)
	if sampleKbps <= 0 {
		return
	}
	if sampleKbps > 500000 {
		sampleKbps = 500000
	}
	old := int(s.liveSpeedKbps.Load())
	var next int
	switch {
	case old <= 0:
		next = sampleKbps
	case sampleKbps > old:
		next = (old + sampleKbps*2) / 3
	default:
		next = (old*4 + sampleKbps) / 5
	}
	s.liveSpeedKbps.Store(int32(next))
}

// PrimarySlotIndex returns the current primary slot index under pool read lock.
func (p *Pool) PrimarySlotIndex() int {
	if p == nil {
		return 0
	}
	p.mu.RLock()
	idx := p.primaryIdx
	p.mu.RUnlock()
	return idx
}

// GetTunnel returns the currently active live transport slot for slotIdx (including ShadowSlotIndex).
func (p *Pool) GetTunnel(slotIdx int) transport.TransportSlot {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	s := p.slotLocked(slotIdx)
	p.mu.RUnlock()
	if s == nil {
		return nil
	}
	s.mu.RLock()
	tun := s.tun
	ok := s.healthy && !transport.IsNil(tun) && tun.Alive()
	s.mu.RUnlock()
	if !ok {
		return nil
	}
	return tun
}

// SetOnTunnelDrained registers a callback fired after a gracefully draining tunnel closes
// so L3 NAT bindings and demux maps are cleaned up without cutting live flows prematurely.
func (p *Pool) SetOnTunnelDrained(fn func(tunID uint64)) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.onTunnelDrained = fn
	p.mu.Unlock()
}

// GetRawL3 returns the RawL3Transport interface for slotIdx if that slot's transport supports raw L3 injection/NAT.
func (p *Pool) GetRawL3(slotIdx int) (transport.RawL3Transport, bool) {
	return transport.AsRawL3(p.GetTunnel(slotIdx))
}

// GetRawL3ByID resolves a RawL3Transport either from active slotIdx or from the bounded graceful-drain
// map when tunID identifies a replaced live tunnel still finishing active streams.
func (p *Pool) GetRawL3ByID(slotIdx int, tunID uint64) (transport.RawL3Transport, bool) {
	if raw, ok := p.GetRawL3(slotIdx); ok && (tunID == 0 || raw.ID() == tunID) {
		return raw, true
	}
	if p == nil || tunID == 0 {
		return nil, false
	}
	p.drainMu.RLock()
	tun := p.drainingTuns[tunID]
	p.drainMu.RUnlock()
	if transport.IsNil(tun) || !tun.Alive() {
		return nil, false
	}
	return transport.AsRawL3(tun)
}

func (p *Pool) drainDurationDefault() time.Duration {
	if p != nil && p.lowRamMode.Load() {
		return 15 * time.Second
	}
	return 35 * time.Second
}

// MarkShadowCooldown records a negative cooldown for an evicted/failed Shadow #99 exit so it is not
// immediately re-activated from the shadow cache right after stalling.
func (p *Pool) MarkShadowCooldown(exitIP, ep string, dur time.Duration) {
	if p == nil || dur <= 0 || (exitIP == "" && ep == "") {
		return
	}
	until := time.Now().Add(dur)
	p.shadowCoolMu.Lock()
	if p.shadowCooldowns == nil {
		p.shadowCooldowns = make(map[string]time.Time)
	}
	if len(p.shadowCooldowns) > 128 {
		now := time.Now()
		for k, exp := range p.shadowCooldowns {
			if !now.Before(exp) {
				delete(p.shadowCooldowns, k)
			}
		}
	}
	if exitIP != "" {
		p.shadowCooldowns["ip:"+exitIP] = until
	}
	if ep != "" {
		p.shadowCooldowns["ep:"+ep] = until
	}
	p.shadowCoolMu.Unlock()
}

// IsShadowInCooldown reports whether exitIP or ep is temporarily barred from Shadow #99 reactivation.
func (p *Pool) IsShadowInCooldown(exitIP, ep string) bool {
	if p == nil || (exitIP == "" && ep == "") {
		return false
	}
	now := time.Now()
	p.shadowCoolMu.Lock()
	defer p.shadowCoolMu.Unlock()
	if exitIP != "" {
		if exp, ok := p.shadowCooldowns["ip:"+exitIP]; ok && now.Before(exp) {
			return true
		}
	}
	if ep != "" {
		if exp, ok := p.shadowCooldowns["ep:"+ep]; ok && now.Before(exp) {
			return true
		}
	}
	return false
}

// ShadowTrafficStats returns live byte counters and health state for the isolated Shadow YouTube slot (#99).
func (p *Pool) ShadowTrafficStats() (txBytes, rxBytes uint64, healthy bool) {
	if p == nil {
		return 0, 0, false
	}
	p.mu.RLock()
	shadow := p.shadowYTSlot
	p.mu.RUnlock()
	if shadow == nil {
		return 0, 0, false
	}
	shadow.mu.RLock()
	if shadow.tun != nil {
		txBytes, rxBytes = shadow.tun.Stats()
		healthy = shadow.healthy && shadow.tun.Alive()
	}
	shadow.mu.RUnlock()
	return txBytes, rxBytes, healthy
}

// ShadowNeedsProactiveRefresh reports whether the isolated Shadow YouTube tunnel has aged past
// maxAge (e.g. 48m, ahead of SoftEther's ~60m reneg-sec) or received a deferred SOFT_RESET.
func (p *Pool) ShadowNeedsProactiveRefresh(maxAge time.Duration) bool {
	if p == nil || maxAge <= 0 {
		return false
	}
	p.mu.RLock()
	shadow := p.shadowYTSlot
	p.mu.RUnlock()
	if shadow == nil {
		return false
	}
	shadow.mu.RLock()
	ok := shadow.healthy && shadow.tun != nil && shadow.tun.Alive() && !shadow.connectedAt.IsZero()
	age := time.Duration(0)
	rekey := false
	if ok {
		age = time.Since(shadow.connectedAt)
		if tel, hasTel := transport.AsTelemetry(shadow.tun); hasTel {
			rekey = tel.RekeyRequested()
		}
	}
	shadow.mu.RUnlock()
	return ok && (age >= maxAge || rekey)
}

// SetSmartTierRouting toggles role-based routing (clean residential GOLD/SILVER for strict sites +
// functional FAST datacenter slots for media/bulk/extended countries) live without dropping the last slot.
func (p *Pool) SetSmartTierRouting(enabled bool) {
	prev := p.smartTierRouting.Swap(enabled)
	if prev == enabled {
		return
	}
	if !enabled {
		// Prune FAST nodes from backup queue and evict non-custom FAST slots if residential backup/slots exist.
		p.mu.Lock()
		kept := make([]scanner.ProbedNode, 0, len(p.candidates))
		for _, n := range p.candidates {
			if !p.isDisallowedNode(n) {
				kept = append(kept, n)
			}
		}
		p.candidates = kept
		target := p.maxSlots
		if target > len(p.slots) {
			target = len(p.slots)
		}
		resHealthy := 0
		for i := 0; i < target; i++ {
			s := p.slots[i]
			s.mu.RLock()
			if s.healthy && s.tun != nil && s.tun.Alive() && s.node != nil && !strings.EqualFold(s.node.Reputation.Tier, "FAST") {
				resHealthy++
			}
			s.mu.RUnlock()
		}
		prunedAny := false
		for i := 0; i < target; i++ {
			s := p.slots[i]
			s.mu.RLock()
			isFastSlot := s.node != nil && strings.EqualFold(s.node.Reputation.Tier, "FAST") && !s.node.Candidate.IsCustom
			s.mu.RUnlock()
			// Only close FAST slots immediately when at least one healthy residential slot is already live,
			// so flipping the switch never causes an internet blackout while replacements dial.
			if isFastSlot && resHealthy > 0 {
				p.closeSlotLocked(s)
				prunedAny = true
			}
		}
		p.mu.Unlock()
		p.stickyMu.Lock()
		p.stickyMap = make(map[string]stickyEntry)
		p.stickyMu.Unlock()
		p.ensureHealthyPrimary()
		if prunedAny {
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				p.fillEmptySlots()
			}()
		}
		p.logf("INFO", "Smart Tier Routing выключен — возврат к строго резидентному пулу")
	} else {
		p.logf("INFO", "Smart Tier Routing включён — чистые слоты для строгих сайтов, FAST для медиа и доп. стран")
	}
}

// TouchActivity records user data plane activity so idle cellular radio coalescing knows traffic is live.
func (p *Pool) TouchActivity() {
	p.lastActivityUnix.Store(time.Now().Unix())
}

func keepaliveForProfile(profile string) time.Duration {
	switch profile {
	case "tv":
		return 3 * time.Second
	case "cellular":
		return 4500 * time.Millisecond
	default:
		return 3500 * time.Millisecond
	}
}

func (p *Pool) claimSlotLocked(s *slot, node *scanner.ProbedNode, now time.Time) uint64 {
	s.mu.Lock()
	s.connectGen++
	gen := s.connectGen
	prevCancel := s.dialCancel
	s.dialCancel = nil
	s.connecting = true
	s.connectingSince = now
	s.lastError = ""
	s.node = node
	s.mu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}
	return gen
}

func (p *Pool) logf(level, format string, args ...any) {
	if p.onLog != nil {
		p.onLog(level, "pool", fmt.Sprintf(format, args...))
	}
}

func (p *Pool) isBlacklisted(node scanner.ProbedNode) bool {
	if p.blacklist == nil {
		return false
	}
	return p.blacklist.Contains(node.ExitIP) || p.blacklist.Contains(node.Candidate.EntryIP)
}

func (p *Pool) isDisallowedNode(n scanner.ProbedNode) bool {
	if n.Candidate.IsCustom {
		return false
	}
	if strings.EqualFold(n.Reputation.Tier, "REJECTED") {
		return true
	}
	if strings.EqualFold(n.Reputation.Tier, "FAST") {
		return !p.smartTierRouting.Load()
	}
	return false
}

func tierScore(tier string) int {
	switch tier {
	case "GOLD":
		return 4
	case "SILVER":
		return 3
	case "BRONZE":
		return 2
	case "FAST":
		return 1
	default:
		return 0
	}
}

// SetDNSServers hot-updates DNS servers for future OpenVPN tunnels in this pool.
func (p *Pool) SetDNSServers(dns []netip.Addr) {
	p.mu.Lock()
	p.dnsServers = append([]netip.Addr(nil), dns...)
	p.mu.Unlock()
}

// SeedCandidates merges freshly verified non-REJECTED nodes into the warm backup queue
// without spawning an immediate fillEmptySlots wave (used before RaceWarmCandidates to avoid
// competing startup dials on the same top nodes).
func (p *Pool) SeedCandidates(nodes []scanner.ProbedNode) {
	p.mu.Lock()
	p.mergeCandidatesLocked(nodes)
	p.mu.Unlock()
}

// SetCandidates merges freshly verified non-REJECTED nodes into the deduplicated warm backup queue
// and launches any still-empty slots concurrently.
func (p *Pool) SetCandidates(nodes []scanner.ProbedNode) {
	p.mu.Lock()
	p.mergeCandidatesLocked(nodes)
	p.mu.Unlock()

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		p.fillEmptySlots()
		p.ensureHealthyPrimary()
		p.MaybeUpgradeMultiHopToGold()
	}()
}

func isNonOVPNModularNode(n scanner.ProbedNode) bool {
	if len(n.Candidate.OVPNRaw) > 0 || strings.TrimSpace(n.Candidate.OVPNBase64) != "" {
		return false
	}
	if strings.TrimSpace(n.Candidate.ProxyURI) != "" {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(n.Candidate.Source)) {
	case "warp_awg", "warp_masque", "custom_wg", "community", "subscription", "custom":
		return true
	}
	return false
}

func (p *Pool) mergeCandidatesLocked(nodes []scanner.ProbedNode) {
	byExit := make(map[string]scanner.ProbedNode, len(p.candidates)+len(nodes))
	for _, n := range p.candidates {
		if n.ExitIP != "" && !isNonOVPNModularNode(n) && !p.isBlacklisted(n) && !p.isDisallowedNode(n) {
			byExit[n.ExitIP] = n
		}
	}
	for _, n := range nodes {
		if n.ExitIP == "" || isNonOVPNModularNode(n) || p.isBlacklisted(n) || p.isDisallowedNode(n) {
			continue
		}
		if prev, exists := byExit[n.ExitIP]; !exists || tierScore(n.Reputation.Tier) >= tierScore(prev.Reputation.Tier) {
			byExit[n.ExitIP] = n
		}
	}
	merged := make([]scanner.ProbedNode, 0, len(byExit))
	for _, n := range byExit {
		merged = append(merged, n)
	}
	sortCandidatesForMode(merged, p.speedPriority.Load())
	if len(merged) > 200 {
		merged = merged[:200]
	}
	p.candidates = merged
}

// AdoptLiveTunnel takes ownership of an ALREADY-CONNECTED, verified TransportSlot from the scanner
// (zero second handshake, 0ms slot activation!).
// Returns true if the pool took ownership of tun; returns false if caller should close tun.
func (p *Pool) AdoptLiveTunnel(node scanner.ProbedNode, tun transport.TransportSlot) bool {
	return p.adoptTunnel(node, tun, true)
}

// AdoptIdleTunnel adopts a pre-connected TransportSlot ONLY into an idle/unhealthy slot without replacing active healthy slots.
func (p *Pool) AdoptIdleTunnel(node scanner.ProbedNode, tun transport.TransportSlot) bool {
	return p.adoptTunnel(node, tun, false)
}

// AttachExternalSlot installs a modular non-OpenVPN transport (WARP/MASQUE, VLESS, Hysteria2, WebTunnel, TURN)
// into the pool cleanly using the exact same slot lifecycle and health rules.
func (p *Pool) AttachExternalSlot(node scanner.ProbedNode, tun transport.TransportSlot, allowUpgrade bool) bool {
	return p.adoptTunnel(node, tun, allowUpgrade)
}

// AttachManualSlot installs a user-selected live TransportSlot into an existing healthy slot match,
// an idle slot, or a non-primary slot (preferring non-YouTube), then pins primaryIdx to that slot.
// Returns the bound slot index (>=0) or -1 if the slot/pool is closed or invalid.
func (p *Pool) AttachManualSlot(node scanner.ProbedNode, tun transport.TransportSlot) int {
	if p == nil || transport.IsNil(tun) || !tun.Alive() || p.ctx.Err() != nil {
		return -1
	}
	epKey := node.Candidate.Endpoint()
	p.mu.Lock()
	if p.ctx.Err() != nil {
		p.mu.Unlock()
		return -1
	}
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	if target <= 0 {
		p.mu.Unlock()
		return -1
	}
	// If already live in a slot, close redundant dial and just switch primaryIdx.
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.RLock()
		match := s.healthy && s.tun != nil && s.tun.Alive() && s.node != nil &&
			((node.ExitIP != "" && s.node.ExitIP == node.ExitIP) ||
				(epKey != "" && (s.node.Candidate.Endpoint() == epKey || s.tun.Endpoint() == epKey)))
		s.mu.RUnlock()
		if match {
			p.primaryIdx = i
			p.mu.Unlock()
			go func(t transport.TransportSlot) {
				_ = t.Close()
			}(tun)
			p.logf("INFO", "основной слот переключён на уже активный слот %d (%s)", i+1, node.ExitIP)
			return i
		}
	}

	chosen := -1
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.RLock()
		idle := !s.healthy && !s.connecting
		s.mu.RUnlock()
		if idle {
			chosen = i
			break
		}
	}
	if chosen < 0 {
		for off := 1; off < target; off++ {
			idx := (p.primaryIdx + off) % target
			if idx != p.youtubeSlotIdx {
				chosen = idx
				break
			}
		}
		if chosen < 0 {
			chosen = (p.primaryIdx + 1) % target
		}
	}

	s := p.slots[chosen]
	oldTun, prevCancel, uptimeFn := p.detachSlotLocked(s)
	nodeCopy := node
	s.mu.Lock()
	s.tun = tun
	s.node = &nodeCopy
	s.connecting = false
	s.healthy = true
	s.connectedAt = time.Now()
	s.lastError = ""
	s.consecFails.Store(0)
	s.liveHealthFails.Store(0)
	s.liveLatencyMs.Store(int32(node.TargetPingMs))
	s.minLatencyMs.Store(0)
	s.congestedUntilUnix.Store(0)
	s.liveJitterMs.Store(0)
	s.liveProbeCount.Store(0)
	s.liveSpeedKbps.Store(int32(node.SpeedKbps))
	needListener := s.proxyLn == nil && p.onSlotProxy != nil
	port := s.localPort
	s.mu.Unlock()

	if node.ExitIP != "" {
		p.usedExitIPs[node.ExitIP] = true
	}
	if epKey != "" {
		p.usedEndpoints[epKey] = true
	}
	p.primaryIdx = chosen
	p.mu.Unlock()

	if prevCancel != nil {
		prevCancel()
	}
	if uptimeFn != nil {
		go uptimeFn()
	}
	if oldTun != nil {
		go func(t transport.TransportSlot) {
			_ = t.Close()
		}(oldTun)
	}
	if p.onSlotOutcome != nil {
		p.onSlotOutcome(node.Candidate, node.ExitIP, true, node.TargetPingMs, node.SpeedKbps)
	}
	if needListener {
		ln, lnErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if lnErr == nil {
			s.mu.Lock()
			s.proxyLn = ln
			s.mu.Unlock()
			go p.onSlotProxy(ln, chosen)
		}
	}
	p.logf("INFO", "ручное подключение слот %d: %s %s (%s) :%d", chosen+1, node.Candidate.Proto, node.ExitIP, node.ExitCountryCC, port)
	return chosen
}

// DialAndAttachManualNode establishes a user-selected node Make-Before-Break:
// existing healthy slots stay alive until the candidate dials AND passes ProbeHealth.
// On failure, marks cooldown and returns the real error without dropping any healthy slot.
func (p *Pool) DialAndAttachManualNode(ctx context.Context, node scanner.ProbedNode) (int, error) {
	if p == nil || p.ctx.Err() != nil {
		return -1, errors.New("пул не запущен")
	}
	if p.isBlacklisted(node) {
		return -1, errors.New("узел находится в чёрном списке")
	}
	epKey := node.Candidate.Endpoint()

	// If this node is already healthy in a slot, switch primary immediately with zero reconnect.
	p.mu.Lock()
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.RLock()
		match := s.healthy && s.tun != nil && s.tun.Alive() && s.node != nil &&
			((node.ExitIP != "" && s.node.ExitIP == node.ExitIP) ||
				(epKey != "" && (s.node.Candidate.Endpoint() == epKey || s.tun.Endpoint() == epKey)))
		s.mu.RUnlock()
		if match {
			p.primaryIdx = i
			p.mu.Unlock()
			p.logf("INFO", "основной слот переключён на уже активный слот %d (%s)", i+1, node.ExitIP)
			return i, nil
		}
	}
	dns := append([]netip.Addr(nil), p.dnsServers...)
	dialProxyFn := p.dialProxyFn
	p.mu.Unlock()

	if ctx == nil {
		ctx = p.ctx
	}
	dialCtx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()

	var tun transport.TransportSlot
	var err error
	if isNonOVPNModularNode(node) {
		if strings.TrimSpace(node.Candidate.ProxyURI) == "" || dialProxyFn == nil {
			return -1, errors.New("протокол недоступен для прямого переподключения")
		}
		tun, err = dialProxyFn(dialCtx, node)
	} else {
		if len(node.Candidate.OVPNRaw) == 0 {
			return -1, errors.New("нет OpenVPN конфигурации для выбранного узла")
		}
		prof, _ := p.deviceProfile.Load().(string)
		tun, err = ovpn.Start(dialCtx, ovpn.DialOptions{
			OVPNRaw:           node.Candidate.OVPNRaw,
			DNSServers:        dns,
			DialTimeout:       7 * time.Second,
			KeepaliveInterval: keepaliveForProfile(prof),
			SkipCertVerify:    true,
			DPIStrategy:       node.DPIStrategy,
		})
	}
	if err != nil {
		p.mu.Lock()
		p.markCooldownLocked(epKey, node.ExitIP, 3*time.Minute)
		p.mu.Unlock()
		if p.onSlotOutcome != nil {
			p.onSlotOutcome(node.Candidate, node.ExitIP, false, 0, 0)
		}
		p.logf("WARN", "ручное подключение не удалось (%s): %v", node.ExitIP, err)
		return -1, err
	}

	if !isNonOVPNModularNode(node) {
		probeCtx, pCancel := context.WithTimeout(dialCtx, 3500*time.Millisecond)
		ms, perr := tun.ProbeHealth(probeCtx, dns)
		pCancel()
		if perr != nil {
			_ = tun.Close()
			p.mu.Lock()
			p.markCooldownLocked(epKey, node.ExitIP, 3*time.Minute)
			p.mu.Unlock()
			if p.onSlotOutcome != nil {
				p.onSlotOutcome(node.Candidate, node.ExitIP, false, 0, 0)
			}
			p.logf("WARN", "ручное подключение: узел %s не отвечает: %v", node.ExitIP, perr)
			return -1, fmt.Errorf("узел не отвечает: %w", perr)
		}
		if ms > 0 {
			node.TargetPingMs = ms
		}
	}

	idx := p.AttachManualSlot(node, tun)
	if idx < 0 {
		_ = tun.Close()
		return -1, errors.New("не удалось закрепить слот")
	}
	return idx, nil
}

func desiredFastSlots(target int, smartTier bool) int {
	if !smartTier || target < 3 {
		return 0
	}
	if target >= 7 {
		return 3
	}
	if target >= 5 {
		return 2
	}
	return 1
}

func desiredFastSlotsForMode(target int, smartTier, speedPriority bool) int {
	if !smartTier || target < 3 {
		return 0
	}
	if !speedPriority {
		return desiredFastSlots(target, true)
	}
	switch {
	case target >= 7:
		return 4
	case target >= 4:
		return 3
	case target == 3:
		return 2
	default:
		return 0
	}
}

func maxFastSlotsForMode(target int, smartTier, speedPriority bool) int {
	if smartTier && speedPriority && target >= 3 {
		minClean := 1
		if target >= 6 {
			minClean = 2
		}
		m := target - minClean
		if m < 1 {
			m = 1
		}
		return m
	}
	m := target / 2
	if m < 1 {
		m = 1
	}
	return m
}

// shouldProtectFastSlotFromResidential guards snappy/high-speed FAST slots against eviction by
// slow or high-RTT residential candidates and prevents transient speed-benchmark contention drops
// from replacing European low-latency FAST pipes with distant >1000 ms nodes.
func shouldProtectFastSlotFromResidential(smartTier bool, fastSlots, desiredFast, resSlots, curSpeed, curPing, candSpeed, candPing int, speedTestActive bool) bool {
	if !smartTier || resSlots < 2 {
		return false
	}
	if speedTestActive {
		return true
	}
	if curPing > 0 && curPing <= 160 && candPing > 1000 {
		return true
	}
	if fastSlots <= desiredFast && curSpeed >= 2500 && candSpeed < curSpeed {
		return true
	}
	return false
}

func isWarpTransportKind(kind string) bool {
	return strings.EqualFold(kind, "warp_masque") || strings.EqualFold(kind, "warp_awg")
}

func (p *Pool) adoptTunnel(node scanner.ProbedNode, tun transport.TransportSlot, allowUpgrade bool) bool {
	if transport.IsNil(tun) || !tun.Alive() || p.ctx.Err() != nil || p.isBlacklisted(node) || p.isDisallowedNode(node) {
		return false
	}
	epKey := node.Candidate.Endpoint()
	isCommunityFast := strings.EqualFold(node.Candidate.Source, "community") && !node.Candidate.IsCustom
	isWarpNode := isWarpTransportKind(tun.TransportKind())
	isFastNode := (strings.EqualFold(node.Reputation.Tier, "FAST") && !node.Candidate.IsCustom) || isWarpNode || isCommunityFast
	smartTier := p.smartTierRouting.Load()
	speedPriority := p.speedPriority.Load()
	isFastBronze := speedPriority && !node.Candidate.IsCustom && strings.EqualFold(node.Reputation.Tier, "BRONZE") &&
		node.SpeedKbps >= 8000 && (node.TargetPingMs == 0 || node.TargetPingMs <= 220)
	isSpeedMedia := isFastNode || isFastBronze

	p.mu.Lock()
	if p.ctx.Err() != nil || p.usedExitIPs[node.ExitIP] || (epKey != "" && p.usedEndpoints[epKey]) {
		p.mu.Unlock()
		return false
	}

	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}

	// Count current FAST/media vs clean residential slots so media nodes never crowd out the clean primary/backup slots.
	fastSlots := 0
	resSlots := 0
	cleanResSlots := 0
	hasLiveWarp := p.hasAnyWarpSlotLocked(target)
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.RLock()
		if (s.healthy || s.connecting) && s.node != nil {
			sTier := strings.ToUpper(strings.TrimSpace(s.node.Reputation.Tier))
			isSlotFast := strings.EqualFold(sTier, "FAST") && !s.node.Candidate.IsCustom
			if !isSlotFast && speedPriority && !s.node.Candidate.IsCustom && strings.EqualFold(sTier, "BRONZE") &&
				s.node.SpeedKbps >= 8000 && (s.node.TargetPingMs == 0 || s.node.TargetPingMs <= 220) {
				isSlotFast = true
			}
			if isSlotFast {
				fastSlots++
			} else {
				resSlots++
				if sTier == "GOLD" || sTier == "SILVER" || s.node.Candidate.IsCustom {
					cleanResSlots++
				}
			}
		}
		s.mu.RUnlock()
	}
	maxFastSlots := maxFastSlotsForMode(target, smartTier, speedPriority)
	minCleanSlots := 1
	if target >= 6 {
		minCleanSlots = 2
	}

	// 1. Prefer an empty, non-connecting slot (respecting FAST/media quota unless residential queue is empty).
	chosenSlot := -1
	canTakeEmpty := !isSpeedMedia || fastSlots < maxFastSlots || (resSlots == 0 && len(p.candidates) == 0)
	if canTakeEmpty {
		for i := 0; i < target; i++ {
			s := p.slots[i]
			s.mu.RLock()
			idle := !s.healthy && !s.connecting
			s.mu.RUnlock()
			if idle {
				chosenSlot = i
				break
			}
		}
	}

	// 2. If all slots are busy, only upgrade truly degraded/old slots with zero active streams (never disrupt live YouTube/downloads),
	// or reserve the dedicated Speed/Media lane for high-bandwidth / low-RTT FAST/BRONZE/WARP relays when Smart Tier Routing is active.
	if chosenSlot < 0 && allowUpgrade {
		newScore := tierScore(node.Reputation.Tier)
		newQual := scanner.QualityCompositeScore(node)
		desiredFast := desiredFastSlotsForMode(target, smartTier, speedPriority)
		needFastLane := isSpeedMedia && smartTier && fastSlots < desiredFast && (resSlots >= 2 || (speedPriority && resSlots >= 1))
		worstIdx := -1
		worstScore := 1 << 30
		worstQual := 1 << 30
		worstSpeed := 1 << 30
		worstPing := -1
		now := time.Now()
		lowRam := p.lowRamMode.Load()
		speedTestActive := p.speedTestRunning.Load()
		for i := 0; i < target; i++ {
			s := p.slots[i]
			s.mu.RLock()
			if s.healthy && s.node != nil {
				sc := tierScore(s.node.Reputation.Tier)
				qual := scanner.QualityCompositeScore(*s.node)
				curSpeed := int(s.liveSpeedKbps.Load())
				if curSpeed <= 0 {
					curSpeed = s.node.SpeedKbps
				}
				curPing := int(s.liveLatencyMs.Load())
				if curPing <= 0 {
					curPing = s.node.TargetPingMs
				}
				// Always allow replacing genuinely slow/high-RTT slots (<6000 kbps or >=220 ms on speed/lowRam) or filling
				// an empty Speed/Media lane quickly; apply the 10-minute stability guard on low-RAM TVs
				// only to already-fast low-latency slots.
				freshWindow := 45 * time.Second
				if isWarpNode && !hasLiveWarp {
					if curSpeed < 2000 {
						freshWindow = 0
					} else {
						freshWindow = 10 * time.Second
					}
				} else if needFastLane {
					if i != p.primaryIdx && (curPing >= 280 || (curSpeed > 0 && curSpeed < 3500)) {
						freshWindow = 0
					} else {
						freshWindow = 6 * time.Second
					}
				} else if lowRam && curSpeed >= 6000 && curPing < 220 {
					freshWindow = 10 * time.Minute
				}
				freshOrBusy := (!s.connectedAt.IsZero() && now.Sub(s.connectedAt) < freshWindow) || s.activeStreams.Load() > 0
				qualUpgrade := sc == newScore && newQual >= qual+300
				if lowRam && curSpeed >= 6000 && curPing < 220 {
					// Avoid churning healthy high-bandwidth tunnels on low-RAM TVs unless a FAST pipe is >=2 Mbps faster.
					qualUpgrade = isSpeedMedia && sc == newScore && node.SpeedKbps >= curSpeed+2000
				}
				slowUpgrade := curSpeed > 0 && curSpeed < 1800 && node.SpeedKbps >= 3000 && sc <= newScore
				slowPingUpgrade := curPing >= 600 && node.TargetPingMs > 0 && node.TargetPingMs*2 <= curPing && node.SpeedKbps >= 1800 && sc <= newScore
				canUpgrade := !freshOrBusy && (sc < newScore ||
					qualUpgrade ||
					slowUpgrade ||
					slowPingUpgrade ||
					(sc == newScore && curSpeed < 1000 && node.SpeedKbps >= 2500))
				// Protect low-ping / high-speed FAST Speed/Media lanes from slower or >1000 ms residential nodes
				// and freeze FAST->residential evictions while a live speed benchmark is running.
				if !isSpeedMedia && sc == 1 && shouldProtectFastSlotFromResidential(
					smartTier, fastSlots, desiredFast, resSlots, curSpeed, curPing, node.SpeedKbps, node.TargetPingMs, speedTestActive,
				) {
					canUpgrade = false
				}
				// Dedicated Speed/Media lane: keep clean residential primary/backup slots for strict sites
				// while admitting genuinely fast or low-RTT FAST/BRONZE/WARP/community relays.
				if !canUpgrade && needFastLane && !freshOrBusy && i != p.primaryIdx {
					preservesClean := sc < 3 || cleanResSlots > minCleanSlots
					fasterPipe := node.SpeedKbps >= 2500 && (curSpeed <= 0 || node.SpeedKbps >= curSpeed+1000 || curSpeed*4 <= node.SpeedKbps*3)
					closerPipe := node.SpeedKbps >= 1500 && node.TargetPingMs > 0 &&
						((node.TargetPingMs <= 240 && curPing >= 280) || (curPing >= 340 && node.TargetPingMs*2 <= curPing))
					fastLaneBootstrap := (isCommunityFast || isWarpNode) && fastSlots < desiredFast &&
						node.SpeedKbps >= 2500 && (node.TargetPingMs == 0 || node.TargetPingMs <= 260) &&
						(curPing >= 220 || curSpeed < 6000)
					if preservesClean && (fasterPipe || closerPipe || fastLaneBootstrap) {
						canUpgrade = true
					}
				}
				// In Speed Priority mode, let genuinely fast (>=7 Mbps) or crisp low-RTT pipes replace slow non-primary slots
				// (including slow GOLD slots above minCleanSlots) so 1440p/4K video never starves behind slow relays.
				if !canUpgrade && speedPriority && isSpeedMedia && !freshOrBusy && i != p.primaryIdx {
					preservesClean := sc < 3 || cleanResSlots > minCleanSlots
					fastMediaUpgrade := node.SpeedKbps >= 7000 && (curSpeed < 3500 || node.SpeedKbps >= curSpeed*2)
					nearMediaUpgrade := curPing >= 240 && node.TargetPingMs > 0 && node.TargetPingMs <= 160 && node.SpeedKbps >= 5000
					if preservesClean && (fastMediaUpgrade || nearMediaUpgrade) {
						canUpgrade = true
					}
				}
				// High-speed WARP / verified community VLESS/HY2 can also upgrade slow BRONZE (when >=3 residential slots exist)
				// or slower existing FAST slots (without ever evicting healthy GOLD/SILVER residential slots outside Speed Priority).
				if !canUpgrade && isFastNode && (isWarpNode || isCommunityFast) && !freshOrBusy && i != p.primaryIdx {
					if sc == 2 && resSlots >= 3 && fastSlots < maxFastSlots && node.SpeedKbps >= 3000 && (curSpeed < 2200 || node.SpeedKbps >= curSpeed+1500) {
						canUpgrade = true
					} else if sc == 1 && (node.SpeedKbps >= curSpeed*3/2 && node.SpeedKbps >= curSpeed+1500 || (node.TargetPingMs > 0 && node.TargetPingMs <= 120 && curPing >= 240 && node.SpeedKbps >= 2500)) {
						canUpgrade = true
					}
				}
				// Protect primary slot and healthy GOLD slots (sc >= 4) from being replaced by a WARP node
				// when clean residential slots are not comfortably above minimum or another non-GOLD slot exists.
				if isWarpNode && (i == p.primaryIdx || (sc >= 4 && cleanResSlots <= minCleanSlots+1)) {
					canUpgrade = false
				}
				if i == p.youtubeSlotIdx && sc >= newScore && node.SpeedKbps <= curSpeed && (curPing < 600 || node.TargetPingMs >= curPing) {
					canUpgrade = false
				}
				if canUpgrade {
					if needFastLane || (speedPriority && isSpeedMedia) {
						// Replace the slowest (tie-break highest-RTT) non-primary slot for the Speed/Media lane;
						// for WARP nodes, prefer evicting non-GOLD slots (sc < 4) before ever touching GOLD.
						preferThis := worstIdx < 0
						if !preferThis && isWarpNode {
							curIsNonGold := sc < 4
							worstIsNonGold := worstScore < 4
							if curIsNonGold && !worstIsNonGold {
								preferThis = true
							} else if curIsNonGold == worstIsNonGold {
								preferThis = curSpeed < worstSpeed || (curSpeed == worstSpeed && curPing > worstPing)
							}
						} else if !preferThis {
							preferThis = curSpeed < worstSpeed || (curSpeed == worstSpeed && curPing > worstPing)
						}
						if preferThis {
							worstIdx = i
							worstScore = sc
							worstSpeed = curSpeed
							worstPing = curPing
						}
					} else if worstIdx < 0 || sc < worstScore || (sc == worstScore && qual < worstQual) {
						worstIdx = i
						worstScore = sc
						worstQual = qual
					}
				}
			}
			s.mu.RUnlock()
		}
		if worstIdx >= 0 {
			chosenSlot = worstIdx
		}
	}

	if chosenSlot < 0 {
		// All slots are already healthy with equal or better tier -> enqueue as warm backup.
		p.enqueueCandidateLocked(node)
		p.mu.Unlock()
		return false
	}

	s := p.slots[chosenSlot]
	var oldTun transport.TransportSlot
	var oldNode *scanner.ProbedNode

	s.mu.Lock()
	oldTun = s.tun
	oldNode = s.node
	s.tun = tun
	s.node = &node
	s.connecting = false
	s.healthy = true
	s.connectedAt = time.Now()
	s.lastError = ""
	s.consecFails.Store(0)
	s.liveHealthFails.Store(0)
	s.liveLatencyMs.Store(int32(node.TargetPingMs))
	s.minLatencyMs.Store(0)
	s.congestedUntilUnix.Store(0)
	s.liveJitterMs.Store(0)
	s.liveProbeCount.Store(0)
	s.liveSpeedKbps.Store(int32(node.SpeedKbps))
	needListener := s.proxyLn == nil && p.onSlotProxy != nil
	port := s.localPort
	s.mu.Unlock()

	if p.onSlotOutcome != nil {
		p.onSlotOutcome(node.Candidate, node.ExitIP, true, node.TargetPingMs, node.SpeedKbps)
	}

	if oldNode != nil {
		delete(p.usedExitIPs, oldNode.ExitIP)
		delete(p.usedEndpoints, oldNode.Candidate.Endpoint())
	}
	p.usedExitIPs[node.ExitIP] = true
	if epKey != "" {
		p.usedEndpoints[epKey] = true
	}

	// Auto-promote to primary if current primary is unhealthy OR this is a GOLD upgrade over non-GOLD primary.
	shouldPromote := false
	if p.primaryIdx < 0 || p.primaryIdx >= target {
		shouldPromote = true
	} else {
		cur := p.slots[p.primaryIdx]
		cur.mu.RLock()
		curHealthy := cur.healthy && cur.tun != nil && cur.tun.Alive()
		curScore := 0
		if cur.node != nil {
			curScore = tierScore(cur.node.Reputation.Tier)
		}
		cur.mu.RUnlock()
		if !curHealthy || (tierScore(node.Reputation.Tier) > curScore && curScore < 4) {
			shouldPromote = true
		}
	}
	if shouldPromote {
		p.primaryIdx = chosenSlot
	}
	p.mu.Unlock()

	if oldTun != nil {
		if oldTun.Alive() {
			p.closeTunnelAfterDrain(oldTun, p.drainDurationDefault())
		} else {
			_ = oldTun.Close()
			if p.onSlotClosed != nil {
				go p.onSlotClosed(chosenSlot)
			}
		}
	}

	if needListener {
		ln, lnErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if lnErr == nil {
			s.mu.Lock()
			s.proxyLn = ln
			s.mu.Unlock()
			go p.onSlotProxy(ln, chosenSlot)
		}
	}

	p.logf("INFO", "слот %d ГОТОВ (перехват туннеля, %d мс): exit=%s (%s, %s) tunnel=%s :%d [%s %d/5]",
		chosenSlot+1, node.TargetPingMs, node.ExitIP, node.ExitCountryCC, node.ExitISP, transport.LocalIPString(tun), port, node.Reputation.Tier, node.Reputation.CleanCount)
	return true
}

// TargetSlots returns the active max slot limit configured on this pool.
func (p *Pool) TargetSlots() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.maxSlots > len(p.slots) {
		return len(p.slots)
	}
	return p.maxSlots
}

// IsSpeedTestRunning reports whether a live multi-slot speed benchmark is currently in progress.
func (p *Pool) IsSpeedTestRunning() bool {
	return p.speedTestRunning.Load()
}

// RaceWarmCandidates concurrently races top cached/queued candidates so the fastest responding
// node takes Slot 0 immediately (near-zero Telegram/YouTube startup & network handoff delay).
func (p *Pool) RaceWarmCandidates(nodes []scanner.ProbedNode, concurrency int, onFirstReady func()) {
	p.raceWarm(nodes, concurrency, false, onFirstReady)
}

// RaceWarmUpgrade concurrently dials clean cached nodes (e.g. GOLD/SILVER) and upgrades only
// idle lower-tier or slow slots via Make-Before-Break without tearing down active streams.
func (p *Pool) RaceWarmUpgrade(nodes []scanner.ProbedNode, concurrency int) {
	p.raceWarm(nodes, concurrency, true, nil)
}

// RaceWarmUpgradeWithFirstReady behaves like RaceWarmUpgrade and signals onFirstReady once
// the first healthy upgraded tunnel is adopted into the pool (used for Make-Before-Break handovers).
func (p *Pool) RaceWarmUpgradeWithFirstReady(nodes []scanner.ProbedNode, concurrency int, onFirstReady func()) {
	p.raceWarm(nodes, concurrency, true, onFirstReady)
}

func (p *Pool) raceWarm(nodes []scanner.ProbedNode, concurrency int, allowUpgrade bool, onFirstReady func()) {
	if len(nodes) == 0 || p.ctx.Err() != nil {
		return
	}
	if concurrency <= 0 {
		concurrency = 6
	}
	if concurrency > len(nodes) {
		concurrency = len(nodes)
	}
	p.mu.RLock()
	dns := append([]netip.Addr(nil), p.dnsServers...)
	p.mu.RUnlock()
	prof, _ := p.deviceProfile.Load().(string)

	var firstCalled atomic.Bool
	var localFails atomic.Int32
	sem := make(chan struct{}, concurrency)
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		var rwg sync.WaitGroup
	raceLoop:
		for _, cand := range nodes {
			if p.ctx.Err() != nil || localFails.Load() >= 2 {
				break
			}
			if isNonOVPNModularNode(cand) || p.isBlacklisted(cand) || p.isDisallowedNode(cand) {
				continue
			}
			p.mu.RLock()
			alreadyUsed := p.usedExitIPs[cand.ExitIP] || (cand.Candidate.Endpoint() != "" && p.usedEndpoints[cand.Candidate.Endpoint()])
			p.mu.RUnlock()
			if alreadyUsed {
				continue
			}
			if !allowUpgrade {
				_, _, healthyCnt, _, _, _ := p.Snapshot()
				if healthyCnt >= p.TargetSlots() {
					p.enqueueCandidate(cand)
					continue
				}
			}
			select {
			case <-p.ctx.Done():
				break raceLoop
			case sem <- struct{}{}:
			}
			rwg.Add(1)
			go func(n scanner.ProbedNode) {
				defer rwg.Done()
				defer func() { <-sem }()
				if p.ctx.Err() != nil || localFails.Load() >= 2 {
					return
				}
				tun, err := ovpn.Start(p.ctx, ovpn.DialOptions{
					OVPNRaw:           n.Candidate.OVPNRaw,
					DNSServers:        dns,
					DialTimeout:       4500 * time.Millisecond,
					KeepaliveInterval: keepaliveForProfile(prof),
					SkipCertVerify:    true,
					DPIStrategy:       n.DPIStrategy,
				})
				if err != nil {
					if isLocalNetworkError(err, p.healthyCountApprox() == 0) || !p.deviceOnline.Load() {
						localFails.Add(1)
						p.recordLocalNetFailure(n, -1, err)
						return
					}
					if p.onSlotOutcome != nil {
						p.onSlotOutcome(n.Candidate, n.ExitIP, false, 0, 0)
					}
					return
				}
				p.localNetBackoffUntil.Store(0)
				p.localNetErrCount.Store(0)
				// Verify cached warm tunnel actually passes packets before grabbing Slot #1 (eliminates SoftEther zombies).
				probeCtx, probeCancel := context.WithTimeout(p.ctx, 2500*time.Millisecond)
				ms, perr := tun.ProbeHealth(probeCtx, dns)
				probeCancel()
				if perr != nil {
					_ = tun.Close()
					if p.deviceOnline.Load() && !isLocalNetworkError(perr, p.healthyCountApprox() == 0) && p.onSlotOutcome != nil {
						p.onSlotOutcome(n.Candidate, n.ExitIP, false, 0, 0)
					}
					return
				}
				if ms > 0 {
					n.TargetPingMs = ms
				}
				adopted := false
				if p.ctx.Err() == nil {
					if allowUpgrade {
						adopted = p.AdoptLiveTunnel(n, tun)
					} else {
						adopted = p.AdoptIdleTunnel(n, tun)
					}
				}
				if !adopted {
					_ = tun.Close()
					p.enqueueCandidate(n)
					return
				}
				if onFirstReady != nil && firstCalled.CompareAndSwap(false, true) {
					onFirstReady()
				}
			}(cand)
		}
		rwg.Wait()
	}()
}

func (p *Pool) enqueueCandidate(node scanner.ProbedNode) {
	p.mu.Lock()
	p.enqueueCandidateLocked(node)
	p.mu.Unlock()
}

// HasDedicatedNoAdsYouTubeSlot reports whether an active, healthy slot (shadow or main) terminates in an ad-free YouTube country.
func (p *Pool) HasDedicatedNoAdsYouTubeSlot() bool {
	p.mu.RLock()
	shadow := p.shadowYTSlot
	ytIdx := p.youtubeSlotIdx
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	slots := append([]*slot(nil), p.slots[:target]...)
	p.mu.RUnlock()

	if shadow != nil {
		shadow.mu.RLock()
		ok := shadow.healthy && shadow.tun != nil && shadow.tun.Alive() && shadow.node != nil && split.IsNoAdsYouTubeCountry(shadow.node.ExitCountryCC)
		shadow.mu.RUnlock()
		if ok {
			return true
		}
	}
	if ytIdx >= 0 && ytIdx < len(slots) {
		s := slots[ytIdx]
		s.mu.RLock()
		ok := s.healthy && s.tun != nil && s.tun.Alive() && s.node != nil && split.IsNoAdsYouTubeCountry(s.node.ExitCountryCC)
		s.mu.RUnlock()
		if ok {
			return true
		}
	}
	for _, s := range slots {
		s.mu.RLock()
		ok := s.healthy && s.tun != nil && s.tun.Alive() && s.node != nil && split.IsNoAdsYouTubeCountry(s.node.ExitCountryCC)
		s.mu.RUnlock()
		if ok {
			return true
		}
	}
	return false
}

// ResetYouTubePin clears the currently pinned YouTube main-pool slot and immediately picks
// the optimal slot for the active YouTube mode (4K speed vs No-Ads).
func (p *Pool) ResetYouTubePin(preferNoAds bool) (int, bool) {
	if p == nil {
		return -1, false
	}
	p.mu.Lock()
	p.youtubeSlotIdx = -1
	p.mu.Unlock()
	return p.PinBestExistingYouTubeSlot(preferNoAds)
}

// PinBestExistingYouTubeSlot selects the best currently healthy slot for YouTube traffic immediately
// so YouTube starts with zero wait while any dedicated No-Ads hunt runs in the background.
func (p *Pool) PinBestExistingYouTubeSlot(preferNoAds bool) (int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	smartTier := p.smartTierRouting.Load()
	nowUnix := time.Now().Unix()
	bestIdx := -1
	bestScore := -1 << 29
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.RLock()
		ok := s.healthy && s.tun != nil && s.tun.Alive() && s.node != nil
		var cc, tier, proto, source string
		var pingMs, speedKbps int
		var isCustom, adFreeYT bool
		if ok {
			cc = s.node.ExitCountryCC
			tier = s.node.Reputation.Tier
			proto = s.node.Candidate.Proto
			source = s.node.Candidate.Source
			isCustom = s.node.Candidate.IsCustom
			adFreeYT = s.node.AdFreeYT
			pingMs = s.node.TargetPingMs
			speedKbps = s.node.SpeedKbps
		}
		tun := s.tun
		s.mu.RUnlock()
		if !ok {
			continue
		}
		if lp := int(s.liveLatencyMs.Load()); lp > 0 {
			pingMs = lp
		}
		if ttfb := int(s.liveDialTTFBMs.Load()); ttfb > 0 && (pingMs == 0 || ttfb > pingMs*2) {
			pingMs = (pingMs + ttfb) / 2
		}
		if ls := int(s.liveSpeedKbps.Load()); ls > 0 {
			speedKbps = ls
		}
		isWarpSlot := tun != nil && isWarpTransportKind(tun.TransportKind())
		isCommunitySlot := strings.EqualFold(source, "community") && !isCustom
		isFastSlot := strings.EqualFold(tier, "FAST") || isWarpSlot || isCommunitySlot
		hasUDPAccel := false
		if tel, okTel := transport.AsTelemetry(tun); okTel && tel.UDPAccelReady() {
			hasUDPAccel = true
		}
		congested := s.congestedUntilUnix.Load() > nowUnix
		sc := scoreYouTubeCandidate(
			tier, proto, speedKbps, pingMs, int(s.liveJitterMs.Load()), slotQueueDelayMs(s),
			int64(s.consecFails.Load()), cc, adFreeYT, smartTier, isFastSlot, hasUDPAccel,
			congested, preferNoAds, isLowJitterModernProto(proto, tun),
		)
		if sc > bestScore {
			bestScore = sc
			bestIdx = i
		}
	}
	if bestIdx >= 0 {
		p.youtubeSlotIdx = bestIdx
		return bestIdx, true
	}
	return -1, false
}

// AdoptYouTubeTunnel stores a verified, full-YouTube (googlevideo.com) tunnel inside the
// isolated Shadow YouTube slot (ShadowSlotIndex=99), NEVER occupying main pool slots and NEVER
// leaking Russian or YouTube-only IPs into general/Telegram/social/AI traffic.
func (p *Pool) AdoptYouTubeTunnel(node scanner.ProbedNode, tun transport.TransportSlot) bool {
	if transport.IsNil(tun) || !tun.Alive() || p.ctx.Err() != nil || p.isBlacklisted(node) {
		return false
	}

	p.mu.Lock()
	if p.ctx.Err() != nil {
		p.mu.Unlock()
		return false
	}
	if p.shadowYTSlot == nil {
		p.shadowYTSlot = &slot{index: ShadowSlotIndex}
	}
	shadow := p.shadowYTSlot
	p.mu.Unlock()

	shadow.mu.Lock()
	oldTun := shadow.tun
	oldNode := shadow.node
	oldConnAt := shadow.connectedAt
	shadow.tun = tun
	shadow.node = &node
	shadow.connecting = false
	shadow.healthy = true
	shadow.connectedAt = time.Now()
	shadow.lastError = ""
	shadow.consecFails.Store(0)
	shadow.liveHealthFails.Store(0)
	shadow.liveLatencyMs.Store(int32(node.TargetPingMs))
	shadow.liveJitterMs.Store(0)
	shadow.liveProbeCount.Store(0)
	shadow.liveSpeedKbps.Store(int32(node.SpeedKbps))
	shadow.mu.Unlock()

	if oldNode != nil && !oldConnAt.IsZero() && p.onSlotUptime != nil {
		if up := uint64(time.Since(oldConnAt).Seconds()); up >= 15 {
			p.onSlotUptime(oldNode.Candidate.Endpoint(), up)
		}
	}
	if p.onSlotOutcome != nil {
		p.onSlotOutcome(node.Candidate, node.ExitIP, true, node.TargetPingMs, node.SpeedKbps)
	}
	if oldTun != nil {
		otx, orx := oldTun.Stats()
		p.retiredShadowTx.Add(otx)
		p.retiredShadowRx.Add(orx)
		if oldTun.Alive() {
			// Let already-playing YouTube video/chunk downloads drain cleanly without mid-stream stutter;
			// new requests immediately route over the newly promoted Shadow slot, and Pool.Close cancels the wait.
			ytDrain := 25 * time.Second
			if p.lowRamMode.Load() {
				ytDrain = 15 * time.Second
			}
			p.closeTunnelAfterDrain(oldTun, ytDrain)
		} else {
			_ = oldTun.Close()
			if p.onSlotClosed != nil {
				go p.onSlotClosed(ShadowSlotIndex)
			}
		}
	}

	p.logf("INFO", "теневой YouTube-слот активирован: exit=%s (%s, %d kbps, %d мс)",
		node.ExitIP, node.ExitCountryCC, node.SpeedKbps, node.TargetPingMs)
	return true
}

// IsSlotAdFreeYouTube reports whether slotIdx is healthy and points to an unmonetized / verified ad-free YouTube exit.
func (p *Pool) IsSlotAdFreeYouTube(slotIdx int) bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	var s *slot
	if slotIdx == ShadowSlotIndex {
		s = p.shadowYTSlot
	} else if slotIdx >= 0 && slotIdx < len(p.slots) {
		s = p.slots[slotIdx]
	}
	p.mu.RUnlock()
	if s == nil {
		return false
	}
	s.mu.RLock()
	ok := s.healthy && s.tun != nil && s.tun.Alive() && s.node != nil &&
		(s.node.AdFreeYT || split.IsNoAdsYouTubeCountry(s.node.ExitCountryCC))
	s.mu.RUnlock()
	return ok
}

// YouTubeSlotProto returns the protocol badge of the active Shadow YouTube slot or fallback slot.
func (p *Pool) YouTubeSlotProto() string {
	if p == nil {
		return ""
	}
	p.mu.RLock()
	shadow := p.shadowYTSlot
	idx := p.youtubeSlotIdx
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	var s *slot
	if idx >= 0 && idx < target {
		s = p.slots[idx]
	}
	p.mu.RUnlock()

	if shadow != nil {
		shadow.mu.RLock()
		var proto string
		if shadow.healthy && shadow.tun != nil && shadow.tun.Alive() && shadow.node != nil {
			proto = shadow.node.Candidate.Proto
		}
		shadow.mu.RUnlock()
		if proto != "" {
			return proto
		}
	}
	if s == nil {
		return ""
	}
	s.mu.RLock()
	var proto string
	if s.healthy && s.tun != nil && s.tun.Alive() && s.node != nil {
		proto = s.node.Candidate.Proto
	}
	s.mu.RUnlock()
	return proto
}

// ClearShadowYouTube tears down the isolated Shadow YouTube slot safely (e.g. if blocked or stale).
func (p *Pool) ClearShadowYouTube() {
	p.mu.RLock()
	shadow := p.shadowYTSlot
	p.mu.RUnlock()
	if shadow == nil {
		return
	}
	shadow.mu.Lock()
	tun := shadow.tun
	oldNode := shadow.node
	oldConnAt := shadow.connectedAt
	shadow.tun = nil
	shadow.node = nil
	shadow.healthy = false
	shadow.connecting = false
	shadow.connectedAt = time.Time{}
	shadow.mu.Unlock()
	if oldNode != nil && !oldConnAt.IsZero() && p.onSlotUptime != nil {
		if up := uint64(time.Since(oldConnAt).Seconds()); up >= 15 {
			p.onSlotUptime(oldNode.Candidate.Endpoint(), up)
		}
	}
	if tun != nil {
		otx, orx := tun.Stats()
		p.retiredShadowTx.Add(otx)
		p.retiredShadowRx.Add(orx)
		_ = tun.Close()
	}
	if p.onSlotClosed != nil {
		cb := p.onSlotClosed
		idx := shadow.index
		go cb(idx)
	}
}

// YouTubeSlotInfo returns live status metadata for the isolated Shadow YouTube slot (if active)
// or the currently pinned fast fallback slot from the main pool.
func (p *Pool) YouTubeSlotInfo() (slotIdx int, exitIP, cc string, speedKbps, latencyMs int, noAds, isShadow, ok bool) {
	p.mu.RLock()
	shadow := p.shadowYTSlot
	idx := p.youtubeSlotIdx
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	var s *slot
	if idx >= 0 && idx < target {
		s = p.slots[idx]
	}
	p.mu.RUnlock()

	if shadow != nil {
		shadow.mu.RLock()
		shOK := shadow.healthy && shadow.tun != nil && shadow.tun.Alive() && shadow.node != nil
		var shAdFree bool
		if shOK {
			exitIP = shadow.node.ExitIP
			cc = shadow.node.ExitCountryCC
			speedKbps = shadow.node.SpeedKbps
			latencyMs = shadow.node.TargetPingMs
			shAdFree = shadow.node.AdFreeYT
		}
		shadow.mu.RUnlock()
		if shOK {
			if ls := int(shadow.liveSpeedKbps.Load()); ls > 0 {
				speedKbps = ls
			}
			if lp := int(shadow.liveLatencyMs.Load()); lp > 0 {
				latencyMs = lp
			}
			return ShadowSlotIndex, exitIP, cc, speedKbps, latencyMs, shAdFree, true, true
		}
	}

	if s == nil {
		return -1, "", "", 0, 0, false, false, false
	}
	s.mu.RLock()
	healthy := s.healthy && s.tun != nil && s.tun.Alive() && s.node != nil
	var slotAdFree bool
	if healthy {
		exitIP = s.node.ExitIP
		cc = s.node.ExitCountryCC
		speedKbps = s.node.SpeedKbps
		latencyMs = s.node.TargetPingMs
		slotAdFree = s.node.AdFreeYT
	}
	s.mu.RUnlock()
	if !healthy {
		return -1, "", "", 0, 0, false, false, false
	}
	if ls := int(s.liveSpeedKbps.Load()); ls > 0 {
		speedKbps = ls
	}
	if lp := int(s.liveLatencyMs.Load()); lp > 0 {
		latencyMs = lp
	}
	return idx, exitIP, cc, speedKbps, latencyMs, slotAdFree, false, true
}

// AddLiveCandidate dials a cached/queued candidate into an empty slot (used for warm cache startup).
// Reserves the slot under lock (s.connecting = true) BEFORE spawning goroutines so batch calls
// cleanly fan out across slots 0..maxSlots-1 instead of racing for slot 0!
func (p *Pool) AddLiveCandidate(node scanner.ProbedNode) {
	if p.isBlacklisted(node) || p.isDisallowedNode(node) {
		return
	}
	epKey := node.Candidate.Endpoint()

	p.mu.Lock()
	if p.usedExitIPs[node.ExitIP] || (epKey != "" && p.usedEndpoints[epKey]) {
		p.mu.Unlock()
		return
	}
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	type claimedTask struct {
		idx  int
		gen  uint64
		node scanner.ProbedNode
	}
	var chosenTask *claimedTask
	now := time.Now()
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.Lock()
		idle := !s.healthy && !s.connecting
		if idle {
			s.connectGen++
			gen := s.connectGen
			s.connecting = true
			s.connectingSince = now
			s.lastError = ""
			nodeCopy := node
			s.node = &nodeCopy
			chosenTask = &claimedTask{idx: i, gen: gen, node: nodeCopy}
		}
		s.mu.Unlock()
		if chosenTask != nil {
			break
		}
	}
	if chosenTask != nil {
		p.usedExitIPs[node.ExitIP] = true
		if epKey != "" {
			p.usedEndpoints[epKey] = true
		}
		p.mu.Unlock()
		go p.connectSlotPreclaimed(chosenTask.idx, chosenTask.node, 2, chosenTask.gen)
		return
	}
	p.enqueueCandidateLocked(node)
	p.mu.Unlock()
}

// ConnectNode connects (or switches primary to) a specific user-chosen probed node immediately.
func (p *Pool) ConnectNode(node scanner.ProbedNode) {
	if p.isBlacklisted(node) {
		return
	}
	epKey := node.Candidate.Endpoint()

	p.mu.Lock()
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	// If this node is already healthy in a slot, just switch primary to it!
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.RLock()
		match := s.healthy && s.node != nil && (s.node.ExitIP == node.ExitIP || s.node.Candidate.Endpoint() == epKey)
		s.mu.RUnlock()
		if match {
			p.primaryIdx = i
			p.mu.Unlock()
			p.logf("INFO", "основной слот переключён на уже активный слот %d (%s)", i+1, node.ExitIP)
			return
		}
	}

	chosen := -1
	var chosenGen uint64
	now := time.Now()
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.Lock()
		idle := !s.healthy && !s.connecting
		if idle {
			s.connectGen++
			chosenGen = s.connectGen
			s.connecting = true
			s.connectingSince = now
			s.lastError = ""
			nodeCopy := node
			s.node = &nodeCopy
			chosen = i
		}
		s.mu.Unlock()
		if chosen >= 0 {
			break
		}
	}
	if chosen < 0 {
		chosen = (p.primaryIdx + 1) % target
		p.closeSlotLocked(p.slots[chosen])
		nodeCopy := node
		chosenGen = p.claimSlotLocked(p.slots[chosen], &nodeCopy, now)
	}
	p.usedExitIPs[node.ExitIP] = true
	if epKey != "" {
		p.usedEndpoints[epKey] = true
	}
	p.mu.Unlock()

	go func(slotIdx int, n scanner.ProbedNode, gen uint64) {
		if p.connectSlotOnce(slotIdx, n, true, gen) {
			_ = p.SelectSlot(slotIdx)
		}
	}(chosen, node, chosenGen)
}

// PruneDisallowedCountries closes slots whose ExitCountryCode no longer matches updated country filters.
func (p *Pool) PruneDisallowedCountries(allowed, excluded []string) {
	allowSet := toUpperSet(allowed)
	exclSet := toUpperSet(excluded)
	if len(allowSet) == 0 && len(exclSet) == 0 {
		return
	}

	p.mu.Lock()
	for _, s := range p.slots {
		s.mu.RLock()
		var cc string
		if s.node != nil {
			cc = strings.ToUpper(strings.TrimSpace(s.node.ExitCountryCC))
		}
		s.mu.RUnlock()
		if cc == "" {
			continue
		}
		disallow := false
		if len(allowSet) > 0 {
			if _, ok := allowSet[cc]; !ok {
				disallow = true
			}
		}
		if _, banned := exclSet[cc]; banned {
			disallow = true
		}
		if disallow {
			p.closeSlotLocked(s)
		}
	}
	// Also prune backup queue.
	kept := make([]scanner.ProbedNode, 0, len(p.candidates))
	for _, n := range p.candidates {
		cc := strings.ToUpper(strings.TrimSpace(n.ExitCountryCC))
		if len(allowSet) > 0 {
			if _, ok := allowSet[cc]; !ok {
				continue
			}
		}
		if _, banned := exclSet[cc]; banned {
			continue
		}
		kept = append(kept, n)
	}
	p.candidates = kept
	p.mu.Unlock()

	p.ensureHealthyPrimary()
}

func (p *Pool) enqueueCandidateLocked(node scanner.ProbedNode) {
	if node.ExitIP == "" || p.isBlacklisted(node) || p.isDisallowedNode(node) {
		return
	}
	for i, existing := range p.candidates {
		if existing.ExitIP == node.ExitIP {
			if tierScore(node.Reputation.Tier) >= tierScore(existing.Reputation.Tier) {
				p.candidates[i] = node
			}
			return
		}
	}
	p.candidates = append(p.candidates, node)
	sortCandidatesForMode(p.candidates, p.speedPriority.Load())
	if len(p.candidates) > 200 {
		p.candidates = p.candidates[:200]
	}
}

func sortCandidates(nodes []scanner.ProbedNode) {
	sortCandidatesForMode(nodes, false)
}

func sortCandidatesForMode(nodes []scanner.ProbedNode, speedPriority bool) {
	if !speedPriority {
		sort.Slice(nodes, func(i, j int) bool {
			si, sj := tierScore(nodes[i].Reputation.Tier), tierScore(nodes[j].Reputation.Tier)
			if si != sj {
				return si > sj
			}
			qi, qj := scanner.QualityCompositeScore(nodes[i]), scanner.QualityCompositeScore(nodes[j])
			if qi != qj {
				return qi > qj
			}
			return nodes[i].TargetPingMs < nodes[j].TargetPingMs
		})
		return
	}
	// Speed Priority mode: first reserve top 2 clean GOLD/SILVER nodes (primary + backup for StrictClean),
	// then rank all remaining candidates (FAST, fast BRONZE, GOLD, SILVER) primarily by speed & low RTT.
	sort.Slice(nodes, func(i, j int) bool {
		fi, fj := speedPriorityFitness(nodes[i]), speedPriorityFitness(nodes[j])
		if fi != fj {
			return fi > fj
		}
		return nodes[i].TargetPingMs < nodes[j].TargetPingMs
	})
	topClean := make([]int, 0, 2)
	for idx, n := range nodes {
		t := strings.ToUpper(strings.TrimSpace(n.Reputation.Tier))
		if (t == "GOLD" || (t == "SILVER" && (n.Reputation.CleanCount >= 4 || (n.Reputation.TotalCount == 0 && n.Reputation.FunctionalOK)))) && !strings.EqualFold(n.Candidate.Source, "community") {
			topClean = append(topClean, idx)
			if len(topClean) >= 2 {
				break
			}
		}
	}
	if len(topClean) > 0 {
		usedClean := make(map[int]bool, len(topClean))
		reordered := make([]scanner.ProbedNode, 0, len(nodes))
		for _, idx := range topClean {
			usedClean[idx] = true
			reordered = append(reordered, nodes[idx])
		}
		for idx, n := range nodes {
			if !usedClean[idx] {
				reordered = append(reordered, n)
			}
		}
		copy(nodes, reordered)
	}
}

func speedPriorityFitness(n scanner.ProbedNode) int {
	score := n.SpeedKbps
	if n.TargetPingMs > 0 {
		if n.TargetPingMs <= 160 {
			score += 1500
		} else if n.TargetPingMs > 260 {
			score -= (n.TargetPingMs - 260) * 35
		}
	}
	switch strings.ToUpper(strings.TrimSpace(n.Reputation.Tier)) {
	case "GOLD":
		score += 800
	case "SILVER":
		score += 400
	case "FAST":
		score += 300
	}
	return score
}

// StartAutoHeal launches the background watchdog (every 3s for slot replacement + every 24s for active in-tunnel RTT probing).
func (p *Pool) StartAutoHeal() {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		ticks := 0
		for {
			select {
			case <-p.ctx.Done():
				return
			case <-ticker.C:
				ticks++
				prof, _ := p.deviceProfile.Load().(string)
				screenOn := p.screenOn.Load()
				idleSec := time.Now().Unix() - p.lastActivityUnix.Load()
				standbyIdle := !screenOn && prof != "tv" && idleSec > 90
				if standbyIdle {
					// Keep 1-2 primary slots alive in Standby-Idle without waking secondary slots or probing.
					p.checkAndHealSlotsLimit(2)
					continue
				}
				p.checkAndHealSlots()
				probeEvery := 8 // ~24s default
				if p.lowRamMode.Load() {
					probeEvery = 14 // ~42s on low-RAM Android TV to minimize idle memory/CPU churn
				} else if prof == "tv" {
					probeEvery = 7 // ~21s on AC/TV
				}
				if ticks%probeEvery == 0 {
					// Save mobile battery by letting Wi-Fi/cellular radios stay in power-save/RRC_IDLE
					// when screen is off & no traffic flows.
					if prof != "tv" && !screenOn && idleSec > 45 {
						continue
					}
					go p.ProbeActiveSlots(false)
				}
				// Every ~60s check whether an aging slot is approaching SoftEther's ~60m reneg-sec
				// and proactively swap it via Make-Before-Break without dropping traffic.
				if ticks%20 == 0 && (screenOn || prof == "tv") {
					p.maybeProactiveRefreshAgingSlot()
				}
			}
		}
	}()
}

// closeTunnelAfterDrain retains a replaced live tunnel in the bounded draining registry so
// in-flight TCP/L3 NAT flows finish smoothly, exiting early once idle for 6s (2 consecutive 3s windows)
// or when maxDrain / !Alive() / Pool.Close() triggers.
func (p *Pool) closeTunnelAfterDrain(tun transport.TransportSlot, maxDrain time.Duration) {
	if transport.IsNil(tun) {
		return
	}
	tunID := tun.ID()
	p.mu.RLock()
	onDrained := p.onTunnelDrained
	p.mu.RUnlock()

	if !tun.Alive() || p.ctx.Err() != nil {
		_ = tun.Close()
		if onDrained != nil && tunID != 0 {
			onDrained(tunID)
		}
		return
	}
	if maxDrain <= 0 {
		maxDrain = p.drainDurationDefault()
	}
	maxDraining := 4
	if p.lowRamMode.Load() {
		maxDraining = 2
	}
	var evictedOld []transport.TransportSlot
	p.drainMu.Lock()
	if p.drainingTuns == nil {
		p.drainingTuns = make(map[uint64]transport.TransportSlot)
	}
	for len(p.drainingOrder) >= maxDraining {
		oldID := p.drainingOrder[0]
		p.drainingOrder = p.drainingOrder[1:]
		if ot, ok := p.drainingTuns[oldID]; ok {
			delete(p.drainingTuns, oldID)
			evictedOld = append(evictedOld, ot)
		}
	}
	p.drainingTuns[tunID] = tun
	p.drainingOrder = append(p.drainingOrder, tunID)
	p.drainMu.Unlock()

	for _, ot := range evictedOld {
		go func(old transport.TransportSlot) {
			oid := old.ID()
			_ = old.Close()
			if onDrained != nil && oid != 0 {
				onDrained(oid)
			}
		}(ot)
	}

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		deadline := time.Now().Add(maxDrain)
		prevTx, prevRx := tun.Stats()
		idleWindows := 0
		pollDur := 3 * time.Second
		if maxDrain < pollDur {
			pollDur = maxDrain
		}
		ticker := time.NewTicker(pollDur)
		defer ticker.Stop()

	waitLoop:
		for tun.Alive() && time.Now().Before(deadline) {
			select {
			case <-p.ctx.Done():
				break waitLoop
			case <-tun.Done():
				break waitLoop
			case <-ticker.C:
				curTx, curRx := tun.Stats()
				if curTx == prevTx && curRx == prevRx {
					idleWindows++
					if idleWindows >= 2 {
						break waitLoop
					}
				} else {
					prevTx, prevRx = curTx, curRx
					idleWindows = 0
				}
			}
		}

		p.drainMu.Lock()
		_, stillListed := p.drainingTuns[tunID]
		if stillListed {
			delete(p.drainingTuns, tunID)
			for i, id := range p.drainingOrder {
				if id == tunID {
					p.drainingOrder = append(p.drainingOrder[:i], p.drainingOrder[i+1:]...)
					break
				}
			}
		}
		p.drainMu.Unlock()

		_ = tun.Close()
		if onDrained != nil && tunID != 0 {
			onDrained(tunID)
		}
	}()
}

func (p *Pool) closeSlotDrainingLocked(s *slot) {
	tun, prevCancel, uptimeFn := p.detachSlotLocked(s)
	if prevCancel != nil {
		prevCancel()
	}
	if uptimeFn != nil {
		go uptimeFn()
	}
	if tun != nil {
		if tun.Alive() && p.ctx.Err() == nil {
			p.closeTunnelAfterDrain(tun, p.drainDurationDefault())
		} else {
			go func(t transport.TransportSlot) {
				_ = t.Close()
			}(tun)
		}
	}
}

// RefreshAgingSlotsAfterWake bypasses the proactive-refresh throttle after deep Doze sleep
// so tunnels older than 50 minutes are immediately swapped via Make-Before-Break.
func (p *Pool) RefreshAgingSlotsAfterWake() {
	p.lastProactiveRefresh.Store(0)
	p.maybeProactiveRefreshAgingSlot()
}

// maybeProactiveRefreshAgingSlot picks the oldest healthy slot older than 50 minutes
// (before SoftEther's typical 60-minute OpenVPN key renegotiation) and dials a clean
// replacement in the background using Make-Before-Break. If dialing fails, the existing
// healthy slot stays untouched.
func (p *Pool) maybeProactiveRefreshAgingSlot() {
	if p.ctx.Err() != nil {
		return
	}
	const maxTunnelAge = 50 * time.Minute
	now := time.Now()
	nowUnix := now.Unix()
	prev := p.lastProactiveRefresh.Load()
	minGapSec := int64(120)
	if p.lowRamMode.Load() {
		// Space out Make-Before-Break slot swaps on low-RAM TVs so multiple TLS handshakes never cascade during playback.
		minGapSec = 600
	}
	if nowUnix-prev < minGapSec {
		return
	}

	p.mu.Lock()
	if len(p.candidates) == 0 {
		p.mu.Unlock()
		return
	}
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	oldestIdx := -1
	var oldestAge time.Duration
	var origTun transport.TransportSlot
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.RLock()
		ok := s.healthy && !s.connecting && s.tun != nil && s.tun.Alive() && !s.connectedAt.IsZero()
		age := time.Duration(0)
		rekey := false
		if ok {
			age = now.Sub(s.connectedAt)
			if tel, hasTel := transport.AsTelemetry(s.tun); hasTel {
				rekey = tel.RekeyRequested()
			}
		}
		t := s.tun
		s.mu.RUnlock()
		if ok && (rekey || age >= maxTunnelAge) {
			effAge := age
			if rekey {
				effAge += 24 * time.Hour
			}
			if effAge > oldestAge {
				oldestAge = effAge
				oldestIdx = i
				origTun = t
			}
		}
	}
	if oldestIdx < 0 {
		p.mu.Unlock()
		return
	}
	cand, ok := p.popNextCandidateLocked()
	if !ok {
		p.mu.Unlock()
		return
	}
	dns := append([]netip.Addr(nil), p.dnsServers...)
	p.mu.Unlock()

	if !p.lastProactiveRefresh.CompareAndSwap(prev, nowUnix) {
		p.mu.Lock()
		delete(p.usedExitIPs, cand.ExitIP)
		delete(p.usedEndpoints, cand.Candidate.Endpoint())
		p.enqueueCandidateLocked(cand)
		p.mu.Unlock()
		return
	}

	prof, _ := p.deviceProfile.Load().(string)
	p.wg.Add(1)
	go func(slotIdx int, expectedTun transport.TransportSlot, nextNode scanner.ProbedNode) {
		defer p.wg.Done()
		releaseCand := func(cooldown bool) {
			p.mu.Lock()
			delete(p.usedExitIPs, nextNode.ExitIP)
			delete(p.usedEndpoints, nextNode.Candidate.Endpoint())
			if cooldown {
				p.markCooldownLocked(nextNode.Candidate.Endpoint(), nextNode.ExitIP, 3*time.Minute)
			}
			p.mu.Unlock()
		}
		if p.ctx.Err() != nil {
			releaseCand(false)
			return
		}
		newTun, err := ovpn.Start(p.ctx, ovpn.DialOptions{
			OVPNRaw:           nextNode.Candidate.OVPNRaw,
			DNSServers:        dns,
			DialTimeout:       6 * time.Second,
			KeepaliveInterval: keepaliveForProfile(prof),
			SkipCertVerify:    true,
			DPIStrategy:       nextNode.DPIStrategy,
		})
		if err != nil {
			localNet := isLocalNetworkError(err, p.healthyCountApprox() == 0) || !p.deviceOnline.Load()
			if localNet {
				p.recordLocalNetFailure(nextNode, slotIdx, err)
				releaseCand(false)
				p.enqueueCandidate(nextNode)
				return
			}
			if p.onSlotOutcome != nil {
				p.onSlotOutcome(nextNode.Candidate, nextNode.ExitIP, false, 0, 0)
			}
			releaseCand(true)
			return
		}
		vCtx, vCancel := context.WithTimeout(p.ctx, 3*time.Second)
		rtt, perr := newTun.ProbeHealth(vCtx, dns)
		vCancel()
		if perr != nil || !newTun.Alive() || p.ctx.Err() != nil {
			_ = newTun.Close()
			if p.onSlotOutcome != nil {
				p.onSlotOutcome(nextNode.Candidate, nextNode.ExitIP, false, 0, 0)
			}
			releaseCand(true)
			return
		}

		p.mu.Lock()
		if p.ctx.Err() != nil || slotIdx >= len(p.slots) {
			p.mu.Unlock()
			_ = newTun.Close()
			releaseCand(false)
			return
		}
		s := p.slots[slotIdx]
		s.mu.Lock()
		if s.tun != expectedTun || !s.healthy || s.connecting {
			s.mu.Unlock()
			p.mu.Unlock()
			// Slot already changed while dialing; try adopting into any idle slot instead of wasting a live tunnel.
			releaseCand(false)
			if !p.AdoptIdleTunnel(nextNode, newTun) {
				_ = newTun.Close()
			}
			return
		}
		oldTun := s.tun
		var oldExitIP, oldEP string
		if s.node != nil {
			oldExitIP = s.node.ExitIP
			oldEP = s.node.Candidate.Endpoint()
		}
		nodeCopy := nextNode
		s.tun = newTun
		s.node = &nodeCopy
		s.connectedAt = time.Now()
		s.lastError = ""
		s.consecFails.Store(0)
		s.liveHealthFails.Store(0)
		if rtt > 0 {
			s.liveLatencyMs.Store(int32(rtt))
			s.minLatencyMs.Store(int32(rtt))
			s.liveProbeCount.Store(1) // rtt already came from ProbeHealth DNS ping
		} else {
			s.minLatencyMs.Store(0)
			s.liveProbeCount.Store(0)
		}
		s.congestedUntilUnix.Store(0)
		s.liveJitterMs.Store(0)
		s.liveSpeedKbps.Store(int32(nextNode.SpeedKbps))
		s.mu.Unlock()

		if oldExitIP != "" && oldExitIP != nextNode.ExitIP {
			delete(p.usedExitIPs, oldExitIP)
		}
		if oldEP != "" && oldEP != nextNode.Candidate.Endpoint() {
			delete(p.usedEndpoints, oldEP)
		}
		p.mu.Unlock()

		if p.onSlotOutcome != nil {
			p.onSlotOutcome(nextNode.Candidate, nextNode.ExitIP, true, rtt, nextNode.SpeedKbps)
		}
		if oldTun != nil {
			p.closeTunnelAfterDrain(oldTun, p.drainDurationDefault())
		}
		p.logf("INFO", "проактивная бесшовная ротация слота %d (%s → %s, %d мс) до reneg-sec",
			slotIdx+1, oldExitIP, nextNode.ExitIP, rtt)
	}(oldestIdx, origTun, cand)
}

// Resize adjusts target active slots (e.g. battery-saver 4 slots vs charging/TV 8 slots).
func (p *Pool) Resize(newMax int) {
	if newMax < 1 {
		newMax = 1
	}
	if newMax > 8 {
		newMax = 8
	}
	p.mu.Lock()
	oldMax := p.maxSlots
	p.maxSlots = newMax
	if newMax > len(p.slots) {
		for i := len(p.slots); i < newMax; i++ {
			p.slots = append(p.slots, &slot{
				index:     i,
				localPort: p.basePort + i,
			})
		}
	} else if newMax < oldMax {
		for i := newMax; i < len(p.slots); i++ {
			p.closeSlotDrainingLocked(p.slots[i])
		}
		if p.primaryIdx >= newMax {
			p.primaryIdx = 0
		}
	}
	spawnFill := newMax > oldMax && p.ctx.Err() == nil
	if spawnFill {
		p.wg.Add(1)
	}
	p.mu.Unlock()
	if spawnFill {
		go func() {
			defer p.wg.Done()
			p.fillEmptySlots()
		}()
	}
	p.ensureHealthyPrimary()
}

func (p *Pool) fillEmptySlots() {
	if p.ctx.Err() != nil || !p.deviceOnline.Load() || p.InLocalNetBackoff() {
		return
	}
	p.mu.Lock()
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	type task struct {
		idx  int
		gen  uint64
		node scanner.ProbedNode
	}
	var todo []task
	now := time.Now()
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.RLock()
		need := !s.healthy && !s.connecting
		s.mu.RUnlock()
		if !need {
			continue
		}
		node, ok := p.popNextCandidateLocked()
		if !ok {
			break
		}
		s.mu.Lock()
		if !s.healthy && !s.connecting {
			s.connectGen++
			gen := s.connectGen
			s.connecting = true
			s.connectingSince = now
			s.lastError = ""
			nodeCopy := node
			s.node = &nodeCopy
			todo = append(todo, task{idx: i, gen: gen, node: nodeCopy})
		} else {
			delete(p.usedExitIPs, node.ExitIP)
			delete(p.usedEndpoints, node.Candidate.Endpoint())
		}
		s.mu.Unlock()
	}
	p.mu.Unlock()

	var wg sync.WaitGroup
	for _, t := range todo {
		wg.Add(1)
		go func(tk task) {
			defer wg.Done()
			p.connectSlotPreclaimed(tk.idx, tk.node, 2, tk.gen)
		}(t)
	}
	wg.Wait()
}

func (p *Pool) checkAndHealSlots() {
	p.checkAndHealSlotsLimit(0)
}

func (p *Pool) checkAndHealSlotsLimit(maxCap int) {
	p.mu.Lock()
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	if maxCap > 0 && target > maxCap {
		target = maxCap
	}
	type task struct {
		idx  int
		gen  uint64
		node scanner.ProbedNode
	}
	type warpDeath struct {
		ep   string
		kind string
	}
	var todo []task
	var diedWarps []warpDeath
	now := time.Now()
	healthyCnt := 0
	anyConnecting := false
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.Lock()
		// Guard against wedged connect attempts keeping anyConnecting=true forever;
		// bump connectGen so stale dial goroutines never clobber a reclaimed slot.
		if s.connecting && !s.connectingSince.IsZero() && now.Sub(s.connectingSince) > 24*time.Second {
			s.connectGen++
			s.connecting = false
			if s.node != nil {
				delete(p.usedExitIPs, s.node.ExitIP)
				delete(p.usedEndpoints, s.node.Candidate.Endpoint())
			}
		}
		dead := s.tun != nil && !s.tun.Alive()
		empty := s.tun == nil && !s.connecting
		var deadEp, deadKind string
		if dead && s.tun != nil {
			deadKind = s.tun.TransportKind()
			deadEp = s.tun.Endpoint()
			if deadEp == "" && s.node != nil {
				deadEp = s.node.Candidate.Endpoint()
			}
		}
		if s.healthy && s.tun != nil && s.tun.Alive() {
			healthyCnt++
		}
		if s.connecting {
			anyConnecting = true
		}
		s.mu.Unlock()

		if dead {
			deadIP := s.exitIP()
			p.logf("WARN", "слот %d (%s) оборвался; заменяем из резервного пула", i+1, deadIP)
			p.closeSlotLocked(s)
			// Immediately cool down the disconnected endpoint/IP for 5m so replacement NEVER redials it 1ms later!
			p.markCooldownLocked(deadEp, deadIP, 5*time.Minute)
			if isWarpTransportKind(deadKind) {
				diedWarps = append(diedWarps, warpDeath{ep: deadEp, kind: deadKind})
			}
			empty = true
		}
		if empty && p.deviceOnline.Load() && !p.InLocalNetBackoff() {
			if node, ok := p.popNextCandidateLocked(); ok {
				nodeCopy := node
				gen := p.claimSlotLocked(s, &nodeCopy, now)
				todo = append(todo, task{idx: i, gen: gen, node: nodeCopy})
				anyConnecting = true
			}
		}
	}
	p.mu.Unlock()

	if p.onWarpSlotDied != nil {
		for _, dw := range diedWarps {
			go p.onWarpSlotDied(dw.ep, dw.kind, "tunnel_closed")
		}
	}

	for _, t := range todo {
		go p.connectSlotPreclaimed(t.idx, t.node, 2, t.gen)
	}
	p.ensureHealthyPrimary()
	if healthyCnt == 0 && len(todo) == 0 && !anyConnecting {
		p.notifyZeroHealthy()
	}
}

func (p *Pool) ensureHealthyPrimary() {
	p.mu.Lock()
	defer p.mu.Unlock()

	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	if p.primaryIdx >= 0 && p.primaryIdx < target {
		cur := p.slots[p.primaryIdx]
		cur.mu.RLock()
		ok := cur.healthy && cur.tun != nil && cur.tun.Alive()
		cur.mu.RUnlock()
		if ok {
			return
		}
	}

	bestIdx := -1
	bestScore := -1 << 30
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.RLock()
		ok := s.healthy && s.tun != nil && s.tun.Alive()
		var tier, cc, proto string
		var spd, lat int
		if ok && s.node != nil {
			tier = s.node.Reputation.Tier
			cc = s.node.ExitCountryCC
			proto = s.node.Candidate.Proto
			lat = s.node.TargetPingMs
			spd = s.node.SpeedKbps
		}
		s.mu.RUnlock()
		if !ok {
			continue
		}
		if lp := int(s.liveLatencyMs.Load()); lp > 0 {
			lat = lp
		}
		if ls := int(s.liveSpeedKbps.Load()); ls > 0 {
			spd = ls
		}
		sc := scoreSlotForHost(tier, proto, spd, lat, 0, int64(s.consecFails.Load()), cc, false)
		if sc > bestScore {
			bestIdx = i
			bestScore = sc
		}
	}
	if bestIdx >= 0 && bestIdx != p.primaryIdx {
		p.primaryIdx = bestIdx
	}
}

func (p *Pool) markCooldownLocked(ep, exitIP string, dur time.Duration) {
	if p.cooldowns == nil {
		p.cooldowns = make(map[string]time.Time)
	}
	until := time.Now().Add(dur)
	if len(p.cooldowns) > 1024 {
		now := time.Now()
		for k, exp := range p.cooldowns {
			if !now.Before(exp) {
				delete(p.cooldowns, k)
			}
		}
	}
	if ep != "" {
		p.cooldowns["ep:"+ep] = until
	}
	if exitIP != "" {
		p.cooldowns["ip:"+exitIP] = until
	}
}

func (p *Pool) inCooldownLocked(ep, exitIP string, now time.Time) bool {
	if len(p.cooldowns) == 0 {
		return false
	}
	if ep != "" {
		if until, ok := p.cooldowns["ep:"+ep]; ok && now.Before(until) {
			return true
		}
	}
	if exitIP != "" {
		if until, ok := p.cooldowns["ip:"+exitIP]; ok && now.Before(until) {
			return true
		}
	}
	return false
}

// ClearCooldowns resets temporary failure cooldowns (used for emergency 0-healthy recovery).
func (p *Pool) ClearCooldowns() {
	p.mu.Lock()
	clear(p.cooldowns)
	p.mu.Unlock()
}

func (p *Pool) healthyCountLocked(target int) int {
	if target > len(p.slots) {
		target = len(p.slots)
	}
	cnt := 0
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.RLock()
		ok := s.healthy && s.tun != nil && s.tun.Alive()
		s.mu.RUnlock()
		if ok {
			cnt++
		}
	}
	return cnt
}

func (p *Pool) notifyZeroHealthy() {
	if p.onZeroHealthy == nil {
		return
	}
	now := time.Now().Unix()
	prev := p.lastZeroFire.Load()
	if now-prev >= 4 && p.lastZeroFire.CompareAndSwap(prev, now) {
		go p.onZeroHealthy()
	}
}

func (p *Pool) popNextCandidate() (scanner.ProbedNode, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.popNextCandidateLocked()
}

func (p *Pool) popNextCandidateLocked() (scanner.ProbedNode, bool) {
	now := time.Now()
	if p.smartTierRouting.Load() {
		speedPriority := p.speedPriority.Load()
		target := p.maxSlots
		if target > len(p.slots) {
			target = len(p.slots)
		}
		wantFast := desiredFastSlotsForMode(target, true, speedPriority)
		if wantFast > 0 {
			fastSlots, resSlots := 0, 0
			for i := 0; i < target; i++ {
				s := p.slots[i]
				s.mu.RLock()
				if (s.healthy || s.connecting) && s.node != nil {
					isSlotFast := strings.EqualFold(s.node.Reputation.Tier, "FAST") && !s.node.Candidate.IsCustom
					if !isSlotFast && speedPriority && !s.node.Candidate.IsCustom && strings.EqualFold(s.node.Reputation.Tier, "BRONZE") &&
						s.node.SpeedKbps >= 8000 && (s.node.TargetPingMs == 0 || s.node.TargetPingMs <= 220) {
						isSlotFast = true
					}
					if isSlotFast {
						fastSlots++
					} else {
						resSlots++
					}
				}
				s.mu.RUnlock()
			}
			minRes := 2
			if speedPriority && target <= 5 {
				minRes = 1
			}
			if fastSlots < wantFast && resSlots >= minRes {
				bestFastIdx := -1
				bestFastSpd := -1
				bestFastPing := 1 << 30
				for idx, n := range p.candidates {
					isFastCand := strings.EqualFold(n.Reputation.Tier, "FAST") && n.SpeedKbps >= 2500
					isFastBronze := speedPriority && strings.EqualFold(n.Reputation.Tier, "BRONZE") && n.SpeedKbps >= 8000 && (n.TargetPingMs == 0 || n.TargetPingMs <= 220)
					if (!isFastCand && !isFastBronze) || p.isBlacklisted(n) {
						continue
					}
					epKey := n.Candidate.Endpoint()
					if p.usedExitIPs[n.ExitIP] || (epKey != "" && p.usedEndpoints[epKey]) || p.inCooldownLocked(epKey, n.ExitIP, now) {
						continue
					}
					if bestFastIdx < 0 || n.SpeedKbps > bestFastSpd || (n.SpeedKbps == bestFastSpd && n.TargetPingMs < bestFastPing) {
						bestFastIdx = idx
						bestFastSpd = n.SpeedKbps
						bestFastPing = n.TargetPingMs
					}
				}
				if bestFastIdx >= 0 {
					n := p.candidates[bestFastIdx]
					p.usedExitIPs[n.ExitIP] = true
					if epKey := n.Candidate.Endpoint(); epKey != "" {
						p.usedEndpoints[epKey] = true
					}
					p.candidates = append(p.candidates[:bestFastIdx], p.candidates[bestFastIdx+1:]...)
					return n, true
				}
			}
		}
	}
	for pass := 0; pass < 2; pass++ {
		// Pass 1 skips nodes in temporary cooldown; pass 2 only runs when healthy==0 as emergency fallback.
		if pass == 1 && p.healthyCountLocked(p.maxSlots) > 0 {
			break
		}
		for idx, n := range p.candidates {
			if p.isBlacklisted(n) {
				continue
			}
			epKey := n.Candidate.Endpoint()
			if p.usedExitIPs[n.ExitIP] || (epKey != "" && p.usedEndpoints[epKey]) {
				continue
			}
			if pass == 0 && p.inCooldownLocked(epKey, n.ExitIP, now) {
				continue
			}
			p.usedExitIPs[n.ExitIP] = true
			if epKey != "" {
				p.usedEndpoints[epKey] = true
			}
			p.candidates = append(p.candidates[:idx], p.candidates[idx+1:]...)
			return n, true
		}
	}
	return scanner.ProbedNode{}, false
}

func (p *Pool) connectSlot(slotIdx int, node scanner.ProbedNode, maxRetries int) {
	p.mu.RLock()
	var s *slot
	if slotIdx >= 0 && slotIdx < len(p.slots) {
		s = p.slots[slotIdx]
	}
	p.mu.RUnlock()
	if s == nil {
		return
	}
	nodeCopy := node
	gen := p.claimSlotLocked(s, &nodeCopy, time.Now())
	p.connectSlotPreclaimed(slotIdx, nodeCopy, maxRetries, gen)
}

func (p *Pool) connectSlotPreclaimed(slotIdx int, node scanner.ProbedNode, maxRetries int, gen uint64) {
	cur := node
	curGen := gen
	s := p.slots[slotIdx]
	defer func() {
		s.mu.Lock()
		if s.connectGen == curGen && !s.healthy {
			s.connecting = false
		}
		s.mu.Unlock()
	}()
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if p.ctx.Err() != nil {
			s.mu.Lock()
			if s.connectGen == curGen {
				s.connecting = false
			}
			s.mu.Unlock()
			return
		}
		keepClaimed := attempt < maxRetries
		if p.connectSlotOnce(slotIdx, cur, keepClaimed, curGen) {
			return
		}
		if !p.deviceOnline.Load() || p.InLocalNetBackoff() {
			// Local network unreachable: stop draining GOLD/SILVER candidates immediately.
			return
		}
		s.mu.RLock()
		superseded := s.connectGen != curGen
		s.mu.RUnlock()
		if superseded {
			return
		}
		if attempt < maxRetries {
			next, ok := p.popNextCandidate()
			if !ok {
				s.mu.Lock()
				if s.connectGen == curGen {
					s.connecting = false
				}
				s.mu.Unlock()
				p.mu.RLock()
				hc := p.healthyCountLocked(p.maxSlots)
				p.mu.RUnlock()
				if hc == 0 {
					p.notifyZeroHealthy()
				}
				return
			}
			cur = next
		}
	}
	p.mu.RLock()
	hc := p.healthyCountLocked(p.maxSlots)
	p.mu.RUnlock()
	if hc == 0 {
		p.notifyZeroHealthy()
	}
}

func (p *Pool) connectSlotOnce(slotIdx int, node scanner.ProbedNode, keepConnectingOnFail bool, gen uint64) bool {
	isModular := isNonOVPNModularNode(node)
	if isModular && (strings.TrimSpace(node.Candidate.ProxyURI) == "" || p.dialProxyFn == nil) {
		p.mu.Lock()
		delete(p.usedExitIPs, node.ExitIP)
		delete(p.usedEndpoints, node.Candidate.Endpoint())
		p.mu.Unlock()
		return false
	}
	s := p.slots[slotIdx]
	s.mu.Lock()
	if gen != 0 && s.connectGen != gen {
		s.mu.Unlock()
		return false
	}
	if s.healthy && s.tun != nil && s.tun.Alive() {
		s.connecting = false
		curExitIP := ""
		curEP := ""
		if s.node != nil {
			curExitIP = s.node.ExitIP
			curEP = s.node.Candidate.Endpoint()
		}
		s.mu.Unlock()
		p.mu.Lock()
		if curExitIP != node.ExitIP {
			delete(p.usedExitIPs, node.ExitIP)
		}
		if curEP != node.Candidate.Endpoint() {
			delete(p.usedEndpoints, node.Candidate.Endpoint())
		}
		p.mu.Unlock()
		return false
	}
	dialCtx, dialCancel := context.WithCancel(p.ctx)
	prevCancel := s.dialCancel
	s.dialCancel = dialCancel
	s.connecting = true
	s.connectingSince = time.Now()
	s.lastError = ""
	nodeCopy := node
	s.node = &nodeCopy
	s.mu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}
	defer func() {
		dialCancel()
		s.mu.Lock()
		if gen == 0 || s.connectGen == gen {
			s.dialCancel = nil
		}
		s.mu.Unlock()
	}()

	p.logf("INFO", "слот %d подключается к %s (%s / %s, %s)", slotIdx+1, node.Candidate.Endpoint(), node.ExitCountryCC, node.ExitIP, node.Reputation.Tier)

	p.mu.RLock()
	dns := append([]netip.Addr(nil), p.dnsServers...)
	p.mu.RUnlock()
	prof, _ := p.deviceProfile.Load().(string)
	slotDialTimeout := 6 * time.Second
	if prof == "cellular" {
		// Mobile LTE (300-600ms RTT, CGNAT) needs wider headroom for TLS 1.3 + SoftEther DHCP.
		slotDialTimeout = 9 * time.Second
	}
	if p.dualNic.Load() && !p.lowRamMode.Load() && prof != "cellular" && slotIdx == p.maxSlots-1 && p.maxSlots >= 3 && netbridge.HasSocketBinder() {
		dialCtx = netbridge.WithForceNetType(dialCtx, "cellular")
	}

	var tun transport.TransportSlot
	var err error
	if isModular {
		tun, err = p.dialProxyFn(dialCtx, node)
	} else {
		tun, err = ovpn.Start(dialCtx, ovpn.DialOptions{
			OVPNRaw:           node.Candidate.OVPNRaw,
			DNSServers:        dns,
			DialTimeout:       slotDialTimeout,
			KeepaliveInterval: keepaliveForProfile(prof),
			SkipCertVerify:    true,
			DPIStrategy:       node.DPIStrategy,
		})
	}
	if err != nil {
		if dialCtx.Err() != nil && p.ctx.Err() == nil {
			// Superseded by a newer slot claim / eviction: exit silently without penalizing this node.
			return false
		}
		localNet := isLocalNetworkError(err, p.healthyCountApprox() == 0) || !p.deviceOnline.Load()
		if !localNet && p.onSlotOutcome != nil {
			p.onSlotOutcome(node.Candidate, node.ExitIP, false, 0, 0)
		}
		s.mu.Lock()
		sameGen := gen == 0 || s.connectGen == gen
		if sameGen {
			if !keepConnectingOnFail || localNet {
				s.connecting = false
			}
			s.healthy = false
			s.lastError = err.Error()
		}
		s.mu.Unlock()
		p.mu.Lock()
		if sameGen {
			delete(p.usedExitIPs, node.ExitIP)
			delete(p.usedEndpoints, node.Candidate.Endpoint())
		}
		if localNet {
			// Return candidate intact to queue without cooldown so GOLD/SILVER recover first once Wi-Fi returns.
			p.enqueueCandidateLocked(node)
		} else {
			p.markCooldownLocked(node.Candidate.Endpoint(), node.ExitIP, 60*time.Second)
		}
		p.mu.Unlock()
		if localNet {
			p.recordLocalNetFailure(node, slotIdx, err)
		} else {
			p.logf("WARN", "слот %d не подключился (%s): %v", slotIdx+1, node.ExitIP, err)
		}
		return false
	}
	p.localNetBackoffUntil.Store(0)
	p.localNetErrCount.Store(0)

	if p.ctx.Err() != nil {
		_ = tun.Close()
		s.mu.Lock()
		if gen == 0 || s.connectGen == gen {
			s.connecting = false
		}
		s.mu.Unlock()
		return false
	}

	s.mu.Lock()
	if gen != 0 && s.connectGen != gen {
		s.mu.Unlock()
		_ = tun.Close()
		return false
	}
	oldTun := s.tun
	s.tun = tun
	s.node = &nodeCopy
	s.connecting = false
	s.healthy = true
	s.connectedAt = time.Now()
	s.lastError = ""
	s.consecFails.Store(0)
	s.liveHealthFails.Store(0)
	s.liveLatencyMs.Store(int32(node.TargetPingMs))
	s.minLatencyMs.Store(0)
	s.congestedUntilUnix.Store(0)
	s.liveJitterMs.Store(0)
	s.liveProbeCount.Store(0)
	s.liveSpeedKbps.Store(int32(node.SpeedKbps))
	needListener := s.proxyLn == nil && p.onSlotProxy != nil
	port := s.localPort
	s.mu.Unlock()

	if p.onSlotOutcome != nil {
		p.onSlotOutcome(node.Candidate, node.ExitIP, true, node.TargetPingMs, node.SpeedKbps)
	}

	if oldTun != nil {
		_ = oldTun.Close()
		if p.onSlotClosed != nil {
			go p.onSlotClosed(slotIdx)
		}
	}

	if needListener {
		ln, lnErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if lnErr == nil {
			s.mu.Lock()
			s.proxyLn = ln
			s.mu.Unlock()
			go p.onSlotProxy(ln, slotIdx)
		}
	}

	p.ensureHealthyPrimary()
	p.logf("INFO", "слот %d ГОТОВ: exit=%s (%s, %s) tunnel=%s :%d [%s %d/5]",
		slotIdx+1, node.ExitIP, node.ExitCountryCC, node.ExitISP, transport.LocalIPString(tun), port, node.Reputation.Tier, node.Reputation.CleanCount)
	if p.multiHop.Load() {
		go p.EnsureMultiHop()
	}
	return true
}

func (s *slot) exitIP() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.node != nil {
		return s.node.ExitIP
	}
	return ""
}

func (p *Pool) closeSlot(s *slot) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closeSlotLocked(s)
}

func (p *Pool) detachSlotLocked(s *slot) (transport.TransportSlot, context.CancelFunc, func()) {
	if s == nil {
		return nil, nil, nil
	}
	if s.index == p.youtubeSlotIdx {
		p.youtubeSlotIdx = -1
	}
	s.mu.Lock()
	s.connectGen++
	prevCancel := s.dialCancel
	s.dialCancel = nil
	tun := s.tun
	node := s.node
	connAt := s.connectedAt
	s.tun = nil
	s.healthy = false
	s.connecting = false
	s.connectedAt = time.Time{}
	if s.index == ShadowSlotIndex {
		s.node = nil
	}
	s.mu.Unlock()

	var uptimeFn func()
	if node != nil && !connAt.IsZero() && p.onSlotUptime != nil {
		if up := uint64(time.Since(connAt).Seconds()); up >= 15 {
			ep := node.Candidate.Endpoint()
			cb := p.onSlotUptime
			uptimeFn = func() { cb(ep, up) }
		}
	}
	if tun != nil && s.index == ShadowSlotIndex {
		otx, orx := tun.Stats()
		p.retiredShadowTx.Add(otx)
		p.retiredShadowRx.Add(orx)
	}
	if p.onSlotClosed != nil {
		cb := p.onSlotClosed
		idx := s.index
		go cb(idx)
	}
	if node != nil && s.index != ShadowSlotIndex {
		delete(p.usedExitIPs, node.ExitIP)
		delete(p.usedEndpoints, node.Candidate.Endpoint())
	}
	return tun, prevCancel, uptimeFn
}

func (p *Pool) closeSlotLocked(s *slot) {
	tun, prevCancel, uptimeFn := p.detachSlotLocked(s)
	if prevCancel != nil {
		prevCancel()
	}
	if uptimeFn != nil {
		go uptimeFn()
	}
	if tun != nil {
		// NEVER block p.mu across tun.Close() (prevents Stop/Snapshot/Attach deadlocks).
		go func(t transport.TransportSlot) {
			_ = t.Close()
		}(tun)
	}
}

// OrderedSingleHopHealthySlots returns raw single-hop slot indices starting with primary.
func (p *Pool) OrderedSingleHopHealthySlots() []int {
	p.mu.RLock()
	primary := p.primaryIdx
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	p.mu.RUnlock()

	ordered := make([]int, 0, target)
	for offset := 0; offset < target; offset++ {
		idx := (primary + offset) % target
		s := p.slots[idx]
		s.mu.RLock()
		ok := s.healthy && s.tun != nil && s.tun.Alive()
		s.mu.RUnlock()
		if ok {
			ordered = append(ordered, idx)
		}
	}
	return ordered
}

// OrderedNonWarpHealthySlots returns healthy single-hop slots excluding any WARP transport
// ("warp_awg" / "warp_masque") so WARP API registration and Tier 4 WARP-H2-over-Pool can never recurse.
func (p *Pool) OrderedNonWarpHealthySlots() []int {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	primary := p.primaryIdx
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	p.mu.RUnlock()

	ordered := make([]int, 0, target)
	for offset := 0; offset < target; offset++ {
		idx := (primary + offset) % target
		s := p.slots[idx]
		s.mu.RLock()
		ok := s.healthy && s.tun != nil && s.tun.Alive() && !isWarpTransportKind(s.tun.TransportKind())
		s.mu.RUnlock()
		if ok {
			ordered = append(ordered, idx)
		}
	}
	return ordered
}

// OrderedHealthySlots returns active outbound slots (Multi-Hop circuits when MultiHop is enabled,
// failing closed if StrictMultiHop is on and no Double-VPN circuit is ready yet).
func (p *Pool) OrderedHealthySlots() []int {
	if p.multiHop.Load() {
		mh := p.HealthyMultiHopSlots()
		if len(mh) > 0 {
			return mh
		}
		go p.EnsureMultiHop()
		if p.strictMultiHop.Load() {
			return nil
		}
	}
	return p.OrderedSingleHopHealthySlots()
}

// OrderedSingleHopLowestLatencySlots returns raw single-hop healthy slots sorted by lowest live RTT first.
func (p *Pool) OrderedSingleHopLowestLatencySlots() []int {
	p.mu.RLock()
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	slots := append([]*slot(nil), p.slots[:target]...)
	p.mu.RUnlock()

	type latSlot struct {
		idx    int
		pingMs int
		fails  int32
	}
	list := make([]latSlot, 0, len(slots))
	for _, s := range slots {
		s.mu.RLock()
		ok := s.healthy && s.tun != nil && s.tun.Alive()
		ping := 0
		if ok && s.node != nil {
			ping = s.node.TargetPingMs
		}
		s.mu.RUnlock()
		if !ok {
			continue
		}
		if lp := int(s.liveLatencyMs.Load()); lp > 0 {
			ping = lp
		}
		if ping <= 0 {
			ping = 500
		}
		list = append(list, latSlot{idx: s.index, pingMs: ping, fails: s.consecFails.Load()})
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].fails != list[j].fails {
			return list[i].fails < list[j].fails
		}
		if list[i].pingMs != list[j].pingMs {
			return list[i].pingMs < list[j].pingMs
		}
		return list[i].idx < list[j].idx
	})
	out := make([]int, len(list))
	for i, it := range list {
		out[i] = it.idx
	}
	return out
}

// OrderedLowestLatencySlots returns healthy outbound slots sorted by lowest live RTT first
// (honoring Multi-Hop & StrictMultiHop when enabled).
func (p *Pool) OrderedLowestLatencySlots() []int {
	if p.multiHop.Load() {
		mh := p.HealthyMultiHopSlots()
		if len(mh) > 0 {
			return mh
		}
		go p.EnsureMultiHop()
		if p.strictMultiHop.Load() {
			return nil
		}
	}
	return p.OrderedSingleHopLowestLatencySlots()
}

// OrderedUDPVoiceSlots returns healthy slots ordered for latency-sensitive UDP traffic (voice,
// WebRTC, gaming). When preferUDPForVoiceGames is enabled, native UDP OpenVPN tunnels strictly
// rank ahead of TCP/SoftEther tunnels (avoiding TCP-over-TCP head-of-line jitter) and break ties
// by `rtt + jitter*2 + activeStreams*25`.
func (p *Pool) OrderedUDPVoiceSlots() []int {
	if p.multiHop.Load() {
		mh := p.HealthyMultiHopSlots()
		if len(mh) > 0 {
			return mh
		}
		go p.EnsureMultiHop()
		if p.strictMultiHop.Load() {
			return nil
		}
	}
	if !p.preferUDPForVoiceGames.Load() {
		return p.OrderedSingleHopLowestLatencySlots()
	}
	p.mu.RLock()
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	slots := append([]*slot(nil), p.slots[:target]...)
	p.mu.RUnlock()

	type udpCand struct {
		idx   int
		isUDP bool
		score int
		fails int32
	}
	list := make([]udpCand, 0, len(slots))
	for _, s := range slots {
		s.mu.RLock()
		ok := s.healthy && s.tun != nil && s.tun.Alive()
		ping := 0
		isUDP := false
		if ok {
			badge := s.tun.ProtocolBadge()
			tel, hasTel := transport.AsTelemetry(s.tun)
			isUDP = strings.EqualFold(badge, "udp") ||
				isWarpTransportKind(s.tun.TransportKind()) ||
				strings.EqualFold(s.tun.TransportKind(), "hysteria2") ||
				strings.EqualFold(s.tun.TransportKind(), "wireguard") ||
				(hasTel && tel.UDPAccelReady())
			if !isUDP && s.node != nil && !strings.HasPrefix(badge, "se") {
				isUDP = strings.EqualFold(strings.TrimSpace(s.node.Candidate.Proto), "udp")
			}
			if s.node != nil {
				ping = s.node.TargetPingMs
			}
		}
		s.mu.RUnlock()
		if !ok {
			continue
		}
		if lp := int(s.liveLatencyMs.Load()); lp > 0 {
			ping = lp
		}
		if ping <= 0 {
			ping = 500
		}
		jitter := int(s.liveJitterMs.Load())
		qDelay := slotQueueDelayMs(s)
		streams := int(s.activeStreams.Load())
		score := ping + jitter*3 + qDelay*5 + streams*25
		if s.hasActiveBulk.Load() {
			score += 2000 // Keep voice/game UDP strictly off saturated bulk download slots!
		}
		if s.congestedUntilUnix.Load() > time.Now().Unix() {
			score += 1500
		}
		list = append(list, udpCand{
			idx:   s.index,
			isUDP: isUDP,
			score: score,
			fails: s.consecFails.Load(),
		})
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].isUDP != list[j].isUDP {
			return list[i].isUDP
		}
		if list[i].fails != list[j].fails {
			return list[i].fails < list[j].fails
		}
		if list[i].score != list[j].score {
			return list[i].score < list[j].score
		}
		return list[i].idx < list[j].idx
	})
	out := make([]int, len(list))
	for i, it := range list {
		out[i] = it.idx
	}
	return out
}

func (p *Pool) slotLocked(slotIdx int) *slot {
	if slotIdx == ShadowSlotIndex {
		return p.shadowYTSlot
	}
	if slotIdx >= 0 && slotIdx < len(p.slots) {
		return p.slots[slotIdx]
	}
	return nil
}

// BeginStream marks a live proxied TCP flow entering slotIdx for load-aware multipath balancing.
func (p *Pool) BeginStream(slotIdx int) {
	p.TouchActivity()
	if slotIdx >= MultiHopSlotBase {
		idx := slotIdx - MultiHopSlotBase
		if idx >= 0 && idx < len(p.multiHopCircuits) {
			p.multiHopCircuits[idx].activeStreams.Add(1)
		}
		return
	}
	p.mu.RLock()
	if s := p.slotLocked(slotIdx); s != nil {
		s.activeStreams.Add(1)
	}
	p.mu.RUnlock()
}

// EndStream decrements the active stream counter for slotIdx safely.
func (p *Pool) EndStream(slotIdx int) {
	if slotIdx >= MultiHopSlotBase {
		idx := slotIdx - MultiHopSlotBase
		if idx >= 0 && idx < len(p.multiHopCircuits) {
			if v := p.multiHopCircuits[idx].activeStreams.Add(-1); v < 0 {
				p.multiHopCircuits[idx].activeStreams.Store(0)
			}
		}
		return
	}
	p.mu.RLock()
	if s := p.slotLocked(slotIdx); s != nil {
		if v := s.activeStreams.Add(-1); v < 0 {
			s.activeStreams.Store(0)
		}
	}
	p.mu.RUnlock()
}

// IsSlotAlive reports whether slotIdx currently holds a healthy, open tunnel.
func (p *Pool) IsSlotAlive(slotIdx int) bool {
	if slotIdx >= MultiHopSlotBase {
		idx := slotIdx - MultiHopSlotBase
		if idx < 0 || idx >= len(p.multiHopCircuits) {
			return false
		}
		c := p.multiHopCircuits[idx]
		c.mu.RLock()
		ok := c.healthy && c.tun != nil && c.tun.Alive()
		entryIdx := c.entrySlotIdx
		c.mu.RUnlock()
		return ok && p.IsSingleHopSlotAlive(entryIdx)
	}
	p.mu.RLock()
	s := p.slotLocked(slotIdx)
	p.mu.RUnlock()
	if s == nil {
		return false
	}
	s.mu.RLock()
	ok := s.healthy && s.tun != nil && s.tun.Alive()
	s.mu.RUnlock()
	return ok
}

// MarkSlotBulk marks or clears an active heavy download/bulk stream on slotIdx so social/messaging bursts skip it.
func (p *Pool) MarkSlotBulk(slotIdx int, active bool) {
	if p == nil || slotIdx < 0 || slotIdx >= len(p.slots) {
		return
	}
	s := p.slots[slotIdx]
	if active {
		s.bulkFlows.Add(1)
		s.hasActiveBulk.Store(true)
	} else {
		if v := s.bulkFlows.Add(-1); v <= 0 {
			s.bulkFlows.Store(0)
			s.hasActiveBulk.Store(false)
		}
	}
}

// BeginVideoStream / EndVideoStream track live media streaming so background scans/speedtests pause cleanly.
func (p *Pool) BeginVideoStream(slotIdx int) {
	if p == nil {
		return
	}
	p.totalVideoFlows.Add(1)
	if slotIdx >= 0 && slotIdx < len(p.slots) {
		p.slots[slotIdx].videoFlows.Add(1)
	}
}

func (p *Pool) EndVideoStream(slotIdx int) {
	if p == nil {
		return
	}
	if v := p.totalVideoFlows.Add(-1); v < 0 {
		p.totalVideoFlows.Store(0)
	}
	if slotIdx >= 0 && slotIdx < len(p.slots) {
		if v := p.slots[slotIdx].videoFlows.Add(-1); v < 0 {
			p.slots[slotIdx].videoFlows.Store(0)
		}
	}
}

// IsVideoStreamActive reports whether a high-bitrate video stream is active across the pool.
func (p *Pool) IsVideoStreamActive() bool {
	return p != nil && p.totalVideoFlows.Load() > 0
}

// SetDualNicEnabled toggles pinning a secondary backup slot over physical cellular LTE on Wi-Fi.
func (p *Pool) SetDualNicEnabled(enabled bool) {
	if p != nil {
		p.dualNic.Store(enabled)
	}
}

// IsDualNicEnabled reports whether Dual-NIC backup slot pinning is armed.
func (p *Pool) IsDualNicEnabled() bool {
	return p != nil && p.dualNic.Load()
}

// RecordAdaptation stores the most recent dominant adaptive scenario label for the Dashboard banner,
// preventing low-priority background pings (e.g. StrictClean telemetry) from overwriting active video/voice/bulk labels.
func adaptationPriority(cls split.TrafficClass) int {
	switch cls {
	case split.ClassVideoStream:
		return 5
	case split.ClassVoiceGame:
		return 4
	case split.ClassBulkDownload:
		return 3
	case split.ClassSocialBurst:
		return 2
	case split.ClassStrictClean:
		return 1
	default:
		return 0
	}
}

func (p *Pool) RecordAdaptation(cls split.TrafficClass, slotIdx int) {
	if p == nil || cls == split.ClassDefault {
		return
	}
	metric := ""
	p.mu.RLock()
	s := p.slotLocked(slotIdx)
	p.mu.RUnlock()
	if s != nil {
		spd := int(s.liveSpeedKbps.Load())
		lat := int(s.liveLatencyMs.Load())
		if spd <= 0 || lat <= 0 {
			s.mu.RLock()
			if spd <= 0 && s.node != nil {
				spd = s.node.SpeedKbps
			}
			if lat <= 0 && s.node != nil {
				lat = s.node.TargetPingMs
			}
			s.mu.RUnlock()
		}
		if (cls == split.ClassVideoStream || cls == split.ClassBulkDownload) && spd > 0 {
			metric = fmt.Sprintf("%.1f Мбит/с", float64(spd)/1000.0)
		} else if lat > 0 {
			metric = fmt.Sprintf("%d мс", lat)
		}
	}
	label := cls.HumanLabel()
	if metric != "" {
		label += " • " + metric
	}
	now := time.Now()
	newPrio := adaptationPriority(cls)
	p.lastAdaptMu.Lock()
	curPrio := adaptationPriority(p.lastAdaptClass)
	if curPrio > newPrio && (now.Sub(p.lastAdaptUpdated) < 12*time.Second ||
		(p.lastAdaptClass == split.ClassVideoStream && p.IsVideoStreamActive())) {
		p.lastAdaptMu.Unlock()
		return
	}
	p.lastAdaptLabel = label
	p.lastAdaptClass = cls
	p.lastAdaptUpdated = now
	p.lastAdaptMu.Unlock()
}

// ActiveAdaptationSummary returns the live adaptation banner text ("Видео • 24.5 Мбит/с", etc.).
func (p *Pool) ActiveAdaptationSummary() string {
	if p == nil {
		return ""
	}
	p.lastAdaptMu.RLock()
	lbl := p.lastAdaptLabel
	ts := p.lastAdaptUpdated
	p.lastAdaptMu.RUnlock()
	if lbl != "" && time.Since(ts) < 25*time.Second {
		return lbl
	}
	if p.IsVideoStreamActive() {
		return "Видео • защита от лагов активна"
	}
	return "Обычный режим • умный баланс"
}

// OrderedSlotsForDownload implements downloader.SlotDialer by returning fastest healthy slots for parallel chunks,
// placing the single lowest-RTT interactive slot at the end when >=3 slots exist so messaging/calls never starve.
func (p *Pool) OrderedSlotsForDownload() []int {
	ordered := p.OrderedSlotsForClass("", split.ClassBulkDownload, split.LoadBalanceAggressive)
	if len(ordered) < 3 {
		return ordered
	}
	lowestIdx := -1
	lowestPing := 1 << 30
	p.mu.RLock()
	for _, idx := range ordered {
		s := p.slotLocked(idx)
		if s == nil || s.hasActiveBulk.Load() {
			continue
		}
		ping := int(s.liveLatencyMs.Load())
		if ping <= 0 {
			s.mu.RLock()
			if s.node != nil {
				ping = s.node.TargetPingMs
			}
			s.mu.RUnlock()
		}
		if ping > 0 && ping < lowestPing {
			lowestPing = ping
			lowestIdx = idx
		}
	}
	p.mu.RUnlock()
	if lowestIdx < 0 || ordered[len(ordered)-1] == lowestIdx {
		return ordered
	}
	out := make([]int, 0, len(ordered))
	for _, idx := range ordered {
		if idx != lowestIdx {
			out = append(out, idx)
		}
	}
	out = append(out, lowestIdx)
	return out
}

// OrderedSlotsForHost delegates to OrderedSlotsForClass using static classification for backward compatibility.
func (p *Pool) OrderedSlotsForHost(host string, loadBalanceMode string) []int {
	cls := split.ClassDefault
	if split.IsStrictCleanHost(host) {
		cls = split.ClassStrictClean
	} else if split.IsYouTubeMediaHost(host) || split.IsStreamingOrCDNHost(host) {
		cls = split.ClassVideoStream
	} else if split.IsTelegramIP(host) || strings.Contains(strings.ToLower(host), "telegram") {
		cls = split.ClassSocialBurst
	} else if split.IsMediaOrBulkHost(host) {
		cls = split.ClassBulkDownload
	}
	return p.OrderedSlotsForClass(host, cls, loadBalanceMode)
}

// OrderedSlotsForClass returns healthy slot indices optimized for both host and detected TrafficClass:
// - ShadowSlotIndex (99) is prepended STRICTLY for YouTube hosts when healthy & reasonably fast.
// - ClassStrictClean: strictly residential GOLD/SILVER/BRONZE slots (never WARP/FAST unless 0 residential exist).
// - ClassSocialBurst: top lowest-RTT slots (<= 140ms) with hasActiveBulk == false (avoids congestion from downloads!).
// - ClassBulkDownload: highest live throughput slots regardless of latency.
// - ClassVideoStream: keeps geo-consistent 2-3 fastest slots of same country so CDN tokens never reset.
func (p *Pool) OrderedSlotsForClass(host string, trafficClass split.TrafficClass, loadBalanceMode string) []int {
	isYT := split.IsYouTubeHost(host)

	if loadBalanceMode == "" {
		loadBalanceMode = split.LoadBalanceBalanced
	}

	// Multi-Hop Privacy Mode: route ALL traffic exclusively through live Entry -> Exit Double-VPN circuits,
	// applying deterministic eTLD+1 Domain Circuit Isolation across available circuits.
	if p.multiHop.Load() {
		mh := p.HealthyMultiHopSlots()
		if len(mh) > 0 {
			if len(mh) > 1 && (loadBalanceMode == split.LoadBalanceIsolated || loadBalanceMode == split.LoadBalanceBalanced) {
				if hk := registrableDomainKey(host); hk != "" {
					start := int(domainIsolationHash(hk, p.identityEpoch.Load()) % uint64(len(mh)))
					if start > 0 {
						rot := make([]int, 0, len(mh))
						rot = append(rot, mh[start:]...)
						rot = append(rot, mh[:start]...)
						return rot
					}
				}
			}
			return mh
		}
		go p.EnsureMultiHop()
		if p.strictMultiHop.Load() {
			return nil // Fail-closed: zero Single-Hop leakage while Multi-Hop is initializing
		}
	}

	p.mu.RLock()
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	primary := p.primaryIdx
	ytSlot := p.youtubeSlotIdx
	shadow := p.shadowYTSlot
	slots := append([]*slot(nil), p.slots[:target]...)
	p.mu.RUnlock()

	type slotMetric struct {
		idx          int
		cc           string
		streams      int64
		speedKbps    int
		pingMs       int
		jitterMs     int
		queueDelayMs int
		score        int
		isFast       bool
		isWarp       bool
		isCommunity  bool
		hasBulk      bool
		congested    bool
		consecFails  int32
	}
	smartTier := p.smartTierRouting.Load()
	isTG := trafficClass == split.ClassSocialBurst || split.IsTelegramIP(host) || strings.Contains(strings.ToLower(host), "telegram")
	isStrictClean := smartTier && !isYT && !isTG && (trafficClass == split.ClassStrictClean || split.IsStrictCleanHost(host))
	isBulkClass := trafficClass == split.ClassBulkDownload
	isVideoClass := trafficClass == split.ClassVideoStream
	isMediaBulk := smartTier && !isYT && !isStrictClean && !isTG && (isBulkClass || isVideoClass || split.IsMediaOrBulkHost(host))

	if trafficClass == split.ClassVoiceGame && !p.multiHop.Load() {
		if udpOrder := p.OrderedUDPVoiceSlots(); len(udpOrder) > 0 {
			return udpOrder
		}
	}

	ytBoost := isYT && p.youtubeNoAds.Load()
	nowUnix := time.Now().Unix()
	healthy := make([]slotMetric, 0, len(slots))
	healthySet := make(map[int]bool, len(slots))
	bestSpeed := 0
	bestPing := 1 << 30
	for _, s := range slots {
		s.mu.RLock()
		ok := s.healthy && s.tun != nil && s.tun.Alive()
		var tier, cc, proto, source string
		var pingMs, speedKbps int
		var isCustom, adFreeYT bool
		if ok && s.node != nil {
			tier = s.node.Reputation.Tier
			cc = strings.ToUpper(strings.TrimSpace(s.node.ExitCountryCC))
			proto = s.node.Candidate.Proto
			source = s.node.Candidate.Source
			isCustom = s.node.Candidate.IsCustom
			adFreeYT = s.node.AdFreeYT
			pingMs = s.node.TargetPingMs
			speedKbps = s.node.SpeedKbps
		}
		tun := s.tun
		s.mu.RUnlock()
		if !ok {
			continue
		}
		if lp := int(s.liveLatencyMs.Load()); lp > 0 {
			pingMs = lp
		}
		if ttfb := int(s.liveDialTTFBMs.Load()); ttfb > 0 && (pingMs == 0 || ttfb > pingMs*2) {
			pingMs = (pingMs + ttfb) / 2
		}
		if ls := int(s.liveSpeedKbps.Load()); ls > 0 {
			speedKbps = ls
		}
		if speedKbps > bestSpeed {
			bestSpeed = speedKbps
		}
		if pingMs > 0 && pingMs < bestPing && (speedKbps == 0 || speedKbps >= 1200) {
			bestPing = pingMs
		}
		streams := s.activeStreams.Load()
		jitterMs := int(s.liveJitterMs.Load())
		qDelayMs := slotQueueDelayMs(s)
		hasBulk := s.hasActiveBulk.Load()
		congested := s.congestedUntilUnix.Load() > nowUnix
		isWarpSlot := tun != nil && isWarpTransportKind(tun.TransportKind())
		isCommunitySlot := strings.EqualFold(source, "community") && !isCustom
		isFastSlot := strings.EqualFold(tier, "FAST") || isWarpSlot || isCommunitySlot
		hasUDPAccel := false
		if tel, okTel := transport.AsTelemetry(tun); okTel && tel.UDPAccelReady() {
			hasUDPAccel = true
		}
		composite := scoreSlotForHost(tier, proto, speedKbps, pingMs, streams, int64(s.consecFails.Load()), cc, ytBoost)
		if fp := int(s.liveFailPenalty.Load()); fp > 0 {
			composite -= fp * 140
		}
		if isTG {
			// Social/Telegram burst lane: minimize RTT + bufferbloat queueing delay + jitter, strictly dodging bulk & congested slots!
			tgPing := pingMs
			if tgPing <= 0 {
				tgPing = 400
			}
			tgSpdBonus := speedKbps / 10
			if tgSpdBonus > 400 {
				tgSpdBonus = 400
			}
			composite = 2400 - tgPing*4 - qDelayMs*6 - jitterMs*3 + tgSpdBonus - int(streams)*45 - int(s.consecFails.Load())*300
			if tgPing <= 140 && qDelayMs <= 40 {
				composite += 450
			}
			if qDelayMs > 60 {
				composite -= 1400 + (qDelayMs-60)*8
			}
			if hasBulk {
				composite -= 2500 // Keep messaging/photo bursts off occupied bulk slots!
			}
			if congested {
				composite -= 1800
			}
			if strings.EqualFold(proto, "udp") || (tun != nil && (isWarpTransportKind(tun.TransportKind()) || strings.EqualFold(tun.TransportKind(), "hysteria2") || strings.EqualFold(tun.TransportKind(), "wireguard"))) {
				composite += 220
			}
			if hasUDPAccel {
				composite += 260
			}
			if smartTier && isFastSlot && (speedKbps == 0 || speedKbps >= 1200) {
				composite += 250
			}
		} else if isBulkClass {
			// Bulk download lane: live throughput first, avoiding stalled/congested pipes.
			composite = speedKbps/4 + 1200 - int(streams)*35 - int(s.consecFails.Load())*400 - qDelayMs*2
			if isFastSlot {
				composite += 600
			}
			if hasUDPAccel {
				composite += 250
			}
			if congested {
				composite -= 1200
			}
		} else if isVideoClass && !isYT {
			// Non-YouTube Video Streaming lane: high throughput + low jitter + low queueing delay, avoiding congested/bulk slots.
			vPing := pingMs
			if vPing <= 0 {
				vPing = 300
			}
			composite = speedKbps/4 + 1000 - vPing/2 - jitterMs*4 - qDelayMs*3 - int(s.consecFails.Load())*350
			if isFastSlot && (speedKbps == 0 || speedKbps >= 1200) {
				composite += 900
			}
			if hasUDPAccel {
				composite += 350
			}
			if hasBulk {
				composite -= 700
			}
			if congested {
				composite -= 1800
			}
			if (speedKbps > 0 && speedKbps < 1200) || vPing > 1000 {
				composite -= 2000
			}
		} else if isMediaBulk && isFastSlot && (speedKbps == 0 || speedKbps >= 1200) {
			// Smart Tier Routing: offload heavy media/CDN flows onto FAST/WARP pipes first.
			composite += 900 - qDelayMs*2
			if hasBulk {
				composite -= 250
			}
			if congested {
				composite -= 1200
			}
		} else if congested {
			composite -= 900
		}
		if isYT {
			composite = scoreYouTubeCandidate(
				tier, proto, speedKbps, pingMs, jitterMs, qDelayMs, int64(s.consecFails.Load()),
				cc, adFreeYT, smartTier, isFastSlot, hasUDPAccel, congested, ytBoost,
				isLowJitterModernProto(proto, tun),
			)
		}
		healthy = append(healthy, slotMetric{
			idx:          s.index,
			cc:           cc,
			streams:      streams,
			speedKbps:    speedKbps,
			pingMs:       pingMs,
			jitterMs:     jitterMs,
			queueDelayMs: qDelayMs,
			score:        composite,
			isFast:       isFastSlot,
			isWarp:       isWarpSlot,
			isCommunity:  isCommunitySlot,
			hasBulk:      hasBulk,
			congested:    congested,
			consecFails:  s.consecFails.Load(),
		})
		healthySet[s.index] = true
	}

	devProf, _ := p.deviceProfile.Load().(string)
	speedPriority := p.speedPriority.Load()
	prependShadow := func(list []int) []int {
		if !isYT || shadow == nil || !p.youtubeNoAds.Load() {
			return list
		}
		shadow.mu.RLock()
		shOk := shadow.healthy && shadow.tun != nil && shadow.tun.Alive()
		shSpd := int(shadow.liveSpeedKbps.Load())
		var shAdFree bool
		if shadow.node != nil {
			if shSpd <= 0 {
				shSpd = shadow.node.SpeedKbps
			}
			shAdFree = shadow.node.AdFreeYT || split.IsNoAdsYouTubeCountry(shadow.node.ExitCountryCC)
		}
		shadow.mu.RUnlock()
		if !shOk {
			return list
		}
		if shAdFree {
			// NEVER bypass verified ad-free Shadow #99 for YouTube control/ad-decision hosts!
			if split.IsYouTubeControlHost(host) {
				out := make([]int, 0, len(list)+1)
				out = append(out, ShadowSlotIndex)
				out = append(out, list...)
				return out
			}
			// For media/other YouTube hosts in explicit No-Ads mode, only yield on catastrophic stall (<350 kbps).
			if shSpd > 0 && shSpd < 350 && bestSpeed >= 2200 {
				return list
			}
		} else if shouldBypassSlowShadowMode(devProf, shSpd, bestSpeed, false, speedPriority) {
			return list
		}
		out := make([]int, 0, len(list)+1)
		out = append(out, ShadowSlotIndex)
		out = append(out, list...)
		return out
	}

	// Smart Tier Routing for strict/reputation-sensitive hosts (AI, Google Search/Auth, banks, Cloudflare challenges):
	// ALWAYS try clean residential slots (GOLD/SILVER/BRONZE) first; use FAST slots strictly as last-resort failover.
	if isStrictClean {
		cleanSlots := make([]slotMetric, 0, len(healthy))
		fastFallback := make([]slotMetric, 0, len(healthy))
		for _, h := range healthy {
			if h.isWarp || h.isCommunity {
				// Never route StrictClean (AI, Search, Auth, Banking) through WARP or untrusted community relays if any residential slot is healthy.
				continue
			}
			if h.isFast {
				fastFallback = append(fastFallback, h)
			} else {
				cleanSlots = append(cleanSlots, h)
			}
		}
		if len(cleanSlots) > 0 {
			sort.SliceStable(cleanSlots, func(i, j int) bool {
				if cleanSlots[i].score != cleanSlots[j].score {
					return cleanSlots[i].score > cleanSlots[j].score
				}
				return cleanSlots[i].idx < cleanSlots[j].idx
			})
			sort.SliceStable(fastFallback, func(i, j int) bool {
				return fastFallback[i].score > fastFallback[j].score
			})
			cleanSet := make(map[int]bool, len(cleanSlots))
			for _, c := range cleanSlots {
				cleanSet[c.idx] = true
			}
			chosen := cleanSlots[0].idx
			if cleanSet[primary] {
				chosen = primary
			}
			hostKey := registrableDomainKey(host)
			if hostKey != "" {
				now := time.Now()
				p.stickyMu.Lock()
				if len(p.stickyMap) > 2048 {
					p.stickyMap = make(map[string]stickyEntry, 256)
				}
				if entry, ok := p.stickyMap[hostKey]; ok && now.Sub(entry.lastUsed) < 10*time.Minute && cleanSet[entry.slotIdx] {
					chosen = entry.slotIdx
				}
				p.stickyMap[hostKey] = stickyEntry{slotIdx: chosen, lastUsed: now}
				p.stickyMu.Unlock()
			}
			out := make([]int, 0, len(healthy))
			out = append(out, chosen)
			for _, c := range cleanSlots {
				if c.idx != chosen {
					out = append(out, c.idx)
				}
			}
			for _, f := range fastFallback {
				out = append(out, f.idx)
			}
			return out
		}
	}

	if loadBalanceMode == split.LoadBalanceSticky && !isYT {
		return p.OrderedHealthySlots()
	}

	if len(healthy) <= 1 {
		out := make([]int, len(healthy))
		for i, h := range healthy {
			out[i] = h.idx
		}
		return prependShadow(out)
	}

	// YouTube ALWAYS uses one deterministic, highest-scoring sticky slot (zero round-robin ABR jitter),
	// EXCEPT when the pinned slot has visibly degraded relative to a much faster / lower-RTT healthy slot.
	if isYT {
		for i := range healthy {
			if healthy[i].idx == ytSlot {
				h := healthy[i]
				ytDegraded := (h.speedKbps > 0 && h.speedKbps < 1500 && bestSpeed >= h.speedKbps*2 && bestSpeed >= 2200) ||
					(h.speedKbps > 0 && h.speedKbps < 1200 && bestSpeed >= 2000) ||
					(!ytBoost && bestSpeed >= 10000 && h.speedKbps > 0 && h.speedKbps < 6000 && bestSpeed >= h.speedKbps*2) ||
					(h.pingMs > 550 && bestPing < 280 && bestSpeed >= h.speedKbps)
				if !ytDegraded {
					healthy[i].score += 15000
				}
				break
			}
		}
		sort.SliceStable(healthy, func(i, j int) bool {
			if healthy[i].score != healthy[j].score {
				return healthy[i].score > healthy[j].score
			}
			return healthy[i].idx < healthy[j].idx
		})
		if ytSlot < 0 || !healthySet[ytSlot] || healthy[0].idx != ytSlot {
			p.mu.Lock()
			if p.youtubeSlotIdx == ytSlot || p.youtubeSlotIdx < 0 || !healthySet[p.youtubeSlotIdx] {
				p.youtubeSlotIdx = healthy[0].idx
			}
			p.mu.Unlock()
		}
		out := make([]int, len(healthy))
		for i, h := range healthy {
			out[i] = h.idx
		}
		return prependShadow(out)
	}

	hostKey := registrableDomainKey(host)

	// Geo-Consistent Sticky Video Lane (non-YouTube ClassVideoStream):
	// Pin each video CDN host (eTLD+1) to one healthy slot with hysteresis tolerance to prevent
	// mid-stream IP jumps / CDN token resets, then append up to 1 fast healthy sibling in the same country.
	if isVideoClass && !isYT {
		sort.SliceStable(healthy, func(i, j int) bool {
			if healthy[i].score != healthy[j].score {
				return healthy[i].score > healthy[j].score
			}
			return healthy[i].idx < healthy[j].idx
		})
		chosen := healthy[0]
		if hostKey != "" {
			now := time.Now()
			p.stickyMu.Lock()
			if len(p.stickyMap) > 2048 {
				p.stickyMap = make(map[string]stickyEntry, 256)
			}
			entry, ok := p.stickyMap[hostKey]
			kept := false
			if ok && now.Sub(entry.lastUsed) < 10*time.Minute && healthySet[entry.slotIdx] {
				for _, h := range healthy {
					if h.idx == entry.slotIdx {
						degraded := h.congested || h.consecFails > 0 ||
							(h.speedKbps > 0 && h.speedKbps < 1500 && bestSpeed >= h.speedKbps*2 && bestSpeed >= 2500) ||
							(h.pingMs > 600 && bestPing > 0 && bestPing < 250)
						if !degraded {
							chosen = h
							p.stickyMap[hostKey] = stickyEntry{slotIdx: h.idx, lastUsed: now}
							kept = true
						}
						break
					}
				}
			}
			if !kept {
				p.stickyMap[hostKey] = stickyEntry{slotIdx: chosen.idx, lastUsed: now}
			}
			p.stickyMu.Unlock()
		}
		sameCC := make([]int, 0, 2)
		sameCC = append(sameCC, chosen.idx)
		others := make([]int, 0, len(healthy))
		for _, h := range healthy {
			if h.idx == chosen.idx {
				continue
			}
			isFastEnough := !h.congested && (h.speedKbps == 0 || h.speedKbps >= 1500) && (h.pingMs == 0 || h.pingMs <= 1000)
			if chosen.cc != "" && h.cc == chosen.cc && len(sameCC) < 2 && isFastEnough {
				sameCC = append(sameCC, h.idx)
			} else {
				others = append(others, h.idx)
			}
		}
		out := make([]int, 0, len(healthy))
		out = append(out, sameCC...)
		out = append(out, others...)
		return out
	}

	// Aggressive ("Стриминг"): fast-tier striping across genuinely fast slots (never dump downloads on 500kbps relays).
	if loadBalanceMode == split.LoadBalanceAggressive {
		fastThreshold := bestSpeed * 50 / 100
		if fastThreshold < 1200 && bestSpeed >= 1200 {
			fastThreshold = 1200
		}
		fastPool := make([]slotMetric, 0, len(healthy))
		slowPool := make([]slotMetric, 0, len(healthy))
		for _, h := range healthy {
			highLagOutlier := h.pingMs > 1200 && bestPing > 0 && bestPing <= 600 && h.pingMs > bestPing*3
			unmeasuredSlow := h.speedKbps == 0 && h.pingMs > 1000 && bestSpeed >= 1200
			if !highLagOutlier && !unmeasuredSlow && (h.speedKbps == 0 || h.speedKbps >= fastThreshold) {
				fastPool = append(fastPool, h)
			} else {
				slowPool = append(slowPool, h)
			}
		}
		sort.SliceStable(fastPool, func(i, j int) bool {
			if fastPool[i].score != fastPool[j].score {
				return fastPool[i].score > fastPool[j].score
			}
			return fastPool[i].idx < fastPool[j].idx
		})
		sort.SliceStable(slowPool, func(i, j int) bool {
			return slowPool[i].score > slowPool[j].score
		})
		if len(fastPool) == 0 {
			fastPool = slowPool
			slowPool = nil
		}

		// Keep game/download hosts sticky to the fastest fastPool slot until it has >= 3 streams,
		// then load-share strictly inside fastPool rather than falling back to slow relays.
		var chosenFirst int = fastPool[0].idx
		if len(fastPool) > 1 && hostKey != "" {
			now := time.Now()
			p.stickyMu.Lock()
			if entry, ok := p.stickyMap[hostKey]; ok && now.Sub(entry.lastUsed) < 2*time.Minute && healthySet[entry.slotIdx] {
				for _, f := range fastPool {
					if f.idx == entry.slotIdx && f.streams < 3 {
						chosenFirst = entry.slotIdx
						p.stickyMap[hostKey] = stickyEntry{slotIdx: chosenFirst, lastUsed: now}
						break
					}
				}
			} else {
				p.stickyMap[hostKey] = stickyEntry{slotIdx: chosenFirst, lastUsed: now}
			}
			p.stickyMu.Unlock()
		}

		out := make([]int, 0, len(healthy))
		out = append(out, chosenFirst)
		for _, f := range fastPool {
			if f.idx != chosenFirst {
				out = append(out, f.idx)
			}
		}
		for _, s := range slowPool {
			if s.idx != chosenFirst {
				out = append(out, s.idx)
			}
		}
		return out
	}

	// Domain Circuit Isolation ("Приват" / isolated): deterministically assign each eTLD+1 domain to a distinct
	// clean exit slot using (domain + identityEpoch) so cross-site IP correlation is eliminated while keeping logins intact.
	if loadBalanceMode == split.LoadBalanceIsolated && hostKey != "" {
		cleanPool := make([]slotMetric, 0, len(healthy))
		for _, h := range healthy {
			if !h.isFast {
				cleanPool = append(cleanPool, h)
			}
		}
		if len(cleanPool) == 0 {
			cleanPool = healthy
		}
		sort.SliceStable(cleanPool, func(i, j int) bool { return cleanPool[i].idx < cleanPool[j].idx })
		chosen := cleanPool[int(domainIsolationHash(hostKey, p.identityEpoch.Load())%uint64(len(cleanPool)))].idx
		out := make([]int, 0, len(healthy))
		out = append(out, chosen)
		for _, c := range cleanPool {
			if c.idx != chosen {
				out = append(out, c.idx)
			}
		}
		for _, h := range healthy {
			if h.idx != chosen && h.isFast {
				out = append(out, h.idx)
			}
		}
		return out
	}

	// Balanced ("Баланс"): balances Anonymity + Speed + Stability!
	// - Streaming/CDN/Telegram get the fastest low-RTT slot for maximum responsiveness.
	// - Regular websites get deterministic per-domain (eTLD+1) spread across fast clean slots (pinned 10m sticky)
	//   so different websites see different clean residential IPs while keeping logins/banks 100% stable!
	if hostKey != "" {
		sort.SliceStable(healthy, func(i, j int) bool {
			return healthy[i].score > healthy[j].score
		})
		now := time.Now()
		p.stickyMu.Lock()
		if len(p.stickyMap) > 2048 {
			p.stickyMap = make(map[string]stickyEntry, 256)
		}
		entry, ok := p.stickyMap[hostKey]
		if ok && now.Sub(entry.lastUsed) < 10*time.Minute && healthySet[entry.slotIdx] {
			// If pinned slot degraded far below fast/low-RTT options, unpin immediately so media & Telegram snap to the faster slot.
			pinnedDegraded := false
			for _, h := range healthy {
				if h.idx == entry.slotIdx {
					if split.IsStreamingOrCDNHost(host) && bestSpeed >= 2500 && h.speedKbps > 0 && h.speedKbps < 700 {
						pinnedDegraded = true
					} else if (isTG || isMediaBulk) && (h.queueDelayMs > 60 || (bestPing < 220 && h.pingMs > 420 && bestPing*2 < h.pingMs)) {
						pinnedDegraded = true
					}
					break
				}
			}
			if !pinnedDegraded {
				p.stickyMap[hostKey] = stickyEntry{slotIdx: entry.slotIdx, lastUsed: now}
				p.stickyMu.Unlock()
				out := make([]int, 0, len(healthy))
				out = append(out, entry.slotIdx)
				for _, h := range healthy {
					if h.idx != entry.slotIdx {
						out = append(out, h.idx)
					}
				}
				return out
			}
		}
		chosen := healthy[0].idx
		// For regular non-CDN/non-Telegram domains in "Баланс", hash across fast clean slots for cross-site privacy!
		if !split.IsTelegramIP(host) && !split.IsStreamingOrCDNHost(host) && !isMediaBulk {
			fastClean := make([]slotMetric, 0, len(healthy))
			pingCap := bestPing*2 + 90
			if pingCap < 260 {
				pingCap = 260
			}
			for _, h := range healthy {
				if !h.isFast && h.pingMs <= pingCap {
					fastClean = append(fastClean, h)
				}
			}
			if len(fastClean) >= 2 {
				sort.SliceStable(fastClean, func(i, j int) bool { return fastClean[i].idx < fastClean[j].idx })
				chosen = fastClean[int(domainIsolationHash(hostKey, p.identityEpoch.Load())%uint64(len(fastClean)))].idx
			} else if healthySet[primary] {
				chosen = primary
			}
		}
		p.stickyMap[hostKey] = stickyEntry{slotIdx: chosen, lastUsed: now}
		p.stickyMu.Unlock()

		out := make([]int, 0, len(healthy))
		out = append(out, chosen)
		for _, h := range healthy {
			if h.idx != chosen {
				out = append(out, h.idx)
			}
		}
		return out
	}

	return p.OrderedHealthySlots()
}

func isLowJitterModernProto(proto string, tun transport.TransportSlot) bool {
	if strings.EqualFold(proto, "udp") ||
		strings.EqualFold(proto, "warp-awg") ||
		strings.EqualFold(proto, "warp-h3") ||
		strings.EqualFold(proto, "hy2") ||
		strings.EqualFold(proto, "awg") ||
		strings.EqualFold(proto, "wg") {
		return true
	}
	if !transport.IsNil(tun) {
		k := tun.TransportKind()
		if isWarpTransportKind(k) || strings.EqualFold(k, "hysteria2") || strings.EqualFold(k, "wireguard") {
			return true
		}
	}
	return false
}

func scoreYouTubeCandidate(
	tier, proto string,
	speedKbps, pingMs, jitterMs, qDelayMs int,
	consecFails int64,
	exitCC string,
	adFreeYT, smartTier, isFastSlot, hasUDPAccel, congested, ytNoAds, lowJitterModern bool,
) int {
	var composite int
	if ytNoAds {
		// Explicit "YouTube без рекламы": favor verified ad-free region servers & steady playback.
		composite = scoreSlotForHost(tier, proto, speedKbps, pingMs, 0, consecFails, exitCC, true) - jitterMs*2 - qDelayMs*2
		if lowJitterModern && !strings.EqualFold(proto, "udp") {
			composite += 220
		}
		if adFreeYT {
			composite += 2500
		}
		if smartTier && isFastSlot && speedKbps >= 2500 && !split.IsNoAdsYouTubeCountry(exitCC) {
			composite += 600
		}
	} else {
		// Explicit "YouTube 4K": prioritize raw high throughput, low RTT and low jitter regardless of tier/country.
		spdScore := speedKbps / 8
		if spdScore > 3500 {
			spdScore = 3500
		}
		pPen := pingMs / 2
		if pPen > 700 {
			pPen = 700
		}
		composite = spdScore + 1000 - pPen - jitterMs*3 - qDelayMs*3 - int(consecFails)*300
		if lowJitterModern {
			composite += 220
		}
		if smartTier && isFastSlot && speedKbps >= 2500 {
			composite += 600
		}
	}
	if hasUDPAccel {
		composite += 250
	}
	if congested {
		composite -= 1800
	}
	if (speedKbps > 0 && speedKbps < 1200) || pingMs > 1200 {
		composite -= 2500
	}
	return composite
}

func scoreSlotForHost(tier, proto string, speedKbps, pingMs int, streams, consecFails int64, exitCC string, ytNoAdsBoost bool) int {
	tScore := tierScore(tier)
	speedBonus := speedKbps / 15
	if speedBonus > 1000 {
		speedBonus = 1000
	}
	if speedKbps > 5000 {
		extra := (speedKbps - 5000) / 60
		if extra > 500 {
			extra = 500
		}
		speedBonus += extra
	}
	pingPen := (pingMs * 3) / 4
	if pingPen > 700 {
		pingPen = 700
	}
	score := tScore*220 + speedBonus - pingPen - int(streams)*85 - int(consecFails)*220
	if isLowJitterModernProto(proto, nil) {
		score += 220
	}
	if ytNoAdsBoost && split.IsNoAdsYouTubeCountry(exitCC) {
		score += 1200
	}
	return score
}

func registrableDomainKey(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" || net.ParseIP(host) != nil {
		return host
	}
	parts := strings.Split(host, ".")
	if len(parts) <= 2 {
		return host
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}

// ProbeActiveSlotsDebounced schedules at most one background active-slot liveness probe every 6 seconds.
func (p *Pool) ProbeActiveSlotsDebounced() {
	now := time.Now().Unix()
	prev := p.lastHealthProbe.Load()
	if now-prev < 6 || !p.lastHealthProbe.CompareAndSwap(prev, now) {
		return
	}
	p.ProbeActiveSlots(false)
}

// ProbeActiveSlots checks all active tunnels concurrently via in-tunnel UDP DNS + TCP SYN-ACK fallback.
// When evictOnFirstFail is true (e.g., Wi-Fi <-> 4G network switch), stale dead sockets are evicted immediately!
func (p *Pool) ProbeActiveSlots(evictOnFirstFail bool) {
	p.ProbeActiveSlotsBefore(evictOnFirstFail, time.Time{})
}

// ProbeActiveSlotsBefore probes active tunnels connected strictly before cutoff (or all tunnels if cutoff.IsZero())
// so post-handover tunnels established on the new carrier are never prematurely probed or evicted mid-switch.
func (p *Pool) ProbeActiveSlotsBefore(evictOnFirstFail bool, cutoff time.Time) {
	if !p.liveProbeMu.TryLock() {
		return
	}
	defer p.liveProbeMu.Unlock()

	if p.ctx.Err() != nil {
		return
	}
	if !evictOnFirstFail && (!p.deviceOnline.Load() || p.InLocalNetBackoff()) {
		// Pause routine DNS probes during local offline gaps so transient Wi-Fi drops don't trigger mass eviction.
		return
	}
	p.mu.RLock()
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	slots := append([]*slot(nil), p.slots[:target]...)
	if p.shadowYTSlot != nil {
		slots = append(slots, p.shadowYTSlot)
	}
	dnsList := append([]netip.Addr(nil), p.dnsServers...)
	p.mu.RUnlock()

	var evictMu sync.Mutex
	var evictedThisRound int
	var wg sync.WaitGroup
	now := time.Now()
	for _, s := range slots {
		s.mu.RLock()
		ok := s.healthy && s.tun != nil && s.tun.Alive()
		tun := s.tun
		connAt := s.connectedAt
		s.mu.RUnlock()
		if !ok || tun == nil {
			continue
		}
		if !cutoff.IsZero() && !connAt.IsZero() && !connAt.Before(cutoff) {
			continue
		}
		if !evictOnFirstFail && !connAt.IsZero() && now.Sub(connAt) < 12*time.Second {
			continue
		}
		wg.Add(1)
		go func(sl *slot, t transport.TransportSlot) {
			defer wg.Done()
			timeout := 4500 * time.Millisecond
			if sl.index == ShadowSlotIndex {
				timeout = 5500 * time.Millisecond
			} else if evictOnFirstFail {
				timeout = 3200 * time.Millisecond
			}
			pCtx, cancel := context.WithTimeout(p.ctx, timeout)
			rtt, err := t.ProbeHealth(pCtx, dnsList)
			cancel()
			if err != nil {
				fails := sl.liveHealthFails.Add(1)
				if sl.index == ShadowSlotIndex {
					if evictOnFirstFail || !t.Alive() || fails >= 3 {
						shEP := ""
						sl.mu.RLock()
						if sl.node != nil {
							shEP = sl.node.Candidate.Endpoint()
						}
						sl.mu.RUnlock()
						shExit := sl.exitIP()
						p.logf("WARN", "активная проверка: теневой YouTube-слот (%s) не отвечает (%v) — очищаем", shExit, err)
						sl.liveHealthFails.Store(0)
						p.MarkShadowCooldown(shExit, shEP, 5*time.Minute)
						p.ClearShadowYouTube()
					}
					return
				}
				failLimit := int32(2)
				if sl.activeStreams.Load() > 0 && t.Alive() {
					failLimit = 3
				}
				if evictOnFirstFail || !t.Alive() || fails >= failLimit {
					evictMu.Lock()
					p.mu.RLock()
					hc := p.healthyCountLocked(p.maxSlots)
					p.mu.RUnlock()
					// Serialize eviction decisions so routine probes and handovers avoid wiping the last live slot
					// before replacement tunnels come online (Kill-Switch blackout prevention).
					preserveLast := hc <= 1 && t.Alive() && ((!evictOnFirstFail && (!p.deadPeerDetection.Load() || fails < 4)) || (cutoff.IsZero() && evictOnFirstFail && fails < 2))
					if preserveLast {
						evictMu.Unlock()
						p.logf("WARN", "активная проверка: последний живой слот %d лагает (%v) — сохраняем его и поднимаем резерв", sl.index+1, err)
						go p.fillEmptySlots()
						p.notifyZeroHealthy()
						return
					}
					if !evictOnFirstFail && hc <= 2 && evictedThisRound >= 1 && t.Alive() {
						evictMu.Unlock()
						return
					}
					sl.mu.RLock()
					stillSameTun := sl.healthy && !sl.connecting && sl.tun == t
					sl.mu.RUnlock()
					if !stillSameTun {
						evictMu.Unlock()
						return
					}
					evictedThisRound++
					evictMu.Unlock()

					p.logf("WARN", "активная проверка: слот %d (%s) не отвечает (%v) — заменяем", sl.index+1, sl.exitIP(), err)
					sl.liveHealthFails.Store(0)
					sl.consecFails.Store(4)
					p.evictAndReplaceSlot(sl.index, t.ID())
				}
				return
			}
			sl.liveHealthFails.Store(0)
			recordRTTJitter(sl, rtt)
		}(s, tun)
	}
	wg.Wait()
	p.maybeAutoPromoteFasterPrimary()
}

func (p *Pool) maybeAutoPromoteFasterPrimary() {
	p.mu.Lock()
	defer p.mu.Unlock()
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	if p.primaryIdx < 0 || p.primaryIdx >= target {
		return
	}
	cur := p.slots[p.primaryIdx]
	cur.mu.RLock()
	curOk := cur.healthy && cur.tun != nil && cur.tun.Alive()
	var curTier int
	if cur.node != nil {
		curTier = tierScore(cur.node.Reputation.Tier)
	}
	cur.mu.RUnlock()
	if !curOk {
		return
	}
	curLat := int(cur.liveLatencyMs.Load())
	if curLat < 900 {
		return
	}
	bestIdx := p.primaryIdx
	bestLat := curLat
	for i := 0; i < target; i++ {
		if i == p.primaryIdx {
			continue
		}
		s := p.slots[i]
		s.mu.RLock()
		ok := s.healthy && s.tun != nil && s.tun.Alive()
		var sc int
		if s.node != nil {
			sc = tierScore(s.node.Reputation.Tier)
		}
		s.mu.RUnlock()
		if !ok || sc < curTier {
			continue
		}
		lat := int(s.liveLatencyMs.Load())
		if lat > 0 && lat*2 < bestLat {
			bestIdx = i
			bestLat = lat
		}
	}
	if bestIdx != p.primaryIdx {
		p.primaryIdx = bestIdx
		p.logf("INFO", "авто-оптимизация пинга: основной слот → %d (%d мс вместо %d мс)", bestIdx+1, bestLat, curLat)
	}
}

const speedBenchmarkBatchSize = 3

// RunLiveSpeedBenchmark runs a batched (<=3 concurrent slots) 1MB download speed + RTT test across
// every healthy slot so 8-slot pools do not starve each other on a single Wi-Fi link, and promotes
// the fastest clean slot as primary.
func (p *Pool) RunLiveSpeedBenchmark(ctx context.Context) []SlotSpeedResult {
	p.speedTestRunning.Store(true)
	defer p.speedTestRunning.Store(false)

	p.mu.RLock()
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	slots := append([]*slot(nil), p.slots[:target]...)
	if p.shadowYTSlot != nil {
		slots = append(slots, p.shadowYTSlot)
	}
	dnsList := append([]netip.Addr(nil), p.dnsServers...)
	p.mu.RUnlock()
	if len(dnsList) == 0 {
		dnsList = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	}

	results := make([]SlotSpeedResult, 0, len(slots))
	var resMu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, speedBenchmarkBatchSize)

	for _, s := range slots {
		s.mu.RLock()
		ok := s.healthy && s.tun != nil && s.tun.Alive()
		tun := s.tun
		node := s.node
		s.mu.RUnlock()
		if !ok || tun == nil || node == nil {
			continue
		}
		wg.Add(1)
		go func(sl *slot, t transport.TransportSlot, n scanner.ProbedNode) {
			defer wg.Done()
			select {
			case <-ctx.Done():
				return
			case sem <- struct{}{}:
			}
			defer func() { <-sem }()

			r := SlotSpeedResult{
				SlotIndex:   sl.index,
				ExitIP:      n.ExitIP,
				CountryCode: n.ExitCountryCC,
				Tier:        n.Reputation.Tier,
			}
			pCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
			defer cancel()
			if rtt, err := t.ProbeHealth(pCtx, dnsList); err == nil {
				r.LatencyMs = rtt
				recordRTTJitter(sl, rtt)
			} else {
				r.LatencyMs = int(sl.liveLatencyMs.Load())
			}
			tr := &http.Transport{
				DialContext:           t.DialContext,
				DisableKeepAlives:     false,
				MaxIdleConns:          4,
				MaxIdleConnsPerHost:   2,
				IdleConnTimeout:       10 * time.Second,
				TLSHandshakeTimeout:   4 * time.Second,
				ResponseHeaderTimeout: 4500 * time.Millisecond,
			}
			defer tr.CloseIdleConnections()
			hc := &http.Client{
				Timeout:   7 * time.Second,
				Transport: tr,
			}
			kbps := scanner.MeasureBurstThroughputKbps(pCtx, hc, 1048576, 6500*time.Millisecond)
			if kbps > 0 {
				r.SpeedKbps = kbps
				r.Ok = true
				sl.liveSpeedKbps.Store(int32(kbps))
				if p.onSlotOutcome != nil {
					p.onSlotOutcome(n.Candidate, n.ExitIP, true, r.LatencyMs, kbps)
				}
			} else {
				r.Error = "таймаут скачивания"
			}
			resMu.Lock()
			results = append(results, r)
			resMu.Unlock()
		}(s, tun, *node)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		if results[i].SpeedKbps != results[j].SpeedKbps {
			return results[i].SpeedKbps > results[j].SpeedKbps
		}
		return results[i].LatencyMs < results[j].LatencyMs
	})
	// Promote fastest clean residential slot (never replace a clean residential primary with a FAST datacenter slot).
	for _, r := range results {
		if r.Ok && !strings.EqualFold(r.Tier, "FAST") {
			_ = p.SelectSlot(r.SlotIndex)
			p.logf("INFO", "тест скорости: лучший чистый слот %d (%s • %.1f Мбит/с • %d мс)",
				r.SlotIndex+1, r.ExitIP, float64(r.SpeedKbps)/1000.0, r.LatencyMs)
			return results
		}
	}
	if len(results) > 0 && results[0].Ok {
		_ = p.SelectSlot(results[0].SlotIndex)
		p.logf("INFO", "тест скорости: лучший слот %d (%s • %.1f Мбит/с • %d мс)",
			results[0].SlotIndex+1, results[0].ExitIP, float64(results[0].SpeedKbps)/1000.0, results[0].LatencyMs)
	}
	return results
}

// DialSingleHopSlot opens a connection strictly through a single-hop tunnel slot (used both for
// regular traffic and as the Entry-hop underlying dialer for Multi-Hop circuits).
func (p *Pool) DialSingleHopSlot(ctx context.Context, slotIdx int, network, address string) (net.Conn, error) {
	p.mu.RLock()
	s := p.slotLocked(slotIdx)
	p.mu.RUnlock()
	if s == nil {
		return nil, errors.New("pool: invalid slot index")
	}

	s.mu.RLock()
	tun := s.tun
	healthy := s.healthy
	s.mu.RUnlock()
	if !healthy || tun == nil || !tun.Alive() {
		return nil, errors.New("pool: slot unhealthy")
	}
	return tun.DialContext(ctx, network, address)
}

// DialSlot opens a connection inside a specific slot's gVisor user-space netstack
// (supports single-hop slots, ShadowSlotIndex, and Multi-Hop circuit slots 100..101).
func (p *Pool) DialSlot(ctx context.Context, slotIdx int, network, address string) (net.Conn, error) {
	if slotIdx >= MultiHopSlotBase {
		return p.DialMultiHopSlot(ctx, slotIdx, network, address)
	}
	return p.DialSingleHopSlot(ctx, slotIdx, network, address)
}

// RecordFailover tracks failover events away from a failing slot.
// If the primary slot fails 2 times consecutively, automatically promotes the next healthy slot!
// If the isolated shadow YouTube slot fails 2 times consecutively, tears it down immediately so
// YouTube fails over cleanly to the main pool.
// SlotTunnelID returns the active healthy tunnel's unique ID for slotIdx (or 0 if unavailable),
// allowing callers to tag deferred failover reports so stale aborts never evict a replacement node.
func (p *Pool) SlotTunnelID(slotIdx int) uint64 {
	if slotIdx >= MultiHopSlotBase {
		return 0
	}
	p.mu.RLock()
	s := p.slotLocked(slotIdx)
	p.mu.RUnlock()
	if s == nil {
		return 0
	}
	s.mu.RLock()
	var id uint64
	if s.healthy && s.tun != nil {
		id = s.tun.ID()
	}
	s.mu.RUnlock()
	return id
}

// RecordFailover tracks failover events away from a failing slot (unversioned convenience wrapper).
func (p *Pool) RecordFailover(slotIdx int) {
	p.RecordFailoverForTunnel(slotIdx, 0)
}

// RecordFailoverForTunnel records a failover only if slotIdx is currently healthy (not connecting)
// and still bound to expectedTunID (when non-zero), eliminating concurrent eviction cascades and
// duplicate primary rotations when many sockets abort simultaneously on a dropped tunnel.
func (p *Pool) RecordFailoverForTunnel(slotIdx int, expectedTunID uint64) {
	p.totalFailovers.Add(1)
	if slotIdx >= MultiHopSlotBase {
		go p.EnsureMultiHop()
		return
	}
	if slotIdx == ShadowSlotIndex {
		p.mu.RLock()
		shadow := p.shadowYTSlot
		p.mu.RUnlock()
		if shadow != nil {
			shadow.mu.RLock()
			match := shadow.healthy && !shadow.connecting && shadow.tun != nil &&
				(expectedTunID == 0 || shadow.tun.ID() == expectedTunID)
			shadow.mu.RUnlock()
			if !match {
				return
			}
			shadow.failovers.Add(1)
			// Tolerate transient Chrome/Cronet preconnect cancels on high-RTT ad-free relays;
			// ProbeActiveSlots + real dead tunnel detection still evicts broken tunnels promptly.
			if shadow.consecFails.Add(1) >= 6 {
				shEP := ""
				shadow.mu.RLock()
				if shadow.node != nil {
					shEP = shadow.node.Candidate.Endpoint()
				}
				shadow.mu.RUnlock()
				shExit := shadow.exitIP()
				p.logf("WARN", "теневой YouTube-слот (%s) нестабилен (%d сбоев подряд) — возвращаем на основной пул", shExit, shadow.consecFails.Load())
				p.MarkShadowCooldown(shExit, shEP, 5*time.Minute)
				p.ClearShadowYouTube()
			}
		}
		return
	}

	p.mu.RLock()
	var s *slot
	if slotIdx >= 0 && slotIdx < len(p.slots) {
		s = p.slots[slotIdx]
	}
	isPrimary := slotIdx == p.primaryIdx
	p.mu.RUnlock()
	if s == nil {
		return
	}

	s.mu.RLock()
	if !s.healthy || s.connecting || s.tun == nil {
		s.mu.RUnlock()
		return
	}
	curTunID := s.tun.ID()
	tunAlive := s.tun.Alive()
	s.mu.RUnlock()
	if expectedTunID != 0 && curTunID != expectedTunID {
		return
	}

	s.failovers.Add(1)
	consec := s.consecFails.Add(1)

	if isPrimary && consec >= 2 {
		if next, rotated := p.rotatePrimaryIf(slotIdx); rotated {
			p.logf("WARN", "слот %d нестабилен (%d сбоя подряд) — авто-переключение на слот %d", slotIdx+1, consec, next+1)
		}
	}
	if consec >= 4 {
		p.mu.RLock()
		hc := p.healthyCountLocked(p.maxSlots)
		p.mu.RUnlock()
		// Never drop the sole remaining live slot until consec >= 8 or backup is ready.
		if hc <= 1 && tunAlive && consec < 8 {
			go p.fillEmptySlots()
			return
		}
		go p.evictAndReplaceSlot(slotIdx, curTunID)
	}
}

func (p *Pool) rotatePrimaryIf(expectedPrimary int) (int, bool) {
	healthy := p.OrderedHealthySlots()
	if len(healthy) == 0 {
		return -1, false
	}
	sort.Ints(healthy)
	p.mu.Lock()
	if p.primaryIdx != expectedPrimary {
		p.mu.Unlock()
		return -1, false
	}
	next := NextCyclicSlot(p.primaryIdx, healthy)
	if next < 0 || next == expectedPrimary {
		p.mu.Unlock()
		return -1, false
	}
	p.primaryIdx = next
	p.mu.Unlock()
	p.logf("INFO", "ротация активного резидентного выхода → слот %d", next+1)
	return next, true
}

func (p *Pool) evictAndReplaceSlot(slotIdx int, expectedTunID uint64) {
	if p.ctx.Err() != nil {
		return
	}
	p.mu.Lock()
	if slotIdx < 0 || slotIdx >= p.maxSlots || slotIdx >= len(p.slots) {
		p.mu.Unlock()
		return
	}
	s := p.slots[slotIdx]
	s.mu.RLock()
	stillTarget := s.healthy && !s.connecting && s.tun != nil &&
		(expectedTunID == 0 || s.tun.ID() == expectedTunID)
	var oldEp, oldKind string
	if s.tun != nil {
		oldKind = s.tun.TransportKind()
		oldEp = s.tun.Endpoint()
	}
	if oldEp == "" && s.node != nil {
		oldEp = s.node.Candidate.Endpoint()
	}
	s.mu.RUnlock()
	if !stillTarget || s.consecFails.Load() < 4 {
		p.mu.Unlock()
		return
	}
	oldIP := s.exitIP()
	s.consecFails.Store(0)
	p.closeSlotLocked(s)
	// Put failing node into temporary 5m cooldown so replacement picks a genuinely different node.
	p.markCooldownLocked(oldEp, oldIP, 5*time.Minute)
	cands := make([]scanner.ProbedNode, 0, 3)
	for i := 0; i < 3; i++ {
		if nc, ok := p.popNextCandidateLocked(); ok {
			cands = append(cands, nc)
		} else {
			break
		}
	}
	var nextGen uint64
	if len(cands) > 0 {
		nodeCopy := cands[0]
		nextGen = p.claimSlotLocked(s, &nodeCopy, time.Now())
	} else {
		s.mu.Lock()
		s.connecting = false
		s.mu.Unlock()
	}
	hc := p.healthyCountLocked(p.maxSlots)
	p.mu.Unlock()

	if isWarpTransportKind(oldKind) && p.onWarpSlotDied != nil {
		go p.onWarpSlotDied(oldEp, oldKind, "health_evict")
	}

	p.logf("WARN", "слот %d (%s) не отвечает — выводим из пула и заменяем", slotIdx+1, oldIP)
	p.ensureHealthyPrimary()
	if len(cands) > 0 {
		if len(cands) == 1 {
			p.connectSlotPreclaimed(slotIdx, cands[0], 2, nextGen)
		} else {
			p.replaceSlotMiniRace(slotIdx, cands, nextGen)
		}
		return
	}
	if hc == 0 {
		p.notifyZeroHealthy()
	}
}

// replaceSlotMiniRace dials up to 3 reserve candidates in parallel to replace a dead slot in 1-3s
// instead of sequential 10s timeouts, adopting the first winner and closing losers immediately.
func (p *Pool) replaceSlotMiniRace(slotIdx int, cands []scanner.ProbedNode, gen uint64) {
	p.mu.RLock()
	sl := p.slotLocked(slotIdx)
	dnsList := append([]netip.Addr(nil), p.dnsServers...)
	p.mu.RUnlock()
	if sl == nil || len(cands) == 0 {
		return
	}
	raceCtx, raceCancel := context.WithTimeout(p.ctx, 5*time.Second)
	defer raceCancel()

	sl.mu.Lock()
	if gen != 0 && sl.connectGen != gen {
		sl.mu.Unlock()
		return
	}
	sl.dialCancel = raceCancel
	sl.mu.Unlock()

	type raceRes struct {
		node scanner.ProbedNode
		tun  transport.TransportSlot
		err  error
		ms   int
	}
	prof, _ := p.deviceProfile.Load().(string)
	ka := keepaliveForProfile(prof)
	ch := make(chan raceRes, len(cands))
	for _, nc := range cands {
		go func(cand scanner.ProbedNode) {
			t0 := time.Now()
			if isNonOVPNModularNode(cand) {
				ch <- raceRes{node: cand, err: errors.New("non-ovpn modular candidate skipped")}
				return
			}
			if len(cand.Candidate.OVPNRaw) == 0 && cand.Candidate.OVPNBase64 != "" {
				if raw, derr := base64.StdEncoding.DecodeString(cand.Candidate.OVPNBase64); derr == nil {
					cand.Candidate.OVPNRaw = raw
				}
			}
			if len(cand.Candidate.OVPNRaw) == 0 {
				ch <- raceRes{node: cand, err: errors.New("empty ovpn config")}
				return
			}
			dpi := cand.DPIStrategy
			if dpi == "" {
				dpi = ovpn.DPIStrategySplit3Delay
			}
			ovTun, err := ovpn.Start(raceCtx, ovpn.DialOptions{
				OVPNRaw:           cand.Candidate.OVPNRaw,
				DNSServers:        dnsList,
				DialTimeout:       4500 * time.Millisecond,
				KeepaliveInterval: ka,
				SkipCertVerify:    true,
				DPIStrategy:       dpi,
			})
			var trSlot transport.TransportSlot
			if ovTun != nil {
				trSlot = ovTun
			}
			ch <- raceRes{node: cand, tun: trSlot, err: err, ms: max(1, int(time.Since(t0).Milliseconds()))}
		}(nc)
	}

	var winner *raceRes
	for i := 0; i < len(cands); i++ {
		r := <-ch
		if r.err == nil && r.tun != nil && winner == nil {
			wc := r
			winner = &wc
			raceCancel()
		} else {
			if r.tun != nil {
				go func(t transport.TransportSlot) { _ = t.Close() }(r.tun)
			}
			if r.err != nil && raceCtx.Err() == nil {
				p.mu.Lock()
				p.markCooldownLocked(r.node.Candidate.Endpoint(), r.node.ExitIP, 3*time.Minute)
				p.mu.Unlock()
			} else if r.err != nil {
				// Cancelled loser: return untouched candidate to reserve queue.
				p.mu.Lock()
				p.enqueueCandidateLocked(r.node)
				p.mu.Unlock()
			}
		}
	}

	if winner == nil {
		sl.mu.Lock()
		sameGen := gen == 0 || sl.connectGen == gen
		if sameGen {
			sl.connecting = false
			sl.healthy = false
			sl.dialCancel = nil
		}
		sl.mu.Unlock()
		p.mu.Lock()
		if sameGen {
			delete(p.usedExitIPs, cands[0].ExitIP)
			delete(p.usedEndpoints, cands[0].Candidate.Endpoint())
		}
		hc := p.healthyCountLocked(p.maxSlots)
		p.mu.Unlock()
		if hc == 0 {
			p.notifyZeroHealthy()
		}
		return
	}

	nodeCopy := winner.node
	if winner.ms > 0 {
		nodeCopy.TargetPingMs = winner.ms
	}
	sl.mu.Lock()
	if gen != 0 && sl.connectGen != gen {
		sl.mu.Unlock()
		go func(t transport.TransportSlot) { _ = t.Close() }(winner.tun)
		return
	}
	oldTun := sl.tun
	sl.tun = winner.tun
	sl.node = &nodeCopy
	sl.connecting = false
	sl.healthy = true
	sl.dialCancel = nil
	sl.connectedAt = time.Now()
	sl.lastError = ""
	sl.consecFails.Store(0)
	sl.liveHealthFails.Store(0)
	sl.liveFailPenalty.Store(0)
	sl.liveLatencyMs.Store(int32(nodeCopy.TargetPingMs))
	sl.liveDialTTFBMs.Store(int32(winner.ms))
	sl.liveSpeedKbps.Store(int32(nodeCopy.SpeedKbps))
	needListener := sl.proxyLn == nil && p.onSlotProxy != nil
	port := sl.localPort
	sl.mu.Unlock()

	p.mu.Lock()
	if nodeCopy.Candidate.Endpoint() != cands[0].Candidate.Endpoint() {
		delete(p.usedExitIPs, cands[0].ExitIP)
		delete(p.usedEndpoints, cands[0].Candidate.Endpoint())
	}
	p.usedExitIPs[nodeCopy.ExitIP] = true
	p.usedEndpoints[nodeCopy.Candidate.Endpoint()] = true
	p.mu.Unlock()

	if oldTun != nil {
		if oldTun.Alive() {
			p.closeTunnelAfterDrain(oldTun, p.drainDurationDefault())
		} else {
			go func(t transport.TransportSlot) { _ = t.Close() }(oldTun)
			if p.onSlotClosed != nil {
				go p.onSlotClosed(slotIdx)
			}
		}
	}
	if needListener {
		if ln, lnErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); lnErr == nil {
			sl.mu.Lock()
			sl.proxyLn = ln
			sl.mu.Unlock()
			go p.onSlotProxy(ln, slotIdx)
		}
	}
	p.ensureHealthyPrimary()
	p.logf("INFO", "слот %d ГОТОВ (мини-гонка %d мс): exit=%s (%s, %s) :%d [%s]",
		slotIdx+1, winner.ms, nodeCopy.ExitIP, nodeCopy.ExitCountryCC, nodeCopy.ExitISP, port, nodeCopy.Reputation.Tier)
}

// RecordSuccess resets consecutive failure and stall counters on a healthy slot and decays rolling fail penalty.
func (p *Pool) RecordSuccess(slotIdx int) {
	if slotIdx >= MultiHopSlotBase {
		return
	}
	p.mu.RLock()
	if s := p.slotLocked(slotIdx); s != nil {
		s.consecFails.Store(0)
		s.stallCount.Store(0)
		if cur := s.liveFailPenalty.Load(); cur > 0 {
			next := cur - 2
			if next < 0 {
				next = 0
			}
			s.liveFailPenalty.Store(next)
		}
	}
	p.mu.RUnlock()
}

// RecordDialOutcome updates rolling dial failure penalty / live TTFB EWMA on a slot.
func (p *Pool) RecordDialOutcome(slotIdx int, ok bool, ttfbMs int) {
	if slotIdx >= MultiHopSlotBase {
		return
	}
	p.mu.RLock()
	s := p.slotLocked(slotIdx)
	p.mu.RUnlock()
	if s == nil {
		return
	}
	if ok {
		if ttfbMs > 0 {
			prev := int(s.liveDialTTFBMs.Load())
			if prev <= 0 {
				s.liveDialTTFBMs.Store(int32(ttfbMs))
			} else {
				s.liveDialTTFBMs.Store(int32((prev*3 + ttfbMs) / 4))
			}
		}
		return
	}
	if cur := s.liveFailPenalty.Load(); cur < 12 {
		s.liveFailPenalty.Store(cur + 3)
	}
}

// RecordSlotStall handles a silent data-plane traffic freeze detected by L3 NAT, Gateway, or bandwidth watchdog.
func (p *Pool) RecordSlotStall(slotIdx int, reason string) {
	p.RecordSlotStallForHost(slotIdx, reason, "")
}

// RecordSlotStallForHost tracks stalled destination hosts per slot so single-host blackholes/uploads
// never evict a healthy tunnel. Only genuinely dead tunnels or multi-host HTTPS blackholes are evicted.
func (p *Pool) RecordSlotStallForHost(slotIdx int, reason, host string) {
	if p == nil || p.ctx.Err() != nil || !p.deviceOnline.Load() || p.InLocalNetBackoff() {
		return
	}
	if slotIdx >= MultiHopSlotBase {
		go p.EnsureMultiHop()
		return
	}
	p.RecordSlotCongestion(slotIdx, 8*time.Second)

	p.mu.RLock()
	sl := p.slotLocked(slotIdx)
	isPrimary := slotIdx != ShadowSlotIndex && slotIdx == p.primaryIdx
	dnsList := append([]netip.Addr(nil), p.dnsServers...)
	p.mu.RUnlock()
	if sl == nil {
		return
	}

	now := time.Now()
	normHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	sl.mu.Lock()
	ok := sl.healthy && !sl.connecting && sl.tun != nil
	tun := sl.tun
	var exitIP, exitEP string
	var tunID uint64
	if tun != nil {
		tunID = tun.ID()
	}
	if sl.node != nil {
		exitIP = sl.node.ExitIP
		exitEP = sl.node.Candidate.Endpoint()
	}
	if normHost != "" {
		if sl.stallHosts == nil {
			sl.stallHosts = make(map[string]time.Time, 8)
		}
		for h, ts := range sl.stallHosts {
			if now.Sub(ts) > 35*time.Second {
				delete(sl.stallHosts, h)
			}
		}
		if len(sl.stallHosts) < 32 {
			sl.stallHosts[normHost] = now
		}
	}
	distinctHosts := len(sl.stallHosts)
	sl.mu.Unlock()
	if !ok || tun == nil {
		return
	}

	if isPrimary {
		_, _ = p.rotatePrimaryIf(slotIdx)
	}

	nowSec := now.Unix()
	winStart := sl.stallWindowStart.Load()
	if winStart == 0 || nowSec-winStart > 35 {
		sl.stallWindowStart.Store(nowSec)
		sl.stallCount.Store(0)
	}
	sl.stallCount.Add(1)
	if !sl.stallProbing.CompareAndSwap(false, true) {
		return
	}

	p.wg.Add(1)
	go p.probeAndHealStalledSlot(sl, slotIdx, tunID, tun, dnsList, exitIP, exitEP, reason, normHost, distinctHosts)
}

func (p *Pool) probeSlotHTTPS204(ctx context.Context, tun transport.TransportSlot) error {
	tr := &http.Transport{
		DialContext:         tun.DialContext,
		TLSHandshakeTimeout: 2500 * time.Millisecond,
		DisableKeepAlives:   true,
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.gstatic.com/generate_204", nil)
	if err != nil {
		return err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

func (p *Pool) probeAndHealStalledSlot(
	sl *slot,
	slotIdx int,
	expectedTunID uint64,
	tun transport.TransportSlot,
	dnsList []netip.Addr,
	exitIP, exitEP, reason, host string,
	distinctHosts int,
) {
	defer p.wg.Done()
	defer sl.stallProbing.Store(false)

	if p.ctx.Err() != nil {
		return
	}
	pCtx, cancel := context.WithTimeout(p.ctx, 2000*time.Millisecond)
	rtt, err := tun.ProbeHealth(pCtx, dnsList)
	cancel()
	if p.ctx.Err() != nil {
		return
	}

	evict := err != nil || !tun.Alive()
	if !evict && distinctHosts >= 4 && reason != "video_collapse" {
		hCtx, hCancel := context.WithTimeout(p.ctx, 3*time.Second)
		if herr := p.probeSlotHTTPS204(hCtx, tun); herr != nil {
			evict = true
			err = herr
		}
		hCancel()
	}

	if evict {
		p.stallHealCount.Add(1)
		if slotIdx == ShadowSlotIndex {
			p.logf("WARN", "[heal] Теневой YouTube-слот (%s) завис (%s) — переключение на основной пул", exitIP, reason)
			p.MarkShadowCooldown(exitIP, exitEP, 5*time.Minute)
			p.ClearShadowYouTube()
			return
		}
		p.mu.RLock()
		hc := p.healthyCountLocked(p.maxSlots)
		p.mu.RUnlock()
		if !tun.Alive() || hc > 1 {
			p.logf("WARN", "[heal] Слот %d (%s) завис (%s, err=%v, hosts=%d) — разрыв потоков и замена узла", slotIdx+1, exitIP, reason, err, distinctHosts)
			sl.consecFails.Store(4)
			p.evictAndReplaceSlot(slotIdx, expectedTunID)
		} else {
			p.logf("WARN", "[heal] Единственный слот %d (%s) завис (%s) — срочный поиск замены", slotIdx+1, exitIP, reason)
			go p.fillEmptySlots()
			p.notifyZeroHealthy()
		}
		return
	}

	if distinctHosts <= 1 {
		sl.stallCount.Store(0)
	}
	p.stallHealCount.Add(1)
	if host != "" {
		p.logf("INFO", "[heal] Поток %s на слоте %d завис (%s), но туннель здоров (%d мс) — слот сохранён", host, slotIdx+1, reason, rtt)
	} else {
		p.logf("INFO", "[heal] Зависание потока на слоте %d (%s) вылечено — туннель здоров (%d мс), слот сохранён", slotIdx+1, reason, rtt)
	}
}

// SelectSlot pins a specific healthy slot as primary without interrupting existing connections.
func (p *Pool) SelectSlot(slotIdx int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if slotIdx < 0 || slotIdx >= p.maxSlots || slotIdx >= len(p.slots) {
		return errors.New("slot out of range")
	}
	p.primaryIdx = slotIdx
	p.logf("INFO", "основной выход закреплён за слотом %d", slotIdx+1)
	return nil
}

// NextCyclicSlot picks the next healthy slot index strictly greater than cur,
// wrapping around to sortedHealthy[0] so manual/auto rotation cycles through every slot
// (`1 -> 2 -> 3 -> 4 -> 1`) instead of ping-ponging between the first two.
func NextCyclicSlot(cur int, sortedHealthy []int) int {
	if len(sortedHealthy) == 0 {
		return -1
	}
	for _, idx := range sortedHealthy {
		if idx > cur {
			return idx
		}
	}
	return sortedHealthy[0]
}

// RotatePrimary switches the active primary slot cyclically to the next healthy backup slot.
func (p *Pool) RotatePrimary() (int, error) {
	healthy := p.OrderedHealthySlots()
	if len(healthy) == 0 {
		return -1, errors.New("нет активных слотов")
	}
	sort.Ints(healthy)
	p.mu.Lock()
	next := NextCyclicSlot(p.primaryIdx, healthy)
	p.primaryIdx = next
	p.mu.Unlock()
	p.logf("INFO", "ротация активного резидентного выхода → слот %d", next+1)
	return next, nil
}

// BlacklistCurrentAndRotate adds the active slot's Entry-IP and Exit-IP to the local blacklist,
// rotates immediately to the next healthy slot, and replaces the banned slot in the background.
func (p *Pool) BlacklistCurrentAndRotate(reason string, ttl time.Duration) (string, error) {
	p.mu.RLock()
	curIdx := p.primaryIdx
	if curIdx < 0 || curIdx >= len(p.slots) {
		p.mu.RUnlock()
		return "", errors.New("нет активного слота")
	}
	cur := p.slots[curIdx]
	p.mu.RUnlock()

	cur.mu.RLock()
	var bannedExit, bannedEntry, bannedEP, bannedKind string
	if cur.node != nil {
		bannedExit = cur.node.ExitIP
		bannedEntry = cur.node.Candidate.EntryIP
		bannedEP = cur.node.Candidate.Endpoint()
	}
	if cur.tun != nil {
		bannedKind = cur.tun.TransportKind()
		if bannedEP == "" {
			bannedEP = cur.tun.Endpoint()
		}
	}
	cur.mu.RUnlock()

	if p.blacklist != nil {
		if bannedExit != "" {
			p.blacklist.Add(bannedExit, reason, ttl)
		}
		if bannedEntry != "" && bannedEntry != bannedExit {
			p.blacklist.Add(bannedEntry, reason+" (entry)", ttl)
		}
	}

	_, _ = p.RotatePrimary()
	p.closeSlot(cur)
	if isWarpTransportKind(bannedKind) && p.onWarpSlotDied != nil {
		go p.onWarpSlotDied(bannedEP, bannedKind, "blacklisted")
	}
	if nextNode, ok := p.popNextCandidate(); ok {
		go p.connectSlot(curIdx, nextNode, 2)
	}
	p.logf("WARN", "добавлен в ЧС exit=%s entry=%s (%s), выполнена ротация", bannedExit, bannedEntry, reason)
	return bannedExit, nil
}

// Snapshot returns the live status of all configured slots and aggregate metrics.
func (p *Pool) Snapshot() (states []SlotState, primaryIdx int, healthyCount int, totalTx uint64, totalRx uint64, failovers uint64) {
	p.mu.RLock()
	primaryIdx = p.primaryIdx
	ytSlotIdx := p.youtubeSlotIdx
	shadow := p.shadowYTSlot
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	slots := append([]*slot(nil), p.slots[:target]...)
	p.mu.RUnlock()

	states = make([]SlotState, 0, len(slots))
	for _, s := range slots {
		s.mu.RLock()
		st := SlotState{
			Index:         s.index,
			LocalPort:     s.localPort,
			Healthy:       s.healthy && s.tun != nil && s.tun.Alive(),
			Active:        s.index == primaryIdx,
			Connecting:    s.connecting,
			IsYouTubeSlot: s.index == ytSlotIdx,
			FailoverCount: s.failovers.Load(),
			LastError:     s.lastError,
			Oracles:       make([]scanner.OracleVerdict, 0),
		}
		if !s.connectedAt.IsZero() {
			st.ConnectedAtUnix = s.connectedAt.Unix()
		}
		if s.tun != nil {
			st.TunnelIP = transport.LocalIPString(s.tun)
			st.TransportKind = s.tun.TransportKind()
			tx, rx := s.tun.Stats()
			st.TxBytes = tx
			st.RxBytes = rx
			totalTx += tx
			totalRx += rx
		}
		if s.node != nil {
			st.EntryIP = s.node.Candidate.EntryIP
			st.EntryPort = s.node.Candidate.Port
			st.Proto = strings.ToLower(strings.TrimSpace(s.node.Candidate.Proto))
			if s.tun != nil {
				tag := s.tun.ProtocolBadge()
				if tel, hasTel := transport.AsTelemetry(s.tun); hasTel {
					mc := tel.ActiveMultiTCP()
					st.MultiTCPConns = mc
					if strings.HasPrefix(tag, "se") {
						if mc < 1 {
							mc = 1
						}
						if tel.UDPAccelReady() {
							st.Proto = fmt.Sprintf("se×%d+u", mc)
						} else if strings.HasSuffix(tag, "+u") {
							st.Proto = fmt.Sprintf("se×%d~u", mc)
						} else {
							st.Proto = fmt.Sprintf("se×%d", mc)
						}
					}
				} else if tag != "" {
					st.Proto = tag
				}
			}
			st.JitterMs = int(s.liveJitterMs.Load())
			st.ExitIP = s.node.ExitIP
			st.Country = s.node.ExitCountry
			st.CountryCode = s.node.ExitCountryCC
			st.City = s.node.ExitCity
			st.ISP = s.node.ExitISP
			st.ASN = s.node.ExitASN
			st.Tier = s.node.Reputation.Tier
			st.CleanOracles = s.node.Reputation.CleanCount
			switch {
			case s.index == ytSlotIdx:
				st.SlotRole = "YouTube"
			case s.hasActiveBulk.Load():
				st.SlotRole = "Загрузка"
			case s.videoFlows.Load() > 0:
				st.SlotRole = "Видео"
			case isWarpTransportKind(st.TransportKind):
				st.SlotRole = "Видео / FAST"
			case strings.EqualFold(s.node.Reputation.Tier, "FAST"):
				st.SlotRole = "Видео / Соцсети"
			case strings.EqualFold(s.node.Reputation.Tier, "GOLD") || strings.EqualFold(s.node.Reputation.Tier, "SILVER"):
				st.SlotRole = "Чистый IP"
			default:
				st.SlotRole = "Резерв"
			}
			if len(s.node.Reputation.Oracles) > 0 {
				st.Oracles = s.node.Reputation.Oracles
			}
			st.ActiveStreams = s.activeStreams.Load()
			if sl := int(s.liveSpeedKbps.Load()); sl > 0 {
				st.SpeedKbps = sl
			} else {
				st.SpeedKbps = s.node.SpeedKbps
			}
			if lp := int(s.liveLatencyMs.Load()); lp > 0 {
				st.LatencyMs = lp
			} else {
				st.LatencyMs = s.node.TargetPingMs
			}
		}
		s.mu.RUnlock()
		if st.Healthy {
			healthyCount++
		}
		states = append(states, st)
	}
	totalTx += p.retiredShadowTx.Load()
	totalRx += p.retiredShadowRx.Load()
	if shadow != nil {
		shadow.mu.RLock()
		if shadow.tun != nil {
			stx, srx := shadow.tun.Stats()
			totalTx += stx
			totalRx += srx
		}
		shadow.mu.RUnlock()
	}
	failovers = p.totalFailovers.Load()
	return
}

// ActiveSummary returns lightweight active-slot metadata without allocating a SlotState slice or copying oracles.
func (p *Pool) ActiveSummary() (healthyCount int, exitIP, cc, tier string, cleanOracles int) {
	if p == nil {
		return 0, "", "", "", 0
	}
	p.mu.RLock()
	primaryIdx := p.primaryIdx
	target := p.maxSlots
	if target > len(p.slots) {
		target = len(p.slots)
	}
	var primary *slot
	if primaryIdx >= 0 && primaryIdx < target {
		primary = p.slots[primaryIdx]
	}
	var firstHealthy *slot
	for i := 0; i < target; i++ {
		s := p.slots[i]
		s.mu.RLock()
		ok := s.healthy && s.tun != nil && s.tun.Alive()
		if ok {
			healthyCount++
			if firstHealthy == nil {
				firstHealthy = s
			}
		}
		s.mu.RUnlock()
	}
	p.mu.RUnlock()

	pick := primary
	if pick != nil {
		pick.mu.RLock()
		hasExit := pick.node != nil && pick.node.ExitIP != ""
		ok := pick.healthy && pick.tun != nil && pick.tun.Alive()
		if hasExit && (ok || firstHealthy == nil) {
			exitIP = pick.node.ExitIP
			cc = pick.node.ExitCountryCC
			tier = pick.node.Reputation.Tier
			cleanOracles = pick.node.Reputation.CleanCount
			pick.mu.RUnlock()
			return
		}
		pick.mu.RUnlock()
	}
	if firstHealthy != nil {
		firstHealthy.mu.RLock()
		if firstHealthy.node != nil {
			exitIP = firstHealthy.node.ExitIP
			cc = firstHealthy.node.ExitCountryCC
			tier = firstHealthy.node.Reputation.Tier
			cleanOracles = firstHealthy.node.Reputation.CleanCount
		}
		firstHealthy.mu.RUnlock()
	}
	return
}

// shouldBypassSlowShadow reports whether a congested Shadow YouTube slot should yield
// to faster main pool slots so high-bitrate streaming never stalls in rebuffer loops,
// including when the shadow node is in an ad-free region.
func shouldBypassSlowShadow(deviceProfile string, shadowSpeedKbps, bestMainSpeedKbps int, shadowAdFree bool) bool {
	return shouldBypassSlowShadowMode(deviceProfile, shadowSpeedKbps, bestMainSpeedKbps, shadowAdFree, false)
}

func shouldBypassSlowShadowMode(deviceProfile string, shadowSpeedKbps, bestMainSpeedKbps int, shadowAdFree, speedPriority bool) bool {
	if shadowSpeedKbps <= 0 || bestMainSpeedKbps <= 0 {
		return false
	}
	// Non-ad-free ("Turbo") shadow has no regional ad benefit: always yield when main pool is clearly faster.
	if !shadowAdFree && bestMainSpeedKbps >= shadowSpeedKbps+800 {
		return true
	}
	if strings.EqualFold(deviceProfile, "tv") {
		if speedPriority {
			if shadowSpeedKbps < 3500 && bestMainSpeedKbps >= 8000 && shadowSpeedKbps*2 <= bestMainSpeedKbps {
				return true
			}
		}
		if shadowSpeedKbps < 1400 && bestMainSpeedKbps >= 2200 && shadowSpeedKbps*2 <= bestMainSpeedKbps {
			return true
		}
		if shadowSpeedKbps < 2200 && bestMainSpeedKbps >= 4200 {
			return true
		}
		if shadowSpeedKbps < 3200 && bestMainSpeedKbps >= 6000 && shadowSpeedKbps*2 <= bestMainSpeedKbps {
			return true
		}
		return false
	}
	if speedPriority && shadowSpeedKbps < 6000 && bestMainSpeedKbps >= 8000 && bestMainSpeedKbps >= shadowSpeedKbps*2 {
		return true
	}
	if shadowSpeedKbps < 1000 && bestMainSpeedKbps >= 2000 && shadowSpeedKbps*2 <= bestMainSpeedKbps {
		return true
	}
	if shadowSpeedKbps < 1500 && bestMainSpeedKbps >= 4500 && shadowSpeedKbps*3 <= bestMainSpeedKbps {
		return true
	}
	return false
}

// CandidateCount returns the number of queued reserve candidates waiting in the pool.
func (p *Pool) CandidateCount() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.candidates)
}

// Close shuts down every active tunnel and listener non-blockingly so UI teardown never hangs.
func (p *Pool) Close() error {
	p.cancel()
	// Close Multi-Hop inner Exit tunnels BEFORE tearing down outer Entry slots.
	p.closeAllMultiHopCircuits()

	// Detach listeners and tunnels under p.mu, then close them OUTSIDE p.mu in parallel!
	var listeners []net.Listener
	var tunnels []transport.TransportSlot
	var cancels []context.CancelFunc
	var uptimes []func()
	p.mu.Lock()
	for _, s := range p.slots {
		s.mu.Lock()
		ln := s.proxyLn
		s.proxyLn = nil
		s.mu.Unlock()
		if ln != nil {
			listeners = append(listeners, ln)
		}
		t, c, u := p.detachSlotLocked(s)
		if c != nil {
			cancels = append(cancels, c)
		}
		if t != nil {
			tunnels = append(tunnels, t)
		}
		if u != nil {
			uptimes = append(uptimes, u)
		}
	}
	if p.shadowYTSlot != nil {
		t, c, u := p.detachSlotLocked(p.shadowYTSlot)
		if c != nil {
			cancels = append(cancels, c)
		}
		if t != nil {
			tunnels = append(tunnels, t)
		}
		if u != nil {
			uptimes = append(uptimes, u)
		}
	}
	p.mu.Unlock()

	p.drainMu.Lock()
	for id, dt := range p.drainingTuns {
		if !transport.IsNil(dt) {
			tunnels = append(tunnels, dt)
		}
		delete(p.drainingTuns, id)
	}
	p.drainingOrder = nil
	p.drainMu.Unlock()

	for _, c := range cancels {
		c()
	}
	for _, ln := range listeners {
		_ = ln.Close()
	}
	for _, u := range uptimes {
		go u()
	}

	var closeWG sync.WaitGroup
	for _, t := range tunnels {
		closeWG.Add(1)
		go func(tr transport.TransportSlot) {
			defer closeWG.Done()
			_ = tr.Close()
		}(t)
	}

	done := make(chan struct{})
	go func() {
		closeWG.Wait()
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
	}
	return nil
}

func toUpperSet(items []string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(items))
	for _, s := range items {
		s = strings.ToUpper(strings.TrimSpace(s))
		if s != "" {
			m[s] = struct{}{}
		}
	}
	return m
}
