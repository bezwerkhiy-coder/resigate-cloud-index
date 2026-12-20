package scanner

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/ovpn"
	"resigate/core/internal/split"
	"resigate/core/internal/transport"
)

var (
	chameleonSYNPacedWaits    atomic.Uint64
	chameleonInterleavedScans atomic.Uint64
)

// ChameleonSYNStats returns cumulative Track A5 cellular SYN-pacing waits and subnet-interleaved scans.
func ChameleonSYNStats() (pacedWaits, interleavedScans uint64) {
	return chameleonSYNPacedWaits.Load(), chameleonInterleavedScans.Load()
}

func candidatePrefix16(c catalog.Candidate) string {
	ipStr := strings.TrimSpace(c.EntryIP)
	if ipStr == "" {
		if h, _, err := net.SplitHostPort(c.Endpoint()); err == nil {
			ipStr = h
		}
	}
	if a, err := netip.ParseAddr(ipStr); err == nil && a.Unmap().Is4() {
		b := a.Unmap().As4()
		return fmt.Sprintf("%d.%d", b[0], b[1])
	}
	return ipStr
}

// promoteWarmAndInterleave moves known-warm carrier endpoints to the front (preserving order) and,
// when interleave is true, spreads remaining candidates inside local 24-item priority bands so
// consecutive TCP SYNs avoid hammering the same /16 subnet and port back-to-back on mobile CGNAT.
func promoteWarmAndInterleave(candidates []catalog.Candidate, warm map[string]bool, interleave bool) {
	if len(candidates) <= 1 {
		return
	}
	tailStart := 0
	if len(warm) > 0 {
		warmPart := make([]catalog.Candidate, 0, minInt(len(warm), len(candidates)))
		restPart := make([]catalog.Candidate, 0, len(candidates))
		for _, c := range candidates {
			if warm[c.Endpoint()] {
				warmPart = append(warmPart, c)
			} else {
				restPart = append(restPart, c)
			}
		}
		if len(warmPart) > 0 {
			copy(candidates, warmPart)
			copy(candidates[len(warmPart):], restPart)
			tailStart = len(warmPart)
		}
	}
	if !interleave || len(candidates)-tailStart <= 2 {
		return
	}
	const bandSize = 24
	for start := tailStart; start < len(candidates); start += bandSize {
		end := start + bandSize
		if end > len(candidates) {
			end = len(candidates)
		}
		seg := candidates[start:end]
		if len(seg) <= 2 {
			continue
		}
		used := make([]bool, len(seg))
		ordered := make([]catalog.Candidate, 0, len(seg))
		prevPfx := ""
		prevPort := -1
		for len(ordered) < len(seg) {
			bestIdx := -1
			bestPenalty := 99
			for i, c := range seg {
				if used[i] {
					continue
				}
				pfx := candidatePrefix16(c)
				pen := 0
				if pfx != "" && pfx == prevPfx {
					pen += 2
				}
				if c.Port > 0 && c.Port == prevPort {
					pen++
				}
				if pen < bestPenalty {
					bestPenalty = pen
					bestIdx = i
					if pen == 0 {
						break
					}
				}
			}
			if bestIdx < 0 {
				break
			}
			used[bestIdx] = true
			chosen := seg[bestIdx]
			ordered = append(ordered, chosen)
			prevPfx = candidatePrefix16(chosen)
			prevPort = chosen.Port
		}
		copy(seg, ordered)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ProbedNode is a VPNGate candidate that passed TCP reachability, in-tunnel handshake,
// Exit-IP resolution, target latency check, and 5-oracle reputation verification.
type ProbedNode struct {
	Candidate     catalog.Candidate `json:"candidate"`
	TCPPingMs     int               `json:"tcpPingMs"`
	TargetPingMs  int               `json:"targetPingMs"`
	SpeedKbps     int               `json:"speedKbps,omitempty"`
	DPIStrategy   string            `json:"dpiStrategy,omitempty"`
	TunnelIP      string            `json:"tunnelIp"`
	ExitIP        string            `json:"exitIp"`
	ExitCountry   string            `json:"exitCountry"`
	ExitCountryCC string            `json:"exitCountryCode"`
	ExitCity      string            `json:"exitCity"`
	ExitISP       string            `json:"exitIsp"`
	ExitASN       string            `json:"exitAsn"`
	AdFreeYT      bool              `json:"adFreeYt,omitempty"`
	Reputation    ReputationReport  `json:"reputation"`
	ProbedAt      time.Time         `json:"probedAt"`
}

// ProgressEvent reports real-time 4-phase scanner status to the UI / CLI (in Russian).
type ProgressEvent struct {
	Phase          int    `json:"phase"` // 1..4
	PhaseName      string `json:"phaseName"`
	Message        string `json:"message"`
	Completed      int    `json:"completed"`
	Total          int    `json:"total"`
	CatalogCount   int    `json:"catalogCount"`
	ReachableCount int    `json:"reachableCount"`
	ProbedCount    int    `json:"probedCount"`
	GoldFound      int    `json:"goldFound"`
	SilverFound    int    `json:"silverFound"`
	OracleViaTun   bool   `json:"oracleViaTun"`
}

// Config controls the pipelined 4-phase residential scanner.
type Config struct {
	Filter        catalog.FilterOptions
	TargetURL     string        // Tested from inside each tunnel (e.g. https://www.google.com/generate_204)
	DPIStrategy   string        // Preferred DPI strategy (auto-calibrates if 0 tunnels pass)
	TCPWorkers    int           // Phase 2 default: 80 concurrent TCP dials
	ProbeWorkers  int           // Phase 3 default: 24 concurrent user-space OpenVPN tunnels
	TargetSlots   int           // Desired number of active slots to fill before early-stopping
	MinGoldNodes  int           // Keep probing until >= MinGoldNodes GOLD found (default 4)
	TCPTimeout         time.Duration // Phase 2 TCP/UDP reachability timeout (default 1.8s)
	ProbeTimeout       time.Duration // Phase 3 handshake + in-tunnel test timeout (default 10s)
	KeepaliveInterval    time.Duration // Tunnel keepalive tailored to battery/cellular/TV profile
	PreferNoAdsYouTube    bool                     // Boost clean YouTube ad-free regions (AL/MM/MN/KH/LA/RU)
	MinAdFreeYouTubeKbps  int                      // Minimum kbps for ad-free YouTube shadow preference (0 -> default 1200; TV uses 4000)
	ExcludeExitIP         string                   // Skip this exit IP during degraded-shadow re-hunt
	ShadowOVPNCandidates  []catalog.Candidate      // Extra pre-verified/cloud-index OpenVPN shadow YouTube candidates
	ShadowProxyCandidates []catalog.ProxyCandidate // Modular VLESS/Hysteria2/Trojan candidates for multi-protocol YouTube hunt
	AllowFastTier        bool                  // Smart Tier Routing: allow functional FAST (datacenter) nodes into pool
	SkipOracles          bool                  // When true, skip 5-oracle reputation checks (functional check still runs)
	SYNPacingPerSec      int                   // Track A5: optional TCP SYN rate cap on cellular LTE (0 = unlimited)
	SYNPacingBurst       int                   // Track A5: initial immediate SYN burst before token-bucket pacing kicks in
	InterleaveSubnets    bool                  // Track A5: spread consecutive dials across /16 prefixes and ports inside priority bands
	WarmEndpoints        map[string]bool       // Track A5: proven carrier endpoints promoted to the head of Phase 2
	NetProbe             *NetProbeReport       // Optional fast network probe hint for soft TCP/UDP candidate ordering
	GetNetProbe          func() *NetProbeReport // Optional lazy reader invoked right after catalog fetch (picks up async cold-start NetProbe)
	DNSServers           []netip.Addr
	OnProgress         func(ProgressEvent)
	OnDPIStrategy      func(strategy string)
	// OnNodeReady is fired immediately when a verified node passes Phase 3+4.
	// It receives the ALREADY-OPEN live *ovpn.Tunnel so the pool can adopt it with 0ms re-dial!
	// Returning true transfers ownership of liveTun to the caller; returning false lets scanner close it.
	OnNodeReady func(node ProbedNode, liveTun *ovpn.Tunnel) bool
	// OnSweepRemaining receives unprobed candidates (reachable-first, interleaved by country)
	// after early-stop completes so the engine can run a low-overhead background country explorer.
	OnSweepRemaining func(remaining []catalog.Candidate)
}

func (c *Config) normalize() {
	if c.TargetURL == "" {
		c.TargetURL = "https://www.google.com/generate_204"
	}
	if c.TCPWorkers <= 0 {
		c.TCPWorkers = 80
	}
	if c.ProbeWorkers <= 0 {
		c.ProbeWorkers = 24
	}
	if c.TargetSlots <= 0 {
		c.TargetSlots = 6
	}
	if c.MinGoldNodes <= 0 {
		c.MinGoldNodes = 4
	}
	if c.TCPTimeout <= 0 {
		c.TCPTimeout = 1800 * time.Millisecond
	}
	if c.ProbeTimeout <= 0 {
		c.ProbeTimeout = 10 * time.Second
	}
	if c.KeepaliveInterval <= 0 {
		c.KeepaliveInterval = 4 * time.Second
	}
	if len(c.DNSServers) == 0 {
		c.DNSServers = []netip.Addr{
			netip.MustParseAddr("8.8.8.8"),
			netip.MustParseAddr("1.1.1.1"),
		}
	}
}

// Run executes the pipelined 4-phase residential gateway discovery engine:
//   Phase 1: Parallel mirror race + filtering (TCP only, drop Tsukuba, countries, blacklist, cache fallback)
//   Phase 2+3+4 (Pipelined Streaming):
//     - 40 TCP ping workers stream reachable nodes IMMEDIATELY into 18 concurrent OpenVPN probe workers
//       (no barrier stall waiting for dead servers to time out!).
//     - Each probe verifies true Exit-IP (ip-api.com + ipwho.is fallback), target HTTPS latency,
//       and all 5 independent reputation oracles (with automatic in-tunnel retry on ISP blocks).
//     - Live verified *ovpn.Tunnel is handed directly to OnNodeReady -> Pool with 0ms re-handshake!
func Run(ctx context.Context, cfg Config, bl *catalog.Blacklist) ([]ProbedNode, string, error) {
	cfg.normalize()
	emit := func(ev ProgressEvent) {
		if cfg.OnProgress != nil {
			cfg.OnProgress(ev)
		}
	}

	directTransport := &http.Transport{
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 6 * time.Second,
	}
	defer directTransport.CloseIdleConnections()
	directHTTP := &http.Client{
		Timeout:   7 * time.Second,
		Transport: directTransport,
	}

	// ---- Phase 1: Parallel catalog download & filtering ----
	emit(ProgressEvent{
		Phase:     1,
		PhaseName: "Каталог узлов",
		Message:   "Загружаем актуальный список резидентных узлов VPNGate...",
	})
	candidates, usedMirror, err := catalog.Fetch(ctx, directHTTP, cfg.Filter, bl)
	if err != nil {
		return nil, usedMirror, fmt.Errorf("фаза 1 (каталог): %w", err)
	}
	// Full catalog TCP sweep (safe RAM cap 2000 instead of hard 360 cut) so rare countries are never dropped.
	const maxSweepCandidates = 2000
	if len(candidates) > maxSweepCandidates {
		candidates = candidates[:maxSweepCandidates]
	}
	np := cfg.NetProbe
	if np == nil && cfg.GetNetProbe != nil {
		np = cfg.GetNetProbe()
	}
	if np != nil {
		ApplyNetProbeOrdering(candidates, *np)
	}
	if len(cfg.WarmEndpoints) > 0 || cfg.InterleaveSubnets {
		promoteWarmAndInterleave(candidates, cfg.WarmEndpoints, cfg.InterleaveSubnets)
		if cfg.InterleaveSubnets {
			chameleonInterleavedScans.Add(1)
		}
	}
	catalogCount := len(candidates)
	emit(ProgressEvent{
		Phase:        1,
		PhaseName:    "Каталог узлов",
		Message:      fmt.Sprintf("Найдено %d узлов (%s)", catalogCount, shortMirrorName(usedMirror)),
		Completed:    catalogCount,
		Total:        catalogCount,
		CatalogCount: catalogCount,
	})

	// ---- Pipelined Phase 2 (TCP/UDP probe) -> Phase 3+4 (OpenVPN probe + 5 Oracles) ----
	type tcpCandidate struct {
		c        catalog.Candidate
		pingMs   int
		udpStrat string
	}

	emit(ProgressEvent{
		Phase:        2,
		PhaseName:    "Проверка и туннели",
		Message:      fmt.Sprintf("Пингуем %d серверов и сразу запускаем туннели...", catalogCount),
		Total:        catalogCount,
		CatalogCount: catalogCount,
	})

	// Cancel remaining probes once we have plenty of clean nodes (TargetSlots + 4) AND >= MinGoldNodes GOLD.
	// If fewer are found, we sweep ALL reachable candidates in the catalog!
	scanCtx, stopEarly := context.WithCancel(ctx)
	defer stopEarly()

	desiredClean := cfg.TargetSlots*2 + 6
	if desiredClean < 14 {
		desiredClean = 14
	}

	var reachCount atomic.Int32
	var doneTCP atomic.Int32
	var doneProbe atomic.Int32
	var hsOKCount atomic.Int32
	var hsFailCount atomic.Int32
	var usableCount atomic.Int32
	var cleanResCount atomic.Int32
	var goldNow atomic.Int32
	var silverNow atomic.Int32
	var fastNow atomic.Int32
	var oracleViaTun atomic.Bool

	initialDPI := cfg.DPIStrategy
	if initialDPI == "" {
		initialDPI = ovpn.DPIStrategySplit3Delay
	}
	var dpiVal atomic.Value
	dpiVal.Store(initialDPI)
	var escalatedMulti atomic.Bool
	var escalatedTri atomic.Bool

	probeCh := make(chan tcpCandidate, catalogCount)

	// Shared deduplication cache for 5-oracle verdicts by Exit-IP (bounded to <= 1024 entries).
	oracleCache := make(map[string]ReputationReport)
	var cacheMu sync.Mutex

	// Track reachable & probed endpoints so unprobed rare-country nodes can be explored in background.
	var sweepMu sync.Mutex
	reachableAll := make([]catalog.Candidate, 0, 256)
	probedEp := make(map[string]struct{}, 128)

	results := make([]ProbedNode, 0, 32)
	var resMu sync.Mutex

	// Start concurrent OpenVPN probe workers IMMEDIATELY so the very first TCP-reachable
	// server enters Phase 3 in <200ms without waiting for slow dead nodes!
	var wgProbe sync.WaitGroup
	for w := 0; w < cfg.ProbeWorkers; w++ {
		wgProbe.Add(1)
		go func() {
			defer wgProbe.Done()
			for tc := range probeCh {
				if scanCtx.Err() != nil {
					continue
				}
				epKey := strings.ToLower(tc.c.Proto) + ":" + tc.c.ID
				sweepMu.Lock()
				probedEp[epKey] = struct{}{}
				sweepMu.Unlock()

				isUDP := isUDPCandidate(tc.c)
				curDPI, _ := dpiVal.Load().(string)
				if isUDP && tc.udpStrat != "" {
					curDPI = tc.udpStrat
				}
				pCtx, cancel := context.WithTimeout(scanCtx, cfg.ProbeTimeout+6*time.Second)
				node, liveTun, didHS, perr := probeAndVerifySingle(
					pCtx,
					tc.c,
					tc.pingMs,
					cfg.TargetURL,
					curDPI,
					cfg.KeepaliveInterval,
					cfg.DNSServers,
					directHTTP,
					bl,
					oracleCache,
					&cacheMu,
					&oracleViaTun,
					cfg.SkipOracles,
				)
				cancel()
				if !isUDP {
					if didHS {
						hsOKCount.Add(1)
					} else {
						failCnt := hsFailCount.Add(1)
						if hsOKCount.Load() == 0 && usableCount.Load() == 0 {
							if failCnt >= 8 && escalatedMulti.CompareAndSwap(false, true) {
								dpiVal.Store(ovpn.DPIStrategySplit2Multi)
								if cfg.OnDPIStrategy != nil {
									cfg.OnDPIStrategy(ovpn.DPIStrategySplit2Multi)
								}
							} else if failCnt >= 16 && escalatedTri.CompareAndSwap(false, true) {
								dpiVal.Store(ovpn.DPIStrategySplit1Tri)
								if cfg.OnDPIStrategy != nil {
									cfg.OnDPIStrategy(ovpn.DPIStrategySplit1Tri)
								}
							}
						}
					}
				}

				completed := int(doneProbe.Add(1))
				if perr == nil && node != nil {
					adopted := false
					isCleanRes := node.Reputation.Tier == "GOLD" || node.Reputation.Tier == "SILVER" || node.Reputation.Tier == "BRONZE"
					isFastUsable := cfg.AllowFastTier && node.Reputation.Tier == "FAST"
					if isCleanRes || isFastUsable {
						uCnt := int(usableCount.Add(1))
						if isCleanRes {
							cleanResCount.Add(1)
						}
						if node.SpeedKbps >= 2000 {
							fastNow.Add(1)
						}
						if node.Reputation.Tier == "GOLD" {
							goldNow.Add(1)
						} else if node.Reputation.Tier == "SILVER" {
							silverNow.Add(1)
						}
						if cfg.OnNodeReady != nil {
							adopted = cfg.OnNodeReady(*node, liveTun)
						}
						// Early-stop ONLY after sufficient clean residential nodes are found so FAST nodes
						// never prematurely cut off GOLD/SILVER residential discovery.
						minCleanNeeded := cfg.TargetSlots + 2
						if minCleanNeeded < 6 {
							minCleanNeeded = 6
						}
						if uCnt >= desiredClean && int(cleanResCount.Load()) >= minCleanNeeded && int(goldNow.Load()) >= cfg.MinGoldNodes && (fastNow.Load() >= 3 || completed >= 55) {
							stopEarly()
						}
					}
					if !adopted && liveTun != nil {
						_ = liveTun.Close()
					}

					resMu.Lock()
					results = append(results, *node)
					resMu.Unlock()

					rc := int(reachCount.Load())
					emit(ProgressEvent{
						Phase:          4,
						PhaseName:      "Туннели и 5 оракулов",
						Message:        fmt.Sprintf("Проверено %d/%d • рабочих %d (GOLD: %d, SILVER: %d)", completed, maxInt(rc, completed), usableCount.Load(), goldNow.Load(), silverNow.Load()),
						Completed:      completed,
						Total:          maxInt(rc, completed),
						CatalogCount:   catalogCount,
						ReachableCount: rc,
						ProbedCount:    int(usableCount.Load()),
						GoldFound:      int(goldNow.Load()),
						SilverFound:    int(silverNow.Load()),
						OracleViaTun:   oracleViaTun.Load(),
					})
					continue
				}
				if liveTun != nil {
					_ = liveTun.Close()
				}

				if completed%3 == 0 || completed == int(reachCount.Load()) {
					rc := int(reachCount.Load())
					emit(ProgressEvent{
						Phase:          3,
						PhaseName:      "Туннели и 5 оракулов",
						Message:        fmt.Sprintf("Проверено %d/%d • рабочих %d (GOLD: %d)", completed, maxInt(rc, completed), usableCount.Load(), goldNow.Load()),
						Completed:      completed,
						Total:          maxInt(rc, completed),
						CatalogCount:   catalogCount,
						ReachableCount: rc,
						ProbedCount:    int(usableCount.Load()),
						GoldFound:      int(goldNow.Load()),
						SilverFound:    int(silverNow.Load()),
						OracleViaTun:   oracleViaTun.Load(),
					})
				}
			}
		}()
	}

	// Phase 2 producer: concurrent TCP/UDP reachability workers stream live nodes directly into probeCh.
	semTCP := make(chan struct{}, cfg.TCPWorkers)
	var wgTCP sync.WaitGroup
	burstLeft := cfg.SYNPacingBurst
	if cfg.SYNPacingPerSec > 0 && burstLeft <= 0 {
		burstLeft = cfg.SYNPacingPerSec
	}
	var nextSYNAt time.Time
	for _, cand := range candidates {
		if scanCtx.Err() != nil {
			break
		}
		isUDP := isUDPCandidate(cand)
		if !isUDP && cfg.SYNPacingPerSec > 0 {
			if burstLeft > 0 {
				burstLeft--
				if burstLeft == 0 {
					nextSYNAt = time.Now()
				}
			} else {
				// Adaptive ramp-up: once >=6 replies confirm carrier CGNAT is open, double SYN rate.
				rate := cfg.SYNPacingPerSec
				if reachCount.Load() >= 6 {
					rate *= 2
				}
				step := time.Second / time.Duration(rate)
				nextSYNAt = nextSYNAt.Add(step)
				if wait := time.Until(nextSYNAt); wait > 0 {
					chameleonSYNPacedWaits.Add(1)
					tm := time.NewTimer(wait)
					select {
					case <-scanCtx.Done():
						tm.Stop()
						goto finishPhase2
					case <-tm.C:
					}
				} else if wait < -step*2 {
					nextSYNAt = time.Now()
				}
			}
		}
		select {
		case semTCP <- struct{}{}:
		case <-scanCtx.Done():
			goto finishPhase2
		}
		wgTCP.Add(1)
		go func(c catalog.Candidate, udp bool) {
			defer wgTCP.Done()
			defer func() { <-semTCP }()
			if scanCtx.Err() != nil {
				return
			}
			var ms int
			var matchedUDP string
			var dialErr error
			if udp {
				pref := ovpn.UDPDPIQuicPlain
				ms, matchedUDP, dialErr = ovpn.ProbeUDPOpenVPNAuto(scanCtx, c.Endpoint(), cfg.TCPTimeout, pref)
				if dialErr != nil && c.IsCustom {
					// Custom UDP profiles may use tls-auth/tls-crypt and ignore bare reset probes.
					ms, matchedUDP, dialErr = 50, ovpn.UDPDPIQuicPlain, nil
				}
			} else {
				start := time.Now()
				d := net.Dialer{Timeout: cfg.TCPTimeout}
				conn, err := d.DialContext(scanCtx, "tcp", c.Endpoint())
				dialErr = err
				if err == nil {
					_ = conn.Close()
					ms = int(time.Since(start).Milliseconds())
					if ms < 1 {
						ms = 1
					}
				}
			}
			completed := int(doneTCP.Add(1))
			if dialErr == nil {
				rc := int(reachCount.Add(1))
				sweepMu.Lock()
				if len(reachableAll) < 1000 {
					reachableAll = append(reachableAll, c)
				}
				sweepMu.Unlock()
				select {
				case probeCh <- tcpCandidate{c: c, pingMs: ms, udpStrat: matchedUDP}:
				case <-scanCtx.Done():
				}
				if rc == 1 || completed%10 == 0 || completed == catalogCount {
					emit(ProgressEvent{
						Phase:          2,
						PhaseName:      "Проверка доступности",
						Message:        fmt.Sprintf("Ответило %d из %d (пинг %d/%d) • рабочих %d", rc, catalogCount, completed, catalogCount, usableCount.Load()),
						Completed:      completed,
						Total:          catalogCount,
						CatalogCount:   catalogCount,
						ReachableCount: rc,
						ProbedCount:    int(usableCount.Load()),
						GoldFound:      int(goldNow.Load()),
						SilverFound:    int(silverNow.Load()),
						OracleViaTun:   oracleViaTun.Load(),
					})
				}
			} else if completed%15 == 0 || completed == catalogCount {
				rc := int(reachCount.Load())
				emit(ProgressEvent{
					Phase:          2,
					PhaseName:      "Проверка доступности",
					Message:        fmt.Sprintf("Ответило %d из %d (пинг %d/%d)", rc, catalogCount, completed, catalogCount),
					Completed:      completed,
					Total:          catalogCount,
					CatalogCount:   catalogCount,
					ReachableCount: rc,
					ProbedCount:    int(usableCount.Load()),
					GoldFound:      int(goldNow.Load()),
					SilverFound:    int(silverNow.Load()),
					OracleViaTun:   oracleViaTun.Load(),
				})
			}
		}(cand, isUDP)
	}
finishPhase2:
	wgTCP.Wait()
	close(probeCh)
	wgProbe.Wait()

	if cfg.OnSweepRemaining != nil && ctx.Err() == nil {
		sweepMu.Lock()
		seenRem := make(map[string]struct{}, 512)
		rem := make([]catalog.Candidate, 0, 256)
		addRem := func(c catalog.Candidate) {
			if len(rem) >= 480 {
				return
			}
			k := strings.ToLower(c.Proto) + ":" + c.ID
			if _, probed := probedEp[k]; probed {
				return
			}
			if _, dup := seenRem[k]; dup {
				return
			}
			seenRem[k] = struct{}{}
			rem = append(rem, c)
		}
		// Priority 1: Already TCP-reachable candidates that missed probing due to stopEarly().
		for _, c := range reachableAll {
			addRem(c)
		}
		// Priority 2: Unpinged catalog candidates from remaining/rare countries.
		for _, c := range candidates {
			addRem(c)
		}
		sweepMu.Unlock()
		if len(rem) > 0 {
			cfg.OnSweepRemaining(rem)
		}
	}

	if reachCount.Load() == 0 && ctx.Err() == nil {
		return nil, usedMirror, fmt.Errorf("ни один из %d серверов не ответил по TCP — возможно, сеть блокирует порты OpenVPN", catalogCount)
	}

	sort.Slice(results, func(i, j int) bool {
		ri, rj := tierRank(results[i].Reputation.Tier), tierRank(results[j].Reputation.Tier)
		if ri != rj {
			return ri < rj
		}
		si := QualityCompositeScoreFor(results[i], cfg.PreferNoAdsYouTube)
		sj := QualityCompositeScoreFor(results[j], cfg.PreferNoAdsYouTube)
		if si != sj {
			return si > sj
		}
		return results[i].TargetPingMs < results[j].TargetPingMs
	})

	return results, usedMirror, nil
}

// probeAndVerifySingle opens an isolated user-space OpenVPN tunnel, discovers true Exit-IP,
// verifies strict HTTPS target connectivity + download burst speed, runs all 5 independent reputation oracles,
// and returns the STILL-OPEN *ovpn.Tunnel so the pool can adopt it directly with zero re-handshake!
func probeAndVerifySingle(
	ctx context.Context,
	cand catalog.Candidate,
	tcpPingMs int,
	targetURL string,
	dpiStrategy string,
	keepaliveInterval time.Duration,
	dnsServers []netip.Addr,
	directHTTP *http.Client,
	bl *catalog.Blacklist,
	oracleCache map[string]ReputationReport,
	cacheMu *sync.Mutex,
	oracleViaTun *atomic.Bool,
	skipOracles bool,
) (*ProbedNode, *ovpn.Tunnel, bool, error) {
	if keepaliveInterval <= 0 {
		keepaliveInterval = 4 * time.Second
	}
	t, usedDPI, err := startCandidateTunnel(ctx, cand, dnsServers, keepaliveInterval, dpiStrategy, 6*time.Second)
	if err != nil {
		return nil, nil, false, err
	}
	dpiStrategy = usedDPI

	inTunnelTransport := &http.Transport{
		DialContext:           t.DialContext,
		DisableKeepAlives:     false,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
	}
	defer inTunnelTransport.CloseIdleConnections()
	inTunnelClient := &http.Client{
		Timeout:   6 * time.Second,
		Transport: inTunnelTransport,
	}

	// Step 1: Resolve true Exit-IP + ISP from INSIDE the tunnel (with ipwho.is fallback if ip-api rate-limits).
	info, err := FetchInTunnelExitInfo(ctx, inTunnelClient)
	if err != nil {
		_ = t.Close()
		return nil, nil, true, err
	}

	if bl != nil && bl.Contains(info.Query) {
		_ = t.Close()
		return nil, nil, true, fmt.Errorf("exit ip blacklisted")
	}

	// Step 2+3 (parallel): run HTTPS target latency, Functional Check, and 5-Oracle checks concurrently
	// (cuts mobile scan time ~35-40%), then measure uncontested burst throughput only if target passed.
	stepCtx, stepCancel := context.WithCancel(ctx)
	defer stepCancel()

	var (
		targetMs   int
		targetErr  error
		funcOK     bool
		funcDetail string
		baseRep    ReputationReport
	)
	var pwg sync.WaitGroup
	pwg.Add(3)
	go func() {
		defer pwg.Done()
		targetMs, targetErr = measureTargetLatency(stepCtx, inTunnelClient, targetURL)
		if targetErr != nil {
			stepCancel()
		}
	}()
	go func() {
		defer pwg.Done()
		funcOK, funcDetail = runFunctionalCheck(stepCtx, inTunnelClient)
	}()
	go func() {
		defer pwg.Done()
		if skipOracles {
			baseRep = ReputationReport{
				ExitIP:           info.Query,
				Tier:             "SILVER",
				CleanCount:       0,
				TotalCount:       0,
				FunctionalDetail: "Проверка 5 оракулов отключена",
			}
			return
		}
		cacheMu.Lock()
		cachedRep, cached := oracleCache[info.Query]
		cacheMu.Unlock()
		if cached {
			baseRep = cachedRep
			return
		}
		oCtx, cancel := context.WithTimeout(stepCtx, 7*time.Second)
		httpForOracles := directHTTP
		if oracleViaTun.Load() {
			httpForOracles = inTunnelClient
		}
		repLocal := EvaluateFiveOracles(oCtx, httpForOracles, info.Query, info)
		cancel()

		hasUnchecked := false
		for i := 1; i < len(repLocal.Oracles); i++ {
			if !repLocal.Oracles[i].Checked {
				hasUnchecked = true
				break
			}
		}
		if stepCtx.Err() == nil && !oracleViaTun.Load() && hasUnchecked {
			oracleViaTun.Store(true)
			oCtx2, cancel2 := context.WithTimeout(stepCtx, 8*time.Second)
			repLocal = RetryUncheckedOracles(oCtx2, inTunnelClient, repLocal, info)
			cancel2()
		}

		if repLocal.Tier == "REJECTED" && repLocal.HardFlags == 0 && repLocal.CleanCount >= 2 {
			repLocal.Tier = "SILVER"
		}

		if stepCtx.Err() == nil {
			cacheMu.Lock()
			if len(oracleCache) >= 1024 {
				for k := range oracleCache {
					delete(oracleCache, k)
				}
			}
			oracleCache[info.Query] = repLocal
			cacheMu.Unlock()
		}
		baseRep = repLocal
	}()
	pwg.Wait()

	if targetErr != nil {
		_ = t.Close()
		return nil, nil, true, targetErr
	}

	speedKbps := MeasureBurstThroughputKbps(ctx, inTunnelClient, 524288, 3800*time.Millisecond)

	// Replace blind oracle rejection with real in-tunnel functional verification (GOLD/SILVER/BRONZE/FAST/REJECTED).
	rep := ApplyFunctionalTier(baseRep, funcOK, funcDetail)

	node := &ProbedNode{
		Candidate:     cand,
		TCPPingMs:     tcpPingMs,
		TargetPingMs:  targetMs,
		SpeedKbps:     speedKbps,
		DPIStrategy:   dpiStrategy,
		TunnelIP:      t.LocalIP(),
		ExitIP:        info.Query,
		ExitCountry:   info.Country,
		ExitCountryCC: strings.ToUpper(info.CountryCode),
		ExitCity:      info.City,
		ExitISP:       info.ISP,
		ExitASN:       info.AS,
		Reputation:    rep,
		ProbedAt:      time.Now(),
	}
	return node, t, true, nil
}

// ProbeSingleCandidate runs a fast TCP/UDP reachability check followed by a full OpenVPN + Functional Check
// + 5-Oracle verification on one candidate (used by the low-overhead Background Country Explorer).
func ProbeSingleCandidate(
	ctx context.Context,
	cand catalog.Candidate,
	targetURL string,
	dpiStrategy string,
	keepaliveInterval time.Duration,
	dnsServers []netip.Addr,
	directHTTP *http.Client,
	bl *catalog.Blacklist,
	oracleCache map[string]ReputationReport,
	cacheMu *sync.Mutex,
	oracleViaTun *atomic.Bool,
) (*ProbedNode, *ovpn.Tunnel, error) {
	return ProbeSingleCandidateWithOptions(ctx, cand, targetURL, dpiStrategy, keepaliveInterval, dnsServers, directHTTP, bl, oracleCache, cacheMu, oracleViaTun, false)
}

func ProbeSingleCandidateWithOptions(
	ctx context.Context,
	cand catalog.Candidate,
	targetURL string,
	dpiStrategy string,
	keepaliveInterval time.Duration,
	dnsServers []netip.Addr,
	directHTTP *http.Client,
	bl *catalog.Blacklist,
	oracleCache map[string]ReputationReport,
	cacheMu *sync.Mutex,
	oracleViaTun *atomic.Bool,
	skipOracles bool,
) (*ProbedNode, *ovpn.Tunnel, error) {
	if targetURL == "" {
		targetURL = "https://www.google.com/generate_204"
	}
	if directHTTP == nil {
		directHTTP = &http.Client{Timeout: 6 * time.Second}
	}
	if cacheMu == nil {
		cacheMu = &sync.Mutex{}
	}
	if oracleCache == nil {
		oracleCache = make(map[string]ReputationReport)
	}
	if oracleViaTun == nil {
		oracleViaTun = &atomic.Bool{}
	}

	isUDP := isUDPCandidate(cand)
	var pingMs int
	var dialErr error
	if isUDP {
		var matchedUDP string
		pingMs, matchedUDP, dialErr = ovpn.ProbeUDPOpenVPNAuto(ctx, cand.Endpoint(), 1800*time.Millisecond, ovpn.UDPDPIQuicPlain)
		if dialErr != nil && cand.IsCustom {
			pingMs, matchedUDP, dialErr = 50, ovpn.UDPDPIQuicPlain, nil
		}
		if matchedUDP != "" {
			dpiStrategy = matchedUDP
		}
	} else {
		start := time.Now()
		d := net.Dialer{Timeout: 1800 * time.Millisecond}
		conn, err := d.DialContext(ctx, "tcp", cand.Endpoint())
		dialErr = err
		if err == nil {
			_ = conn.Close()
			pingMs = int(time.Since(start).Milliseconds())
			if pingMs < 1 {
				pingMs = 1
			}
		}
	}
	if dialErr != nil {
		return nil, nil, dialErr
	}

	node, tun, _, err := probeAndVerifySingle(
		ctx, cand, pingMs, targetURL, dpiStrategy, keepaliveInterval, dnsServers,
		directHTTP, bl, oracleCache, cacheMu, oracleViaTun, skipOracles,
	)
	if err != nil {
		if tun != nil {
			_ = tun.Close()
		}
		return nil, nil, err
	}
	return node, tun, nil
}

// runFunctionalCheck verifies in parallel that the live tunnel passes real HTTPS traffic to Cloudflare edge
// or Google gstatic without HTTP 403/429/CAPTCHA challenge mitigation (per-endpoint 2.2s timeout).
func runFunctionalCheck(ctx context.Context, client *http.Client) (bool, string) {
	endpoints := []string{
		"https://cp.cloudflare.com/generate_204",
		"https://connectivitycheck.gstatic.com/generate_204",
	}
	type probeRes struct {
		ok        bool
		hardBlock bool
		detail    string
	}
	fCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	ch := make(chan probeRes, len(endpoints))
	for _, u := range endpoints {
		go func(url string) {
			reqCtx, reqCancel := context.WithTimeout(fCtx, 2200*time.Millisecond)
			defer reqCancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
			if err != nil {
				ch <- probeRes{detail: err.Error()}
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				ch <- probeRes{detail: "network error"}
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
			cfMitigated := strings.ToLower(strings.TrimSpace(resp.Header.Get("cf-mitigated")))
			status := resp.StatusCode
			resp.Body.Close()

			if cfMitigated == "challenge" || status == http.StatusForbidden || status == http.StatusTooManyRequests {
				ch <- probeRes{hardBlock: true, detail: fmt.Sprintf("captcha/blocked (HTTP %d)", status)}
				return
			}
			if status == http.StatusNoContent || status == http.StatusOK {
				ch <- probeRes{ok: true, detail: fmt.Sprintf("https ok (%d)", status)}
				return
			}
			ch <- probeRes{detail: fmt.Sprintf("http %d", status)}
		}(u)
	}

	// Wait for BOTH probes deterministically so a 403/429/Cloudflare-challenge on the slower
	// endpoint is never masked by an earlier 204 from gstatic.
	var firstOK string
	var lastErr string
	for i := 0; i < len(endpoints); i++ {
		r := <-ch
		if r.hardBlock {
			cancel()
			return false, r.detail
		}
		if r.ok && firstOK == "" {
			firstOK = r.detail
		}
		if r.detail != "" {
			lastErr = r.detail
		}
	}
	if firstOK != "" {
		return true, firstOK
	}
	if lastErr == "" {
		lastErr = "functional probe failed"
	}
	return false, lastErr
}

// MeasureBurstThroughputKbps performs a bounded HTTPS download burst through the supplied HTTP client
// to measure true usable body throughput in kbps (TTFB / TLS handshake excluded from timing, HTTP 200 validated,
// partial reads accepted on timeout so slow nodes still report accurate speed without double-waiting on mirrors).
func MeasureBurstThroughputKbps(ctx context.Context, client *http.Client, bytesCount int, timeout time.Duration) int {
	if bytesCount < 16384 {
		bytesCount = 65536
	}
	if timeout <= 0 {
		timeout = 3500 * time.Millisecond
	}
	fallbackURL := "https://cachefly.cachefly.net/1mb.test"
	if bytesCount <= 102400 {
		fallbackURL = "https://cachefly.cachefly.net/100kb.test"
	}
	urls := []string{
		fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", bytesCount),
		fallbackURL,
	}
	for i, u := range urls {
		if ctx.Err() != nil {
			return 0
		}
		attemptTimeout := timeout
		if i > 0 && attemptTimeout > 2500*time.Millisecond {
			attemptTimeout = 2500 * time.Millisecond
		}
		if kbps := measureURLBurstKbps(ctx, client, u, bytesCount, attemptTimeout); kbps > 0 {
			return kbps
		}
	}
	return 0
}

func measureURLBurstKbps(ctx context.Context, client *http.Client, rawURL string, bytesCount int, timeout time.Duration) int {
	bCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(bCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return 0
	}
	minPartial := 32768
	if bytesCount < 65536 {
		minPartial = 16384
	}
	return measureBodyThroughputKbps(bCtx, resp.Body, bytesCount, 16384, minPartial)
}

// measureBodyThroughputKbps times strictly body transfer (after HTTP response headers arrive)
// and excludes the first header-coalesced read chunk whenever sufficient post-first bytes remain.
func measureBodyThroughputKbps(ctx context.Context, body io.Reader, maxBytes int, minComplete int, minPartial int) int {
	if maxBytes <= 0 {
		return 0
	}
	buf := make([]byte, 32*1024)
	headersAt := time.Now()
	var (
		total      int
		firstBytes int
		firstAt    time.Time
		readErr    error
	)
	for total < maxBytes {
		want := len(buf)
		if rem := maxBytes - total; rem < want {
			want = rem
		}
		nr, rerr := body.Read(buf[:want])
		if nr > 0 {
			if total == 0 {
				firstBytes = nr
				firstAt = time.Now()
			}
			total += nr
		}
		if rerr != nil {
			readErr = rerr
			break
		}
	}
	endAt := time.Now()
	bodyDur := endAt.Sub(headersAt)

	complete := readErr == nil || errors.Is(readErr, io.EOF) || total >= maxBytes
	if complete {
		if total < minComplete {
			return 0
		}
	} else if isBurstTimeout(ctx, readErr) {
		if total < minPartial || bodyDur < 100*time.Millisecond {
			return 0
		}
	} else {
		return 0
	}

	countedBytes := total
	elapsed := bodyDur.Seconds()
	if postBytes := total - firstBytes; postBytes >= 65536 && !firstAt.IsZero() {
		if postElapsed := endAt.Sub(firstAt).Seconds(); postElapsed >= 0.08 {
			countedBytes = postBytes
			elapsed = postElapsed
		}
	}
	if elapsed < 0.01 {
		elapsed = 0.01
	}
	kbps := int((float64(countedBytes) * 8.0 / 1000.0) / elapsed)
	if kbps < 1 {
		kbps = 1
	}
	return kbps
}

func isBurstTimeout(ctx context.Context, err error) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}
	if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
		return false
	}
	if ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// QualityCompositeScore ranks clean residential nodes by oracle cleanliness, real throughput, and latency.
func QualityCompositeScore(n ProbedNode) int {
	return QualityCompositeScoreFor(n, false)
}

// QualityCompositeScoreFor scores a node with optional priority for YouTube ad-free regions and UDP speed.
func QualityCompositeScoreFor(n ProbedNode, preferNoAdsYT bool) int {
	score := n.Reputation.CleanCount * 140
	speedBonus := n.SpeedKbps / 18
	if speedBonus > 900 {
		speedBonus = 900
	}
	if n.SpeedKbps > 5000 {
		extra := (n.SpeedKbps - 5000) / 50
		if extra > 400 {
			extra = 400
		}
		speedBonus += extra
	}
	score += speedBonus
	if strings.EqualFold(n.Candidate.Proto, "udp") {
		score += 180
	}
	if preferNoAdsYT && (n.AdFreeYT || split.IsNoAdsYouTubeCountry(n.ExitCountryCC)) {
		score += 180
	}
	pingPenalty := n.TargetPingMs / 8
	if pingPenalty > 280 {
		pingPenalty = 280
	}
	score -= pingPenalty
	return score
}

// FetchInTunnelExitInfo resolves Exit-IP, country, ISP, and ASN through the supplied HTTP client,
// automatically falling back from ip-api.com to ipwho.is when ip-api rate-limits.
func FetchInTunnelExitInfo(ctx context.Context, client *http.Client) (*IPAPIInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://ip-api.com/json/?fields=status,country,countryCode,regionName,city,timezone,offset,isp,org,as,proxy,hosting,query", nil)
	if err == nil {
		resp, doErr := client.Do(req)
		if doErr == nil {
			var info IPAPIInfo
			decErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&info)
			resp.Body.Close()
			if decErr == nil && info.Status == "success" && info.Query != "" {
				return &info, nil
			}
		}
	}

	// Fallback Exit-IP resolver inside the tunnel (prevents ip-api 45 req/min rate limit from dropping good nodes).
	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipwho.is/", nil)
	if err != nil {
		return nil, err
	}
	resp2, err := client.Do(req2)
	if err == nil {
		var who struct {
			Success     bool   `json:"success"`
			IP          string `json:"ip"`
			Country     string `json:"country"`
			CountryCode string `json:"country_code"`
			Region      string `json:"region"`
			City        string `json:"city"`
			Timezone    struct {
				ID     string `json:"id"`
				Offset int    `json:"offset"`
			} `json:"timezone"`
			Connection struct {
				ASN int    `json:"asn"`
				Org string `json:"org"`
				ISP string `json:"isp"`
			} `json:"connection"`
		}
		decErr := json.NewDecoder(io.LimitReader(resp2.Body, 1<<16)).Decode(&who)
		resp2.Body.Close()
		if decErr == nil && who.Success && who.IP != "" {
			asnStr := ""
			if who.Connection.ASN > 0 {
				asnStr = fmt.Sprintf("AS%d %s", who.Connection.ASN, who.Connection.Org)
			}
			return &IPAPIInfo{
				Status:      "success",
				Country:     who.Country,
				CountryCode: who.CountryCode,
				RegionName:  who.Region,
				City:        who.City,
				Timezone:    who.Timezone.ID,
				Offset:      who.Timezone.Offset,
				ISP:         who.Connection.ISP,
				Org:         who.Connection.Org,
				AS:          strings.TrimSpace(asnStr),
				Query:       who.IP,
			}, nil
		}
	}

	// Third resilient Exit-IP fallback via Cloudflare edge trace (never rate-limits at 45 req/min).
	req3, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://1.1.1.1/cdn-cgi/trace", nil)
	if err != nil {
		return nil, fmt.Errorf("in-tunnel exit-ip lookup failed: %w", err)
	}
	resp3, err := client.Do(req3)
	if err != nil {
		return nil, fmt.Errorf("in-tunnel exit-ip lookup failed: %w", err)
	}
	traceBody, _ := io.ReadAll(io.LimitReader(resp3.Body, 4096))
	resp3.Body.Close()
	var cfIP, cfCC string
	for _, line := range strings.Split(string(traceBody), "\n") {
		if strings.HasPrefix(line, "ip=") {
			cfIP = strings.TrimSpace(strings.TrimPrefix(line, "ip="))
		} else if strings.HasPrefix(line, "loc=") {
			cfCC = strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(line, "loc=")))
		}
	}
	if net.ParseIP(cfIP) == nil {
		return nil, fmt.Errorf("in-tunnel exit-ip lookup failed across all resolvers")
	}
	return &IPAPIInfo{
		Status:      "success",
		CountryCode: cfCC,
		Country:     cfCC,
		Query:       cfIP,
	}, nil
}

func measureTargetLatency(ctx context.Context, client *http.Client, targetURL string) (int, error) {
	urls := []string{targetURL}
	if targetURL != "https://www.youtube.com/generate_204" {
		urls = append(urls, "https://www.youtube.com/generate_204")
	}
	var lastErr error
	for _, u := range urls {
		start := time.Now()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("target HTTP %d", resp.StatusCode)
			continue
		}
		ms := int(time.Since(start).Milliseconds())
		if ms < 1 {
			ms = 1
		}
		return ms, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("target probe failed")
	}
	return 0, lastErr
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func tierRank(tier string) int {
	switch tier {
	case "GOLD":
		return 0
	case "SILVER":
		return 1
	case "BRONZE":
		return 2
	case "FAST":
		return 3
	default:
		return 4
	}
}

func shortMirrorName(u string) string {
	switch {
	case u == "":
		return "зеркало"
	case strings.Contains(u, "источник") || strings.Contains(u, "Локальный"):
		return u
	case len(u) > 28 && u[:28] == "https://raw.githubusercontent":
		return "GitHub-зеркало"
	case len(u) > 20 && (u[:20] == "https://cdn.jsdelivr" || u[:23] == "https://fastly.jsdelivr"):
		return "jsDelivr CDN"
	default:
		return "VPNGate API"
	}
}

// SelectBestYouTubeNode picks between the fastest clean YouTube no-ads region tunnel (AL/MD/GE/AM)
// and the fastest general high-bandwidth tunnel so YouTube never stalls on an overloaded relay.
func SelectBestYouTubeNode(adFree, turbo *ProbedNode, preferNoAds bool) (chosen *ProbedNode, isAdFree bool) {
	return SelectBestYouTubeNodeWithMin(adFree, turbo, preferNoAds, 1200)
}

// youtubeCandidateScore ranks YouTube hunt relays by bandwidth while penalizing extreme latency
// (>1200 ms, and steeper above 2500 ms) so responsive tunnels beat 4-second-RTT zombies.
func youtubeCandidateScore(speedKbps, pingMs int) int {
	if speedKbps <= 0 {
		return 0
	}
	score := speedKbps
	if pingMs > 1200 {
		score -= (pingMs - 1200) * 2
	}
	if pingMs > 2500 {
		score -= (pingMs - 2500) * 2
	}
	if score < 1 {
		score = 1
	}
	return score
}

// SelectBestYouTubeNodeWithMin behaves like SelectBestYouTubeNode with a profile-specific minimum
// bandwidth floor for preferring an ad-free region (e.g. 3500-4000 kbps on TV, 1800 kbps on mobile).
func SelectBestYouTubeNodeWithMin(adFree, turbo *ProbedNode, preferNoAds bool, minAdFreeKbps int) (chosen *ProbedNode, isAdFree bool) {
	if minAdFreeKbps <= 0 {
		minAdFreeKbps = 1200
	}
	if adFree == nil {
		if turbo != nil {
			return turbo, false
		}
		return nil, false
	}
	if turbo == nil {
		return adFree, true
	}
	// If the ad-free relay has severe RTT lag (>2800 ms) while turbo is genuinely responsive (<=900 ms)
	// and fast enough for smooth playback, yield to turbo to avoid DASH rebuffer stalls.
	if adFree.TargetPingMs > 2800 && turbo.TargetPingMs > 0 && turbo.TargetPingMs <= 900 &&
		turbo.SpeedKbps >= minAdFreeKbps && adFree.SpeedKbps < turbo.SpeedKbps*2 {
		return turbo, false
	}
	if preferNoAds && adFree.SpeedKbps >= minAdFreeKbps {
		return adFree, true
	}
	ratioFloor := minAdFreeKbps / 2
	if ratioFloor < 600 {
		ratioFloor = 600
	}
	if adFree.SpeedKbps*2 >= turbo.SpeedKbps && adFree.SpeedKbps >= ratioFloor {
		return adFree, true
	}
	return turbo, false
}

// isYouTubeGeoAdFree uses Google's own INNERTUBE_CONTEXT_GL as the authoritative ground truth
// when present (so foreign VPS / Cloudflare WARP egress geolocated by Google to RU/AL passes,
// while monetized GL values like US/DE/BY/MD are always rejected even if ip-api reports AL).
func isYouTubeGeoAdFree(exitCC, googleGL string) bool {
	if gl := strings.ToUpper(strings.TrimSpace(googleGL)); gl != "" {
		return split.IsNoAdsYouTubeCountry(gl)
	}
	return split.IsNoAdsYouTubeCountry(exitCC)
}

// RunYouTubeHunt scans cached/live OpenVPN + modular VLESS/Hysteria2/Trojan candidates strictly for
// the isolated Shadow YouTube Pool, verifying Google's live INNERTUBE_CONTEXT_GL, zero adPlacements,
// ytimg thumbnail CDN, and real >64KB googlevideo.com throughput so TSPU-throttled RU nodes are rejected
// and non-YouTube traffic never touches them.
func RunYouTubeHunt(ctx context.Context, cfg Config, bl *catalog.Blacklist) (node *ProbedNode, liveSlot transport.TransportSlot, adFree bool, err error) {
	reqWorkers := cfg.ProbeWorkers
	minAdFreeKbps := cfg.MinAdFreeYouTubeKbps
	if minAdFreeKbps <= 0 {
		minAdFreeKbps = 1200
	}
	cfg.normalize()
	huntFilter := cfg.Filter
	huntFilter.AllowedCountries = nil
	huntFilter.ExcludedCountries = nil

	cands, ok := catalog.LoadShadowYouTubeCandidates(huntFilter, bl)
	if !ok || len(cands) == 0 {
		directHTTP := &http.Client{Timeout: 6 * time.Second}
		fetched, _, ferr := catalog.Fetch(ctx, directHTTP, huntFilter, bl)
		if ferr == nil && len(fetched) > 0 {
			cands = fetched
		} else if len(cfg.ShadowOVPNCandidates) == 0 && len(cfg.ShadowProxyCandidates) == 0 {
			return nil, nil, false, fmt.Errorf("youtube hunt catalog unavailable: %w", ferr)
		}
	}

	var ruCands, foreignAdFreeCands, turboPool []catalog.Candidate
	seenOVPN := make(map[string]struct{}, len(cands)+len(cfg.ShadowOVPNCandidates))
	for _, c := range cands {
		ep := c.Endpoint()
		if ep != "" {
			seenOVPN[ep] = struct{}{}
		}
		cc := strings.ToUpper(strings.TrimSpace(c.CountryShort))
		switch {
		case cc == "RU":
			ruCands = append(ruCands, c)
		case split.IsNoAdsYouTubeCountry(cc):
			foreignAdFreeCands = append(foreignAdFreeCands, c)
		default:
			turboPool = append(turboPool, c)
		}
	}
	bySpeed := func(list []catalog.Candidate) {
		sort.Slice(list, func(i, j int) bool {
			return list[i].SpeedBps > list[j].SpeedBps
		})
	}
	bySpeed(ruCands)
	bySpeed(foreignAdFreeCands)
	bySpeed(turboPool)
	if cfg.PreferNoAdsYouTube {
		if len(ruCands) > 8 {
			ruCands = ruCands[:8]
		}
		if len(foreignAdFreeCands) > 32 {
			foreignAdFreeCands = foreignAdFreeCands[:32]
		}
		turboPool = nil
	} else {
		if len(ruCands) > 8 {
			ruCands = ruCands[:8]
		}
		if len(foreignAdFreeCands) > 24 {
			foreignAdFreeCands = foreignAdFreeCands[:24]
		}
		if len(turboPool) > 16 {
			turboPool = turboPool[:16]
		}
	}

	type ytHuntItem struct {
		ovpn  *catalog.Candidate
		proxy *catalog.ProxyCandidate
	}

	// Deduplicate and tier modular proxy candidates (VLESS / Hysteria2 / Trojan).
	var tier1Proxies, tier2Proxies, tier4EUProxies []catalog.ProxyCandidate
	seenProxy := make(map[string]struct{}, len(cfg.ShadowProxyCandidates))
	for _, pc := range cfg.ShadowProxyCandidates {
		if !catalog.IsSafePublicProxyHost(pc.Host, pc.Port) || (bl != nil && bl.Contains(pc.Host)) {
			continue
		}
		k := strings.ToLower(pc.Protocol) + ":" + strings.ToLower(pc.Host) + ":" + fmt.Sprintf("%d", pc.Port)
		if _, dup := seenProxy[k]; dup {
			continue
		}
		seenProxy[k] = struct{}{}
		if pc.AdFreeYT {
			tier1Proxies = append(tier1Proxies, pc)
		} else if likely, _ := IsLikelyAdFreeProxyCandidate(pc); likely {
			tier2Proxies = append(tier2Proxies, pc)
		} else {
			tier4EUProxies = append(tier4EUProxies, pc)
		}
	}
	euCap := 12
	if reqWorkers > 0 && reqWorkers <= 3 {
		euCap = 6
	}
	if len(tier4EUProxies) > euCap {
		tier4EUProxies = tier4EUProxies[:euCap]
	}

	var tier1OVPN []catalog.Candidate
	seenTier1OVPN := make(map[string]bool, len(cfg.ShadowOVPNCandidates))
	for _, oc := range cfg.ShadowOVPNCandidates {
		if bl != nil && bl.Contains(oc.EntryIP) {
			continue
		}
		if ep := oc.Endpoint(); ep != "" {
			seenTier1OVPN[ep] = true
		}
		tier1OVPN = append(tier1OVPN, oc)
	}
	bySpeed(tier1OVPN)

	ordered := make([]ytHuntItem, 0, len(tier1Proxies)+len(tier1OVPN)+len(tier2Proxies)+len(foreignAdFreeCands)+len(ruCands)+len(tier4EUProxies)+len(turboPool))
	// Tier 1: Cloud-index / pre-verified AdFreeYT proxies interleaved with Shadow OpenVPN nodes.
	for i := 0; i < len(tier1Proxies) || i < len(tier1OVPN); i++ {
		if i < len(tier1Proxies) {
			pc := tier1Proxies[i]
			ordered = append(ordered, ytHuntItem{proxy: &pc})
		}
		if i < len(tier1OVPN) {
			oc := tier1OVPN[i]
			ordered = append(ordered, ytHuntItem{ovpn: &oc})
		}
	}
	// Tier 2: Unmonetized-country/RU-hinted modular proxies (VLESS / HY2 / Trojan).
	for i := range tier2Proxies {
		pc := tier2Proxies[i]
		ordered = append(ordered, ytHuntItem{proxy: &pc})
	}
	// Tier 3: VPNGate OpenVPN in foreign unmonetized countries interleaved with up to 8 RU OpenVPN relays.
	for i := 0; i < len(foreignAdFreeCands) || i < len(ruCands); i++ {
		if i < len(foreignAdFreeCands) {
			oc := foreignAdFreeCands[i]
			if ep := oc.Endpoint(); ep == "" || !seenTier1OVPN[ep] {
				ordered = append(ordered, ytHuntItem{ovpn: &oc})
			}
		}
		if i < len(ruCands) {
			oc := ruCands[i]
			if ep := oc.Endpoint(); ep == "" || !seenTier1OVPN[ep] {
				ordered = append(ordered, ytHuntItem{ovpn: &oc})
			}
		}
	}
	// Tier 4: Top fast general VLESS/HY2/Trojan candidates (catches hidden googleGL=RU EU VPS exits).
	for i := range tier4EUProxies {
		pc := tier4EUProxies[i]
		ordered = append(ordered, ytHuntItem{proxy: &pc})
	}
	// Append general monetized OpenVPN turbo relays ONLY outside explicit No-Ads mode.
	if !cfg.PreferNoAdsYouTube {
		for i := range turboPool {
			oc := turboPool[i]
			ordered = append(ordered, ytHuntItem{ovpn: &oc})
		}
	}
	if len(ordered) == 0 {
		return nil, nil, false, fmt.Errorf("no youtube hunt candidates available")
	}

	probeSingleOVPN := func(pCtx context.Context, cand catalog.Candidate) (*ProbedNode, transport.TransportSlot, bool) {
		isUDP := isUDPCandidate(cand)
		var pingMs int
		candDPI := cfg.DPIStrategy
		if isUDP {
			ms, matchedUDP, uerr := ovpn.ProbeUDPOpenVPNAuto(pCtx, cand.Endpoint(), 1300*time.Millisecond, ovpn.UDPDPIQuicPlain)
			if uerr != nil && !cand.IsCustom {
				return nil, nil, false
			}
			pingMs = maxInt(ms, 40)
			if matchedUDP != "" {
				candDPI = matchedUDP
			} else {
				candDPI = ovpn.UDPDPIQuicPlain
			}
		} else {
			t0 := time.Now()
			conn, derr := (&net.Dialer{Timeout: 1300 * time.Millisecond}).DialContext(pCtx, "tcp", cand.Endpoint())
			if derr != nil {
				return nil, nil, false
			}
			_ = conn.Close()
			pingMs = maxInt(int(time.Since(t0).Milliseconds()), 1)
		}

		t, usedDPI, terr := startCandidateTunnel(pCtx, cand, cfg.DNSServers, cfg.KeepaliveInterval, candDPI, 4500*time.Millisecond)
		if terr != nil {
			return nil, nil, false
		}
		tr := &http.Transport{
			DialContext:           t.DialContext,
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: false, MinVersion: tls.VersionTLS12},
			DisableKeepAlives:     false,
			MaxIdleConnsPerHost:   2,
			TLSHandshakeTimeout:   4500 * time.Millisecond,
			ResponseHeaderTimeout: 5500 * time.Millisecond,
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{
			Timeout:   7 * time.Second,
			Transport: tr,
		}
		info, ierr := FetchInTunnelExitInfo(pCtx, client)
		if ierr != nil || (bl != nil && bl.Contains(info.Query)) || (cfg.ExcludeExitIP != "" && strings.EqualFold(strings.TrimSpace(info.Query), strings.TrimSpace(cfg.ExcludeExitIP))) {
			_ = t.Close()
			return nil, nil, false
		}
		ytMs, kbps, adFreeVerified, googleGL, fullOK := verifyFullYouTubeTunnelWithGL(pCtx, client, info.CountryCode)
		if !fullOK || kbps <= 0 {
			_ = t.Close()
			return nil, nil, false
		}
		effCC := strings.ToUpper(strings.TrimSpace(info.CountryCode))
		if adFreeVerified && googleGL != "" && split.IsNoAdsYouTubeCountry(googleGL) {
			effCC = googleGL
		}
		rep := ReputationReport{ExitIP: info.Query, Tier: "SILVER", CleanCount: 4, TotalCount: 5}
		if !info.Proxy && !info.Hosting {
			rep.Tier = "GOLD"
			rep.CleanCount = 5
		}
		n := &ProbedNode{
			Candidate:     cand,
			TCPPingMs:     pingMs,
			TargetPingMs:  ytMs,
			SpeedKbps:     kbps,
			DPIStrategy:   usedDPI,
			TunnelIP:      t.LocalIP(),
			ExitIP:        info.Query,
			ExitCountry:   info.Country,
			ExitCountryCC: effCC,
			ExitCity:      info.City,
			ExitISP:       info.ISP,
			ExitASN:       info.AS,
			AdFreeYT:      adFreeVerified,
			Reputation:    rep,
			ProbedAt:      time.Now(),
		}
		return n, t, adFreeVerified
	}

	probeSingleProxy := func(pCtx context.Context, cand catalog.ProxyCandidate) (*ProbedNode, transport.TransportSlot, bool) {
		if !catalog.IsSafePublicProxyHost(cand.Host, cand.Port) {
			return nil, nil, false
		}
		tcpPingMs := 0
		pLow := strings.ToLower(cand.Protocol)
		uLow := strings.ToLower(cand.URI)
		isHY2 := strings.HasPrefix(pLow, "hy") || strings.HasPrefix(uLow, "hy2://") || strings.HasPrefix(uLow, "hysteria2://")
		if !isHY2 {
			t0 := time.Now()
			conn, derr := (&net.Dialer{Timeout: 1200 * time.Millisecond}).DialContext(pCtx, "tcp", net.JoinHostPort(cand.Host, fmt.Sprintf("%d", cand.Port)))
			if derr != nil {
				return nil, nil, false
			}
			_ = conn.Close()
			tcpPingMs = maxInt(int(time.Since(t0).Milliseconds()), 1)
		}
		slot, host, port, remark, serr := DialProxyTransportSlotWithOptions(pCtx, cand.URI, !cand.Trusted)
		if serr != nil || slot == nil {
			return nil, nil, false
		}
		tr := &http.Transport{
			DialContext:           slot.DialContext,
			TLSClientConfig:       &tls.Config{InsecureSkipVerify: false, MinVersion: tls.VersionTLS12},
			DisableKeepAlives:     false,
			MaxIdleConnsPerHost:   2,
			TLSHandshakeTimeout:   4000 * time.Millisecond,
			ResponseHeaderTimeout: 5000 * time.Millisecond,
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{
			Timeout:   6500 * time.Millisecond,
			Transport: tr,
		}
		exitCtx, exitCancel := context.WithTimeout(pCtx, 3000*time.Millisecond)
		info, _ := FetchInTunnelExitInfo(exitCtx, client)
		exitCancel()

		exitIP := host
		exitCC := strings.ToUpper(strings.TrimSpace(cand.CountryHint))
		exitCountry := remark
		exitCity := ""
		exitISP := cand.SourceName
		exitASN := ""
		if info != nil && info.Query != "" {
			exitIP = info.Query
			if info.CountryCode != "" {
				exitCC = strings.ToUpper(strings.TrimSpace(info.CountryCode))
			}
			if info.Country != "" {
				exitCountry = info.Country
			}
			exitCity = info.City
			if info.ISP != "" {
				exitISP = info.ISP
			}
			exitASN = info.AS
		}
		if exitCC == "" || exitCC == "XX" {
			if hintCC, hintName := ParseCountryHintFromRemark(remark); hintCC != "" {
				exitCC = hintCC
				if exitCountry == "" || exitCountry == remark {
					exitCountry = hintName
				}
			}
		}
		if (bl != nil && bl.Contains(exitIP)) || (cfg.ExcludeExitIP != "" && strings.EqualFold(strings.TrimSpace(exitIP), strings.TrimSpace(cfg.ExcludeExitIP))) {
			_ = slot.Close()
			return nil, nil, false
		}
		ytMs, kbps, adFreeVerified, googleGL, fullOK := verifyFullYouTubeTunnelWithGL(pCtx, client, exitCC)
		if !fullOK || kbps <= 0 {
			_ = slot.Close()
			return nil, nil, false
		}
		if tcpPingMs == 0 {
			tcpPingMs = ytMs
		}
		effCC := exitCC
		if adFreeVerified && googleGL != "" && split.IsNoAdsYouTubeCountry(googleGL) {
			effCC = googleGL
		}
		if effCC == "" {
			effCC = "XX"
		}
		badge := slot.ProtocolBadge()
		if exitCountry == "" {
			exitCountry = badge
		}
		sourceTag := "community"
		tier := "FAST"
		cleanCnt := 0
		if cand.Trusted {
			sourceTag = "subscription"
			tier = "GOLD"
			cleanCnt = 5
		}
		n := &ProbedNode{
			Candidate: catalog.Candidate{
				ID:            strings.ToLower(cand.Protocol) + ":" + net.JoinHostPort(host, fmt.Sprintf("%d", port)),
				HostName:      host,
				EntryIP:       host,
				Port:          port,
				Proto:         badge,
				Source:        sourceTag,
				CountryShort:  effCC,
				CountryLong:   exitCountry,
				Score:         int64(kbps) * 100,
				CatalogPingMs: tcpPingMs,
				SpeedBps:      int64(kbps) * 1000,
				Operator:      exitISP,
				ProxyURI:      cand.URI,
				IsCustom:      cand.Trusted,
			},
			TCPPingMs:     tcpPingMs,
			TargetPingMs:  ytMs,
			SpeedKbps:     kbps,
			DPIStrategy:   badge,
			TunnelIP:      transport.LocalIPString(slot),
			ExitIP:        exitIP,
			ExitCountry:   exitCountry,
			ExitCountryCC: effCC,
			ExitCity:      exitCity,
			ExitISP:       exitISP,
			ExitASN:       exitASN,
			AdFreeYT:      adFreeVerified,
			Reputation: ReputationReport{
				ExitIP:       exitIP,
				Tier:         tier,
				CleanCount:   cleanCnt,
				TotalCount:   5,
				FunctionalOK: true,
			},
			ProbedAt: time.Now(),
		}
		return n, slot, adFreeVerified
	}

	huntCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()

	ch := make(chan ytHuntItem, len(ordered))
	for _, it := range ordered {
		ch <- it
	}
	close(ch)

	var mu sync.Mutex
	var bestAdFree *ProbedNode
	var bestAdFreeSlot transport.TransportSlot
	var bestTurbo *ProbedNode
	var bestTurboSlot transport.TransportSlot
	var fastTurboReady atomic.Int32

	workers := 6
	if reqWorkers > 0 && reqWorkers < workers {
		workers = reqWorkers
	}
	if len(ordered) < workers {
		workers = len(ordered)
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range ch {
				if huntCtx.Err() != nil {
					return
				}
				pCtx, pCancel := context.WithTimeout(huntCtx, 17*time.Second)
				var n *ProbedNode
				var s transport.TransportSlot
				var isAF bool
				if item.proxy != nil {
					n, s, isAF = probeSingleProxy(pCtx, *item.proxy)
				} else if item.ovpn != nil {
					n, s, isAF = probeSingleOVPN(pCtx, *item.ovpn)
				}
				pCancel()
				if n == nil || transport.IsNil(s) {
					continue
				}
				mu.Lock()
				if isAF {
					if bestAdFree == nil || youtubeCandidateScore(n.SpeedKbps, n.TargetPingMs) > youtubeCandidateScore(bestAdFree.SpeedKbps, bestAdFree.TargetPingMs) {
						if bestAdFreeSlot != nil {
							_ = bestAdFreeSlot.Close()
						}
						bestAdFree, bestAdFreeSlot = n, s
					} else {
						_ = s.Close()
					}
					if n.SpeedKbps >= minAdFreeKbps && (n.TargetPingMs == 0 || n.TargetPingMs <= 2200) && cfg.PreferNoAdsYouTube {
						cancel()
					}
				} else {
					if bestTurbo == nil || youtubeCandidateScore(n.SpeedKbps, n.TargetPingMs) > youtubeCandidateScore(bestTurbo.SpeedKbps, bestTurbo.TargetPingMs) {
						if bestTurboSlot != nil {
							_ = bestTurboSlot.Close()
						}
						bestTurbo, bestTurboSlot = n, s
					} else {
						_ = s.Close()
					}
					if !cfg.PreferNoAdsYouTube && n.SpeedKbps >= 3500 && (n.TargetPingMs == 0 || n.TargetPingMs <= 2200) && len(foreignAdFreeCands) == 0 && completedRUOrNonPriority(len(ruCands), &fastTurboReady) {
						cancel()
					}
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	mu.Lock()
	chosen, useAF := SelectBestYouTubeNodeWithMin(bestAdFree, bestTurbo, cfg.PreferNoAdsYouTube, minAdFreeKbps)
	var chosenSlot transport.TransportSlot
	if chosen != nil {
		if useAF && chosen == bestAdFree {
			chosenSlot = bestAdFreeSlot
			bestAdFreeSlot = nil
		} else if chosen == bestTurbo {
			chosenSlot = bestTurboSlot
			bestTurboSlot = nil
		}
	}
	if bestAdFreeSlot != nil {
		_ = bestAdFreeSlot.Close()
	}
	if bestTurboSlot != nil {
		_ = bestTurboSlot.Close()
	}
	mu.Unlock()

	if chosen == nil || transport.IsNil(chosenSlot) {
		return nil, nil, false, fmt.Errorf("youtube hunt found no responsive high-speed tunnel")
	}
	return chosen, chosenSlot, useAF, nil
}

func completedRUOrNonPriority(ruLen int, fastCounter *atomic.Int32) bool {
	if ruLen > 0 {
		return fastCounter.Add(1) >= 4
	}
	return fastCounter.Add(1) >= 2
}

// verifyFullYouTubeTunnel wraps verifyFullYouTubeTunnelWithGL for callers/tests that do not need googleGL.
func verifyFullYouTubeTunnel(ctx context.Context, client *http.Client, exitCC string) (latencyMs int, speedKbps int, adFreeVerified bool, ok bool) {
	lat, kbps, af, _, fullOK := verifyFullYouTubeTunnelWithGL(ctx, client, exitCC)
	return lat, kbps, af, fullOK
}

// VerifyTransportSlotYouTubeNoAds runs the full 3-stage YouTube verification (watch x2 + googleGL +
// ytimg + >64KB googlevideo.com burst) over any live TransportSlot (OpenVPN, VLESS, Hysteria2, Trojan, WARP).
func VerifyTransportSlotYouTubeNoAds(ctx context.Context, slot transport.TransportSlot, exitCC string) (latencyMs int, speedKbps int, adFree bool, googleGL string, ok bool) {
	lat, kbps, af, gl, _, fullOK := VerifyTransportSlotYouTubeNoAdsDiag(ctx, slot, exitCC)
	return lat, kbps, af, gl, fullOK
}

// VerifyTransportSlotYouTubeNoAdsDiag matches VerifyTransportSlotYouTubeNoAds and also returns a concise
// diagnostic reason explaining why adFreeVerified was accepted or rejected.
func VerifyTransportSlotYouTubeNoAdsDiag(ctx context.Context, slot transport.TransportSlot, exitCC string) (latencyMs int, speedKbps int, adFree bool, googleGL string, diag string, ok bool) {
	if transport.IsNil(slot) || !slot.Alive() {
		return 0, 0, false, "", "slot_closed", false
	}
	tr := &http.Transport{
		DialContext:           slot.DialContext,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: false, MinVersion: tls.VersionTLS12},
		DisableKeepAlives:     false,
		MaxIdleConnsPerHost:   2,
		TLSHandshakeTimeout:   4500 * time.Millisecond,
		ResponseHeaderTimeout: 6500 * time.Millisecond,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{
		Timeout:   9 * time.Second,
		Transport: tr,
	}
	return verifyFullYouTubeTunnelWithGLDiag(ctx, hc, exitCC)
}

// verifyFullYouTubeTunnelWithGL wraps verifyFullYouTubeTunnelWithGLDiag without diag string.
func verifyFullYouTubeTunnelWithGL(ctx context.Context, client *http.Client, exitCC string) (latencyMs int, speedKbps int, adFreeVerified bool, googleGL string, ok bool) {
	lat, kbps, af, gl, _, fullOK := verifyFullYouTubeTunnelWithGLDiag(ctx, client, exitCC)
	return lat, kbps, af, gl, fullOK
}

// verifyFullYouTubeTunnelWithGLDiag executes a real end-to-end check inside a candidate tunnel to prove
// YouTube frontend + InnerTube / watch playback works AND strictly checks whether Google's own
// INNERTUBE_CONTEXT_GL & adPlacements/playerAds/adSlots report zero ads while confirming >64KB CDN download.
func verifyFullYouTubeTunnelWithGLDiag(ctx context.Context, client *http.Client, exitCC string) (latencyMs int, speedKbps int, adFreeVerified bool, googleGL string, diag string, ok bool) {
	watchHTML, watchTTFB, err := fetchYouTubeWatchHTMLWithTTFB(ctx, client, "dQw4w9WgXcQ")
	var visitorData, cdnURL string
	playable := false
	geoAllowed := false
	diag = "init"

	if err == nil && len(watchHTML) >= 24576 {
		latencyMs = watchTTFB
		var adFreeFirst bool
		playable, adFreeFirst, visitorData, googleGL, cdnURL = ParseYouTubeWatchAds(watchHTML)
		googleGL = strings.ToUpper(strings.TrimSpace(googleGL))
		geoAllowed = isYouTubeGeoAdFree(exitCC, googleGL)
		if !geoAllowed {
			diag = fmt.Sprintf("geo_monetized(cc=%s,gl=%s)", exitCC, googleGL)
		} else if playable && adFreeFirst {
			// Double-check across a second heavily monetized video over Keep-Alive (fallback to compact
			// TVHTML5 JSON if the 1.5 MB HTML fetch times out on high-RTT double-tunnel paths like WARP-over-OVPN).
			if w2, err2 := fetchYouTubeWatchHTML(ctx, client, "kJQP7kiw5Fk"); err2 == nil {
				p2, af2, _, gl2, _ := ParseYouTubeWatchAds(w2)
				gl2 = strings.ToUpper(strings.TrimSpace(gl2))
				if p2 && af2 && isYouTubeGeoAdFree(exitCC, gl2) {
					adFreeVerified = true
					if googleGL == "" && gl2 != "" {
						googleGL = gl2
					}
					diag = "w1+w2_ok"
				} else if !isYouTubeGeoAdFree(exitCC, gl2) {
					diag = fmt.Sprintf("w2_geo(gl2=%s)", gl2)
				} else if !p2 {
					tvAds2, tvOK2 := checkTVHTML5PlayerAds(ctx, client, "kJQP7kiw5Fk", visitorData)
					if tvOK2 && !tvAds2 {
						adFreeVerified = true
						diag = "w1_ok+tv2_ok"
					} else if tvOK2 && tvAds2 {
						diag = "w2_np+tv2_ads"
					} else if googleGL != "" && split.IsNoAdsYouTubeCountry(googleGL) {
						_, w2HasAds := HasYouTubePlayerAds(ExtractYTInitialPlayerResponse(w2))
						if !w2HasAds {
							adFreeVerified = true
							diag = "w1_ok+w2_np_gl_ok"
						} else {
							diag = "w2_np_ads"
						}
					} else {
						diag = "w2_np_no_tv"
					}
				} else {
					diag = "w2_has_ads"
				}
			} else {
				// Second 1.5 MB watch page failed transiently -> verify lightweight TVHTML5 JSON before giving up.
				tvAds2, tvOK2 := checkTVHTML5PlayerAds(ctx, client, "kJQP7kiw5Fk", visitorData)
				if tvOK2 && !tvAds2 {
					adFreeVerified = true
					diag = "w1_ok+tv2_fallback_ok"
				} else if tvOK2 && tvAds2 {
					diag = "w1_ok+tv2_ads"
				} else if googleGL != "" && split.IsNoAdsYouTubeCountry(googleGL) {
					adFreeVerified = true
					diag = "w1_ok+gl_ok_w2_err"
				} else {
					diag = "w2_err:" + shortErrTag(err2)
				}
			}
		} else if playable && !adFreeFirst {
			diag = "w1_has_ads"
		} else {
			diag = "w1_not_playable"
		}
	} else {
		geoAllowed = split.IsNoAdsYouTubeCountry(exitCC)
		if err != nil {
			diag = "w1_err:" + shortErrTag(err)
		} else {
			diag = fmt.Sprintf("w1_short(%dB)", len(watchHTML))
		}
	}

	if latencyMs == 0 {
		ytMs, gerr := measureTargetLatency(ctx, client, "https://www.youtube.com/generate_204")
		if gerr != nil {
			return 0, 0, false, googleGL, diag + "+204_err", false
		}
		latencyMs = ytMs
	}

	// Verify thumbnail CDN (i.ytimg.com) works cleanly too.
	thumbReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg", nil)
	if err != nil {
		return 0, 0, false, googleGL, diag + "+thumb_req", false
	}
	thumbResp, err := client.Do(thumbReq)
	if err != nil {
		return 0, 0, false, googleGL, diag + "+thumb_err", false
	}
	thumbBytes, thumbErr := io.Copy(io.Discard, io.LimitReader(thumbResp.Body, 128*1024))
	thumbResp.Body.Close()
	if thumbErr != nil || thumbResp.StatusCode >= 400 || thumbBytes < 4096 {
		return 0, 0, false, googleGL, diag + "+thumb_bad", false
	}

	// If watch page hit a consent/bot gate (!playable) with zero adPlacements, check TVHTML5 explicitly ONLY
	// when Google GL was already verified unmonetized OR exitCC is in noAdsYouTubeCountries (never trust CF/NL with empty GL!).
	if !playable && geoAllowed && ((googleGL != "" && split.IsNoAdsYouTubeCountry(googleGL)) || (googleGL == "" && split.IsNoAdsYouTubeCountry(exitCC))) {
		tvAds, tvOK := checkTVHTML5PlayerAds(ctx, client, "dQw4w9WgXcQ", visitorData)
		if tvOK {
			if !tvAds {
				if tvAds2, tvOK2 := checkTVHTML5PlayerAds(ctx, client, "kJQP7kiw5Fk", visitorData); tvOK2 && !tvAds2 {
					adFreeVerified = true
					diag = "tv1+tv2_ok"
				} else if !tvOK2 {
					adFreeVerified = true
					diag = "tv1_ok_tv2_err"
				} else {
					diag = "tv1_ok_tv2_ads"
				}
			} else {
				adFreeVerified = false
				diag = "tv1_has_ads"
			}
		} else if googleGL != "" && split.IsNoAdsYouTubeCountry(googleGL) && len(watchHTML) >= 24576 {
			// Anonymous VPS IP hit LOGIN_REQUIRED bot gate on InnerTube too; accept only if Google's own /watch
			// HTML explicitly reported an unmonetized INNERTUBE_CONTEXT_GL AND contained zero ad structures.
			_, watchHasAds := HasYouTubePlayerAds(ExtractYTInitialPlayerResponse(watchHTML))
			if !watchHasAds {
				adFreeVerified = true
				diag = "w1_np_gl_no_ads"
			} else {
				diag = "w1_np_has_ads"
			}
		} else {
			diag = "w1_np_tv_err"
		}
	}
	if !geoAllowed {
		adFreeVerified = false
	}

	// Obtain direct googlevideo.com stream URL (never spoof gl=US) and verify >64KB chunk download past TSPU.
	if cdnURL == "" {
		u, _, _ := fetchInnerTubeStreamURLOnly(ctx, client, "dQw4w9WgXcQ", visitorData)
		if u != "" {
			cdnURL = u
		}
	}
	if cdnURL != "" {
		gCtx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
		gReq, gErr := http.NewRequestWithContext(gCtx, http.MethodGet, cdnURL, nil)
		if gErr == nil {
			gReq.Header.Set("Range", "bytes=0-262143")
			gResp, err := client.Do(gReq)
			if err == nil {
				var kbps int
				if gResp.StatusCode < 400 {
					kbps = measureBodyThroughputKbps(gCtx, gResp.Body, 262144, 65536, 65536)
				}
				gResp.Body.Close()
				cancel()
				if kbps > 0 {
					return latencyMs, kbps, adFreeVerified, googleGL, diag, true
				}
			}
		}
		cancel()
	}

	kbps := MeasureBurstThroughputKbps(ctx, client, 262144, 3200*time.Millisecond)
	if kbps <= 0 {
		kbps = MeasureBurstThroughputKbps(ctx, client, 131072, 2200*time.Millisecond)
	}
	return latencyMs, kbps, adFreeVerified, googleGL, diag, kbps > 0
}

func shortErrTag(err error) string {
	if err == nil {
		return ""
	}
	low := strings.ToLower(err.Error())
	switch {
	case strings.Contains(low, "deadline") || strings.Contains(low, "timeout"):
		return "timeout"
	case strings.Contains(low, "eof"):
		return "eof"
	case strings.Contains(low, "reset"):
		return "rst"
	default:
		if len(low) > 20 {
			return low[:20]
		}
		return low
	}
}

// VerifyWatchNoAdsQuick checks on a cached tunnel that YouTube is reachable and currently returns
// playable watch metadata with zero adPlacements/playerAds/adSlots.
func VerifyWatchNoAdsQuick(ctx context.Context, client *http.Client) (reachable bool, adFree bool) {
	ok, af, _ := VerifyWatchNoAdsWithGL(ctx, client)
	return ok, af
}

// VerifyWatchNoAdsWithGL checks reachability, live ad-free status, and Google's INNERTUBE_CONTEXT_GL.
func VerifyWatchNoAdsWithGL(ctx context.Context, client *http.Client) (reachable bool, adFree bool, googleGL string) {
	html, err := fetchYouTubeWatchHTML(ctx, client, "dQw4w9WgXcQ")
	if err != nil || len(html) < 24576 {
		return false, false, ""
	}
	playable, af, visitorData, gl, _ := ParseYouTubeWatchAds(html)
	gl = strings.ToUpper(strings.TrimSpace(gl))
	if gl != "" && !split.IsNoAdsYouTubeCountry(gl) {
		return true, false, gl
	}
	if !playable {
		tvAds, tvOK := checkTVHTML5PlayerAds(ctx, client, "dQw4w9WgXcQ", visitorData)
		if tvOK {
			return true, !tvAds, gl
		}
		if gl != "" && split.IsNoAdsYouTubeCountry(gl) {
			_, watchHasAds := HasYouTubePlayerAds(ExtractYTInitialPlayerResponse(html))
			return true, !watchHasAds, gl
		}
		return true, false, gl
	}
	return true, af, gl
}

func fetchYouTubeWatchHTML(ctx context.Context, client *http.Client, videoID string) ([]byte, error) {
	body, _, err := fetchYouTubeWatchHTMLWithTTFB(ctx, client, videoID)
	return body, err
}

// fetchYouTubeWatchHTMLWithTTFB fetches a YouTube watch page and reports HTTP TTFB
// (GotFirstResponseByte) separately from the ~1.5 MB body transfer time.
func fetchYouTubeWatchHTMLWithTTFB(ctx context.Context, client *http.Client, videoID string) ([]byte, int, error) {
	t0 := time.Now()
	var firstByteNano atomic.Int64
	trace := &httptrace.ClientTrace{
		GotFirstResponseByte: func() {
			firstByteNano.CompareAndSwap(0, time.Now().UnixNano())
		},
	}
	wReq, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, "https://www.youtube.com/watch?v="+videoID, nil)
	if err != nil {
		return nil, 0, err
	}
	wReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")
	wReq.Header.Set("Accept-Language", "en-US,en;q=0.9")
	wReq.Header.Set("Cookie", "SOCS=CAESHAgBEhJnd3NfMjAyNTAxMDEtMF9SQzIaAmVuIAEaBgiA_MC9Bg; CONSENT=YES+cb; PREF=hl=en")
	wResp, err := client.Do(wReq)
	if err != nil {
		return nil, 0, err
	}
	defer wResp.Body.Close()
	ttfbMs := maxInt(int(time.Since(t0).Milliseconds()), 1)
	if fb := firstByteNano.Load(); fb > 0 {
		ttfbMs = maxInt(int(time.Duration(fb-t0.UnixNano()).Milliseconds()), 1)
	}
	if wResp.StatusCode >= 400 {
		return nil, ttfbMs, fmt.Errorf("watch HTTP %d", wResp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(wResp.Body, 1500*1024))
	return body, ttfbMs, err
}

// ExtractYTInitialPlayerResponse locates and extracts the balanced ytInitialPlayerResponse JSON object
// from YouTube HTML watch pages without breaking on quoted braces inside strings.
func ExtractYTInitialPlayerResponse(html []byte) []byte {
	s := string(html)
	idx := strings.Index(s, "ytInitialPlayerResponse = {")
	if idx < 0 {
		idx = strings.Index(s, "ytInitialPlayerResponse={")
		if idx < 0 {
			return nil
		}
	}
	sub := s[idx:]
	braceStart := strings.IndexByte(sub, '{')
	if braceStart < 0 {
		return nil
	}
	sub = sub[braceStart:]
	depth := 0
	inStr := false
	esc := false
	for i := 0; i < len(sub); i++ {
		c := sub[i]
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return []byte(sub[:i+1])
			}
		}
	}
	return nil
}

// HasYouTubePlayerAds inspects an InnerTube player JSON payload for active monetization structures
// (adPlacements, playerAds, adSlots) and reports whether playback is OK and ad-populated.
func HasYouTubePlayerAds(playerJSON []byte) (playable bool, hasAds bool) {
	if len(playerJSON) == 0 {
		return false, false
	}
	var doc struct {
		PlayabilityStatus struct {
			Status string `json:"status"`
		} `json:"playabilityStatus"`
		AdPlacements []json.RawMessage `json:"adPlacements"`
		PlayerAds    []json.RawMessage `json:"playerAds"`
		AdSlots      []json.RawMessage `json:"adSlots"`
	}
	if err := json.Unmarshal(playerJSON, &doc); err != nil {
		return false, false
	}
	playable = strings.EqualFold(doc.PlayabilityStatus.Status, "OK")
	hasAds = len(doc.AdPlacements) > 0 || len(doc.PlayerAds) > 0 || len(doc.AdSlots) > 0
	return playable, hasAds
}

// ParseYouTubeWatchAds extracts playability, live ad-free verdict, visitorData, Google GL, and stream URL
// from a fetched /watch HTML page.
func ParseYouTubeWatchAds(html []byte) (playable, adFree bool, visitorData, googleGL, cdnURL string) {
	if m := extractQuotedField(html, `"visitorData"`); m != "" {
		visitorData = m
	}
	if m := extractQuotedField(html, `"INNERTUBE_CONTEXT_GL"`); m != "" {
		googleGL = m
	}
	pj := ExtractYTInitialPlayerResponse(html)
	if pj == nil {
		return false, false, visitorData, googleGL, ""
	}
	var hasAds bool
	playable, hasAds = HasYouTubePlayerAds(pj)
	adFree = playable && !hasAds
	cdnURL = extractGooglevideoURL(pj)
	return playable, adFree, visitorData, googleGL, cdnURL
}

func extractQuotedField(raw []byte, keyLiteral string) string {
	s := string(raw)
	idx := strings.Index(s, keyLiteral)
	if idx < 0 {
		return ""
	}
	rest := s[idx+len(keyLiteral):]
	colon := strings.IndexByte(rest, ':')
	if colon < 0 || colon > 8 {
		return ""
	}
	rest = strings.TrimSpace(rest[colon+1:])
	if len(rest) < 2 || rest[0] != '"' {
		return ""
	}
	end := strings.IndexByte(rest[1:], '"')
	if end <= 0 || end > 256 {
		return ""
	}
	return rest[1 : 1+end]
}

func checkTVHTML5PlayerAds(ctx context.Context, client *http.Client, videoID, visitorData string) (hasAds bool, playable bool) {
	cl := map[string]any{
		"clientName":    "TVHTML5",
		"clientVersion": "7.20250201.10.00",
		"hl":            "en",
	}
	if visitorData != "" {
		cl["visitorData"] = visitorData
	}
	rawBody, _ := json.Marshal(map[string]any{
		"context": map[string]any{"client": cl},
		"videoId": videoID,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://www.youtube.com/youtubei/v1/player?prettyPrint=false", bytes.NewReader(rawBody))
	if err != nil {
		return true, false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Mozilla/5.0 (ChromiumStylePlatform) Cobalt/Version")
	if visitorData != "" {
		req.Header.Set("X-Goog-Visitor-Id", visitorData)
	}
	resp, err := client.Do(req)
	if err != nil {
		return true, false
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	resp.Body.Close()
	if readErr != nil || resp.StatusCode >= 400 || len(body) == 0 {
		return true, false
	}
	pOK, pAds := HasYouTubePlayerAds(body)
	return pAds, pOK
}

func fetchInnerTubeStreamURLOnly(ctx context.Context, client *http.Client, videoID, visitorData string) (streamURL string, apiReachable bool, playable bool) {
	profiles := []struct {
		name string
		ver  string
		ua   string
	}{
		{
			name: "ANDROID_VR",
			ver:  "1.61.48",
			ua:   "com.google.android.apps.youtube.vr.oculus/1.61.48 (Linux; U; Android 12L; eureka-user Build/SQ3A.220605.009.A1) gzip",
		},
		{
			name: "IOS",
			ver:  "20.10.4",
			ua:   "com.google.ios.youtube/20.10.4 (iPhone16,2; U; CPU iOS 18_3_2 like Mac OS X;)",
		},
	}
	for _, p := range profiles {
		cl := map[string]any{
			"clientName":    p.name,
			"clientVersion": p.ver,
			"hl":            "en",
		}
		if visitorData != "" {
			cl["visitorData"] = visitorData
		}
		payload := map[string]any{
			"context": map[string]any{"client": cl},
			"videoId": videoID,
		}
		rawBody, _ := json.Marshal(payload)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://www.youtube.com/youtubei/v1/player?prettyPrint=false", bytes.NewReader(rawBody))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", p.ua)
		if visitorData != "" {
			req.Header.Set("X-Goog-Visitor-Id", visitorData)
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		resp.Body.Close()
		if readErr != nil || resp.StatusCode >= 400 || len(body) == 0 {
			continue
		}
		apiReachable = true
		pOK, _ := HasYouTubePlayerAds(body)
		if pOK {
			playable = true
		}
		if u := extractGooglevideoURL(body); u != "" {
			return u, true, playable
		}
	}
	return "", apiReachable, playable
}

func extractGooglevideoURL(playerJSON []byte) string {
	var parsed struct {
		PlayabilityStatus struct {
			Status string `json:"status"`
		} `json:"playabilityStatus"`
		StreamingData struct {
			Formats []struct {
				URL string `json:"url"`
			} `json:"formats"`
			AdaptiveFormats []struct {
				URL string `json:"url"`
			} `json:"adaptiveFormats"`
		} `json:"streamingData"`
	}
	if err := json.Unmarshal(playerJSON, &parsed); err != nil {
		return ""
	}
	for _, f := range parsed.StreamingData.Formats {
		if strings.Contains(f.URL, "googlevideo.com/") {
			return f.URL
		}
	}
	for _, f := range parsed.StreamingData.AdaptiveFormats {
		if strings.Contains(f.URL, "googlevideo.com/") {
			return f.URL
		}
	}
	return ""
}

func isUDPCandidate(cand catalog.Candidate) bool {
	switch strings.ToLower(strings.TrimSpace(cand.Proto)) {
	case "udp", "udp4":
		return true
	case "tcp", "tcp4", "tcp-client", "tcp4-client":
		return false
	}
	// Parse directives line-by-line ignoring '#' / ';' comments (every stock VPNGate .ovpn contains
	// the comment "# Specify either 'proto tcp' or 'proto udp'." right above "proto tcp").
	for _, line := range strings.Split(string(cand.OVPNRaw), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		fields := strings.Fields(strings.ToLower(t))
		if len(fields) >= 2 && fields[0] == "proto" {
			return fields[1] == "udp" || fields[1] == "udp4"
		}
		if len(fields) >= 4 && fields[0] == "remote" && (fields[3] == "udp" || fields[3] == "udp4") {
			return true
		}
	}
	return false
}

// startCandidateTunnel establishes a TCP or UDP OpenVPN tunnel and returns the exact DPI strategy
// that succeeded so pool reconnects and warm cache reuse it without re-probing.
// For UDP it performs one fast fallback between universal KeyID=0 priming (vanilla OpenVPN 2.x &
// SoftEther safe) and non-zero KeyID polymorphic reset (or compact random priming for custom profiles).
func startCandidateTunnel(
	ctx context.Context,
	cand catalog.Candidate,
	dnsServers []netip.Addr,
	keepaliveInterval time.Duration,
	dpiStrategy string,
	dialTimeout time.Duration,
) (*ovpn.Tunnel, string, error) {
	if !isUDPCandidate(cand) {
		t, err := ovpn.Start(ctx, ovpn.DialOptions{
			OVPNRaw:           cand.OVPNRaw,
			DNSServers:        dnsServers,
			DialTimeout:       dialTimeout,
			KeepaliveInterval: keepaliveInterval,
			SkipCertVerify:    true,
			DPIStrategy:       dpiStrategy,
		})
		if err == nil && t != nil && t.UsedDPI() != "" {
			return t, t.UsedDPI(), nil
		}
		return t, dpiStrategy, err
	}

	primary := ovpn.NormalizeUDPDPIStrategy(dpiStrategy)
	if cand.IsCustom {
		if primary == ovpn.UDPDPIQuicKeyID {
			primary = ovpn.UDPDPIQuicPlain
		} else if primary == ovpn.UDPDPIRandKeyID {
			primary = ovpn.UDPDPIRandPlain
		}
	}

	firstTimeout := dialTimeout
	if firstTimeout > 4200*time.Millisecond {
		firstTimeout = 4200 * time.Millisecond
	}
	t, err := ovpn.Start(ctx, ovpn.DialOptions{
		OVPNRaw:           cand.OVPNRaw,
		DNSServers:        dnsServers,
		DialTimeout:       firstTimeout,
		KeepaliveInterval: keepaliveInterval,
		SkipCertVerify:    true,
		UDPDPIStrategy:    primary,
	})
	if err == nil || ctx.Err() != nil {
		return t, primary, err
	}

	var fallback string
	if cand.IsCustom {
		if primary == ovpn.UDPDPIQuicPlain {
			fallback = ovpn.UDPDPIRandPlain
		} else {
			fallback = ovpn.UDPDPIQuicPlain
		}
	} else {
		switch primary {
		case ovpn.UDPDPIQuicPlain:
			fallback = ovpn.UDPDPIQuicKeyID
		case ovpn.UDPDPIQuicKeyID:
			fallback = ovpn.UDPDPIQuicPlain
		case ovpn.UDPDPIRandKeyID:
			fallback = ovpn.UDPDPIRandPlain
		case ovpn.UDPDPIRandPlain:
			fallback = ovpn.UDPDPIRandKeyID
		default:
			fallback = ovpn.UDPDPIQuicPlain
		}
	}
	if fallback == primary {
		return nil, primary, err
	}

	fbTimeout := 3500 * time.Millisecond
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem < 1500*time.Millisecond {
			return nil, primary, err
		}
		if rem < fbTimeout {
			fbTimeout = rem
		}
	}
	t2, err2 := ovpn.Start(ctx, ovpn.DialOptions{
		OVPNRaw:           cand.OVPNRaw,
		DNSServers:        dnsServers,
		DialTimeout:       fbTimeout,
		KeepaliveInterval: keepaliveInterval,
		SkipCertVerify:    true,
		UDPDPIStrategy:    fallback,
	})
	if err2 == nil {
		return t2, fallback, nil
	}
	return nil, primary, err
}
