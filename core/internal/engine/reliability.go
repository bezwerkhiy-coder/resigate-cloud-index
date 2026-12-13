package engine

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// NodeReliability tracks empirical connection reliability, subnet quality, DPI strategy,
// session uptime, and hour-of-day availability per VPNGate endpoint across sessions (v2.0).
type NodeReliability struct {
	Endpoint        string `json:"endpoint"`
	ExitIP          string `json:"exitIp,omitempty"`
	Subnet24        string `json:"subnet24,omitempty"`
	LastDPIStrategy string `json:"lastDpiStrategy,omitempty"`
	Successes       int    `json:"successes"`
	Failures        int    `json:"failures"`
	AvgLatencyMs    int    `json:"avgLatencyMs"`
	LastSpeedKbps   int    `json:"lastSpeedKbps"`
	TotalUptimeSecs uint64 `json:"totalUptimeSecs,omitempty"`
	SessionsCount   uint32 `json:"sessionsCount,omitempty"`
	HourOKMask      uint32 `json:"hourOkMask,omitempty"`
	LastSeenUnix    int64  `json:"lastSeenUnix"`
}

func extractSubnet24(endpointOrIP string) string {
	h := strings.TrimSpace(endpointOrIP)
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	a, err := netip.ParseAddr(strings.Trim(h, "[]"))
	if err != nil || !a.Unmap().Is4() {
		return ""
	}
	b := a.Unmap().As4()
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{b[0], b[1], b[2], 0}), 24).String()
}

type ReliabilityStore struct {
	mu      sync.Mutex
	path    string
	entries map[string]NodeReliability
	dirty   bool
}

func NewReliabilityStore(path string) *ReliabilityStore {
	s := &ReliabilityStore{
		path:    path,
		entries: make(map[string]NodeReliability, 128),
	}
	s.Load()
	return s
}

func (s *ReliabilityStore) Load() {
	if s.path == "" {
		return
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var list []NodeReliability
	if json.Unmarshal(raw, &list) != nil {
		return
	}
	cutoff := time.Now().Add(-7 * 24 * time.Hour).Unix()
	healed := false
	s.mu.Lock()
	for _, it := range list {
		if it.Endpoint != "" && it.LastSeenUnix >= cutoff {
			if it.Subnet24 == "" {
				it.Subnet24 = extractSubnet24(it.Endpoint)
			}
			// Self-heal legacy entries poisoned by prior offline network-unreachable dial storms:
			// endpoints that have proven historical successes must not stay buried under fail=50..105.
			origS, origF := it.Successes, it.Failures
			if it.Successes > 0 && it.Failures > 15 && it.Failures > it.Successes*2 {
				capFail := it.Successes
				if capFail < 4 {
					capFail = 4
				}
				it.Failures = capFail
			}
			it.Successes, it.Failures = normalizeReliabilityCounts(it.Successes, it.Failures)
			if it.Successes != origS || it.Failures != origF {
				healed = true
			}
			s.entries[it.Endpoint] = it
		}
	}
	if healed {
		s.dirty = true
	}
	s.mu.Unlock()
}

// normalizeReliabilityCounts applies a bounded sliding window (max total = 24) so
// transient outages never create irreversible permanent penalties while keeping recent bias intact.
func normalizeReliabilityCounts(succ, fail int) (int, int) {
	if succ < 0 {
		succ = 0
	}
	if fail < 0 {
		fail = 0
	}
	const maxWindow = 24
	for succ+fail > maxWindow {
		nextS := succ / 2
		nextF := fail / 2
		if succ > 0 && nextS == 0 {
			nextS = 1
		}
		if fail > 0 && nextF == 0 {
			nextF = 1
		}
		if nextS == succ && nextF == fail {
			break
		}
		succ, fail = nextS, nextF
	}
	return succ, fail
}

func (s *ReliabilityStore) Save() {
	if s.path == "" {
		return
	}
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return
	}
	list := make([]NodeReliability, 0, len(s.entries))
	for _, e := range s.entries {
		list = append(list, e)
	}
	s.dirty = false
	s.mu.Unlock()

	if len(list) > 512 {
		sort.Slice(list, func(i, j int) bool {
			return list[i].LastSeenUnix > list[j].LastSeenUnix
		})
		list = list[:512]
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(s.path), 0o755)
	_ = os.WriteFile(s.path, raw, 0o600)
}

func (s *ReliabilityStore) Record(endpoint, exitIP string, ok bool, latencyMs, speedKbps int) {
	s.RecordWithDPI(endpoint, exitIP, ok, latencyMs, speedKbps, "")
}

// RecordWithDPI stores connection outcome together with the winning DPI/transport strategy
// (e.g. `se_multi4`, `udp_quic_plain`, `split3_2ms`), /24 subnet tag, and current UTC hour bitmask.
func (s *ReliabilityStore) RecordWithDPI(endpoint, exitIP string, ok bool, latencyMs, speedKbps int, dpiStrategy string) {
	if endpoint == "" {
		return
	}
	now := time.Now()
	s.mu.Lock()
	e := s.entries[endpoint]
	e.Endpoint = endpoint
	if e.Subnet24 == "" {
		e.Subnet24 = extractSubnet24(endpoint)
	}
	if exitIP != "" {
		e.ExitIP = exitIP
	}
	if ok {
		e.Successes++
		// Forgive accumulated historical failures on fresh verified success so recovering nodes rebound quickly.
		if e.Failures > 4 {
			e.Failures = (e.Failures * 2) / 3
		}
		e.Successes, e.Failures = normalizeReliabilityCounts(e.Successes, e.Failures)
		if latencyMs > 0 {
			if e.AvgLatencyMs <= 0 {
				e.AvgLatencyMs = latencyMs
			} else {
				e.AvgLatencyMs = (e.AvgLatencyMs*2 + latencyMs) / 3
			}
		}
		if speedKbps > 0 {
			e.LastSpeedKbps = speedKbps
		}
		if strat := strings.TrimSpace(dpiStrategy); strat != "" {
			e.LastDPIStrategy = strat
		}
		hour := uint(now.UTC().Hour())
		if hour < 24 {
			e.HourOKMask |= uint32(1) << hour
		}
	} else {
		e.Failures++
		e.Successes, e.Failures = normalizeReliabilityCounts(e.Successes, e.Failures)
	}
	e.LastSeenUnix = now.Unix()
	s.entries[endpoint] = e
	if len(s.entries) > 1024 {
		// Evict the oldest 256 entries instead of wiping all proven reliability history.
		type epAge struct {
			ep string
			ts int64
		}
		all := make([]epAge, 0, len(s.entries))
		for k, v := range s.entries {
			all = append(all, epAge{ep: k, ts: v.LastSeenUnix})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].ts < all[j].ts })
		for i := 0; i < 256 && i < len(all); i++ {
			delete(s.entries, all[i].ep)
		}
	}
	s.dirty = true
	s.mu.Unlock()
}

// RecordSessionUptime accumulates real connected tunnel lifetime for long-lived volunteer relays.
func (s *ReliabilityStore) RecordSessionUptime(endpoint string, uptimeSecs uint64) {
	if endpoint == "" || uptimeSecs < 15 {
		return
	}
	if uptimeSecs > 86400 {
		uptimeSecs = 86400
	}
	s.mu.Lock()
	e := s.entries[endpoint]
	e.Endpoint = endpoint
	if e.Subnet24 == "" {
		e.Subnet24 = extractSubnet24(endpoint)
	}
	e.TotalUptimeSecs += uptimeSecs
	e.SessionsCount++
	e.LastSeenUnix = time.Now().Unix()
	s.entries[endpoint] = e
	s.dirty = true
	s.mu.Unlock()
}

// LastDPIStrategyFor returns the last verified DPI/transport strategy for an endpoint, if known.
func (s *ReliabilityStore) LastDPIStrategyFor(endpoint string) string {
	if endpoint == "" {
		return ""
	}
	s.mu.Lock()
	st := s.entries[endpoint].LastDPIStrategy
	s.mu.Unlock()
	return st
}

// BoostScore returns a signed score adjustment: combines per-endpoint reliability, speed,
// average session uptime, current UTC hour availability, and /24 subnet historical bias.
func (s *ReliabilityStore) BoostScore(endpoint string) int {
	if endpoint == "" {
		return 0
	}
	sub := extractSubnet24(endpoint)
	hourBit := uint32(1) << uint(time.Now().UTC().Hour())

	s.mu.Lock()
	e, ok := s.entries[endpoint]
	var subSucc, subFail int
	if sub != "" {
		for k, v := range s.entries {
			if k == endpoint {
				continue
			}
			vs := v.Subnet24
			if vs == "" {
				vs = extractSubnet24(k)
			}
			if vs == sub {
				subSucc += v.Successes
				subFail += v.Failures
			}
		}
	}
	s.mu.Unlock()

	score := 0
	if ok {
		netScore := (e.Successes - e.Failures*2) * 80
		if netScore > 400 {
			netScore = 400
		} else if netScore < -500 {
			netScore = -500
		}
		score += netScore
		if e.LastSpeedKbps > 6000 {
			score += 180
		} else if e.LastSpeedKbps > 3000 {
			score += 120
		}
		if e.SessionsCount > 0 {
			avgUp := e.TotalUptimeSecs / uint64(e.SessionsCount)
			if avgUp >= 900 {
				score += 100
			} else if avgUp >= 300 {
				score += 50
			}
		}
		if e.HourOKMask&hourBit != 0 {
			score += 40
		}
	}
	if subSucc+subFail >= 2 {
		subBias := (subSucc - subFail*2) * 15
		if subBias > 90 {
			subBias = 90
		} else if subBias < -150 {
			subBias = -150
		}
		score += subBias
	}
	return score
}
