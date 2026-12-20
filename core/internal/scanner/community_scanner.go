package scanner

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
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
	"resigate/core/internal/split"
	"resigate/core/internal/transport"
)

// CommunityScanConfig controls the silent background VLESS / Hysteria2 / WebTunnel discovery & verification funnel.
type CommunityScanConfig struct {
	Candidates        []catalog.ProxyCandidate
	ExcludedCountries []string
	MaxAlive          int  // stop once this many verified nodes are found (default 8)
	MaxProbes         int  // hard upper bound on probed candidates per sweep (default 120)
	Concurrency       int  // parallel workers (Wi-Fi: 3-4, LTE: 1-2, Low-RAM TV: 2, CI: 16)
	SYNPacingPerSec   int  // optional polite probe rate cap on LTE (0 = unlimited)
	PreferTCP         bool // demote QUIC/Hysteria2 only when WAN UDP is completely dead
	MinCommunityKbps  int  // minimum burst speed for untrusted public nodes (default 350 kbps)
	MinTrustedKbps    int  // minimum burst speed for trusted user subscription nodes (default 250 kbps)
	FastCommunityMode bool // skip slow 5-oracle HTTP fan-out for untrusted FAST nodes & 2nd 204 when rtt<=350ms
	SkipOracles       bool // when true, skip 5-oracle checks even for non-fast sweeps
	ShouldPause       func() bool
	OnVerified        func(node ProbedNode, liveSlot transport.TransportSlot) bool
	OnLog             func(level, comp, msg string)
}

// CommunityScanStats summarizes one background community verification pass.
type CommunityScanStats struct {
	Probed           int
	TCPReachable     int
	Verified         int
	Adopted          int
	SkippedDeadFeeds int
	FailDial         int
	Fail204          int
	FailTLS          int
	FailReality      int
	FailWS           int
	FailAuth         int
	FailTimeout      int
	FailSlow         int
	FailDNS          int
	FailGeo          int
	SampleErrors     []string
	FailedCandidates []catalog.ProxyCandidate
}

var (
	errStageDial = errors.New("stage_dial")
	errStage204  = errors.New("stage_204")
	errStageSlow = errors.New("stage_slow")
	errStageDNS  = errors.New("stage_dns")
	errStageGeo  = errors.New("stage_geo")
)

// DialProxyTransportSlot parses a vless://, hy2://, hysteria2://, or webtunnel:// URI
// and initializes its modular TransportSlot driver with strict outer TLS checks.
func DialProxyTransportSlot(ctx context.Context, rawURI string) (transport.TransportSlot, string, int, string, error) {
	return DialProxyTransportSlotWithOptions(ctx, rawURI, false)
}

// DialProxyTransportSlotWithOptions initializes a modular TransportSlot driver.
// When relaxOuterTLS is true (used strictly for untrusted public community FAST nodes),
// outer self-signed/domain-fronted TLS certs on VLESS-TLS/Trojan/HY2(no-pin) are accepted while
// REALITY HMAC-SHA512 auth and inner Google X.509 generate_204 checks stay strictly verified!
func DialProxyTransportSlotWithOptions(ctx context.Context, rawURI string, relaxOuterTLS bool) (transport.TransportSlot, string, int, string, error) {
	clean := strings.TrimSpace(rawURI)
	low := strings.ToLower(clean)
	switch {
	case strings.HasPrefix(low, "vless://"):
		vc, err := transport.ParseVlessURI(clean)
		if err != nil {
			return nil, "", 0, "", err
		}
		if !vc.IsSupported() {
			return nil, "", 0, "", fmt.Errorf("vless config unsupported (flow=%q type=%q)", vc.Flow, vc.TransportType)
		}
		if relaxOuterTLS && strings.EqualFold(vc.Security, "tls") {
			vc.AllowInsecure = true
		}
		s, err := transport.NewVlessXHTTPSlot(vc)
		if err != nil {
			return nil, "", 0, "", err
		}
		return s, vc.Host, vc.Port, vc.Remark, nil
	case strings.HasPrefix(low, "hy2://"), strings.HasPrefix(low, "hysteria2://"):
		hc, err := transport.ParseHysteria2URI(clean)
		if err != nil {
			return nil, "", 0, "", err
		}
		if relaxOuterTLS && hc.PinSHA256 == "" {
			hc.Insecure = true
		}
		dCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		s, err := transport.ConnectHysteria2Slot(dCtx, hc)
		cancel()
		if err != nil {
			return nil, "", 0, "", err
		}
		return s, hc.Host, hc.Port, hc.Remark, nil
	case strings.HasPrefix(low, "webtunnel://"):
		wc, err := transport.ParseWebTunnelURI(clean)
		if err != nil {
			return nil, "", 0, "", err
		}
		s, err := transport.NewWebTunnelSlot(wc)
		if err != nil {
			return nil, "", 0, "", err
		}
		return s, wc.Host, wc.Port, wc.Remark, nil
	case strings.HasPrefix(low, "trojan://"):
		tc, err := transport.ParseTrojanURI(clean)
		if err != nil {
			return nil, "", 0, "", err
		}
		if relaxOuterTLS {
			tc.AllowInsecure = true
		}
		s, err := transport.NewTrojanSlot(tc)
		if err != nil {
			return nil, "", 0, "", err
		}
		return s, tc.Host, tc.Port, tc.Remark, nil
	default:
		return nil, "", 0, "", errors.New("unsupported proxy URI scheme")
	}
}

// RunCommunityScan executes the polite 5-stage silent background scanner:
//   Stage 0: SSRF guard + protocol prioritization (Trusted -> HY2/REALITY -> XHTTP/gRPC/WS)
//   Stage 1: Fast TCP reachability (1.2s) for TCP transports; QUIC+HTTP/3 auth for HY2
//   Stage 2: Strict X.509 HTTPS generate_204 (anti-MITM) x2 for RTT + jitter
//   Stage 3: 256 KB HTTPS burst (anti-16KB TSPU cutoff + real speed) + Exit-IP/Geo + DNS sanity + 5-oracle check
//   Stage 4: Trust isolation (COMMUNITY -> FAST only; TRUSTED -> GOLD) + live OnVerified Make-Before-Break handoff
func RunCommunityScan(ctx context.Context, cfg CommunityScanConfig, bl *catalog.Blacklist) ([]ProbedNode, CommunityScanStats) {
	if len(cfg.Candidates) == 0 || ctx.Err() != nil {
		return nil, CommunityScanStats{}
	}
	if cfg.MaxAlive <= 0 {
		cfg.MaxAlive = 8
	}
	if cfg.MaxProbes <= 0 {
		cfg.MaxProbes = 120
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 3
	}
	if cfg.MinCommunityKbps <= 0 {
		cfg.MinCommunityKbps = 350
	}
	if cfg.MinTrustedKbps <= 0 {
		cfg.MinTrustedKbps = 250
	}

	excludedCC := make(map[string]bool, len(cfg.ExcludedCountries))
	for _, cc := range cfg.ExcludedCountries {
		if c := strings.ToUpper(strings.TrimSpace(cc)); c != "" {
			excludedCC[c] = true
		}
	}

	// Stage 0: Prioritize trusted user subscriptions, warm/cloud pre-verified nodes, then
	// interleave public feeds by SourceName and partition probe budget across VLESS / HY2 / Trojan / RU-WL
	// so no single protocol or giant 400-node list starves the rest.
	ordered := append([]catalog.ProxyCandidate(nil), cfg.Candidates...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return communityCandidatePriorityWithMode(ordered[i], cfg.PreferTCP) > communityCandidatePriorityWithMode(ordered[j], cfg.PreferTCP)
	})
	ordered = interleaveCommunitySources(ordered)
	// Two-stage L4 -> L7 fast pre-filter on unpaced Wi-Fi / CI sweeps:
	// swiftly discard dead TCP endpoints across up to 3x MaxProbes balanced candidates so heavy TLS/204 workers
	// spend time almost exclusively on live hosts while preserving Hysteria2/Trojan/Whitelist quotas.
	if cfg.SYNPacingPerSec == 0 && len(ordered) > 30 {
		prePool := selectProtocolQuotaCandidates(ordered, cfg.MaxProbes*3, cfg.PreferTCP)
		ordered = preFilterReachableTCP(ctx, prePool, cfg.MaxProbes*2, min(cfg.Concurrency*4, 32), bl)
	}
	ordered = selectProtocolQuotaCandidates(ordered, cfg.MaxProbes, cfg.PreferTCP)

	var pacerCh <-chan time.Time
	var pacerTicker *time.Ticker
	if cfg.SYNPacingPerSec > 0 {
		interval := time.Second / time.Duration(cfg.SYNPacingPerSec)
		if interval < 50*time.Millisecond {
			interval = 50 * time.Millisecond
		}
		pacerTicker = time.NewTicker(interval)
		pacerCh = pacerTicker.C
		defer pacerTicker.Stop()
	}

	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan catalog.ProxyCandidate, cfg.Concurrency*2)
	var mu sync.Mutex
	verified := make([]ProbedNode, 0, cfg.MaxAlive)
	failedCands := make([]catalog.ProxyCandidate, 0, min(len(ordered), cfg.MaxProbes))
	seenExit := make(map[string]bool, cfg.MaxAlive)
	srcTracker := newSourceHealthTracker(20)
	var probedCnt, tcpReachCnt, verifiedCnt, adoptedCnt, skippedDeadFeedCnt atomic.Int32
	var failDialCnt, fail204Cnt, failTLSCnt, failRealityCnt, failWSCnt, failAuthCnt, failTimeoutCnt, failSlowCnt, failDNSCnt, failGeoCnt atomic.Int32
	var sampleErrs []string
	recordSampleErr := func(proto string, err error) {
		if err == nil {
			return
		}
		msg := strings.TrimSpace(err.Error())
		if len(msg) > 96 {
			msg = msg[:96]
		}
		entry := proto + ": " + msg
		mu.Lock()
		if len(sampleErrs) < 3 {
			dup := false
			for _, ex := range sampleErrs {
				if ex == entry {
					dup = true
					break
				}
			}
			if !dup {
				sampleErrs = append(sampleErrs, entry)
			}
		}
		mu.Unlock()
	}

	var wg sync.WaitGroup
	for w := 0; w < cfg.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for cand := range jobs {
				if scanCtx.Err() != nil || int(verifiedCnt.Load()) >= cfg.MaxAlive {
					return
				}
				// Respect screen-off / active-video / speed-test pause without dropping the sweep.
				if !waitWhilePaused(scanCtx, cfg.ShouldPause) {
					return
				}
				if srcTracker.shouldSkip(cand) {
					skippedDeadFeedCnt.Add(1)
					continue
				}
				if pacerCh != nil {
					select {
					case <-scanCtx.Done():
						return
					case <-pacerCh:
					}
				}
				if !catalog.IsSafePublicProxyHost(cand.Host, cand.Port) {
					continue
				}
				if bl != nil && bl.Contains(cand.Host) {
					continue
				}
				probedCnt.Add(1)
				node, liveSlot, reached, err := verifyProxyCandidateWithMode(scanCtx, cand, excludedCC, cfg.MinCommunityKbps, cfg.MinTrustedKbps, bl, cfg.FastCommunityMode, cfg.SkipOracles)
				if reached {
					tcpReachCnt.Add(1)
				}
				if err != nil || node == nil || liveSlot == nil {
					if liveSlot != nil {
						_ = liveSlot.Close()
					}
					srcTracker.recordFailure(cand)
					if !cand.Trusted {
						mu.Lock()
						failedCands = append(failedCands, cand)
						mu.Unlock()
					}
					switch {
					case errors.Is(err, errStage204):
						lowErr := strings.ToLower(err.Error())
						switch {
						case strings.Contains(lowErr, "reality"):
							failRealityCnt.Add(1)
						case strings.Contains(lowErr, "x509") || strings.Contains(lowErr, "certificate") || strings.Contains(lowErr, "tls:"):
							failTLSCnt.Add(1)
						case strings.Contains(lowErr, "websocket") || strings.Contains(lowErr, "ws ") || strings.Contains(lowErr, "upgrade") || strings.Contains(lowErr, "403") || strings.Contains(lowErr, "400"):
							failWSCnt.Add(1)
						case strings.Contains(lowErr, "auth") || strings.Contains(lowErr, "rejected") || strings.Contains(lowErr, "eof"):
							failAuthCnt.Add(1)
						case strings.Contains(lowErr, "deadline") || strings.Contains(lowErr, "timeout"):
							failTimeoutCnt.Add(1)
						default:
							fail204Cnt.Add(1)
						}
						recordSampleErr(cand.Protocol, err)
					case errors.Is(err, errStageSlow):
						failSlowCnt.Add(1)
					case errors.Is(err, errStageDNS):
						failDNSCnt.Add(1)
					case errors.Is(err, errStageGeo):
						failGeoCnt.Add(1)
					default:
						failDialCnt.Add(1)
						if reached {
							recordSampleErr(cand.Protocol, err)
						}
					}
					continue
				}
				srcTracker.recordSuccess(cand)

				mu.Lock()
				if seenExit[node.ExitIP] && !cand.Trusted {
					mu.Unlock()
					_ = liveSlot.Close()
					continue
				}
				seenExit[node.ExitIP] = true
				verified = append(verified, *node)
				curAlive := int(verifiedCnt.Add(1))
				mu.Unlock()

				adopted := false
				if cfg.OnVerified != nil {
					adopted = cfg.OnVerified(*node, liveSlot)
				}
				if adopted {
					adoptedCnt.Add(1)
				} else {
					_ = liveSlot.Close()
				}
				if curAlive >= cfg.MaxAlive {
					cancel()
					return
				}
			}
		}()
	}

feedLoop:
	for _, cand := range ordered {
		select {
		case <-scanCtx.Done():
			break feedLoop
		case jobs <- cand:
		}
	}
	close(jobs)
	wg.Wait()

	sort.SliceStable(verified, func(i, j int) bool {
		if verified[i].Candidate.IsCustom != verified[j].Candidate.IsCustom {
			return verified[i].Candidate.IsCustom
		}
		return verified[i].SpeedKbps > verified[j].SpeedKbps
	})

	return verified, CommunityScanStats{
		Probed:           int(probedCnt.Load()),
		TCPReachable:     int(tcpReachCnt.Load()),
		Verified:         int(verifiedCnt.Load()),
		Adopted:          int(adoptedCnt.Load()),
		SkippedDeadFeeds: int(skippedDeadFeedCnt.Load()),
		FailDial:         int(failDialCnt.Load()),
		Fail204:          int(fail204Cnt.Load()),
		FailTLS:          int(failTLSCnt.Load()),
		FailReality:      int(failRealityCnt.Load()),
		FailWS:           int(failWSCnt.Load()),
		FailAuth:         int(failAuthCnt.Load()),
		FailTimeout:      int(failTimeoutCnt.Load()),
		FailSlow:         int(failSlowCnt.Load()),
		FailDNS:          int(failDNSCnt.Load()),
		FailGeo:          int(failGeoCnt.Load()),
		SampleErrors:     sampleErrs,
		FailedCandidates: failedCands,
	}
}

func communityCandidatePriority(c catalog.ProxyCandidate) int {
	return communityCandidatePriorityWithMode(c, false)
}

func communityCandidatePriorityWithMode(c catalog.ProxyCandidate, preferTCP bool) int {
	score := 0
	if c.Trusted {
		score += 1000
	}
	if strings.EqualFold(c.SourceName, "warm_cache") || strings.EqualFold(c.SourceName, "community_cache") {
		score += 400
	} else if strings.EqualFold(c.SourceName, "cloud_index") {
		score += 350
	}
	if c.WhitelistFeed {
		score += 80
	}
	switch c.Protocol {
	case "hysteria2":
		if preferTCP {
			score -= 100
		} else {
			score += 90
		}
	case "vless":
		switch c.Security {
		case "reality":
			score += 95
			if c.TransportType == "tcp" {
				score += 30 // REALITY+TCP/Vision on direct VPS bypasses RU TSPU reliably (10+ Mbps / ~60 ms)
			} else if c.TransportType == "xhttp" {
				score += 18
			} else if c.TransportType == "grpc" {
				score += 16
			} else {
				score += 12
			}
		case "tls":
			score += 70
			switch c.TransportType {
			case "grpc":
				score += 18
			case "xhttp":
				score += 16
			case "ws":
				score += 14
			case "tcp":
				score += 12
			}
		default:
			score += 20
		}
		if isLikelyCloudflareCDNHost(c.Host) {
			// Deprioritize raw Cloudflare CDN IPs slightly behind direct VPS relays since many RU ISPs throttle CF.
			score -= 25
		}
	case "trojan":
		score += 78
		if c.TransportType == "grpc" || c.TransportType == "ws" {
			score += 12
		}
	case "webtunnel":
		score += 60
	}
	if catalog.IsMobileFriendlyPort(c.Port) {
		score += 15
	}
	return score
}

func isLikelyCloudflareCDNHost(host string) bool {
	ip, err := netip.ParseAddr(strings.TrimSpace(strings.Trim(host, "[]")))
	if err != nil || !ip.Unmap().Is4() {
		return false
	}
	b := ip.Unmap().As4()
	return (b[0] == 104 && b[1] >= 16 && b[1] <= 31) ||
		(b[0] == 172 && b[1] >= 64 && b[1] <= 67) ||
		(b[0] == 188 && b[1] == 114) ||
		(b[0] == 162 && b[1] == 159)
}

func interleaveCommunitySources(sorted []catalog.ProxyCandidate) []catalog.ProxyCandidate {
	if len(sorted) <= 16 {
		return sorted
	}
	var priority []catalog.ProxyCandidate
	buckets := make(map[string][]catalog.ProxyCandidate)
	var keys []string
	for _, c := range sorted {
		if c.Trusted || strings.EqualFold(c.SourceName, "warm_cache") || strings.EqualFold(c.SourceName, "community_cache") || strings.EqualFold(c.SourceName, "cloud_index") {
			priority = append(priority, c)
			continue
		}
		k := c.SourceName
		if k == "" {
			k = "community"
		}
		if _, exists := buckets[k]; !exists {
			keys = append(keys, k)
		}
		buckets[k] = append(buckets[k], c)
	}
	out := make([]catalog.ProxyCandidate, 0, len(sorted))
	out = append(out, priority...)
	const chunk = 6
	for rem := len(sorted) - len(priority); rem > 0; {
		progressed := false
		for _, k := range keys {
			b := buckets[k]
			if len(b) == 0 {
				continue
			}
			take := chunk
			if len(b) < take {
				take = len(b)
			}
			out = append(out, b[:take]...)
			buckets[k] = b[take:]
			rem -= take
			progressed = true
		}
		if !progressed {
			break
		}
	}
	return out
}

func isPriorityCommunityCandidate(c catalog.ProxyCandidate) bool {
	return c.Trusted ||
		strings.EqualFold(c.SourceName, "warm_cache") ||
		strings.EqualFold(c.SourceName, "community_cache") ||
		strings.EqualFold(c.SourceName, "cloud_index")
}

// selectProtocolQuotaCandidates partitions the non-priority probe budget into explicit quotas
// (45% VLESS / 30% Hysteria2 / 15% Trojan & WebTunnel / 10% RU-Whitelist; adjusted when WAN UDP is dead),
// redistributes unused quota so no probe capacity is wasted, and interleaves protocols round-robin
// so workers test every protocol family right from the first second of the sweep.
func selectProtocolQuotaCandidates(ordered []catalog.ProxyCandidate, maxProbes int, preferTCP bool) []catalog.ProxyCandidate {
	if maxProbes <= 0 || len(ordered) == 0 {
		return nil
	}
	var priority, vlessB, hy2B, trojanB, wlB []catalog.ProxyCandidate
	for _, c := range ordered {
		if isPriorityCommunityCandidate(c) {
			priority = append(priority, c)
			continue
		}
		switch {
		case c.WhitelistFeed:
			wlB = append(wlB, c)
		case c.Protocol == "hysteria2":
			hy2B = append(hy2B, c)
		case c.Protocol == "trojan" || c.Protocol == "webtunnel":
			trojanB = append(trojanB, c)
		default:
			vlessB = append(vlessB, c)
		}
	}

	out := make([]catalog.ProxyCandidate, 0, min(len(ordered), maxProbes))
	if len(priority) >= maxProbes {
		return append(out, priority[:maxProbes]...)
	}
	out = append(out, priority...)
	rem := maxProbes - len(out)

	buckets := [4][]catalog.ProxyCandidate{vlessB, hy2B, trojanB, wlB}
	pcts := [4]int{35, 25, 15, 25}
	if preferTCP {
		// Even if WAN UDP appears blocked, keep a tiny 5% HY2 sanity quota rather than zeroing permanently.
		pcts = [4]int{45, 5, 20, 30}
	}

	var taken [4]int
	used := 0
	for i := 0; i < 4; i++ {
		if len(buckets[i]) == 0 {
			continue
		}
		q := (rem * pcts[i]) / 100
		if q == 0 && rem > used {
			q = 1
		}
		if q > len(buckets[i]) {
			q = len(buckets[i])
		}
		if used+q > rem {
			q = rem - used
		}
		taken[i] = q
		used += q
	}
	// Redistribute any unused quota across buckets that still have remaining candidates.
	for used < rem {
		progressed := false
		for i := 0; i < 4 && used < rem; i++ {
			if taken[i] < len(buckets[i]) {
				taken[i]++
				used++
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}

	// Interleave selected protocol slices in small strides (2 VLESS, 2 HY2, 1 Trojan, 2 WL)
	// so every protocol (including high-yield RU-Whitelist REALITY) gets live slots immediately.
	strides := [4]int{2, 2, 1, 2}
	if preferTCP {
		strides = [4]int{3, 1, 1, 2}
	}
	pos := [4]int{}
	for len(out) < maxProbes {
		progressed := false
		for i := 0; i < 4; i++ {
			if pos[i] >= taken[i] {
				continue
			}
			end := pos[i] + strides[i]
			if end > taken[i] {
				end = taken[i]
			}
			out = append(out, buckets[i][pos[i]:end]...)
			pos[i] = end
			progressed = true
		}
		if !progressed {
			break
		}
	}
	if len(out) > maxProbes {
		out = out[:maxProbes]
	}
	return out
}

// sourceHealthTracker skips untrusted public feeds that yield 0 alive across maxConsecFails
// consecutive probes in the current sweep, preventing dead/TSPU-blocked lists from burning budget.
type sourceHealthTracker struct {
	mu             sync.Mutex
	maxConsecFails int
	stats          map[string]*sourceHealthState
}

type sourceHealthState struct {
	consecFails int
	verified    int
}

func newSourceHealthTracker(maxConsecFails int) *sourceHealthTracker {
	if maxConsecFails <= 0 {
		maxConsecFails = 14
	}
	return &sourceHealthTracker{
		maxConsecFails: maxConsecFails,
		stats:          make(map[string]*sourceHealthState, 16),
	}
}

func (t *sourceHealthTracker) shouldSkip(c catalog.ProxyCandidate) bool {
	if t == nil || isPriorityCommunityCandidate(c) || c.SourceName == "" {
		return false
	}
	t.mu.Lock()
	st := t.stats[c.SourceName]
	skip := st != nil && st.verified == 0 && st.consecFails >= t.maxConsecFails
	t.mu.Unlock()
	return skip
}

func (t *sourceHealthTracker) recordFailure(c catalog.ProxyCandidate) {
	if t == nil || isPriorityCommunityCandidate(c) || c.SourceName == "" {
		return
	}
	t.mu.Lock()
	st := t.stats[c.SourceName]
	if st == nil {
		st = &sourceHealthState{}
		t.stats[c.SourceName] = st
	}
	st.consecFails++
	t.mu.Unlock()
}

func (t *sourceHealthTracker) recordSuccess(c catalog.ProxyCandidate) {
	if t == nil || isPriorityCommunityCandidate(c) || c.SourceName == "" {
		return
	}
	t.mu.Lock()
	st := t.stats[c.SourceName]
	if st == nil {
		st = &sourceHealthState{}
		t.stats[c.SourceName] = st
	}
	st.verified++
	st.consecFails = 0
	t.mu.Unlock()
}

func waitWhilePaused(ctx context.Context, shouldPause func() bool) bool {
	if shouldPause == nil {
		return ctx.Err() == nil
	}
	for shouldPause() {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(500 * time.Millisecond):
		}
	}
	return ctx.Err() == nil
}

// PreFilterReachableTCP swiftly removes dead TCP endpoints while keeping Hysteria2/priority entries
// and balancing protocol representation so fast Cloudflare ports never crowd out direct VPS nodes.
func PreFilterReachableTCP(
	ctx context.Context,
	cands []catalog.ProxyCandidate,
	want int,
	workers int,
	bl *catalog.Blacklist,
) []catalog.ProxyCandidate {
	return preFilterReachableTCP(ctx, cands, want, workers, bl)
}

func preFilterReachableTCP(
	ctx context.Context,
	cands []catalog.ProxyCandidate,
	want int,
	workers int,
	bl *catalog.Blacklist,
) []catalog.ProxyCandidate {
	if len(cands) <= want || workers < 2 {
		return cands
	}
	var passThrough []catalog.ProxyCandidate
	var tcpCands []catalog.ProxyCandidate
	for _, c := range cands {
		if !catalog.IsSafePublicProxyHost(c.Host, c.Port) {
			continue
		}
		if bl != nil && bl.Contains(c.Host) {
			continue
		}
		if c.Trusted || c.Protocol == "hysteria2" || strings.EqualFold(c.SourceName, "warm_cache") || strings.EqualFold(c.SourceName, "cloud_index") {
			passThrough = append(passThrough, c)
		} else {
			tcpCands = append(tcpCands, c)
		}
	}
	if len(tcpCands) == 0 {
		return passThrough
	}
	preCtx, preCancel := context.WithTimeout(ctx, 7500*time.Millisecond)
	defer preCancel()

	type tcpHit struct {
		cand   catalog.ProxyCandidate
		pingMs int
	}
	jobs := make(chan catalog.ProxyCandidate, len(tcpCands))
	for _, c := range tcpCands {
		jobs <- c
	}
	close(jobs)

	var mu sync.Mutex
	hits := make([]tcpHit, 0, want)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				if preCtx.Err() != nil {
					return
				}
				t0 := time.Now()
				d := net.Dialer{Timeout: 1100 * time.Millisecond}
				conn, err := d.DialContext(preCtx, "tcp", net.JoinHostPort(c.Host, fmt.Sprintf("%d", c.Port)))
				if err != nil {
					continue
				}
				_ = conn.Close()
				ms := int(time.Since(t0).Milliseconds())
				if ms <= 0 {
					ms = 1
				}
				mu.Lock()
				hits = append(hits, tcpHit{cand: c, pingMs: ms})
				reachedEnough := len(hits) >= want
				mu.Unlock()
				if reachedEnough {
					preCancel()
					return
				}
			}
		}()
	}
	wg.Wait()

	sort.SliceStable(hits, func(i, j int) bool {
		return hits[i].pingMs < hits[j].pingMs
	})
	// Interleave TCP-open hits by protocol bucket (vless / trojan / wl / other) so fast Cloudflare
	// anycast TCP ports cannot crowd out direct VPS REALITY or Trojan endpoints.
	buckets := make([][]catalog.ProxyCandidate, 4)
	for _, h := range hits {
		switch {
		case h.cand.WhitelistFeed:
			buckets[2] = append(buckets[2], h.cand)
		case h.cand.Protocol == "trojan" || h.cand.Protocol == "webtunnel":
			buckets[1] = append(buckets[1], h.cand)
		case h.cand.Protocol == "vless":
			buckets[0] = append(buckets[0], h.cand)
		default:
			buckets[3] = append(buckets[3], h.cand)
		}
	}
	out := make([]catalog.ProxyCandidate, 0, len(passThrough)+len(hits))
	out = append(out, passThrough...)
	var pos [4]int
	for {
		progressed := false
		for i := 0; i < 4; i++ {
			if pos[i] < len(buckets[i]) {
				out = append(out, buckets[i][pos[i]])
				pos[i]++
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}
	return out
}

// VerifyProxyCandidate runs Stages 1–3 on a single VLESS / Hysteria2 / Trojan / WebTunnel candidate.
// On success, returns the populated ProbedNode and the live open TransportSlot (caller must close or adopt it).
func VerifyProxyCandidate(
	ctx context.Context,
	cand catalog.ProxyCandidate,
	excludedCC map[string]bool,
	minCommunityKbps int,
	minTrustedKbps int,
	bl *catalog.Blacklist,
) (*ProbedNode, transport.TransportSlot, bool, error) {
	return verifyProxyCandidateWithMode(ctx, cand, excludedCC, minCommunityKbps, minTrustedKbps, bl, false, false)
}

func verifyProxyCandidateWithMode(
	ctx context.Context,
	cand catalog.ProxyCandidate,
	excludedCC map[string]bool,
	minCommunityKbps int,
	minTrustedKbps int,
	bl *catalog.Blacklist,
	fastCommunityMode bool,
	skipOracles bool,
) (*ProbedNode, transport.TransportSlot, bool, error) {
	if !catalog.IsSafePublicProxyHost(cand.Host, cand.Port) {
		return nil, nil, false, errors.New("unsafe proxy host")
	}
	// Hard per-candidate upper bound so no hung remote endpoint can ever stall a worker indefinitely.
	ctx, candCancel := context.WithTimeout(ctx, 14*time.Second)
	defer candCancel()

	// Stage 1: Fast TCP reachability gate (1.2s) for TCP-based transports so dead IPs cost zero TLS CPU.
	tcpPingMs := 0
	if cand.Protocol != "hysteria2" {
		t0 := time.Now()
		raw, err := netbridge.DirectDialContext(ctx, 1200*time.Millisecond, 0, "tcp", net.JoinHostPort(cand.Host, fmt.Sprintf("%d", cand.Port)))
		if err != nil {
			return nil, nil, false, fmt.Errorf("%w: %v", errStageDial, err)
		}
		_ = raw.Close()
		tcpPingMs = int(time.Since(t0).Milliseconds())
		if tcpPingMs <= 0 {
			tcpPingMs = 1
		}
	}

	// Stage 2: Establish real transport slot (REALITY HMAC-SHA512 / TLS / HY2 HTTP3-233) & strict inner X.509 probe.
	// Allow self-signed / domain-fronted outer TLS certs ONLY for untrusted community FAST nodes (REALITY HMAC & inner Google X.509 stay strict!).
	slot, host, port, remark, err := DialProxyTransportSlotWithOptions(ctx, cand.URI, !cand.Trusted)
	if err != nil || slot == nil {
		return nil, nil, cand.Protocol != "hysteria2", fmt.Errorf("%w: %v", errStageDial, err)
	}
	reached := true

	inTunTr := &http.Transport{
		DialContext:           slot.DialContext,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: false, MinVersion: tls.VersionTLS12}, // STRICT X.509 anti-MITM!
		TLSHandshakeTimeout:   3500 * time.Millisecond,
		ResponseHeaderTimeout: 4000 * time.Millisecond,
		DisableKeepAlives:     false,
		MaxIdleConns:          2,
	}
	defer inTunTr.CloseIdleConnections()
	inTunClient := &http.Client{
		Timeout:   4500 * time.Millisecond,
		Transport: inTunTr,
	}

	// Strict HTTPS generate_204 -> proves genuine Internet egress, valid Google cert (no MITM!), and measures RTT.
	rtt1, err := strictHTTPS204Probe(ctx, inTunClient)
	if err != nil {
		_ = slot.Close()
		return nil, nil, reached, fmt.Errorf("%w: %v", errStage204, err)
	}
	rtt2 := rtt1
	if !fastCommunityMode || rtt1 > 350 {
		if r2, err2 := strictHTTPS204Probe(ctx, inTunClient); err2 == nil {
			rtt2 = r2
		}
	}
	targetPingMs := rtt2
	if rtt1 < targetPingMs {
		targetPingMs = rtt1
	}
	if tcpPingMs == 0 {
		tcpPingMs = targetPingMs
	}
	if targetPingMs > 1800 && !cand.Trusted {
		_ = slot.Close()
		return nil, nil, reached, fmt.Errorf("%w: high latency %dms", errStageSlow, targetPingMs)
	}

	// Stage 3A: 256 KB HTTPS burst download -> simultaneously detects 16 KB TSPU cutoff AND measures real throughput!
	speedKbps := MeasureBurstThroughputKbps(ctx, inTunClient, 256*1024, 4500*time.Millisecond)
	minSpeed := minCommunityKbps
	if cand.Trusted {
		minSpeed = minTrustedKbps
	}
	if speedKbps < minSpeed {
		_ = slot.Close()
		return nil, nil, reached, fmt.Errorf("%w: slow or stalled (%d kbps < %d)", errStageSlow, speedKbps, minSpeed)
	}

	// Stage 3B: In-tunnel DNS poisoning check. Do NOT fail nodes that simply firewall outbound TCP/53
	// (many public VLESS/HY2 panels drop 1.1.1.1:53 while cleanly resolving domains via Xray/DoT).
	// Stage 2 + 3A already proved public HTTPS + valid Google X.509 cert + 256 KB burst throughput.
	dnsCtx, dnsCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	addrs, dnsErr := slot.LookupHost(dnsCtx, "www.google.com")
	dnsCancel()
	if dnsErr == nil && len(addrs) > 0 && !hasPublicResolvedIP(addrs) {
		if !cand.Trusted {
			_ = slot.Close()
			return nil, nil, reached, fmt.Errorf("%w: poisoned DNS response %v", errStageDNS, addrs)
		}
	}

	// Stage 3C: Real Exit-IP & Geo metadata inside the tunnel.
	exitCtx, exitCancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	ipInfo, _ := FetchInTunnelExitInfo(exitCtx, inTunClient)
	exitCancel()

	exitIP := host
	exitCC := "XX"
	exitCountry := remark
	exitCity := ""
	exitISP := cand.SourceName
	exitASN := ""
	if ipInfo != nil && ipInfo.Query != "" {
		exitIP = ipInfo.Query
		if ipInfo.CountryCode != "" {
			exitCC = strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode))
		}
		if ipInfo.Country != "" {
			exitCountry = ipInfo.Country
		}
		exitCity = ipInfo.City
		if ipInfo.ISP != "" {
			exitISP = ipInfo.ISP
		}
		exitASN = ipInfo.AS
	}
	if exitCC == "XX" || exitCC == "" {
		if hintCC, hintName := ParseCountryHintFromRemark(remark); hintCC != "" {
			exitCC = hintCC
			if exitCountry == "" || exitCountry == remark {
				exitCountry = hintName
			}
		}
	}
	if exitCountry == "" {
		exitCountry = slot.ProtocolBadge()
	}
	if bl != nil && bl.Contains(exitIP) {
		_ = slot.Close()
		return nil, nil, reached, fmt.Errorf("%w: exit IP blacklisted", errStageGeo)
	}
	if !cand.Trusted && excludedCC[exitCC] {
		_ = slot.Close()
		return nil, nil, reached, fmt.Errorf("%w: excluded exit country %s", errStageGeo, exitCC)
	}

	// Stage 3D: Reputation & strict trust isolation!
	// Public community nodes are ALWAYS tagged FAST (never admitted to StrictClean banks/AI or Multi-Hop).
	// Trusted user subscriptions are tagged GOLD (IsCustom=true) and allowed everywhere.
	rep := ReputationReport{
		ExitIP:       exitIP,
		Tier:         "FAST",
		CleanCount:   0,
		TotalCount:   5,
		FunctionalOK: true,
	}
	if cand.Trusted {
		rep.Tier = "GOLD"
		if skipOracles {
			rep.CleanCount = 0
			rep.TotalCount = 0
		} else {
			rep.CleanCount = 5
		}
	} else if skipOracles {
		rep.TotalCount = 0
		rep.FunctionalDetail = "Проверка 5 оракулов отключена"
	} else if ipInfo != nil && !fastCommunityMode {
		oCtx, oCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		oRep := EvaluateFiveOracles(oCtx, inTunClient, exitIP, ipInfo)
		oCancel()
		rep = oRep
		rep.FunctionalOK = true
		rep.Tier = "FAST" // Enforce trust isolation regardless of oracle score on untrusted community servers!
	}

	sourceTag := "community"
	if cand.Trusted {
		sourceTag = "subscription"
	}
	badge := slot.ProtocolBadge()
	nodeID := strings.ToLower(cand.Protocol) + ":" + net.JoinHostPort(host, fmt.Sprintf("%d", port))

	adFreeYT := false
	if speedKbps >= 2500 && (split.IsNoAdsYouTubeCountry(exitCC) || cand.AdFreeYT) {
		ytCtx, ytCancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		ytOK, ytAF, gl := VerifyWatchNoAdsWithGL(ytCtx, inTunClient)
		ytCancel()
		if ytOK && ytAF && isYouTubeGeoAdFree(exitCC, gl) {
			if split.IsNoAdsYouTubeCountry(exitCC) || (gl != "" && split.IsNoAdsYouTubeCountry(gl)) {
				adFreeYT = true
			}
		}
	}

	node := &ProbedNode{
		Candidate: catalog.Candidate{
			ID:            nodeID,
			HostName:      host,
			EntryIP:       host,
			Port:          port,
			Proto:         badge,
			Source:        sourceTag,
			CountryShort:  exitCC,
			CountryLong:   exitCountry,
			Score:         int64(speedKbps) * 100,
			CatalogPingMs: tcpPingMs,
			SpeedBps:      int64(speedKbps) * 1000,
			Operator:      exitISP,
			ProxyURI:      cand.URI,
			IsCustom:      cand.Trusted,
		},
		TCPPingMs:     tcpPingMs,
		TargetPingMs:  targetPingMs,
		SpeedKbps:     speedKbps,
		DPIStrategy:   badge,
		TunnelIP:      transport.LocalIPString(slot),
		ExitIP:        exitIP,
		ExitCountry:   exitCountry,
		ExitCountryCC: exitCC,
		ExitCity:      exitCity,
		ExitISP:       exitISP,
		ExitASN:       exitASN,
		AdFreeYT:      adFreeYT,
		Reputation:    rep,
		ProbedAt:      time.Now(),
	}
	return node, slot, reached, nil
}

func strictHTTPS204Probe(ctx context.Context, client *http.Client) (int, error) {
	pCtx, cancel := context.WithTimeout(ctx, 4200*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, "https://www.gstatic.com/generate_204", nil)
	if err != nil {
		return 0, err
	}
	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("unexpected HTTP %d", resp.StatusCode)
	}
	ms := int(time.Since(t0).Milliseconds())
	if ms <= 0 {
		ms = 1
	}
	return ms, nil
}

func hasPublicResolvedIP(addrs []string) bool {
	for _, a := range addrs {
		ip, err := netip.ParseAddr(strings.TrimSpace(a))
		if err != nil {
			continue
		}
		u := ip.Unmap()
		if u.IsValid() && !u.IsLoopback() && !u.IsPrivate() && !u.IsUnspecified() && !u.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

// ClassifyProtocolBucket maps a node or slot protocol/transport/source into one of the 5 canonical
// UI inventory buckets: "vless", "warp", "hysteria2", "standard", or "extra".
func ClassifyProtocolBucket(proto, transportKind, source string) string {
	p := strings.ToLower(strings.TrimSpace(proto))
	tk := strings.ToLower(strings.TrimSpace(transportKind))
	src := strings.ToLower(strings.TrimSpace(source))

	if strings.Contains(tk, "warp") || strings.Contains(p, "warp") || strings.Contains(src, "warp") || p == "wg" || p == "awg" || tk == "wireguard" {
		return "warp"
	}
	if strings.HasPrefix(p, "vless") || strings.Contains(tk, "vless") {
		return "vless"
	}
	if strings.HasPrefix(p, "hy2") || strings.HasPrefix(p, "hysteria") || strings.Contains(tk, "hysteria") {
		return "hysteria2"
	}
	if strings.HasPrefix(p, "trojan") || strings.Contains(tk, "trojan") ||
		strings.Contains(p, "webtunnel") || strings.Contains(tk, "webtunnel") ||
		strings.Contains(p, "relay") || strings.Contains(tk, "cloudrelay") ||
		strings.Contains(p, "webrtc") || strings.Contains(tk, "webrtc") ||
		strings.Contains(p, "dnstt") || strings.Contains(tk, "dnstt") {
		return "extra"
	}
	return "standard"
}

var knownRemarkCountries = map[string]string{
	"DE": "Germany", "NL": "Netherlands", "FI": "Finland", "FR": "France",
	"GB": "United Kingdom", "UK": "United Kingdom", "US": "United States", "CA": "Canada",
	"SE": "Sweden", "NO": "Norway", "CH": "Switzerland", "AT": "Austria",
	"PL": "Poland", "CZ": "Czechia", "ES": "Spain", "IT": "Italy",
	"LV": "Latvia", "LT": "Lithuania", "EE": "Estonia", "RO": "Romania",
	"BG": "Bulgaria", "MD": "Moldova", "AL": "Albania", "GE": "Georgia",
	"AM": "Armenia", "KZ": "Kazakhstan", "TR": "Turkey", "AE": "United Arab Emirates",
	"SG": "Singapore", "JP": "Japan", "KR": "South Korea", "HK": "Hong Kong",
	"TW": "Taiwan", "AU": "Australia", "BR": "Brazil", "IN": "India",
	"IE": "Ireland", "BE": "Belgium", "DK": "Denmark", "PT": "Portugal",
	"HU": "Hungary", "SK": "Slovakia", "SI": "Slovenia", "HR": "Croatia",
	"RS": "Serbia", "UA": "Ukraine", "IL": "Israel", "ZA": "South Africa",
	"RU": "Russia", "MM": "Myanmar", "MN": "Mongolia", "KH": "Cambodia",
	"LA": "Laos", "CU": "Cuba", "SY": "Syria", "AF": "Afghanistan",
	"BT": "Bhutan", "MG": "Madagascar", "CI": "Cote d'Ivoire", "AO": "Angola",
	"SO": "Somalia", "YE": "Yemen", "HT": "Haiti", "KP": "North Korea",
}

var unmonetizedRemarkKeywords = []struct {
	needle string
	cc     string
}{
	{"russia", "RU"}, {"moscow", "RU"}, {"spb", "RU"}, {"россия", "RU"}, {"москва", "RU"},
	{"albania", "AL"}, {"tirana", "AL"}, {"албания", "AL"},
	{"myanmar", "MM"}, {"мьянма", "MM"},
	{"mongolia", "MN"}, {"монголия", "MN"},
	{"cambodia", "KH"}, {"камбоджа", "KH"},
	{"laos", "LA"}, {"лаос", "LA"},
	{"cuba", "CU"}, {"куба", "CU"},
}

// IsLikelyAdFreeProxyCandidate reports whether a VLESS/HY2/Trojan candidate is pre-marked AdFreeYT,
// carries an unmonetized CountryHint, or hints at an unmonetized/RU YouTube region in its remark.
func IsLikelyAdFreeProxyCandidate(c catalog.ProxyCandidate) (bool, string) {
	if c.AdFreeYT {
		cc := strings.ToUpper(strings.TrimSpace(c.CountryHint))
		if cc == "" {
			cc, _ = ParseCountryHintFromRemark(c.Remark)
		}
		return true, cc
	}
	if cc := strings.ToUpper(strings.TrimSpace(c.CountryHint)); cc != "" && split.IsNoAdsYouTubeCountry(cc) {
		return true, cc
	}
	if cc, _ := ParseCountryHintFromRemark(c.Remark); cc != "" && split.IsNoAdsYouTubeCountry(cc) {
		return true, cc
	}
	remLow := strings.ToLower(c.Remark)
	if remLow != "" {
		for _, kw := range unmonetizedRemarkKeywords {
			if strings.Contains(remLow, kw.needle) {
				return true, kw.cc
			}
		}
	}
	return false, ""
}

// ParseCountryHintFromRemark extracts an ISO-3166 alpha-2 country code from regional flag emojis
// (e.g. "🇩🇪 Frankfurt") or delimited uppercase tokens (e.g. "[NL] Fast", "FI-01") as a fallback
// when in-tunnel GeoIP lookup times out.
func ParseCountryHintFromRemark(remark string) (string, string) {
	s := strings.TrimSpace(remark)
	if s == "" {
		return "", ""
	}
	runes := []rune(s)
	for i := 0; i+1 < len(runes); i++ {
		r1, r2 := runes[i], runes[i+1]
		if r1 >= 0x1F1E6 && r1 <= 0x1F1FF && r2 >= 0x1F1E6 && r2 <= 0x1F1FF {
			cc := string([]rune{'A' + (r1 - 0x1F1E6), 'A' + (r2 - 0x1F1E6)})
			if cc == "UK" {
				cc = "GB"
			}
			if name, ok := knownRemarkCountries[cc]; ok {
				return cc, name
			}
			return cc, cc
		}
	}
	// Fallback: check short delimited tokens like "[DE]", "NL-01", "DE_Fast".
	tokens := strings.FieldsFunc(strings.ToUpper(s), func(r rune) bool {
		return !((r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'))
	})
	for _, tok := range tokens {
		if len(tok) == 2 {
			if name, ok := knownRemarkCountries[tok]; ok {
				if tok == "UK" {
					return "GB", name
				}
				return tok, name
			}
		}
	}
	return "", ""
}
