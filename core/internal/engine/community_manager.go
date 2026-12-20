package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/pool"
	"resigate/core/internal/scanner"
	"resigate/core/internal/split"
	"resigate/core/internal/transport"
)

const (
	communityCacheMaxAge   = 6 * time.Hour
	communityCacheMaxKeep  = 150
	badProxyCacheMaxAge    = 6 * time.Hour
	badProxyCacheMaxKeep   = 1024
)

type communityCacheEntry struct {
	URI           string `json:"uri"`
	Protocol      string `json:"protocol"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	SourceName    string `json:"sourceName"`
	Trusted       bool   `json:"trusted"`
	ExitCC        string `json:"exitCc"`
	AdFreeYT      bool   `json:"adFreeYt,omitempty"`
	SpeedKbps     int    `json:"speedKbps"`
	PingMs        int    `json:"pingMs"`
	VerifiedAtSec int64  `json:"verifiedAtSec"`
}

// RefreshSubscriptions cancels any running background community pass and immediately refreshes
// all configured user subscriptions plus (if enabled) public VLESS/Hysteria2 community sources.
func (e *Engine) RefreshSubscriptions() {
	e.mu.RLock()
	running := e.running
	ctx := e.ctx
	cfg := e.cfg
	e.mu.RUnlock()
	if !running || ctx == nil || ctx.Err() != nil {
		return
	}
	go e.startSilentCommunityScanner(ctx, cfg, true)
}

// fastBootstrapCloudCommunity probes the pre-validated VLESS/HY2 nodes shipped inside SignedIndexV1
// immediately once Slot #1 is up, without waiting 15s, fetching 8 raw GitHub feeds, or stalling on
// video-playback pause gates.
func (e *Engine) fastBootstrapCloudCommunity(rootCtx context.Context, cfg Config) {
	if rootCtx == nil || rootCtx.Err() != nil {
		return
	}
	privacyRestricted := cfg.MultiHop || cfg.StrictMultiHop || cfg.StrictGoldExitOnly
	if !cfg.EnableCommunityAutoScan || privacyRestricted {
		return
	}
	e.mu.RLock()
	idxURIs := append([]catalog.ProxyCandidate(nil), e.indexCommunityURIs...)
	p := e.pool
	bl := e.blacklist
	effProf := e.deviceProfile
	e.mu.RUnlock()
	if p == nil {
		return
	}
	if !e.cloudCommRunning.CompareAndSwap(false, true) {
		return
	}
	defer e.cloudCommRunning.Store(false)

	// Wait briefly (up to 6s) for primary pool Slot #1 so cold-start handshake never competes.
	deadline := time.Now().Add(6 * time.Second)
	for rootCtx.Err() == nil && time.Now().Before(deadline) {
		if _, _, healthy, _, _, _ := p.Snapshot(); healthy >= 1 {
			break
		}
		select {
		case <-rootCtx.Done():
			return
		case <-time.After(400 * time.Millisecond):
		}
	}
	if rootCtx.Err() != nil || !e.deviceOnline.Load() {
		return
	}

	// If cold direct fetch of SignedIndexV1 timed out, fell back to cached_index, or returned 0 URIs,
	// retry once right now through the newly-connected VPN pool Slot #1 so fresh cloud VLESS/HY2/Trojan + AdFreeYT load!
	if len(idxURIs) == 0 || e.indexFromCache.Load() {
		if _, _, healthy, _, _, _ := p.Snapshot(); healthy >= 1 {
			if idxNodes := e.loadSignedIndexNodesWithDialer(cfg, poolDialHost(p, "raw.githubusercontent.com"), 8*time.Second); len(idxNodes) > 0 {
				p.SeedCandidates(idxNodes)
			}
			e.mu.RLock()
			idxURIs = append([]catalog.ProxyCandidate(nil), e.indexCommunityURIs...)
			e.mu.RUnlock()
		}
	}
	maxProbes := 80
	maxAlive := 20
	conc := 8
	bootTimeout := 50 * time.Second
	synPace := 0
	if cfg.LowRAMMode {
		maxProbes = 20
		maxAlive = 8
		conc = 3
		bootTimeout = 30 * time.Second
	} else if effProf == "cellular" {
		maxProbes = 18
		maxAlive = 6
		conc = 2
		bootTimeout = 30 * time.Second
		if cfg.NewTspuBypass {
			conc = 1
			synPace = 4
		}
	}

	e.netProbeMu.RLock()
	np := e.lastNetProbe
	e.netProbeMu.RUnlock()
	// Only demote QUIC/Hysteria2 when NetProbe proved WAN UDP is completely blocked (DNS :53 failed too),
	// NOT when only bare OpenVPN-UDP signatures were filtered.
	preferTCP := np.ProbedAtUnix > 0 && !np.SkippedPrivacy && !np.UDPHealthy

	var verified []scanner.ProbedNode
	if len(idxURIs) > 0 {
		if len(idxURIs) > maxProbes {
			idxURIs = idxURIs[:maxProbes]
		}
		scanCtx, cancel := context.WithTimeout(rootCtx, bootTimeout)
		var stats scanner.CommunityScanStats
		verified, stats = scanner.RunCommunityScan(scanCtx, scanner.CommunityScanConfig{
			Candidates:        idxURIs,
			ExcludedCountries: cfg.Filter.ExcludedCountries,
			MaxAlive:          maxAlive,
			MaxProbes:         len(idxURIs),
			Concurrency:       conc,
			SYNPacingPerSec:   synPace,
			PreferTCP:         preferTCP,
			MinCommunityKbps:  350,
			FastCommunityMode: true,
			SkipOracles:       !cfg.EnableOracleCheck,
			ShouldPause: func() bool {
				return !e.deviceOnline.Load()
			},
			OnVerified: func(node scanner.ProbedNode, liveSlot transport.TransportSlot) bool {
				if !strings.EqualFold(strings.TrimSpace(node.ExitCountryCC), "RU") {
					e.recordLiveProbedNode(cfg, node)
				}
				adopted := p.AttachExternalSlot(node, liveSlot, true)
				if adopted {
					e.addLog("INFO", "community", fmt.Sprintf("Промоут из облачного индекса: %s %s (%s) • %d кбит/с • %d мс [%s]",
						node.Candidate.Proto, node.ExitIP, node.ExitCountryCC, node.SpeedKbps, node.TargetPingMs, node.Reputation.Tier))
				}
				return e.maybePromoteVerifiedNodeToYouTubeShadow(cfg, p, node, liveSlot, adopted)
			},
		}, bl)
		cancel()

		if len(verified) > 0 {
			e.saveCommunityWarmCandidates(cfg, verified)
			if cur := e.communityAlive.Load(); int32(len(verified)) > cur {
				e.communityAlive.Store(int32(len(verified)))
			}
		}
		e.addLog("INFO", "community", fmt.Sprintf("Быстрый старт из облачного индекса: проверено %d/%d VLESS/HY2 (TCP/QUIC %d), живых %d, в пул %d",
			stats.Probed, len(idxURIs), stats.TCPReachable, stats.Verified, stats.Adopted))
	}

	// If the cloud index community URIs were stale/TSPU-filtered (e.g. <2 alive), immediately run a
	// targeted 24-node fast boost from the high-yield RU-Whitelist VLESS-REALITY feed so live VLESS
	// slots appear in <20s even if the user immediately opens YouTube.
	if len(verified) < 2 && cfg.EnableRUWhitelistSources && rootCtx.Err() == nil && e.deviceOnline.Load() {
		const fastRUFeed = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt"
		fCtx, fCancel := context.WithTimeout(rootCtx, 5*time.Second)
		body, _, ferr := catalog.FetchSubscription(fCtx, fastRUFeed, poolDialHost(p, "raw.githubusercontent.com"))
		fCancel()
		if ferr == nil && len(body) > 0 {
			ruCands, _ := catalog.ParseSubscriptionPayload(body, "igareck/Vless-Reality-White-Lists-Rus-Mobile.txt", false, true)
			if len(ruCands) > 0 {
				if int32(len(ruCands)) > e.rawCommVLESS.Load() {
					e.rawCommVLESS.Store(int32(len(ruCands)))
				}
				boostConc := 6
				boostProbes := 28
				if cfg.LowRAMMode {
					boostConc = 3
					boostProbes = 16
				} else if effProf == "cellular" {
					boostConc = 2
					boostProbes = 14
				}
				bCtx, bCancel := context.WithTimeout(rootCtx, 22*time.Second)
				ruVer, ruSt := scanner.RunCommunityScan(bCtx, scanner.CommunityScanConfig{
					Candidates:        ruCands,
					ExcludedCountries: cfg.Filter.ExcludedCountries,
					MaxAlive:          4,
					MaxProbes:         boostProbes,
					Concurrency:       boostConc,
					SYNPacingPerSec:   synPace,
					PreferTCP:         preferTCP,
					MinCommunityKbps:  350,
					FastCommunityMode: true,
					SkipOracles:       !cfg.EnableOracleCheck,
					ShouldPause: func() bool {
						return !e.deviceOnline.Load()
					},
					OnVerified: func(node scanner.ProbedNode, liveSlot transport.TransportSlot) bool {
						e.recordLiveProbedNode(cfg, node)
						adopted := p.AttachExternalSlot(node, liveSlot, true)
						if adopted {
							e.addLog("INFO", "community", fmt.Sprintf("Быстрый промоут RU-WL: %s %s (%s) • %d кбит/с • %d мс [%s]",
								node.Candidate.Proto, node.ExitIP, node.ExitCountryCC, node.SpeedKbps, node.TargetPingMs, node.Reputation.Tier))
						}
						return adopted
					},
				}, bl)
				bCancel()
				if len(ruVer) > 0 {
					e.saveCommunityWarmCandidates(cfg, ruVer)
					totalAlive := int32(len(verified) + len(ruVer))
					if totalAlive > e.communityAlive.Load() {
						e.communityAlive.Store(totalAlive)
					}
				}
				e.addLog("INFO", "community", fmt.Sprintf("Быстрый старт RU-WL VLESS: проверено %d (TCP %d), живых %d, в пул %d",
					ruSt.Probed, ruSt.TCPReachable, ruSt.Verified, ruSt.Adopted))
			}
		}
	}
}

// refreshCloudIndexInBackground re-fetches the Ed25519-signed cloud index periodically during long VPN
// sessions and feeds new VPNGate and VLESS/HY2 candidates into the running pool without restart.
func (e *Engine) refreshCloudIndexInBackground(ctx context.Context, cfg Config, p *pool.Pool) {
	if ctx == nil || ctx.Err() != nil || p == nil {
		return
	}
	idxNodes := e.loadSignedIndexNodes(cfg)
	if len(idxNodes) > 0 {
		p.SeedCandidates(idxNodes)
	}
	e.fastBootstrapCloudCommunity(ctx, cfg)
}

// startSilentCommunityScanner runs quietly AFTER the primary VPN pool is already up and serving traffic.
//   - On normal startup (immediate=false): waits until healthySlots >= 1 and uptime >= 15s so cold start
//     never suffers SYN contention or extra RAM spikes.
//   - Pauses cleanly whenever screen is OFF, active video stream is playing, speed test runs, or device is offline.
//   - Disabled automatically in Multi-Hop / StrictGoldExitOnly privacy modes for untrusted public sources
//     (trusted user subscriptions still refresh when explicitly configured!).
func (e *Engine) startSilentCommunityScanner(rootCtx context.Context, cfg Config, immediate bool) {
	if rootCtx == nil || rootCtx.Err() != nil {
		return
	}
	hasUserSubs := false
	for _, s := range cfg.Filter.UserSubscriptions {
		if s.Enabled && strings.TrimSpace(s.URL) != "" {
			hasUserSubs = true
			break
		}
	}
	privacyRestricted := cfg.MultiHop || cfg.StrictMultiHop || cfg.StrictGoldExitOnly
	wantPublic := cfg.EnableCommunityAutoScan && !privacyRestricted
	if !hasUserSubs && !wantPublic {
		return
	}

	e.communityMu.Lock()
	if e.communityCancel != nil {
		e.communityCancel()
		e.communityCancel = nil
	}
	scanCtx, cancel := context.WithCancel(rootCtx)
	e.communityCancel = cancel
	e.communityMu.Unlock()

	defer func() {
		cancel()
		e.communityRunning.Store(false)
	}()

	// Wait until primary pool has >= 1 healthy slot and >= 15s uptime on cold start (zero cold-start impact!).
	if !immediate {
		waitUntil := time.Now().Add(15 * time.Second)
		for scanCtx.Err() == nil {
			e.mu.RLock()
			p := e.pool
			startedAt := e.startedAt
			e.mu.RUnlock()
			healthy := 0
			if p != nil {
				_, _, healthy, _, _, _ = p.Snapshot()
			}
			if healthy >= 1 && time.Since(startedAt) >= 15*time.Second {
				break
			}
			// If 35s elapsed and still 0 VPNGate slots (e.g., severe whitelist/OVPN block), allow community rescue!
			if time.Since(startedAt) >= 35*time.Second || time.Now().After(waitUntil.Add(20*time.Second)) {
				break
			}
			select {
			case <-scanCtx.Done():
				return
			case <-time.After(1 * time.Second):
			}
		}
	}

	e.runSingleCommunitySweep(scanCtx, cfg, wantPublic, immediate)

	// Periodic background refresh every 45m while engine stays running (only wakes when screen ON & online).
	refreshEvery := 45 * time.Minute
	for _, s := range cfg.Filter.UserSubscriptions {
		if s.Enabled && s.UpdateHours > 0 {
			d := time.Duration(s.UpdateHours) * time.Hour
			if d < refreshEvery && d >= 15*time.Minute {
				refreshEvery = d
			}
		}
	}
	tm := time.NewTimer(refreshEvery)
	defer tm.Stop()
	for {
		select {
		case <-scanCtx.Done():
			return
		case <-tm.C:
			e.mu.RLock()
			curCfg := e.cfg
			scrOn := e.screenOn
			e.mu.RUnlock()
			if !e.deviceOnline.Load() || !scrOn || e.IsVideoActive() {
				tm.Reset(5 * time.Minute)
				continue
			}
			priv := curCfg.MultiHop || curCfg.StrictMultiHop || curCfg.StrictGoldExitOnly
			e.runSingleCommunitySweep(scanCtx, curCfg, curCfg.EnableCommunityAutoScan && !priv, false)
			tm.Reset(refreshEvery)
		}
	}
}

func (e *Engine) runSingleCommunitySweep(ctx context.Context, cfg Config, wantPublic bool, immediate bool) {
	if ctx.Err() != nil || !e.deviceOnline.Load() {
		return
	}
	if !e.communityRunning.CompareAndSwap(false, true) {
		return
	}
	defer e.communityRunning.Store(false)

	e.mu.RLock()
	p := e.pool
	bl := e.blacklist
	effProf := e.deviceProfile
	idxURIs := append([]catalog.ProxyCandidate(nil), e.indexCommunityURIs...)
	e.mu.RUnlock()
	if p == nil {
		return
	}

	poolDial := func(dCtx context.Context, network, addr string) (net.Conn, error) {
		ordered := p.OrderedHealthySlots()
		for _, idx := range ordered {
			if c, err := p.DialSlot(dCtx, idx, network, addr); err == nil {
				return c, nil
			}
		}
		var d net.Dialer
		return d.DialContext(dCtx, network, addr)
	}

	shouldPause := func() bool {
		if !e.deviceOnline.Load() {
			return true
		}
		e.mu.RLock()
		scrOn := e.screenOn
		curP := e.pool
		e.mu.RUnlock()
		if !scrOn && !immediate {
			return true
		}
		if curP != nil {
			if curP.IsSpeedTestRunning() {
				return true
			}
			// Only yield to active video playback once we already discovered enough live community nodes
			// so opening YouTube right after VPN start never starves discovery at 0 probed.
			pauseAliveThreshold := int32(12)
			if cfg.LowRAMMode || effProf == "cellular" {
				pauseAliveThreshold = 6
			}
			if curP.IsVideoStreamActive() && e.communityAlive.Load() >= pauseAliveThreshold {
				return true
			}
		}
		return false
	}

	var allCands []catalog.ProxyCandidate
	seenKey := make(map[string]struct{}, 512)
	addCand := func(c catalog.ProxyCandidate) {
		key := c.DedupKey
		if key == "" {
			key = c.Protocol + "|" + strings.ToLower(c.Host) + "|" + fmt.Sprintf("%d", c.Port)
		}
		if _, dup := seenKey[key]; dup {
			return
		}
		seenKey[key] = struct{}{}
		allCands = append(allCands, c)
	}

	// 1. User Subscriptions (always processed first; trusted subscriptions get GOLD status).
	subStatuses := make([]catalog.SubscriptionStatus, 0, len(cfg.Filter.UserSubscriptions)+1)
	subCandMap := make(map[string][]catalog.ProxyCandidate, len(cfg.Filter.UserSubscriptions))
	for _, sub := range cfg.Filter.UserSubscriptions {
		st := catalog.SubscriptionStatus{
			ID:      sub.ID,
			Name:    sub.Name,
			URLHost: catalog.SanitizeSubscriptionHost(sub.URL),
			Enabled: sub.Enabled,
			Trusted: sub.Trusted,
		}
		if st.Name == "" {
			st.Name = st.URLHost
		}
		if !sub.Enabled || strings.TrimSpace(sub.URL) == "" {
			subStatuses = append(subStatuses, st)
			continue
		}
		body, meta, err := catalog.FetchSubscription(ctx, sub.URL, poolDial)
		if err != nil {
			st.LastError = err.Error()
			st.LastUpdatedUnix = time.Now().Unix()
			subStatuses = append(subStatuses, st)
			e.addLog("WARN", "subs", fmt.Sprintf("Подписка «%s» недоступна: %v", st.Name, err))
			continue
		}
		if meta.ProfileTitle != "" && sub.Name == "" {
			st.Name = meta.ProfileTitle
		}
		st.UserInfo = meta.UserInfo
		st.LastUpdatedUnix = time.Now().Unix()
		parsed, totalRaw := catalog.ParseSubscriptionPayload(body, st.Name, sub.Trusted, false)
		st.TotalCount = totalRaw
		st.SupportedCount = len(parsed)
		subCandMap[sub.ID] = parsed
		for _, c := range parsed {
			addCand(c)
		}
		subStatuses = append(subStatuses, st)
		e.addLog("INFO", "subs", fmt.Sprintf("Подписка «%s» (%s): %d/%d совместимых узлов", st.Name, meta.UsedVia, len(parsed), totalRaw))
	}

	// 2. Warm previously verified community nodes (<6h) & signed cloud index community nodes.
	if wantPublic {
		for _, c := range e.loadCommunityWarmCandidates(cfg) {
			addCand(c)
		}
		for _, c := range idxURIs {
			addCand(c)
		}
	}

	// 3. Built-in curated VLESS / Hysteria2 / RU-whitelist public sources (fetched concurrently in small batch).
	pubTotalRaw := 0
	pubSupported := 0
	if wantPublic {
		feedURLs := make([]struct {
			url       string
			whitelist bool
		}, 0, 16)
		// Rotate across ALL built-in community sources so tail feeds (#9..#14+) are continuously rotated in
		// instead of being permanently starved, while keeping per-sweep bandwidth bounded by device profile.
		totalFeeds := len(catalog.DefaultCommunityFeedURLs)
		limit := 10
		if cfg.LowRAMMode || effProf == "cellular" {
			limit = 6
		}
		if limit > totalFeeds {
			limit = totalFeeds
		}
		offset := 0
		if totalFeeds > limit {
			offset = int(e.communityFeedCursor.Add(1)-1) * (limit / 2) % totalFeeds
		}
		// Always include top-2 highest-yield sources PLUS one dedicated Hysteria2 feed and one Trojan feed
		// so every sweep (including Low-RAM TV & LTE) gets balanced multi-protocol coverage.
		addedURL := make(map[string]bool, limit)
		appendFeed := func(u string) {
			if addedURL[u] || len(feedURLs) >= limit {
				return
			}
			addedURL[u] = true
			feedURLs = append(feedURLs, struct {
				url       string
				whitelist bool
			}{u, false})
		}
		for i := 0; i < totalFeeds && i < 2; i++ {
			appendFeed(catalog.DefaultCommunityFeedURLs[i])
		}
		for _, u := range catalog.DefaultCommunityFeedURLs {
			if strings.Contains(strings.ToLower(u), "hysteria2") {
				appendFeed(u)
				break
			}
		}
		for _, u := range catalog.DefaultCommunityFeedURLs {
			if strings.Contains(strings.ToLower(u), "trojan") {
				appendFeed(u)
				break
			}
		}
		for i := 0; i < totalFeeds && len(feedURLs) < limit; i++ {
			appendFeed(catalog.DefaultCommunityFeedURLs[(offset+i)%totalFeeds])
		}
		if cfg.EnableRUWhitelistSources {
			for _, u := range catalog.DefaultRUWhitelistFeedURLs {
				feedURLs = append(feedURLs, struct {
					url       string
					whitelist bool
				}{u, true})
			}
		}

		type feedOut struct {
			cands []catalog.ProxyCandidate
			raw   int
			via   string
		}
		resCh := make(chan feedOut, len(feedURLs))
		var fw sync.WaitGroup
		sem := make(chan struct{}, 3)
		for _, item := range feedURLs {
			if ctx.Err() != nil {
				break
			}
			fw.Add(1)
			go func(u string, wl bool) {
				defer fw.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				body, meta, err := catalog.FetchSubscription(ctx, u, poolDial)
				if err != nil || len(body) == 0 {
					return
				}
				srcName := catalog.SanitizeSubscriptionHost(u)
				if idxSlash := strings.LastIndex(u, "/"); idxSlash >= 0 && idxSlash+1 < len(u) {
					srcName = srcName + "/" + u[idxSlash+1:]
				}
				if wl && srcName == "" {
					srcName = "ru_whitelist"
				}
				parsed, rawCnt := catalog.ParseSubscriptionPayload(body, srcName, false, wl)
				resCh <- feedOut{cands: parsed, raw: rawCnt, via: meta.UsedVia}
			}(item.url, item.whitelist)
		}
		go func() {
			fw.Wait()
			close(resCh)
		}()

		for fo := range resCh {
			pubTotalRaw += fo.raw
			pubSupported += len(fo.cands)
			for _, c := range fo.cands {
				addCand(c)
			}
		}
	}

	// Capture unmonetized / RU-hinted proxy URIs exclusively for Shadow #99 YouTube hunting
	// (general community scanning excludes RU from main pool slots).
	if wantPublic && len(allCands) > 0 {
		var shadowHints []catalog.ProxyCandidate
		for _, c := range allCands {
			if ok, cc := scanner.IsLikelyAdFreeProxyCandidate(c); ok {
				if cc != "" && c.CountryHint == "" {
					c.CountryHint = cc
				}
				shadowHints = append(shadowHints, c)
				if len(shadowHints) >= 60 {
					break
				}
			}
		}
		if len(shadowHints) > 0 {
			e.mu.Lock()
			e.shadowFeedProxyURIs = shadowHints
			e.mu.Unlock()
		}
	}

	// Track per-protocol catalog totals for the Countries ("Страны") inventory breakdown.
	var vlessCat, hy2Cat, extraCat int32
	for _, c := range allCands {
		switch scanner.ClassifyProtocolBucket(c.Protocol, "", c.SourceName) {
		case "vless":
			vlessCat++
		case "hysteria2":
			hy2Cat++
		case "extra":
			extraCat++
		}
	}
	if vlessCat > 0 {
		e.rawCommVLESS.Store(vlessCat)
	}
	if hy2Cat > 0 {
		e.rawCommHY2.Store(hy2Cat)
	}
	if extraCat > 0 {
		e.rawCommExtra.Store(extraCat)
	}

	if len(allCands) == 0 {
		e.communityMu.Lock()
		e.subStatuses = subStatuses
		e.communityMu.Unlock()
		return
	}

	// Filter out recently dead untrusted community endpoints (6h negative cache) so sweeps skip known dead hosts.
	badCache := loadBadProxyCache(cfg.DataDir)
	if len(badCache) > 0 {
		filteredCands := make([]catalog.ProxyCandidate, 0, len(allCands))
		for _, c := range allCands {
			if c.Trusted {
				filteredCands = append(filteredCands, c)
				continue
			}
			epKey := strings.ToLower(c.Protocol) + ":" + strings.ToLower(c.Host) + ":" + fmt.Sprintf("%d", c.Port)
			if badCache[epKey] {
				continue
			}
			filteredCands = append(filteredCands, c)
		}
		if len(filteredCands) > 0 {
			allCands = filteredCands
		}
	}

	// Tune concurrency & probe caps strictly by device/carrier profile so battery, RAM, and CGNAT stay safe
	// while Wi-Fi sweeps discover a wide pool of live VLESS / HY2 / Trojan relays cleanly.
	conc := 10
	maxProbes := 320
	maxAlive := 45
	sweepTimeout := 150 * time.Second
	synPace := 0
	if cfg.LowRAMMode {
		conc = 3
		maxProbes = 100
		maxAlive = 14
		sweepTimeout = 90 * time.Second
	} else if effProf == "cellular" {
		conc = 2
		maxProbes = 100
		maxAlive = 12
		sweepTimeout = 90 * time.Second
		if cfg.NewTspuBypass {
			conc = 1
			synPace = 4
		}
	}
	if hasTrustedUserCandidates(allCands) && maxAlive < 24 {
		maxAlive = 24
	}

	e.netProbeMu.RLock()
	np := e.lastNetProbe
	e.netProbeMu.RUnlock()
	// Only demote QUIC/Hysteria2 when NetProbe proved WAN UDP is completely dead (DNS :53 failed too),
	// NOT when only bare OpenVPN-UDP signatures were filtered.
	preferTCP := np.ProbedAtUnix > 0 && !np.SkippedPrivacy && !np.UDPHealthy

	e.addLog("INFO", "community", fmt.Sprintf("Тихий фоновый скан VLESS/HY2/Trojan: %d кандидатов (воркеров=%d, лимит=%d, udpOk=%v)",
		min(len(allCands), maxProbes), conc, maxAlive, !preferTCP))

	var alivePerSourceMu sync.Mutex
	aliveBySource := make(map[string]int)
	bestBySource := make(map[string]string)

	sweepCtx, sweepCancel := context.WithTimeout(ctx, sweepTimeout)
	verified, stats := scanner.RunCommunityScan(sweepCtx, scanner.CommunityScanConfig{
		Candidates:        allCands,
		ExcludedCountries: cfg.Filter.ExcludedCountries,
		MaxAlive:          maxAlive,
		MaxProbes:         maxProbes,
		Concurrency:       conc,
		SYNPacingPerSec:   synPace,
		PreferTCP:         preferTCP,
		MinCommunityKbps:  350,
		FastCommunityMode: true,
		SkipOracles:       !cfg.EnableOracleCheck,
		ShouldPause:       shouldPause,
		OnVerified: func(node scanner.ProbedNode, liveSlot transport.TransportSlot) bool {
			if !strings.EqualFold(strings.TrimSpace(node.ExitCountryCC), "RU") {
				e.recordLiveProbedNode(cfg, node)
			}
			alivePerSourceMu.Lock()
			srcKey := node.Candidate.Operator
			if node.Candidate.Source == "community" {
				srcKey = "__community__"
			}
			aliveBySource[srcKey]++
			if _, has := bestBySource[srcKey]; !has {
				bestBySource[srcKey] = fmt.Sprintf("%s %s • %d кбит/с • %d мс",
					node.Candidate.Proto, node.ExitCountryCC, node.SpeedKbps, node.TargetPingMs)
			}
			alivePerSourceMu.Unlock()

			// Seamless Make-Before-Break slot promotion (trusted user nodes & fast community relays).
			adopted := p.AttachExternalSlot(node, liveSlot, true)
			if adopted {
				e.addLog("INFO", "community", fmt.Sprintf("Промоут в пул: %s %s (%s) • %d кбит/с • %d мс [%s]",
					node.Candidate.Proto, node.ExitIP, node.ExitCountryCC, node.SpeedKbps, node.TargetPingMs, node.Reputation.Tier))
			}
			return e.maybePromoteVerifiedNodeToYouTubeShadow(cfg, p, node, liveSlot, adopted)
		},
	}, bl)
	sweepCancel()

	if len(verified) > 0 {
		e.saveCommunityWarmCandidates(cfg, verified)
	}
	updateBadProxyCache(cfg.DataDir, stats.FailedCandidates, verified)
	e.communityAlive.Store(int32(len(verified)))

	// Recompute per-subscription alive/best stats cleanly.
	for i := range subStatuses {
		subID := subStatuses[i].ID
		cands := subCandMap[subID]
		if len(cands) == 0 {
			continue
		}
		uriSet := make(map[string]struct{}, len(cands))
		for _, c := range cands {
			uriSet[c.URI] = struct{}{}
		}
		aliveCnt := 0
		bestSpd := -1
		bestDesc := ""
		for _, vn := range verified {
			if _, ok := uriSet[vn.Candidate.ProxyURI]; ok {
				aliveCnt++
				if vn.SpeedKbps > bestSpd {
					bestSpd = vn.SpeedKbps
					bestDesc = fmt.Sprintf("%s %s • %d кбит/с • %d мс", vn.Candidate.Proto, vn.ExitCountryCC, vn.SpeedKbps, vn.TargetPingMs)
				}
			}
		}
		subStatuses[i].AliveCount = aliveCnt
		subStatuses[i].BestSummary = bestDesc
	}
	if wantPublic {
		commAlive := 0
		bestSpd := -1
		bestDesc := ""
		for _, vn := range verified {
			if !vn.Candidate.IsCustom {
				commAlive++
				if vn.SpeedKbps > bestSpd {
					bestSpd = vn.SpeedKbps
					bestDesc = fmt.Sprintf("%s %s • %d кбит/с • %d мс", vn.Candidate.Proto, vn.ExitCountryCC, vn.SpeedKbps, vn.TargetPingMs)
				}
			}
		}
		subStatuses = append(subStatuses, catalog.SubscriptionStatus{
			ID:              "builtin_community",
			Name:            "Встроенный автопоиск VLESS / Hysteria2",
			URLHost:         "github / jsdelivr",
			Enabled:         true,
			Trusted:         false,
			TotalCount:      pubTotalRaw,
			SupportedCount:  pubSupported,
			AliveCount:      commAlive,
			BestSummary:     bestDesc,
			LastUpdatedUnix: time.Now().Unix(),
		})
	}

	e.communityMu.Lock()
	e.subStatuses = subStatuses
	e.communityMu.Unlock()

	sampleNote := ""
	if len(stats.SampleErrors) > 0 {
		sampleNote = " • примеры: [" + strings.Join(stats.SampleErrors, " | ") + "]"
	}
	e.addLog("INFO", "community", fmt.Sprintf("Тихий скан VLESS/HY2/Trojan завершён: проверено %d (TCP/QUIC %d), живых %d, в пул %d (пропуск мёртвых фидов=%d, отсев: dial=%d tls=%d reality=%d ws=%d auth=%d timeout=%d 204=%d slow=%d dns=%d geo=%d)%s",
		stats.Probed, stats.TCPReachable, stats.Verified, stats.Adopted, stats.SkippedDeadFeeds,
		stats.FailDial, stats.FailTLS, stats.FailReality, stats.FailWS, stats.FailAuth, stats.FailTimeout, stats.Fail204, stats.FailSlow, stats.FailDNS, stats.FailGeo, sampleNote))
}

func hasTrustedUserCandidates(cands []catalog.ProxyCandidate) bool {
	for _, c := range cands {
		if c.Trusted {
			return true
		}
	}
	return false
}

const badProxyCacheFile = "bad_proxy_cache_v2.json"

func loadBadProxyCache(dataDir string) map[string]bool {
	if strings.TrimSpace(dataDir) == "" {
		return nil
	}
	// Drop legacy v1 cache that could hold unprobed entries prior to FailedCandidates tracking.
	_ = os.Remove(filepath.Join(dataDir, "bad_proxy_cache.json"))
	raw, err := os.ReadFile(filepath.Join(dataDir, badProxyCacheFile))
	if err != nil {
		return nil
	}
	var entries map[string]int64
	if json.Unmarshal(raw, &entries) != nil || len(entries) == 0 {
		return nil
	}
	cutoff := time.Now().Add(-badProxyCacheMaxAge).Unix()
	out := make(map[string]bool, len(entries))
	for k, ts := range entries {
		if ts >= cutoff {
			out[k] = true
		}
	}
	return out
}

func updateBadProxyCache(dataDir string, failedProbed []catalog.ProxyCandidate, verified []scanner.ProbedNode) {
	if strings.TrimSpace(dataDir) == "" || len(failedProbed) == 0 {
		return
	}
	path := filepath.Join(dataDir, badProxyCacheFile)
	entries := make(map[string]int64, 256)
	nowSec := time.Now().Unix()
	cutoff := nowSec - int64(badProxyCacheMaxAge.Seconds())
	if raw, err := os.ReadFile(path); err == nil {
		var prev map[string]int64
		if json.Unmarshal(raw, &prev) == nil {
			for k, ts := range prev {
				if ts >= cutoff {
					entries[k] = ts
				}
			}
		}
	}
	aliveSet := make(map[string]bool, len(verified))
	for _, v := range verified {
		key := strings.ToLower(strings.SplitN(v.Candidate.ID, ":", 2)[0]) + ":" + strings.ToLower(v.Candidate.EntryIP) + ":" + fmt.Sprintf("%d", v.Candidate.Port)
		aliveSet[key] = true
		delete(entries, key)
	}
	for _, c := range failedProbed {
		if c.Trusted {
			continue
		}
		key := strings.ToLower(c.Protocol) + ":" + strings.ToLower(c.Host) + ":" + fmt.Sprintf("%d", c.Port)
		if !aliveSet[key] {
			entries[key] = nowSec
		}
	}
	if len(entries) > badProxyCacheMaxKeep {
		// Trim oldest entries deterministically to stay within bound.
		type kv struct {
			k  string
			ts int64
		}
		list := make([]kv, 0, len(entries))
		for k, ts := range entries {
			list = append(list, kv{k, ts})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].ts > list[j].ts })
		entries = make(map[string]int64, badProxyCacheMaxKeep)
		for _, item := range list[:badProxyCacheMaxKeep] {
			entries[item.k] = item.ts
		}
	}
	if b, err := json.Marshal(entries); err == nil {
		_ = os.MkdirAll(dataDir, 0o755)
		tmp := path + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			_ = os.Rename(tmp, path)
		}
	}
}

func (e *Engine) loadCommunityWarmCandidates(cfg Config) []catalog.ProxyCandidate {
	if cfg.DataDir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(cfg.DataDir, "community_cache.json"))
	if err != nil {
		return nil
	}
	var entries []communityCacheEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil
	}
	cutoff := time.Now().Add(-communityCacheMaxAge).Unix()
	var uris []string
	metaByURI := make(map[string]communityCacheEntry, len(entries))
	for _, en := range entries {
		if en.VerifiedAtSec < cutoff || en.URI == "" {
			continue
		}
		uris = append(uris, en.URI)
		metaByURI[en.URI] = en
	}
	if len(uris) == 0 {
		return nil
	}
	parsed, _ := catalog.FilterAndDedupeProxyURIs(uris, "warm_cache", false, false)
	for i := range parsed {
		if en, ok := metaByURI[parsed[i].URI]; ok {
			parsed[i].Trusted = en.Trusted
			parsed[i].AdFreeYT = en.AdFreeYT
			parsed[i].CountryHint = strings.ToUpper(strings.TrimSpace(en.ExitCC))
		}
	}
	return parsed
}

func (e *Engine) saveCommunityWarmCandidates(cfg Config, nodes []scanner.ProbedNode) {
	if cfg.DataDir == "" || len(nodes) == 0 {
		return
	}
	path := filepath.Join(cfg.DataDir, "community_cache.json")
	existing := make(map[string]communityCacheEntry, communityCacheMaxKeep)
	if raw, err := os.ReadFile(path); err == nil {
		var prev []communityCacheEntry
		if json.Unmarshal(raw, &prev) == nil {
			cutoff := time.Now().Add(-communityCacheMaxAge).Unix()
			for _, en := range prev {
				if en.VerifiedAtSec >= cutoff && en.URI != "" {
					existing[en.URI] = en
				}
			}
		}
	}
	nowSec := time.Now().Unix()
	for _, n := range nodes {
		if n.Candidate.ProxyURI == "" || strings.EqualFold(strings.TrimSpace(n.ExitCountryCC), "RU") {
			continue
		}
		existing[n.Candidate.ProxyURI] = communityCacheEntry{
			URI:           n.Candidate.ProxyURI,
			Protocol:      strings.ToLower(n.Candidate.Proto),
			Host:          n.Candidate.EntryIP,
			Port:          n.Candidate.Port,
			SourceName:    n.Candidate.Source,
			Trusted:       n.Candidate.IsCustom,
			ExitCC:        n.ExitCountryCC,
			AdFreeYT:      n.AdFreeYT,
			SpeedKbps:     n.SpeedKbps,
			PingMs:        n.TargetPingMs,
			VerifiedAtSec: nowSec,
		}
	}
	out := make([]communityCacheEntry, 0, len(existing))
	for _, en := range existing {
		out = append(out, en)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Trusted != out[j].Trusted {
			return out[i].Trusted
		}
		return out[i].SpeedKbps > out[j].SpeedKbps
	})
	if len(out) > communityCacheMaxKeep {
		out = out[:communityCacheMaxKeep]
	}
	if b, err := json.Marshal(out); err == nil {
		_ = os.MkdirAll(cfg.DataDir, 0o755)
		tmp := path + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			_ = os.Rename(tmp, path)
		}
	}
}

// connectModularProbedNode dials a VLESS / Hysteria2 / WebTunnel / Trojan ProbedNode on user tap
// and attaches it cleanly as the primary slot via AttachManualSlot.
func (e *Engine) connectModularProbedNode(ctx context.Context, p *pool.Pool, n scanner.ProbedNode) error {
	if p.SelectSlotByExitOrEndpoint(n.ExitIP) || p.SelectSlotByExitOrEndpoint(n.Candidate.Endpoint()) {
		e.addLog("INFO", "engine", fmt.Sprintf("Выбран активный слот %s %s (%s)", n.Candidate.Proto, n.ExitIP, n.ExitCountryCC))
		return nil
	}
	dCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	slot, _, _, _, err := scanner.DialProxyTransportSlotWithOptions(dCtx, n.Candidate.ProxyURI, !n.Candidate.IsCustom)
	if err != nil {
		e.removeDeadProbedNode(n)
		return fmt.Errorf("ошибка подключения %s: %v", n.Candidate.Proto, shortManualErr(err))
	}
	if _, herr := slot.ProbeHealth(dCtx, parseDNSAddrs(e.GetConfig().DNSServers)); herr != nil {
		_ = slot.Close()
		e.removeDeadProbedNode(n)
		return fmt.Errorf("узел %s не отвечает: %v", n.Candidate.Proto, shortManualErr(herr))
	}
	slotIdx := p.AttachManualSlot(n, slot)
	if slotIdx < 0 {
		_ = slot.Close()
		return fmt.Errorf("не удалось подключить узел %s", n.Candidate.Proto)
	}
	e.addLog("INFO", "engine", fmt.Sprintf("Подключён узел %s %s (%s) → слот #%d", n.Candidate.Proto, n.ExitIP, n.ExitCountryCC, slotIdx+1))
	return nil
}

// maybePromoteVerifiedNodeToYouTubeShadow opportunistically promotes a verified AdFreeYT VLESS/HY2/Trojan
// node into Shadow #99 without ever sharing a mutable TransportSlot pointer between the main pool and Shadow #99.
func (e *Engine) maybePromoteVerifiedNodeToYouTubeShadow(
	cfg Config,
	p *pool.Pool,
	node scanner.ProbedNode,
	liveSlot transport.TransportSlot,
	adoptedMain bool,
) bool {
	if !cfg.Routing.YouTubeNoAds || !node.AdFreeYT || p == nil || node.Candidate.ProxyURI == "" {
		return adoptedMain
	}
	if _, _, _, _, _, shAF, isSh, shOK := p.YouTubeSlotInfo(); shOK && isSh && shAF {
		return adoptedMain
	}
	e.mu.RLock()
	gw := e.gateway
	rootCtx := e.ctx
	e.mu.RUnlock()

	if !adoptedMain {
		if !transport.IsNil(liveSlot) && liveSlot.Alive() && p.AdoptYouTubeTunnel(node, liveSlot) {
			e.ytLastGeoReverifyUnix.Store(time.Now().Unix())
			e.ytHuntFailStreak.Store(0)
			e.saveShadowYouTubeCache(cfg, node)
			e.flushYouTubeCutoverState(gw)
			e.addLog("INFO", "youtube", fmt.Sprintf("YouTube пул (автопромоут %s без рекламы): %s (%s) • %d кбит/с • %d мс",
				node.Candidate.Proto, node.ExitIP, node.ExitCountryCC, node.SpeedKbps, node.TargetPingMs))
			return true
		}
		return false
	}

	// Main pool owns liveSlot — dial an independent second TransportSlot for Shadow #99 so Close() never aliases.
	if rootCtx != nil && rootCtx.Err() == nil {
		go func(n scanner.ProbedNode) {
			if _, _, _, _, _, shAF, isSh, shOK := p.YouTubeSlotInfo(); shOK && isSh && shAF {
				return
			}
			dCtx, dCancel := context.WithTimeout(rootCtx, 10*time.Second)
			defer dCancel()
			cloneSlot, _, _, _, err := scanner.DialProxyTransportSlotWithOptions(dCtx, n.Candidate.ProxyURI, !n.Candidate.IsCustom)
			if err != nil || transport.IsNil(cloneSlot) {
				return
			}
			lat, kbps, af, gl, ok := scanner.VerifyTransportSlotYouTubeNoAds(dCtx, cloneSlot, n.ExitCountryCC)
			if !ok || !af {
				_ = cloneSlot.Close()
				return
			}
			if lat > 0 {
				n.TargetPingMs = lat
			}
			if kbps > 0 {
				n.SpeedKbps = kbps
			}
			if gl != "" && split.IsNoAdsYouTubeCountry(gl) {
				n.ExitCountryCC = gl
			}
			n.AdFreeYT = true
			if !p.AdoptYouTubeTunnel(n, cloneSlot) {
				_ = cloneSlot.Close()
				return
			}
			e.ytLastGeoReverifyUnix.Store(time.Now().Unix())
			e.ytHuntFailStreak.Store(0)
			e.saveShadowYouTubeCache(cfg, n)
			e.flushYouTubeCutoverState(gw)
			e.addLog("INFO", "youtube", fmt.Sprintf("YouTube пул (выделенный слот %s без рекламы): %s (%s) • %d кбит/с • %d мс",
				n.Candidate.Proto, n.ExitIP, n.ExitCountryCC, n.SpeedKbps, n.TargetPingMs))
		}(node)
	}
	return true
}

// extractIndexCommunityCandidates pulls pre-verified VLESS/Hysteria2/Trojan/WebTunnel URIs from SignedIndexV1
// while strictly excluding any banned/excluded country (e.g. RU shadow-only YouTube nodes).
func extractIndexCommunityCandidates(idx *catalog.SignedIndexV1, excludedCountries []string) []catalog.ProxyCandidate {
	if idx == nil || len(idx.Nodes) == 0 {
		return nil
	}
	excl := make(map[string]bool, len(excludedCountries))
	for _, cc := range excludedCountries {
		if c := strings.ToUpper(strings.TrimSpace(cc)); c != "" {
			excl[c] = true
		}
	}
	var uris []string
	type idxMeta struct {
		cc       string
		adFreeYT bool
	}
	metaByURI := make(map[string]idxMeta, len(idx.Nodes))
	for _, n := range idx.Nodes {
		rawURI := strings.TrimSpace(n.URI)
		if rawURI == "" {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(n.CC))
		if excl[cc] || cc == "RU" {
			continue
		}
		uris = append(uris, rawURI)
		metaByURI[rawURI] = idxMeta{cc: cc, adFreeYT: n.AdFreeYT}
	}
	if len(uris) == 0 {
		return nil
	}
	parsed, _ := catalog.FilterAndDedupeProxyURIs(uris, "cloud_index", false, false)
	for i := range parsed {
		if m, ok := metaByURI[parsed[i].URI]; ok {
			parsed[i].CountryHint = m.cc
			parsed[i].AdFreeYT = m.adFreeYT
		}
	}
	return parsed
}

// extractIndexShadowYouTubeCandidates extracts AdFreeYT and unmonetized/RU YouTube shadow nodes
// (both OpenVPN and VLESS/HY2/Trojan) strictly for the isolated Shadow #99 pool.
func extractIndexShadowYouTubeCandidates(idx *catalog.SignedIndexV1, bl *catalog.Blacklist) ([]catalog.Candidate, []catalog.ProxyCandidate) {
	if idx == nil || len(idx.Nodes) == 0 {
		return nil, nil
	}
	var ovpnOut []catalog.Candidate
	var proxyURIs []string
	type idxMeta struct {
		cc       string
		adFreeYT bool
	}
	metaByURI := make(map[string]idxMeta, 16)
	for _, n := range idx.Nodes {
		cc := strings.ToUpper(strings.TrimSpace(n.CC))
		if !n.AdFreeYT && !split.IsNoAdsYouTubeCountry(cc) {
			continue
		}
		if rawURI := strings.TrimSpace(n.URI); rawURI != "" {
			proxyURIs = append(proxyURIs, rawURI)
			metaByURI[rawURI] = idxMeta{cc: cc, adFreeYT: n.AdFreeYT}
			continue
		}
		ip := strings.TrimSpace(n.IP)
		if net.ParseIP(ip) == nil || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		if bl != nil && bl.Contains(ip) {
			continue
		}
		rawOVPN, err := catalog.ReconstructOVPNFromPKIRef(n)
		if err != nil || len(rawOVPN) == 0 {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(n.Proto))
		if proto == "" || proto == "se" {
			proto = "tcp"
		}
		ovpnOut = append(ovpnOut, catalog.Candidate{
			ID:            fmt.Sprintf("%s:%d", ip, n.Port),
			EntryIP:       ip,
			Port:          n.Port,
			Proto:         proto,
			Source:        "cloud_index_yt",
			CountryShort:  cc,
			CountryLong:   n.Country,
			Score:         int64(n.SpeedKbps) * 100,
			CatalogPingMs: n.PingMs,
			SpeedBps:      int64(n.SpeedKbps) * 1000,
			Operator:      n.ISP,
			OVPNRaw:       rawOVPN,
		})
	}
	var proxyOut []catalog.ProxyCandidate
	if len(proxyURIs) > 0 {
		parsed, _ := catalog.FilterAndDedupeProxyURIs(proxyURIs, "cloud_index_yt", false, false)
		for i := range parsed {
			if m, ok := metaByURI[parsed[i].URI]; ok {
				parsed[i].CountryHint = m.cc
				parsed[i].AdFreeYT = m.adFreeYT
			}
			if bl != nil && bl.Contains(parsed[i].Host) {
				continue
			}
			proxyOut = append(proxyOut, parsed[i])
		}
	}
	return ovpnOut, proxyOut
}

// poolDialHelper lets WARP registration or subscription fetch dial through active pool slots when needed.
func poolDialHost(p *pool.Pool, host string) func(context.Context, string, string) (net.Conn, error) {
	return func(dCtx context.Context, network, address string) (net.Conn, error) {
		if p != nil {
			ordered := p.OrderedSlotsForHost(host, split.LoadBalanceBalanced)
			for _, idx := range ordered {
				if c, err := p.DialSlot(dCtx, idx, network, address); err == nil {
					return c, nil
				}
			}
		}
		var d net.Dialer
		return d.DialContext(dCtx, network, address)
	}
}

// initDynamicAdblockAsync loads the precompiled 128-bit binary hash table (<3ms, 0 GC pointers)
// immediately on startup and silently refreshes GitHub/community DNS blocklists if older than 24h.
func (e *Engine) initDynamicAdblockAsync(ctx context.Context, cfg Config) {
	if ctx == nil || ctx.Err() != nil || !cfg.Routing.BlockAds {
		return
	}
	cachePath := ""
	if cfg.DataDir != "" {
		cachePath = filepath.Join(cfg.DataDir, "adblock_hashes_v1.bin")
	}
	if loaded, age, ok := split.LoadDynamicAdblockCache(cachePath); ok {
		e.addLog("INFO", "adblock", fmt.Sprintf("ResiShield: загружено %d правил из быстрого кэша (возраст %s)",
			loaded, age.Truncate(time.Minute)))
		if age < 24*time.Hour {
			return
		}
	}

	// Delay network fetch slightly so cold-start VPN tunnel race always takes priority.
	tm := time.NewTimer(8 * time.Second)
	defer tm.Stop()
	select {
	case <-ctx.Done():
		return
	case <-tm.C:
	}

	e.mu.RLock()
	p := e.pool
	e.mu.RUnlock()
	if !e.deviceOnline.Load() {
		return
	}
	var dialFn func(context.Context, string, string) (net.Conn, error)
	if p != nil {
		dialFn = poolDialHost(p, "raw.githubusercontent.com")
	}
	rCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	cnt, err := split.RefreshDynamicAdblockFeeds(rCtx, cachePath, cfg.LowRAMMode, dialFn)
	cancel()
	if err != nil || cnt == 0 {
		return
	}
	e.mu.RLock()
	tb := e.tun
	e.mu.RUnlock()
	if tb != nil {
		tb.ClearDNSCache()
	}
	e.addLog("INFO", "adblock", fmt.Sprintf("ResiShield обновлён: %d правил (HaGeZi + SmartTV/OEM + DoH-защита)", cnt))
}
