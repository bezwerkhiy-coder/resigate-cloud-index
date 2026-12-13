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
	communityCacheMaxAge  = 6 * time.Hour
	communityCacheMaxKeep = 40
)

type communityCacheEntry struct {
	URI           string `json:"uri"`
	Protocol      string `json:"protocol"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	SourceName    string `json:"sourceName"`
	Trusted       bool   `json:"trusted"`
	ExitCC        string `json:"exitCc"`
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
		if curP != nil && (curP.IsVideoStreamActive() || curP.IsSpeedTestRunning()) {
			return true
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
		}, 0, 10)
		// Top 8 highest-yield feeds (CP-020/012/024 + sing-box + HY2 + RU VLESS)
		limit := 8
		if cfg.LowRAMMode || effProf == "cellular" {
			limit = 5
		}
		for i := 0; i < len(catalog.DefaultCommunityFeedURLs) && i < limit; i++ {
			feedURLs = append(feedURLs, struct {
				url       string
				whitelist bool
			}{catalog.DefaultCommunityFeedURLs[i], false})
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

	if len(allCands) == 0 {
		e.communityMu.Lock()
		e.subStatuses = subStatuses
		e.communityMu.Unlock()
		return
	}

	// Tune concurrency & probe caps strictly by device/carrier profile so battery, RAM, and CGNAT stay safe.
	conc := 3
	maxProbes := 90
	maxAlive := 8
	synPace := 0
	if cfg.LowRAMMode {
		conc = 2
		maxProbes = 45
		maxAlive = 5
	} else if effProf == "cellular" {
		conc = 2
		maxProbes = 40
		maxAlive = 5
		if cfg.NewTspuBypass {
			conc = 1
			synPace = 4
		}
	}
	if hasTrustedUserCandidates(allCands) && maxAlive < 10 {
		maxAlive = 10
	}

	e.netProbeMu.RLock()
	preferTCP := e.lastNetProbe.PreferSoftEtherTCP
	e.netProbeMu.RUnlock()

	e.addLog("INFO", "community", fmt.Sprintf("Тихий фоновый скан VLESS/HY2: %d кандидатов (воркеров=%d, лимит=%d)",
		min(len(allCands), maxProbes), conc, maxAlive))

	var alivePerSourceMu sync.Mutex
	aliveBySource := make(map[string]int)
	bestBySource := make(map[string]string)

	verified, stats := scanner.RunCommunityScan(ctx, scanner.CommunityScanConfig{
		Candidates:        allCands,
		ExcludedCountries: cfg.Filter.ExcludedCountries,
		MaxAlive:          maxAlive,
		MaxProbes:         maxProbes,
		Concurrency:       conc,
		SYNPacingPerSec:   synPace,
		PreferTCP:         preferTCP,
		ShouldPause:       shouldPause,
		OnVerified: func(node scanner.ProbedNode, liveSlot transport.TransportSlot) bool {
			e.recordLiveProbedNode(cfg, node)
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
			return adopted
		},
	}, bl)

	if len(verified) > 0 {
		e.saveCommunityWarmCandidates(cfg, verified)
	}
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

	e.addLog("INFO", "community", fmt.Sprintf("Тихий скан VLESS/HY2 завершён: проверено %d (TCP/QUIC %d), живых %d, в пул %d (отсев: dial=%d 204=%d slow=%d dns=%d geo=%d)",
		stats.Probed, stats.TCPReachable, stats.Verified, stats.Adopted, stats.FailDial, stats.Fail204, stats.FailSlow, stats.FailDNS, stats.FailGeo))
}

func hasTrustedUserCandidates(cands []catalog.ProxyCandidate) bool {
	for _, c := range cands {
		if c.Trusted {
			return true
		}
	}
	return false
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
	trustedSet := make(map[string]bool, len(entries))
	for _, en := range entries {
		if en.VerifiedAtSec < cutoff || en.URI == "" {
			continue
		}
		uris = append(uris, en.URI)
		if en.Trusted {
			trustedSet[en.URI] = true
		}
	}
	if len(uris) == 0 {
		return nil
	}
	parsed, _ := catalog.FilterAndDedupeProxyURIs(uris, "warm_cache", false, false)
	for i := range parsed {
		if trustedSet[parsed[i].URI] {
			parsed[i].Trusted = true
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
		if n.Candidate.ProxyURI == "" {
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

// connectModularProbedNode dials a VLESS / Hysteria2 / WebTunnel ProbedNode on user tap
// and attaches it cleanly into the pool via AttachExternalSlot.
func (e *Engine) connectModularProbedNode(ctx context.Context, p *pool.Pool, n scanner.ProbedNode) error {
	dCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	slot, _, _, _, err := scanner.DialProxyTransportSlot(dCtx, n.Candidate.ProxyURI)
	if err != nil {
		return fmt.Errorf("ошибка подключения %s: %w", n.Candidate.Proto, err)
	}
	if _, herr := slot.ProbeHealth(dCtx, parseDNSAddrs(e.GetConfig().DNSServers)); herr != nil {
		_ = slot.Close()
		return fmt.Errorf("узел %s не отвечает: %w", n.Candidate.Proto, herr)
	}
	if !p.AttachExternalSlot(n, slot, true) {
		_ = slot.Close()
		return fmt.Errorf("пул занят — освободите слот и повторите")
	}
	e.addLog("INFO", "engine", fmt.Sprintf("Подключён узел %s %s (%s)", n.Candidate.Proto, n.ExitIP, n.ExitCountryCC))
	return nil
}

// extractIndexCommunityCandidates pulls pre-verified VLESS/Hysteria2/WebTunnel URIs from SignedIndexV1.
func extractIndexCommunityCandidates(idx *catalog.SignedIndexV1) []catalog.ProxyCandidate {
	if idx == nil || len(idx.Nodes) == 0 {
		return nil
	}
	var uris []string
	for _, n := range idx.Nodes {
		if strings.TrimSpace(n.URI) != "" {
			uris = append(uris, n.URI)
		}
	}
	if len(uris) == 0 {
		return nil
	}
	parsed, _ := catalog.FilterAndDedupeProxyURIs(uris, "cloud_index", false, false)
	return parsed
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
