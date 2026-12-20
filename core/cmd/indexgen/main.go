package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/ovpn"
	"resigate/core/internal/scanner"
	"resigate/core/internal/split"
	"resigate/core/internal/transport"
)

func main() {
	outPath := flag.String("out", "index_v1.json.gz", "output path for gzipped signed index")
	privHex := flag.String("privkey", os.Getenv("RESIGATE_INDEX_PRIVKEY"), "hex-encoded 64-byte Ed25519 private key")
	genKey := flag.Bool("gen-key", false, "generate a fresh Ed25519 keypair and exit")
	ttl := flag.Duration("ttl", 24*time.Hour, "index validity TTL")
	maxNodes := flag.Int("max-nodes", 220, "maximum VPNGate nodes to include")
	includeCommunity := flag.Bool("include-community", false, "also probe & include live verified VLESS/Hysteria2/Trojan community nodes")
	maxCommunity := flag.Int("max-community", 120, "maximum verified VLESS/Hysteria2/Trojan community nodes to include")
	maxProbes := flag.Int("max-probes", 1400, "maximum community candidates to probe in CI")
	concurrency := flag.Int("concurrency", 32, "parallel community probe workers in CI")
	probeYTAdFree := flag.Bool("probe-yt-adfree", true, "run dedicated shadow YouTube ad-free verification pass in CI")
	maxYTAdFree := flag.Int("max-yt-adfree", 12, "maximum verified AdFreeYT shadow nodes to emit in CI")
	probe := flag.Bool("probe", false, "run live TCP/tunnel probing before emitting index")
	sample := flag.Bool("sample", false, "generate deterministic smoke-test sample index offline")
	flag.Parse()

	if *genKey {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintf(os.Stderr, "keygen failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("PUBLIC_HEX=%s\nPRIVATE_HEX=%s\n", hex.EncodeToString(pub), hex.EncodeToString(priv))
		return
	}

	var pub ed25519.PublicKey
	var priv ed25519.PrivateKey
	if *privHex != "" {
		rawPriv, err := hex.DecodeString(*privHex)
		if err != nil || len(rawPriv) != ed25519.PrivateKeySize {
			fmt.Fprintf(os.Stderr, "invalid -privkey (expected 128 hex chars / 64 bytes)\n")
			os.Exit(1)
		}
		priv = ed25519.PrivateKey(rawPriv)
		pub = priv.Public().(ed25519.PublicKey)
	} else {
		var err error
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ephemeral keygen failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("EPHEMERAL_PUBKEY_HEX=%s\n", hex.EncodeToString(pub))
	}

	now := time.Now().Unix()
	idx := &catalog.SignedIndexV1{
		Version:          catalog.IndexVersion1,
		GeneratedAtUnix:  now,
		ExpiresAtUnix:    now + int64(ttl.Seconds()),
		RUBypassPackages: append([]string(nil), catalog.DefaultRUBypassPackages...),
		RUBypassPrefixes: append([]string(nil), catalog.DefaultRUBypassPrefixes...),
	}

	if *sample {
		for i := 0; i < *maxNodes; i++ {
			cc := []string{"DE", "NL", "FI", "GB", "FR", "SE", "US", "SG"}[i%8]
			tier := "GOLD"
			oracles := 5
			if i%3 == 1 {
				tier = "SILVER"
				oracles = 4
			} else if i%5 == 0 {
				tier = "FAST"
				oracles = 2
			}
			idx.Nodes = append(idx.Nodes, catalog.IndexNode{
				ID:           fmt.Sprintf("203.0.113.%d:443", (i%200)+10),
				IP:           fmt.Sprintf("203.0.113.%d", (i%200)+10),
				Port:         443,
				Proto:        "tcp",
				CC:           cc,
				Country:      cc,
				City:         "SampleCity",
				ISP:          "SampleISP",
				Tier:         tier,
				CleanOracles: oracles,
				PingMs:       45 + (i%60),
				SpeedKbps:    18000 - (i%12)*700,
				AdFreeYT:     cc == "AL" || cc == "MM" || cc == "MN",
				PKIRef:       catalog.PKIRefVPNGateDefault,
			})
		}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		opts := catalog.FilterOptions{
			ExcludeTsukuba:    true,
			IncludeUDP:        true,
			ExcludedCountries: []string{"RU", "CN", "IR", "KP"},
		}
		if *probe {
			nodes, _, err := scanner.Run(ctx, scanner.Config{
				Filter:        opts,
				TargetURL:     "https://www.google.com/generate_204",
				TargetSlots:   16,
				MinGoldNodes:  8,
				AllowFastTier: true,
			}, nil)
			if err != nil {
				fmt.Fprintf(os.Stderr, "probe failed: %v\n", err)
				os.Exit(1)
			}
			for _, n := range nodes {
				if len(idx.Nodes) >= *maxNodes {
					break
				}
				idx.Nodes = append(idx.Nodes, catalog.IndexNode{
					ID:           n.Candidate.Endpoint(),
					IP:           n.Candidate.EntryIP,
					Port:         n.Candidate.Port,
					Proto:        n.Candidate.Proto,
					CC:           n.ExitCountryCC,
					Country:      n.ExitCountry,
					City:         n.ExitCity,
					ISP:          n.ExitISP,
					Tier:         n.Reputation.Tier,
					CleanOracles: n.Reputation.CleanCount,
					PingMs:       n.TargetPingMs,
					SpeedKbps:    n.SpeedKbps,
					AdFreeYT:     n.AdFreeYT,
					PKIRef:       catalog.PKIRefVPNGateDefault,
				})
			}
		} else {
			cands, _, err := catalog.Fetch(ctx, nil, opts, nil)
			if err != nil {
				fmt.Fprintf(os.Stderr, "fetch catalog failed: %v\n", err)
				os.Exit(1)
			}
			for _, c := range cands {
				if len(idx.Nodes) >= *maxNodes {
					break
				}
				idx.Nodes = append(idx.Nodes, catalog.IndexNode{
					ID:        c.ID,
					IP:        c.EntryIP,
					Port:      c.Port,
					Proto:     c.Proto,
					CC:        c.CountryShort,
					Country:   c.CountryLong,
					ISP:       c.Operator,
					PingMs:    c.CatalogPingMs,
					SpeedKbps: int(c.SpeedBps / 1000),
					PKIRef:    catalog.PKIRefVPNGateDefault,
				})
			}
		}

		catSummary := &catalog.IndexCatalogSummary{
			RawStandard: len(idx.Nodes),
		}
		if warpClean := transport.ProbeWarpCleanEndpoints(ctx, transport.DefaultWarpEndpoints, 12); len(warpClean) > 0 {
			idx.WarpEndpoints = warpClean
			catSummary.WarpEndpoints = len(warpClean) + len(transport.DefaultWarpAWGEndpoints)
		}

		var allCommCands []catalog.ProxyCandidate
		var fastEUCommCands []catalog.ProxyCandidate
		if *includeCommunity && *maxCommunity > 0 {
			commCtx, commCancel := context.WithTimeout(context.Background(), 180*time.Second)
			defer commCancel()
			type feedReq struct {
				url string
				wl  bool
			}
			var feeds []feedReq
			for _, u := range catalog.DefaultCommunityFeedURLs {
				feeds = append(feeds, feedReq{u, false})
			}
			for _, u := range catalog.DefaultRUWhitelistFeedURLs {
				feeds = append(feeds, feedReq{u, true})
			}

			type feedRes struct {
				cands []catalog.ProxyCandidate
			}
			resCh := make(chan feedRes, len(feeds))
			var fwg sync.WaitGroup
			sem := make(chan struct{}, 6)
			for _, f := range feeds {
				fwg.Add(1)
				go func(req feedReq) {
					defer fwg.Done()
					select {
					case sem <- struct{}{}:
						defer func() { <-sem }()
					case <-commCtx.Done():
						return
					}
					fCtx, fCancel := context.WithTimeout(commCtx, 10*time.Second)
					body, _, ferr := catalog.FetchSubscription(fCtx, req.url, nil)
					fCancel()
					if ferr != nil || len(body) == 0 {
						return
					}
					parsed, _ := catalog.ParseSubscriptionPayload(body, req.url, false, req.wl)
					resCh <- feedRes{cands: parsed}
				}(f)
			}
			go func() {
				fwg.Wait()
				close(resCh)
			}()

			var cands []catalog.ProxyCandidate
			seen := make(map[string]struct{}, 4096)
			for fr := range resCh {
				for _, c := range fr.cands {
					k := c.DedupKey
					if k == "" {
						k = c.URI
					}
					if _, dup := seen[k]; dup {
						continue
					}
					seen[k] = struct{}{}
					cands = append(cands, c)
					switch c.Protocol {
					case "vless":
						catSummary.RawVLESS++
					case "hysteria2":
						catSummary.RawHysteria2++
					case "trojan":
						catSummary.RawTrojan++
					}
				}
			}
			allCommCands = cands
			if len(cands) > 0 {
				probeTarget := *maxCommunity * 2
				if probeTarget < 160 {
					probeTarget = 160
				}
				verified, stats := scanner.RunCommunityScan(commCtx, scanner.CommunityScanConfig{
					Candidates:        cands,
					ExcludedCountries: opts.ExcludedCountries,
					MaxAlive:          probeTarget,
					MaxProbes:         *maxProbes,
					Concurrency:       *concurrency,
					FastCommunityMode: true,
				}, nil)
				selected := selectDiverseCommunityNodes(verified, *maxCommunity)
				for _, vn := range selected {
					if vn.Candidate.ProxyURI != "" && vn.SpeedKbps >= 1500 && len(fastEUCommCands) < 35 {
						normProto := "vless"
						uLow := strings.ToLower(vn.Candidate.ProxyURI)
						switch {
						case strings.HasPrefix(uLow, "hy2://") || strings.HasPrefix(uLow, "hysteria2://"):
							normProto = "hysteria2"
						case strings.HasPrefix(uLow, "trojan://"):
							normProto = "trojan"
						case strings.HasPrefix(uLow, "webtunnel://"):
							normProto = "webtunnel"
						}
						fastEUCommCands = append(fastEUCommCands, catalog.ProxyCandidate{
							URI:         vn.Candidate.ProxyURI,
							Protocol:    normProto,
							Host:        vn.Candidate.EntryIP,
							Port:        vn.Candidate.Port,
							SourceName:  "cloud_index_eu",
							CountryHint: strings.ToUpper(vn.ExitCountryCC),
							AdFreeYT:    vn.AdFreeYT,
						})
					}
				}
				fmt.Printf("community probe: cands=%d probed=%d reachable=%d verified=%d selected=%d (failDial=%d fail204=%d failSlow=%d failDNS=%d failGeo=%d)\n",
					len(cands), stats.Probed, stats.TCPReachable, stats.Verified, len(selected),
					stats.FailDial, stats.Fail204, stats.FailSlow, stats.FailDNS, stats.FailGeo)
				for _, n := range selected {
					tk := communityTransportKind(n.Candidate.Proto)
					idx.Nodes = append(idx.Nodes, catalog.IndexNode{
						ID:            n.Candidate.ID,
						IP:            n.Candidate.EntryIP,
						Port:          n.Candidate.Port,
						Proto:         n.Candidate.Proto,
						CC:            n.ExitCountryCC,
						Country:       n.ExitCountry,
						City:          n.ExitCity,
						ISP:           n.ExitISP,
						Tier:          "FAST",
						CleanOracles:  n.Reputation.CleanCount,
						PingMs:        n.TargetPingMs,
						SpeedKbps:     n.SpeedKbps,
						AdFreeYT:      n.AdFreeYT,
						TransportKind: tk,
						URI:           n.Candidate.ProxyURI,
					})
				}
			}
		}
		if *probe && *probeYTAdFree && *maxYTAdFree > 0 {
			ytCtx, ytCancel := context.WithTimeout(context.Background(), 110*time.Second)
			ytNodes := probeIndexAdFreeYouTubeNodes(ytCtx, allCommCands, fastEUCommCands, *maxYTAdFree, *concurrency)
			ytCancel()
			mergedCount := mergeAdFreeYouTubeNodes(idx, ytNodes, *maxYTAdFree)
			fmt.Printf("youtube ad-free probe: verified=%d merged=%d\n", len(ytNodes), mergedCount)
		}
		idx.CatalogSummary = catSummary
	}

	if err := catalog.SignIndex(idx, priv); err != nil {
		fmt.Fprintf(os.Stderr, "sign failed: %v\n", err)
		os.Exit(1)
	}
	gzBytes, err := catalog.MarshalSignedIndexGzip(idx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gzip failed: %v\n", err)
		os.Exit(1)
	}
	if _, err := catalog.VerifyAndDecodeIndex(gzBytes, []ed25519.PublicKey{pub}, now); err != nil {
		fmt.Fprintf(os.Stderr, "self-verify failed: %v\n", err)
		os.Exit(1)
	}
	if dir := filepath.Dir(*outPath); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	if err := os.WriteFile(*outPath, gzBytes, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("OK: wrote %s (%d nodes, %d bytes gzip)\n", *outPath, len(idx.Nodes), len(gzBytes))
}

// selectDiverseCommunityNodes enforces protocol, country, REALITY pubkey, and /24 subnet diversity
// quotas when picking top community nodes for SignedIndexV1, favoring RU-reachable European/443 endpoints.
func selectDiverseCommunityNodes(verified []scanner.ProbedNode, limit int) []scanner.ProbedNode {
	if limit <= 0 || len(verified) == 0 {
		return nil
	}
	ranked := append([]scanner.ProbedNode(nil), verified...)
	sort.SliceStable(ranked, func(i, j int) bool {
		si, sj := indexCommunityRankScore(ranked[i]), indexCommunityRankScore(ranked[j])
		if si != sj {
			return si > sj
		}
		return ranked[i].TargetPingMs < ranked[j].TargetPingMs
	})
	if len(ranked) <= limit {
		return ranked
	}

	quotas := map[string]int{
		"hysteria2": limit * 30 / 100,
		"vless":     limit * 50 / 100,
		"extra":     limit * 20 / 100,
	}
	const maxPerPubKey = 4
	const maxPerSubnet24 = 3
	maxPerCC := max(limit/5, 10)

	picked := make([]bool, len(ranked))
	protoCnt := make(map[string]int, 4)
	ccCnt := make(map[string]int, 24)
	pbkCnt := make(map[string]int, 24)
	subCnt := make(map[string]int, 32)
	out := make([]scanner.ProbedNode, 0, limit)

	canTake := func(n scanner.ProbedNode, enforceCC bool) (bool, string, string, string, string) {
		b := scanner.ClassifyProtocolBucket(n.Candidate.Proto, "", n.Candidate.Source)
		cc := strings.ToUpper(strings.TrimSpace(n.ExitCountryCC))
		pbk := extractVlessPBK(n.Candidate.ProxyURI)
		sub := ipv4Subnet24(n.Candidate.EntryIP)
		if enforceCC && cc != "" && ccCnt[cc] >= maxPerCC {
			return false, b, cc, pbk, sub
		}
		if pbk != "" && pbkCnt[pbk] >= maxPerPubKey {
			return false, b, cc, pbk, sub
		}
		if sub != "" && subCnt[sub] >= maxPerSubnet24 {
			return false, b, cc, pbk, sub
		}
		return true, b, cc, pbk, sub
	}
	markTaken := func(i int, n scanner.ProbedNode, b, cc, pbk, sub string) {
		picked[i] = true
		protoCnt[b]++
		if cc != "" {
			ccCnt[cc]++
		}
		if pbk != "" {
			pbkCnt[pbk]++
		}
		if sub != "" {
			subCnt[sub]++
		}
		out = append(out, n)
	}

	// Pass 1: Respect protocol, country, pubkey, and /24 quotas.
	for i, n := range ranked {
		if len(out) >= limit {
			break
		}
		ok, b, cc, pbk, sub := canTake(n, true)
		if !ok {
			continue
		}
		q := quotas[b]
		if q <= 0 {
			q = limit / 5
		}
		if protoCnt[b] < q {
			markTaken(i, n, b, cc, pbk, sub)
		}
	}
	// Pass 2: Fill remaining slots keeping pubkey, /24, and CC caps strictly enforced.
	for i, n := range ranked {
		if len(out) >= limit {
			break
		}
		if picked[i] {
			continue
		}
		if ok, b, cc, pbk, sub := canTake(n, true); ok {
			markTaken(i, n, b, cc, pbk, sub)
		}
	}
	// Pass 3: Relax only CC cap (still guarding against single-pubkey/subnet farms).
	for i, n := range ranked {
		if len(out) >= limit {
			break
		}
		if picked[i] {
			continue
		}
		if ok, b, cc, pbk, sub := canTake(n, false); ok {
			markTaken(i, n, b, cc, pbk, sub)
		}
	}
	return out
}

func indexCommunityRankScore(n scanner.ProbedNode) int {
	score := n.SpeedKbps
	if score > 25000 {
		score = 25000 + (score-25000)/10
	}
	switch n.Candidate.Port {
	case 443, 8443, 2053, 2083, 2087, 2096:
		score += 2500
	}
	switch strings.ToUpper(strings.TrimSpace(n.ExitCountryCC)) {
	case "DE", "NL", "FI", "SE", "LV", "LT", "EE", "PL", "FR", "GB", "CH", "CZ", "AT", "NO", "RO", "BG", "MD":
		score += 2000
	}
	uriLow := strings.ToLower(n.Candidate.ProxyURI)
	if n.Candidate.Port != 443 && strings.Contains(uriLow, "sni=cloudflare.com") {
		score -= 4000
	}
	return score
}

func extractVlessPBK(rawURI string) string {
	if rawURI == "" || !strings.Contains(strings.ToLower(rawURI), "pbk=") {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(u.Query().Get("pbk"))
}

func ipv4Subnet24(ip string) string {
	parts := strings.Split(strings.TrimSpace(ip), ".")
	if len(parts) != 4 {
		return ""
	}
	return parts[0] + "." + parts[1] + "." + parts[2]
}

func communityTransportKind(proto string) string {
	pLow := strings.ToLower(proto)
	switch {
	case strings.HasPrefix(pLow, "hy2") || strings.HasPrefix(pLow, "hysteria"):
		return "hysteria2"
	case strings.HasPrefix(pLow, "trojan"):
		return "trojan"
	case strings.Contains(pLow, "webtunnel"):
		return "webtunnel"
	default:
		return "vless_xhttp"
	}
}

func probeIndexAdFreeYouTubeNodes(
	ctx context.Context,
	allCommCands []catalog.ProxyCandidate,
	fastEUCommCands []catalog.ProxyCandidate,
	maxYTAdFree int,
	concurrency int,
) []catalog.IndexNode {
	if maxYTAdFree <= 0 || ctx.Err() != nil {
		return nil
	}
	// Collect OpenVPN unmonetized/RU shadow candidates separately (ignoring general ExcludedCountries).
	ovpnFilter := catalog.FilterOptions{
		ExcludeTsukuba: true,
		IncludeUDP:     true,
	}
	var ovpnCands []catalog.Candidate
	if fetched, _, err := catalog.Fetch(ctx, nil, ovpnFilter, nil); err == nil {
		for _, c := range fetched {
			if split.IsNoAdsYouTubeCountry(c.CountryShort) {
				ovpnCands = append(ovpnCands, c)
			}
		}
	}
	if len(ovpnCands) > 30 {
		ovpnCands = ovpnCands[:30]
	}

	// Collect isolated unmonetized country-specific Shadow YouTube feeds (NEVER mixed into main index catalog!).
	var shadowFeedCands []catalog.ProxyCandidate
	var sfMu sync.Mutex
	var sfWG sync.WaitGroup
	for _, feed := range catalog.DefaultShadowYouTubeFeeds {
		sfWG.Add(1)
		go func(f catalog.ShadowYouTubeFeed) {
			defer sfWG.Done()
			fCtx, fCancel := context.WithTimeout(ctx, 8*time.Second)
			body, _, ferr := catalog.FetchSubscription(fCtx, f.URL, nil)
			fCancel()
			if ferr != nil || len(body) == 0 {
				return
			}
			parsed, _ := catalog.ParseSubscriptionPayload(body, "shadow_yt_feed", false, false)
			if len(parsed) == 0 {
				return
			}
			for i := range parsed {
				parsed[i].CountryHint = f.CountryHint
				parsed[i].SourceName = "shadow_yt_feed"
			}
			sfMu.Lock()
			shadowFeedCands = append(shadowFeedCands, parsed...)
			sfMu.Unlock()
		}(feed)
	}
	sfWG.Wait()

	// Pre-filter unmonetized/RU-hinted candidates via fast TCP reachability before spending TLS/YouTube budget.
	var rawUnmonetized []catalog.ProxyCandidate
	seenRaw := make(map[string]struct{}, 256)
	addRaw := func(pc catalog.ProxyCandidate) {
		k := strings.ToLower(pc.Protocol) + ":" + strings.ToLower(pc.Host) + ":" + fmt.Sprintf("%d", pc.Port)
		if _, dup := seenRaw[k]; dup {
			return
		}
		seenRaw[k] = struct{}{}
		rawUnmonetized = append(rawUnmonetized, pc)
	}
	for _, c := range shadowFeedCands {
		addRaw(c)
	}
	for _, c := range allCommCands {
		if ok, cc := scanner.IsLikelyAdFreeProxyCandidate(c); ok {
			if cc != "" {
				c.CountryHint = cc
			}
			addRaw(c)
			if len(rawUnmonetized) >= 240 {
				break
			}
		}
	}
	tcpLiveUnmonetized := scanner.PreFilterReachableTCP(ctx, rawUnmonetized, 120, 32, nil)

	// Build interleaved priority queue: already-verified-live fastEUCommCands interleaved with TCP-live RU/AL proxies
	// so live tunnels are NEVER buried behind dead raw endpoints!
	var proxyQueue []catalog.ProxyCandidate
	seenProxy := make(map[string]struct{}, 192)
	addProxy := func(pc catalog.ProxyCandidate) {
		k := strings.ToLower(pc.Protocol) + ":" + strings.ToLower(pc.Host) + ":" + fmt.Sprintf("%d", pc.Port)
		if _, dup := seenProxy[k]; dup {
			return
		}
		seenProxy[k] = struct{}{}
		proxyQueue = append(proxyQueue, pc)
	}
	for i := 0; i < len(fastEUCommCands) || i < len(tcpLiveUnmonetized); i++ {
		if i < len(fastEUCommCands) {
			addProxy(fastEUCommCands[i])
		}
		if i < len(tcpLiveUnmonetized) {
			addProxy(tcpLiveUnmonetized[i])
		}
	}
	fmt.Printf("youtube ad-free queue: shadowFeed=%d rawUnmon=%d tcpLive=%d fastEU=%d ovpn=%d\n",
		len(shadowFeedCands), len(rawUnmonetized), len(tcpLiveUnmonetized), len(fastEUCommCands), len(ovpnCands))

	type workItem struct {
		ovpn  *catalog.Candidate
		proxy *catalog.ProxyCandidate
	}
	items := make([]workItem, 0, len(ovpnCands)+len(proxyQueue))
	for i := range proxyQueue {
		pc := proxyQueue[i]
		items = append(items, workItem{proxy: &pc})
	}
	for i := range ovpnCands {
		oc := ovpnCands[i]
		items = append(items, workItem{ovpn: &oc})
	}
	if len(items) == 0 {
		return nil
	}

	workers := concurrency
	if workers <= 0 || workers > 16 {
		workers = 16
	}
	if workers > len(items) {
		workers = len(items)
	}

	jobs := make(chan workItem, len(items))
	for _, it := range items {
		jobs <- it
	}
	close(jobs)

	var mu sync.Mutex
	results := make([]catalog.IndexNode, 0, maxYTAdFree)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range jobs {
				if ctx.Err() != nil {
					return
				}
				mu.Lock()
				full := len(results) >= maxYTAdFree
				mu.Unlock()
				if full {
					return
				}
				pCtx, pCancel := context.WithTimeout(ctx, 14*time.Second)
				var node *catalog.IndexNode
				if it.proxy != nil {
					pc := *it.proxy
					slot, host, port, remark, err := scanner.DialProxyTransportSlotWithOptions(pCtx, pc.URI, !pc.Trusted)
					if err == nil && slot != nil {
						hintCC := strings.ToUpper(strings.TrimSpace(pc.CountryHint))
						if hintCC == "" {
							hintCC, _ = scanner.ParseCountryHintFromRemark(remark)
						}
						lat, kbps, af, gl, ok := scanner.VerifyTransportSlotYouTubeNoAds(pCtx, slot, hintCC)
						_ = slot.Close()
						if ok && af && kbps >= 1500 && lat <= 1800 && gl != "" && split.IsNoAdsYouTubeCountry(gl) {
							cc := hintCC
							if cc == "" {
								cc = gl
							}
							badge := slot.ProtocolBadge()
							node = &catalog.IndexNode{
								ID:            strings.ToLower(pc.Protocol) + ":" + fmt.Sprintf("%s:%d", host, port),
								IP:            host,
								Port:          port,
								Proto:         badge,
								CC:            cc,
								Country:       cc,
								ISP:           pc.SourceName,
								Tier:          "FAST",
								PingMs:        lat,
								SpeedKbps:     kbps,
								AdFreeYT:      true,
								TransportKind: communityTransportKind(badge),
								URI:           pc.URI,
							}
						}
					}
				} else if it.ovpn != nil {
					oc := *it.ovpn
					if len(oc.OVPNRaw) > 0 {
						tun, err := ovpn.Start(pCtx, ovpn.DialOptions{
							OVPNRaw:        oc.OVPNRaw,
							DialTimeout:    4200 * time.Millisecond,
							SkipCertVerify: true,
						})
						if err == nil && tun != nil {
							lat, kbps, af, gl, ok := scanner.VerifyTransportSlotYouTubeNoAds(pCtx, tun, oc.CountryShort)
							_ = tun.Close()
							if ok && af && kbps >= 1500 && lat <= 1800 && (split.IsNoAdsYouTubeCountry(gl) || (gl == "" && split.IsNoAdsYouTubeCountry(oc.CountryShort))) {
								cc := strings.ToUpper(strings.TrimSpace(oc.CountryShort))
								if cc == "" && gl != "" {
									cc = gl
								}
								node = &catalog.IndexNode{
									ID:        oc.Endpoint(),
									IP:        oc.EntryIP,
									Port:      oc.Port,
									Proto:     oc.Proto,
									CC:        cc,
									Country:   oc.CountryLong,
									ISP:       oc.Operator,
									Tier:      "FAST",
									PingMs:    lat,
									SpeedKbps: kbps,
									AdFreeYT:  true,
									PKIRef:    catalog.PKIRefVPNGateDefault,
								}
							}
						}
					}
				}
				pCancel()
				if node == nil {
					continue
				}
				mu.Lock()
				if len(results) < maxYTAdFree {
					results = append(results, *node)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return results
}

func mergeAdFreeYouTubeNodes(idx *catalog.SignedIndexV1, ytNodes []catalog.IndexNode, maxYT int) int {
	if idx == nil || len(ytNodes) == 0 || maxYT <= 0 {
		return 0
	}
	byID := make(map[string]int, len(idx.Nodes))
	byURI := make(map[string]int, len(idx.Nodes))
	for i, n := range idx.Nodes {
		if n.ID != "" {
			byID[n.ID] = i
		}
		if n.URI != "" {
			byURI[n.URI] = i
		}
	}
	merged := 0
	for _, yn := range ytNodes {
		if merged >= maxYT {
			break
		}
		if yn.URI != "" {
			if pos, ok := byURI[yn.URI]; ok {
				// Keep existing non-RU CC for general traffic while marking AdFreeYT=true for Shadow #99.
				idx.Nodes[pos].AdFreeYT = true
				merged++
				continue
			}
		}
		if yn.ID != "" {
			if pos, ok := byID[yn.ID]; ok {
				idx.Nodes[pos].AdFreeYT = true
				merged++
				continue
			}
		}
		idx.Nodes = append(idx.Nodes, yn)
		if yn.ID != "" {
			byID[yn.ID] = len(idx.Nodes) - 1
		}
		if yn.URI != "" {
			byURI[yn.URI] = len(idx.Nodes) - 1
		}
		merged++
	}
	return merged
}
