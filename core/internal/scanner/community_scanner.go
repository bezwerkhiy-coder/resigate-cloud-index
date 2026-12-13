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
	"resigate/core/internal/split"
	"resigate/core/internal/transport"
)

// CommunityScanConfig controls the silent background VLESS / Hysteria2 / WebTunnel discovery & verification funnel.
type CommunityScanConfig struct {
	Candidates        []catalog.ProxyCandidate
	ExcludedCountries []string
	MaxAlive          int // stop once this many verified nodes are found (default 8)
	MaxProbes         int // hard upper bound on probed candidates per sweep (default 120)
	Concurrency       int // parallel workers (Wi-Fi: 3-4, LTE: 1-2, Low-RAM TV: 2, CI: 16)
	SYNPacingPerSec   int // optional polite probe rate cap on LTE (0 = unlimited)
	MinCommunityKbps  int // minimum burst speed for untrusted public nodes (default 800 kbps)
	MinTrustedKbps    int // minimum burst speed for trusted user subscription nodes (default 250 kbps)
	ShouldPause       func() bool
	OnVerified        func(node ProbedNode, liveSlot transport.TransportSlot) bool
	OnLog             func(level, comp, msg string)
}

// CommunityScanStats summarizes one background community verification pass.
type CommunityScanStats struct {
	Probed       int
	TCPReachable int
	Verified     int
	Adopted      int
}

// DialProxyTransportSlot parses a vless://, hy2://, hysteria2://, or webtunnel:// URI
// and initializes its modular TransportSlot driver.
func DialProxyTransportSlot(ctx context.Context, rawURI string) (transport.TransportSlot, string, int, string, error) {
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
		cfg.MinCommunityKbps = 800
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

	// Stage 0: Prioritize trusted user subscriptions, then REALITY / Hysteria2 / XHTTP / gRPC.
	ordered := append([]catalog.ProxyCandidate(nil), cfg.Candidates...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return communityCandidatePriority(ordered[i]) > communityCandidatePriority(ordered[j])
	})
	if len(ordered) > cfg.MaxProbes {
		ordered = ordered[:cfg.MaxProbes]
	}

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
	seenExit := make(map[string]bool, cfg.MaxAlive)
	var probedCnt, tcpReachCnt, verifiedCnt, adoptedCnt atomic.Int32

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
				node, liveSlot, reached, err := VerifyProxyCandidate(scanCtx, cand, excludedCC, cfg.MinCommunityKbps, cfg.MinTrustedKbps, bl)
				if reached {
					tcpReachCnt.Add(1)
				}
				if err != nil || node == nil || liveSlot == nil {
					if liveSlot != nil {
						_ = liveSlot.Close()
					}
					continue
				}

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
		Probed:       int(probedCnt.Load()),
		TCPReachable: int(tcpReachCnt.Load()),
		Verified:     int(verifiedCnt.Load()),
		Adopted:      int(adoptedCnt.Load()),
	}
}

func communityCandidatePriority(c catalog.ProxyCandidate) int {
	score := 0
	if c.Trusted {
		score += 1000
	}
	if c.WhitelistFeed {
		score += 120
	}
	switch c.Protocol {
	case "hysteria2":
		score += 90
	case "vless":
		switch c.Security {
		case "reality":
			score += 85
		case "tls":
			score += 65
		default:
			score += 20
		}
		switch c.TransportType {
		case "xhttp":
			score += 25
		case "grpc":
			score += 20
		case "ws":
			score += 15
		case "tcp":
			score += 10
		}
	case "webtunnel":
		score += 60
	}
	if catalog.IsMobileFriendlyPort(c.Port) {
		score += 15
	}
	return score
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

// VerifyProxyCandidate runs Stages 1–3 on a single VLESS / Hysteria2 / WebTunnel candidate.
// On success, returns the populated ProbedNode and the live open TransportSlot (caller must close or adopt it).
func VerifyProxyCandidate(
	ctx context.Context,
	cand catalog.ProxyCandidate,
	excludedCC map[string]bool,
	minCommunityKbps int,
	minTrustedKbps int,
	bl *catalog.Blacklist,
) (*ProbedNode, transport.TransportSlot, bool, error) {
	if !catalog.IsSafePublicProxyHost(cand.Host, cand.Port) {
		return nil, nil, false, errors.New("unsafe proxy host")
	}

	// Stage 1: Fast TCP reachability gate (1.2s) for TCP-based transports so dead IPs cost zero TLS CPU.
	tcpPingMs := 0
	if cand.Protocol != "hysteria2" {
		t0 := time.Now()
		d := net.Dialer{Timeout: 1200 * time.Millisecond}
		raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(cand.Host, fmt.Sprintf("%d", cand.Port)))
		if err != nil {
			return nil, nil, false, err
		}
		_ = raw.Close()
		tcpPingMs = int(time.Since(t0).Milliseconds())
		if tcpPingMs <= 0 {
			tcpPingMs = 1
		}
	}

	// Stage 2: Establish real transport slot (REALITY HMAC-SHA512 / TLS / HY2 HTTP3-233) & strict X.509 probe.
	slot, host, port, remark, err := DialProxyTransportSlot(ctx, cand.URI)
	if err != nil || slot == nil {
		return nil, nil, cand.Protocol != "hysteria2", err
	}
	reached := true

	inTunTr := &http.Transport{
		DialContext:           slot.DialContext,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: false, MinVersion: tls.VersionTLS12}, // STRICT X.509 anti-MITM!
		TLSHandshakeTimeout:   3500 * time.Millisecond,
		ResponseHeaderTimeout: 3500 * time.Millisecond,
		DisableKeepAlives:     false,
		MaxIdleConns:          2,
	}
	defer inTunTr.CloseIdleConnections()
	inTunClient := &http.Client{
		Timeout:   4500 * time.Millisecond,
		Transport: inTunTr,
	}

	// Strict HTTPS generate_204 x2 -> proves genuine Internet egress, valid Google cert (no MITM!), and measures RTT+jitter.
	rtt1, err := strictHTTPS204Probe(ctx, inTunClient)
	if err != nil {
		_ = slot.Close()
		return nil, nil, reached, fmt.Errorf("strict 204 probe #1: %w", err)
	}
	rtt2, err := strictHTTPS204Probe(ctx, inTunClient)
	if err != nil {
		rtt2 = rtt1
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
		return nil, nil, reached, fmt.Errorf("high latency %dms", targetPingMs)
	}

	// Stage 3A: 256 KB HTTPS burst download -> simultaneously detects 16 KB TSPU cutoff AND measures real throughput!
	speedKbps := MeasureBurstThroughputKbps(ctx, inTunClient, 256*1024, 4500*time.Millisecond)
	minSpeed := minCommunityKbps
	if cand.Trusted {
		minSpeed = minTrustedKbps
	}
	if speedKbps < minSpeed {
		_ = slot.Close()
		return nil, nil, reached, fmt.Errorf("slow or 16KB-stalled (%d kbps < %d)", speedKbps, minSpeed)
	}

	// Stage 3B: In-tunnel DNS sanity check (must resolve to public IPv4/IPv6, not poisoned 0.0.0.0/127.0.0.1).
	dnsCtx, dnsCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	addrs, dnsErr := slot.LookupHost(dnsCtx, "www.google.com")
	dnsCancel()
	if dnsErr != nil || !hasPublicResolvedIP(addrs) {
		// Allow trusted user nodes even if remote DNS-over-TCP is blocked, since FakeIP/DoT handles DNS.
		if !cand.Trusted {
			_ = slot.Close()
			return nil, nil, reached, errors.New("in-tunnel DNS sanity check failed")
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
	if exitCountry == "" {
		exitCountry = slot.ProtocolBadge()
	}
	if bl != nil && bl.Contains(exitIP) {
		_ = slot.Close()
		return nil, nil, reached, errors.New("exit IP blacklisted")
	}
	if !cand.Trusted && excludedCC[exitCC] {
		_ = slot.Close()
		return nil, nil, reached, fmt.Errorf("excluded exit country %s", exitCC)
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
		rep.CleanCount = 5
	} else if ipInfo != nil {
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
	if speedKbps >= 2500 && split.IsNoAdsYouTubeCountry(exitCC) {
		ytCtx, ytCancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		if ytOK, ytAF := VerifyWatchNoAdsQuick(ytCtx, inTunClient); ytOK && ytAF {
			adFreeYT = true
		}
		ytCancel()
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
	pCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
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
