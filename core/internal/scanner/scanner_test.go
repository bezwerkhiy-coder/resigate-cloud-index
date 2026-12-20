package scanner

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"resigate/core/internal/catalog"
)

func TestQualityCompositeScorePrefersFastLowPingNodes(t *testing.T) {
	fast := ProbedNode{
		TargetPingMs: 320,
		SpeedKbps:    12000,
		Reputation:   ReputationReport{Tier: "GOLD", CleanCount: 5},
	}
	slow := ProbedNode{
		TargetPingMs: 1850,
		SpeedKbps:    250,
		Reputation:   ReputationReport{Tier: "GOLD", CleanCount: 5},
	}
	if QualityCompositeScore(fast) <= QualityCompositeScore(slow) {
		t.Fatalf("expected high-speed low-ping node (%d) to outrank congested slow node (%d)",
			QualityCompositeScore(fast), QualityCompositeScore(slow))
	}
	albania := ProbedNode{
		ExitCountryCC: "AL",
		TargetPingMs:  400,
		SpeedKbps:     6000,
		Reputation:    ReputationReport{Tier: "GOLD", CleanCount: 5},
	}
	if QualityCompositeScoreFor(albania, true) <= QualityCompositeScoreFor(albania, false) {
		t.Fatalf("expected AL node to receive YouTube no-ads preference boost")
	}

	adFreeSlow := &ProbedNode{ExitCountryCC: "AL", SpeedKbps: 200}
	adFreeFast := &ProbedNode{ExitCountryCC: "AL", SpeedKbps: 2400}
	turboNode := &ProbedNode{ExitCountryCC: "NL", SpeedKbps: 12000}

	if chosen, isAF := SelectBestYouTubeNode(adFreeFast, turboNode, true); !isAF || chosen != adFreeFast {
		t.Fatalf("expected fast ad-free AL node (>=1200 kbps) to beat generic turbo when preferNoAds=true")
	}
	if chosen, isAF := SelectBestYouTubeNode(adFreeSlow, turboNode, true); isAF || chosen != turboNode {
		t.Fatalf("expected potato 200 kbps AL node to yield to 12 Mbps turbo relay")
	}

	// Profile-aware TV threshold (4000 kbps): 2800 kbps ad-free yields to 12 Mbps turbo, while 4500 kbps wins.
	adFreeMid := &ProbedNode{ExitCountryCC: "KG", SpeedKbps: 2800}
	adFreeTV := &ProbedNode{ExitCountryCC: "KG", SpeedKbps: 4500}
	if chosen, isAF := SelectBestYouTubeNodeWithMin(adFreeMid, turboNode, true, 4000); isAF || chosen != turboNode {
		t.Fatalf("expected 2800 kbps KG node to yield to 12 Mbps turbo under TV 4000 kbps floor")
	}
	if chosen, isAF := SelectBestYouTubeNodeWithMin(adFreeTV, turboNode, true, 4000); !isAF || chosen != adFreeTV {
		t.Fatalf("expected 4500 kbps KG node to win under TV 4000 kbps floor")
	}
	// When turbo is also moderate (5000 kbps), 2800 kbps ad-free stays preferred (2800*2 >= 5000 and >= 2000).
	turboMid := &ProbedNode{ExitCountryCC: "NL", SpeedKbps: 5000}
	if chosen, isAF := SelectBestYouTubeNodeWithMin(adFreeMid, turboMid, true, 4000); !isAF || chosen != adFreeMid {
		t.Fatalf("expected 2800 kbps KG node to beat 5000 kbps turbo via 2x ratio fallback")
	}

	// Latency-aware scoring: responsive 4100 kbps / 180 ms relay beats laggy 4332 kbps / 4640 ms zombie.
	if youtubeCandidateScore(4100, 180) <= youtubeCandidateScore(4332, 4640) {
		t.Fatalf("expected low-latency 4100kbps/180ms to outscore 4332kbps/4640ms")
	}
	laggyAF := &ProbedNode{ExitCountryCC: "KG", SpeedKbps: 4332, TargetPingMs: 4640}
	snappyTurbo := &ProbedNode{ExitCountryCC: "NL", SpeedKbps: 3900, TargetPingMs: 220}
	if chosen, isAF := SelectBestYouTubeNodeWithMin(laggyAF, snappyTurbo, true, 1800); isAF || chosen != snappyTurbo {
		t.Fatalf("expected severe-lag 4640ms ad-free node to yield to snappy 220ms 3900kbps turbo")
	}

	samplePlayer := []byte(`{"playabilityStatus":{"status":"OK"},"streamingData":{"formats":[{"url":"https://rr2---sn-4g5e6nsz.googlevideo.com/videoplayback?expire=1700000000"}]}}`)
	if u := extractGooglevideoURL(samplePlayer); u == "" {
		t.Fatalf("expected extractGooglevideoURL to parse direct stream url")
	}

	monetizedPlayer := []byte(`{"playabilityStatus":{"status":"OK"},"adPlacements":[{"adPlacementRenderer":{"config":{}}}]}`)
	playable, hasAds := HasYouTubePlayerAds(monetizedPlayer)
	if !playable || !hasAds {
		t.Fatalf("expected monetized player JSON to report playable=true hasAds=true (got %v,%v)", playable, hasAds)
	}
	adFreePlayer := []byte(`{"playabilityStatus":{"status":"OK"},"streamingData":{"formats":[]}}`)
	playable2, hasAds2 := HasYouTubePlayerAds(adFreePlayer)
	if !playable2 || hasAds2 {
		t.Fatalf("expected ad-free player JSON to report playable=true hasAds=false (got %v,%v)", playable2, hasAds2)
	}
	sampleHTML := []byte(`<html><script>var ytCfg={"INNERTUBE_CONTEXT_GL":"KG","visitorData":"Cgt123"};var ytInitialPlayerResponse = {"playabilityStatus":{"status":"OK"},"streamingData":{"formats":[{"url":"https://rr1---sn-kg.googlevideo.com/videoplayback?a={1}"}]}};</script></html>`)
	pOK, af, vd, gl, cdn := ParseYouTubeWatchAds(sampleHTML)
	if !pOK || !af || vd != "Cgt123" || gl != "KG" || cdn == "" {
		t.Fatalf("unexpected ParseYouTubeWatchAds result: pOK=%v af=%v vd=%q gl=%q cdn=%q", pOK, af, vd, gl, cdn)
	}

	// VerifyWatchNoAdsQuick and verifyFullYouTubeTunnel must REJECT monetized googleGL (US/DE/JP)
	// even when adPlacements is absent from the HTML payload.
	monetizedGLHTML := strings.Repeat(" ", 25000) + `<html><script>var ytCfg={"INNERTUBE_CONTEXT_GL":"US","visitorData":"CgtUS"};var ytInitialPlayerResponse = {"playabilityStatus":{"status":"OK"},"streamingData":{"formats":[{"url":"https://rr1---sn-us.googlevideo.com/videoplayback?a=1"}]}};</script></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(monetizedGLHTML))
	}))
	defer srv.Close()
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		u, _ := http.NewRequestWithContext(req.Context(), req.Method, srv.URL+req.URL.RequestURI(), req.Body)
		return srv.Client().Do(u)
	})
	cl := &http.Client{Transport: rt, Timeout: 3 * time.Second}
	reachable, afQuick := VerifyWatchNoAdsQuick(context.Background(), cl)
	if !reachable || afQuick {
		t.Fatalf("expected VerifyWatchNoAdsQuick to reject monetized GL=US (reachable=%v af=%v)", reachable, afQuick)
	}
	_, _, afFull, _ := verifyFullYouTubeTunnel(context.Background(), cl, "AL")
	if afFull {
		t.Fatalf("expected verifyFullYouTubeTunnel to reject AL exit returning googleGL=US")
	}
	_, _, afUS, _ := verifyFullYouTubeTunnel(context.Background(), cl, "US")
	if afUS {
		t.Fatalf("expected verifyFullYouTubeTunnel to reject monetized exitCC=US")
	}

	// Pillar 1 GL ground truth: foreign WARP ("CF") or EU VPS ("NL") returning INNERTUBE_CONTEXT_GL="RU"
	// with 0 ads + valid thumbnail + CDN burst MUST be accepted as ad-free!
	ruGLHTML := strings.Repeat(" ", 25000) + `<html><script>var ytCfg={"INNERTUBE_CONTEXT_GL":"RU","visitorData":"CgtRU"};var ytInitialPlayerResponse = {"playabilityStatus":{"status":"OK"},"streamingData":{"formats":[{"url":"https://rr1---sn-ru.googlevideo.com/videoplayback?a=1"}]}};</script></html>`
	jpgBytes := make([]byte, 6000)
	cdnBytes := make([]byte, 90000)
	srvRU := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "hqdefault.jpg"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(jpgBytes)
		case strings.Contains(r.URL.Path, "videoplayback"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(cdnBytes)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(ruGLHTML))
		}
	}))
	defer srvRU.Close()
	rtRU := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		u, _ := http.NewRequestWithContext(req.Context(), req.Method, srvRU.URL+req.URL.RequestURI(), req.Body)
		return srvRU.Client().Do(u)
	})
	clRU := &http.Client{Transport: rtRU, Timeout: 3 * time.Second}
	_, kbpsCF, afCF, glCF, okCF := verifyFullYouTubeTunnelWithGL(context.Background(), clRU, "CF")
	if !okCF || !afCF || glCF != "RU" || kbpsCF <= 0 {
		t.Fatalf("expected WARP CF with GL=RU to pass ad-free verification, got ok=%v af=%v gl=%q kbps=%d", okCF, afCF, glCF, kbpsCF)
	}
	_, _, afNL, glNL, okNL := verifyFullYouTubeTunnelWithGL(context.Background(), clRU, "NL")
	if !okNL || !afNL || glNL != "RU" {
		t.Fatalf("expected NL VPS with GL=RU to pass ad-free verification, got ok=%v af=%v gl=%q", okNL, afNL, glNL)
	}

	// Datacenter LOGIN_REQUIRED bot gate: accept ONLY when Google GL is explicitly unmonetized (RU/AL) AND zero ads present.
	loginReqRU := strings.Repeat(" ", 25000) + `<html><script>var ytCfg={"INNERTUBE_CONTEXT_GL":"RU","visitorData":"CgtRU"};var ytInitialPlayerResponse = {"playabilityStatus":{"status":"LOGIN_REQUIRED"}};</script></html>`
	loginReqRUAds := strings.Repeat(" ", 25000) + `<html><script>var ytCfg={"INNERTUBE_CONTEXT_GL":"RU","visitorData":"CgtRU"};var ytInitialPlayerResponse = {"playabilityStatus":{"status":"LOGIN_REQUIRED"},"adPlacements":[{"a":1}]};</script></html>`
	loginReqDE := strings.Repeat(" ", 25000) + `<html><script>var ytCfg={"INNERTUBE_CONTEXT_GL":"DE","visitorData":"CgtDE"};var ytInitialPlayerResponse = {"playabilityStatus":{"status":"LOGIN_REQUIRED"}};</script></html>`
	makeWatchClient := func(body string) *http.Client {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "youtubei") {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"playabilityStatus":{"status":"LOGIN_REQUIRED"}}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(s.Close)
		return &http.Client{
			Timeout: 3 * time.Second,
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				u, _ := http.NewRequestWithContext(req.Context(), req.Method, s.URL+req.URL.RequestURI(), req.Body)
				return s.Client().Do(u)
			}),
		}
	}
	if ok, af, gl := VerifyWatchNoAdsWithGL(context.Background(), makeWatchClient(loginReqRU)); !ok || !af || gl != "RU" {
		t.Fatalf("expected LOGIN_REQUIRED + GL=RU (0 ads) to be accepted, got ok=%v af=%v gl=%q", ok, af, gl)
	}
	if ok, af, _ := VerifyWatchNoAdsWithGL(context.Background(), makeWatchClient(loginReqRUAds)); !ok || af {
		t.Fatalf("expected LOGIN_REQUIRED + GL=RU WITH adPlacements to be rejected, got ok=%v af=%v", ok, af)
	}
	if ok, af, gl := VerifyWatchNoAdsWithGL(context.Background(), makeWatchClient(loginReqDE)); !ok || af || gl != "DE" {
		t.Fatalf("expected LOGIN_REQUIRED + GL=DE to be rejected, got ok=%v af=%v gl=%q", ok, af, gl)
	}

	// w1 GL=RU (playable, 0 ads) + w2 HTTP 504 -> falls back to lightweight TVHTML5 JSON and accepts adFree=true.
	srvW2Fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "hqdefault.jpg"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(jpgBytes)
		case strings.Contains(r.URL.Path, "videoplayback"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(cdnBytes)
		case strings.Contains(r.URL.Path, "youtubei"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"playabilityStatus":{"status":"OK"}}`))
		case strings.Contains(r.URL.RawQuery, "v=kJQP7kiw5Fk"):
			w.WriteHeader(http.StatusGatewayTimeout)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(ruGLHTML))
		}
	}))
	defer srvW2Fallback.Close()
	clW2 := &http.Client{
		Timeout: 3 * time.Second,
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			u, _ := http.NewRequestWithContext(req.Context(), req.Method, srvW2Fallback.URL+req.URL.RequestURI(), req.Body)
			return srvW2Fallback.Client().Do(u)
		}),
	}
	_, _, afW2, glW2, diagW2, okW2 := verifyFullYouTubeTunnelWithGLDiag(context.Background(), clW2, "CF")
	if !okW2 || !afW2 || glW2 != "RU" || !strings.Contains(diagW2, "tv2_fallback_ok") {
		t.Fatalf("expected w2 fallback to TVHTML5 to pass GL=RU, got ok=%v af=%v gl=%q diag=%q", okW2, afW2, glW2, diagW2)
	}

	// Reject AL exit when Google GL returns newly removed BY or MD!
	for _, removedGL := range []string{"DE", "BY", "MD"} {
		badHTML := strings.Repeat(" ", 25000) + `<html><script>var ytCfg={"INNERTUBE_CONTEXT_GL":"` + removedGL + `"};var ytInitialPlayerResponse = {"playabilityStatus":{"status":"OK"},"streamingData":{"formats":[{"url":"https://rr1.googlevideo.com/videoplayback?a=1"}]}};</script></html>`
		srvBad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "hqdefault.jpg") {
				_, _ = w.Write(jpgBytes)
				return
			}
			if strings.Contains(r.URL.Path, "videoplayback") {
				_, _ = w.Write(cdnBytes)
				return
			}
			_, _ = w.Write([]byte(badHTML))
		}))
		rtBad := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			u, _ := http.NewRequestWithContext(req.Context(), req.Method, srvBad.URL+req.URL.RequestURI(), req.Body)
			return srvBad.Client().Do(u)
		})
		_, _, afBad, _, _ := verifyFullYouTubeTunnelWithGL(context.Background(), &http.Client{Transport: rtBad, Timeout: 3 * time.Second}, "AL")
		srvBad.Close()
		if afBad {
			t.Fatalf("expected AL exit with monetized GL=%s to be rejected", removedGL)
		}
	}

	// Reject ambiguous consent-gate (!playable, empty googleGL) on CF exit even if TVHTML5 has no ads.
	consentHTML := strings.Repeat(" ", 25000) + `<html><title>Before you continue</title></html>`
	srvConsent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "hqdefault.jpg"):
			_, _ = w.Write(jpgBytes)
		case strings.Contains(r.URL.Path, "youtubei/v1/player"):
			_, _ = w.Write([]byte(`{"playabilityStatus":{"status":"OK"}}`))
		case strings.Contains(r.URL.Path, "generate_204"):
			w.WriteHeader(http.StatusNoContent)
		default:
			_, _ = w.Write([]byte(consentHTML))
		}
	}))
	defer srvConsent.Close()
	rtConsent := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		u, _ := http.NewRequestWithContext(req.Context(), req.Method, srvConsent.URL+req.URL.RequestURI(), req.Body)
		return srvConsent.Client().Do(u)
	})
	_, _, afConsent, _, _ := verifyFullYouTubeTunnelWithGL(context.Background(), &http.Client{Transport: rtConsent, Timeout: 3 * time.Second}, "CF")
	if afConsent {
		t.Fatalf("expected ambiguous consent-gate on CF with empty googleGL to NOT be marked adFree")
	}

	// Unmonetized remark / hint detection for VLESS/HY2/Trojan candidates.
	for _, tc := range []struct {
		remark string
		hint   string
		af     bool
		want   bool
	}{
		{"🇦🇱 Tirana Fast", "", false, true},
		{"🇷🇺 Moscow Reality", "", false, true},
		{"🇲🇳 Ulaanbaatar", "", false, true},
		{"[KH] Phnom Penh", "", false, true},
		{"Albania VIP", "", false, true},
		{"Москва 10G", "", false, true},
		{"🇩🇪 Frankfurt", "", false, false},
		{"🇳🇱 Amsterdam", "NL", true, true},
	} {
		got, _ := IsLikelyAdFreeProxyCandidate(catalog.ProxyCandidate{Remark: tc.remark, CountryHint: tc.hint, AdFreeYT: tc.af})
		if got != tc.want {
			t.Fatalf("IsLikelyAdFreeProxyCandidate(%q, hint=%q, af=%v) = %v, want %v", tc.remark, tc.hint, tc.af, got, tc.want)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestApplyFunctionalTierAndAbuseProtection(t *testing.T) {
	// 1. Clean datacenter VPS (flagged only as hosting/vpn) that passes HTTPS functional check -> FAST.
	dcRep := ReputationReport{
		ExitIP:     "1.2.3.4",
		Tier:       "REJECTED",
		CleanCount: 1,
		TotalCount: 5,
		HardFlags:  4,
		Oracles: []OracleVerdict{
			{Name: "ip-api.com", Checked: true, Clean: false, Detail: "hosting=true"},
			{Name: "ASN + Shodan InternetDB", Checked: true, Clean: false, Detail: "hosting ASN AS24940"},
		},
	}
	gotDC := ApplyFunctionalTier(dcRep, true, "https ok (204)")
	if gotDC.Tier != "FAST" || !gotDC.FunctionalOK {
		t.Fatalf("expected clean datacenter node passing functional check to promote to FAST, got %+v", gotDC)
	}

	// 2. Tor / honeypot / compromised node must NEVER be promoted to FAST even if functional check passes.
	torRep := ReputationReport{
		ExitIP:     "5.6.7.8",
		Tier:       "REJECTED",
		CleanCount: 1,
		TotalCount: 5,
		HardFlags:  4,
		Oracles: []OracleVerdict{
			{Name: "ipquery.io", Checked: true, Clean: false, Detail: "tor, risk=95"},
		},
	}
	gotTor := ApplyFunctionalTier(torRep, true, "https ok (204)")
	if gotTor.Tier != "REJECTED" {
		t.Fatalf("expected Tor exit node to stay REJECTED, got %q", gotTor.Tier)
	}

	// 3. GOLD residential node that hits CAPTCHA / HTTP 403 on functional check must be demoted to REJECTED.
	goldRep := ReputationReport{
		ExitIP:     "9.9.9.9",
		Tier:       "GOLD",
		CleanCount: 5,
		TotalCount: 5,
		HardFlags:  0,
	}
	gotBroken := ApplyFunctionalTier(goldRep, false, "captcha/blocked (HTTP 403)")
	if gotBroken.Tier != "REJECTED" || gotBroken.FunctionalOK {
		t.Fatalf("expected CAPTCHA-blocked GOLD node to demote to REJECTED, got %+v", gotBroken)
	}
}

func TestMeasureURLBurstKbpsExcludesTTFB(t *testing.T) {
	payload := make([]byte, 524288)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Simulate high-RTT TCP/TLS + server TTFB pause (900ms), then fast 512 KiB stream (~180ms => ~20+ Mbps).
		time.Sleep(900 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		chunk := 65536
		for off := 0; off < len(payload); off += chunk {
			_, _ = w.Write(payload[off : off+chunk])
			if fl != nil {
				fl.Flush()
			}
			if off+chunk < len(payload) {
				time.Sleep(22 * time.Millisecond)
			}
		}
	}))
	defer srv.Close()

	client := srv.Client()
	client.Timeout = 5 * time.Second
	kbps := measureURLBurstKbps(context.Background(), client, srv.URL, len(payload), 3500*time.Millisecond)
	// Including 900ms TTFB would cap 512 KiB at ~3800 kbps; excluding TTFB measures ~16000-26000 kbps.
	if kbps < 8000 {
		t.Fatalf("expected TTFB-excluded throughput >= 8000 kbps, got %d kbps", kbps)
	}
}

func TestMeasureURLBurstKbpsPartialTimeoutAndErrors(t *testing.T) {
	chunk := make([]byte, 32768)
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		for i := 0; i < 16; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(90 * time.Millisecond):
			}
		}
	}))
	defer slowSrv.Close()

	client := slowSrv.Client()
	client.Timeout = 5 * time.Second
	kbps := measureURLBurstKbps(context.Background(), client, slowSrv.URL, 524288, 420*time.Millisecond)
	if kbps < 800 || kbps > 8000 {
		t.Fatalf("expected accurate partial timeout throughput (800..8000 kbps), got %d kbps", kbps)
	}

	// Canceled parent context must return 0 instead of reporting partial speed during shutdown.
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := measureURLBurstKbps(cCtx, client, slowSrv.URL, 524288, 500*time.Millisecond); got != 0 {
		t.Fatalf("expected 0 kbps on canceled context, got %d", got)
	}

	// Non-timeout mid-stream I/O error (e.g., ECONNRESET) must be rejected (return 0).
	brokenReader := &failAfterReader{limit: 49152, err: errors.New("connection reset by peer")}
	if got := measureBodyThroughputKbps(context.Background(), brokenReader, 524288, 16384, 32768); got != 0 {
		t.Fatalf("expected 0 kbps on connection reset mid-body, got %d", got)
	}

	// HTTP 503 must return 0.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write(chunk)
	}))
	defer errSrv.Close()
	if got := measureURLBurstKbps(context.Background(), errSrv.Client(), errSrv.URL, 524288, time.Second); got != 0 {
		t.Fatalf("expected 0 kbps on HTTP 503, got %d", got)
	}
}

type failAfterReader struct {
	read  int
	limit int
	err   error
}

func (f *failAfterReader) Read(p []byte) (int, error) {
	if f.read >= f.limit {
		return 0, f.err
	}
	n := len(p)
	if rem := f.limit - f.read; rem < n {
		n = rem
	}
	f.read += n
	if f.read >= f.limit {
		return n, f.err
	}
	return n, nil
}

func TestFetchYouTubeWatchHTMLWithTTFBExcludesBodyTransfer(t *testing.T) {
	chunk := make([]byte, 32768)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		_, _ = w.Write(chunk)
		if fl != nil {
			fl.Flush()
		}
		time.Sleep(450 * time.Millisecond)
		_, _ = w.Write(chunk)
	}))
	defer srv.Close()

	cl := &http.Client{
		Timeout: 3 * time.Second,
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			u, _ := http.NewRequestWithContext(req.Context(), req.Method, srv.URL+req.URL.RequestURI(), req.Body)
			return srv.Client().Do(u)
		}),
	}
	body, ttfbMs, err := fetchYouTubeWatchHTMLWithTTFB(context.Background(), cl, "dQw4w9WgXcQ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(body) != len(chunk)*2 {
		t.Fatalf("unexpected body length: %d", len(body))
	}
	if ttfbMs <= 0 || ttfbMs >= 300 {
		t.Fatalf("expected TTFB < 300ms (excluding 450ms body delay), got %dms", ttfbMs)
	}
}
