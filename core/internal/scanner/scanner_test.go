package scanner

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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
}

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
