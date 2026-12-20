package split

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestFlowProfileClassifierAndRUBankDomains(t *testing.T) {
	fc := NewFlowProfileCache()
	if got := fc.Classify("rr3---sn-axq7sn7l.googlevideo.com", 443, false); got != ClassVideoStream {
		t.Fatalf("expected ClassVideoStream for googlevideo, got %v", got)
	}
	if got := fc.Classify("releases.githubusercontent.com", 443, false); got != ClassBulkDownload {
		t.Fatalf("expected ClassBulkDownload for github releases, got %v", got)
	}
	if got := fc.Classify("scontent.cdninstagram.com", 443, false); got != ClassSocialBurst {
		t.Fatalf("expected ClassSocialBurst for cdninstagram, got %v", got)
	}
	if got := fc.Classify("api.openai.com", 443, false); got != ClassStrictClean {
		t.Fatalf("expected ClassStrictClean for openai, got %v", got)
	}
	if got := fc.Classify("149.154.167.91", 443, false); got != ClassSocialBurst {
		t.Fatalf("expected ClassSocialBurst for Telegram IP, got %v", got)
	}
	if got := fc.Classify("custom-cdn.example.net", 9000, true); got != ClassVoiceGame {
		t.Fatalf("expected ClassVoiceGame for non-443/53 UDP, got %v", got)
	}

	// Behavioral learning: >8 MB with RX > 15*TX upgrades non-video custom host to ClassBulkDownload.
	cls := fc.RecordTransferCompleted("dl.custom-host.org", 9*1024*1024, 128*1024, 4*time.Second)
	if cls != ClassBulkDownload {
		t.Fatalf("expected learned ClassBulkDownload, got %v", cls)
	}
	if got := fc.Classify("dl.custom-host.org", 443, false); got != ClassBulkDownload {
		t.Fatalf("expected cached ClassBulkDownload, got %v", got)
	}

	// Behavioral learning: 8 quick small flows in 8s upgrade host to ClassSocialBurst.
	for i := 0; i < 8; i++ {
		fc.RecordTransferCompleted("feed.custom-social.net", 64*1024, 2*1024, 200*time.Millisecond)
	}
	if got := fc.Classify("feed.custom-social.net", 443, false); got != ClassSocialBurst {
		t.Fatalf("expected learned ClassSocialBurst after 8 bursts, got %v", got)
	}

	// Mid-stream behavioral promotion before flow finishes (video & bulk on unknown CDNs).
	if got := fc.ClassifyMidStream("live-hls.unknown-tv.net", 1_200_000, 12_000, 4*time.Second); got != ClassVideoStream {
		t.Fatalf("expected mid-stream ClassVideoStream (~2.4 Mbps), got %v", got)
	}
	if got := fc.Classify("live-hls.unknown-tv.net", 443, false); got != ClassVideoStream {
		t.Fatalf("expected mid-stream promoted video host cached, got %v", got)
	}
	if got := fc.ClassifyMidStream("mirror.iso-files.org", 9*1024*1024, 64*1024, 4*time.Second); got != ClassBulkDownload {
		t.Fatalf("expected mid-stream ClassBulkDownload (>8MB RX>>TX), got %v", got)
	}
	if got := fc.Classify("mirror.iso-files.org", 443, false); got != ClassBulkDownload {
		t.Fatalf("expected mid-stream promoted bulk host cached, got %v", got)
	}
	// StrictClean must never be downgraded mid-stream.
	if got := fc.ClassifyMidStream("api.openai.com", 8*1024*1024, 32*1024, 4*time.Second); got != ClassStrictClean {
		t.Fatalf("expected ClassStrictClean preserved on openai, got %v", got)
	}
	// Extended static signatures: TikTok/Kick video, WhatsApp/Threads social, APKMirror bulk.
	if got := fc.Classify("v16m.tiktokcdn.com", 443, false); got != ClassVideoStream {
		t.Fatalf("expected ClassVideoStream for tiktokcdn, got %v", got)
	}
	if got := fc.Classify("edge.whatsapp.net", 443, false); got != ClassSocialBurst {
		t.Fatalf("expected ClassSocialBurst for whatsapp, got %v", got)
	}
	if got := fc.Classify("download.apkmirror.com", 443, false); got != ClassBulkDownload {
		t.Fatalf("expected ClassBulkDownload for apkmirror, got %v", got)
	}

	// Non-.ru RU bank/payment domains bypass check.
	for _, host := range []string{"tinkoff.com", "api.tcdn.co", "sberbank.com", "pay.nspk.ru"} {
		if !IsRUBankOrPaymentHost(host) {
			t.Fatalf("expected %s to match IsRUBankOrPaymentHost", host)
		}
	}
	if IsRUBankOrPaymentHost("youtube.com") {
		t.Fatal("youtube.com must not match IsRUBankOrPaymentHost")
	}

	// Early 1.2s / 2 MiB bulk offload & Android App/Early-UDP classifiers.
	if got := fc.ClassifyMidStream("fast-mirror.example.org", 2200*1024, 32*1024, 1500*time.Millisecond); got != ClassBulkDownload {
		t.Fatalf("expected early 1.2s/2MB bulk promotion, got %v", got)
	}
	if got := ClassifyApp("org.telegram.messenger", false); got != ClassSocialBurst {
		t.Fatalf("expected ClassSocialBurst for Telegram TCP, got %v", got)
	}
	if got := ClassifyApp("org.telegram.messenger", true); got != ClassVoiceGame {
		t.Fatalf("expected ClassVoiceGame for Telegram UDP call, got %v", got)
	}
	if got := ClassifyApp("com.tencent.ig", true); got != ClassVoiceGame {
		t.Fatalf("expected ClassVoiceGame for PUBG Mobile, got %v", got)
	}
	if got := ClassifyEarlyUDP([]int{96, 112, 88, 104}, []int64{20, 22, 19}); got != ClassVoiceGame {
		t.Fatalf("expected ClassVoiceGame on 20ms isochronous small UDP, got %v", got)
	}
	if got := ClassifyEarlyUDP([]int{1320, 1280, 1340, 1300}, []int64{4, 5, 6}); got != ClassVideoStream {
		t.Fatalf("expected ClassVideoStream on heavy QUIC UDP bursts, got %v", got)
	}

	// Phase A3: Known hardcoded DoH IPs & Ad-Waterfall SDK burst detector.
	if !IsKnownDoHResolverIP("1.1.1.1") || !IsKnownDoHResolverIP("8.8.8.8") || IsKnownDoHResolverIP("142.250.74.14") {
		t.Fatal("IsKnownDoHResolverIP classification mismatch")
	}
	now := time.Now()
	_ = ObserveAdWaterfall("sdk1.applovin.com", "com.tencent.ig", now)
	_ = ObserveAdWaterfall("bid.vungle.com", "com.tencent.ig", now.Add(100*time.Millisecond))
	if !ObserveAdWaterfall("rtb.ironsrc.mobi", "com.tencent.ig", now.Add(200*time.Millisecond)) {
		t.Fatal("expected Ad-Waterfall burst flagged on 3rd distinct SDK domain within 900ms")
	}
	// Protected Google/YouTube/Telegram hosts MUST NEVER trigger Ad-Waterfall false positive.
	if ObserveAdWaterfall("rr1.googlevideo.com", "com.google.android.youtube", now) {
		t.Fatal("protected googlevideo host must never trigger Ad-Waterfall")
	}
}

func TestDomainBlockCacheOptInSafetyAndSteps(t *testing.T) {
	bc := NewDomainBlockCache()
	if bc.IsEnabled() {
		t.Fatal("DomainBlockCache must be OFF by default")
	}

	rtrSmart := NewRouter(Config{Mode: ModeSmartSplit, BypassRUDomains: true, ProxyStreaming: true})
	rtrGlobal := NewRouter(Config{Mode: ModeGlobal, BypassRUDomains: true, ProxyStreaming: true})

	bc.SetEnabled(true)
	// Hard-disabled under Multi-Hop and Global modes.
	if bc.IsProbeEligible("example-news.org", rtrGlobal, false) {
		t.Fatal("must NOT be probe eligible in Global mode")
	}
	if bc.IsProbeEligible("example-news.org", rtrSmart, true) {
		t.Fatal("must NOT be probe eligible in MultiHop mode")
	}
	// Never probe preset .ru, banks, YouTube, StrictClean, media/bulk, Telegram IPs.
	for _, h := range []string{"gosuslugi.ru", "tinkoff.com", "www.youtube.com", "api.openai.com", "mega.nz", "149.154.167.50"} {
		if bc.IsProbeEligible(h, rtrSmart, false) {
			t.Fatalf("must NOT probe sensitive/preset host %s", h)
		}
	}
	if !bc.IsProbeEligible("unlisted-forum.org", rtrSmart, false) {
		t.Fatal("expected unknown proxy host in SmartSplit without MultiHop to be eligible")
	}

	// Stub-IP detection + Step A probe.
	if !IsLikelyBlockStubIP("195.82.146.214") || !IsLikelyBlockStubIP("127.0.0.1") {
		t.Fatal("expected ISP block stub / loopback IPs to be flagged")
	}
	if IsLikelyBlockStubIP("93.184.216.34") {
		t.Fatal("public valid IP must not be flagged as block stub")
	}

	stStub := ProbeDirectFast(context.Background(), "blocked.org", "blocked.org:443",
		func(context.Context, string) (string, error) { return "195.82.146.214", nil },
		nil,
	)
	if stStub != BlockNeedsVPN {
		t.Fatalf("expected BlockNeedsVPN for ISP stub IP, got %v", stStub)
	}

	stFailDial := ProbeDirectFast(context.Background(), "blocked2.org", "blocked2.org:443",
		func(context.Context, string) (string, error) { return "93.184.216.34", nil },
		func(context.Context, string) (net.Conn, error) { return nil, errors.New("connection reset by peer") },
	)
	if stFailDial != BlockNeedsVPN {
		t.Fatalf("expected BlockNeedsVPN on dial reset, got %v", stFailDial)
	}

	// Step B passive 10-48 KB watchdog rules.
	if st := bc.RecordDirectTransfer("rst-at-18kb.org", 18*1024, true); st != BlockNeedsVPN {
		t.Fatalf("expected BlockNeedsVPN on 18KB stall, got %v", st)
	}
	if bc.Lookup("rst-at-18kb.org") != BlockNeedsVPN {
		t.Fatal("expected cached BlockNeedsVPN after 18KB stall")
	}

	if st := bc.RecordDirectTransfer("fast-open.org", 96*1024, false); st != BlockOpenDirect {
		t.Fatalf("expected BlockOpenDirect on clean >48KB flow, got %v", st)
	}
	if bc.Lookup("fast-open.org") != BlockOpenDirect {
		t.Fatal("expected cached BlockOpenDirect")
	}

	// Network transition wipe + SetEnabled(false) wipe.
	bc.Clear()
	if bc.Lookup("fast-open.org") != BlockUnknown || bc.Lookup("rst-at-18kb.org") != BlockUnknown {
		t.Fatal("expected Clear() to purge all cached verdicts")
	}
	bc.MarkNeedsVPN("x.org")
	bc.SetEnabled(false)
	if bc.Lookup("x.org") != BlockUnknown {
		t.Fatal("disabling DomainBlockCache must clear and return BlockUnknown")
	}
}
