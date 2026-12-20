package split

import "testing"

func TestStrictCleanGoogleNarrowedBackgroundExcluded(t *testing.T) {
	for _, mustClean := range []string{"google.com", "www.google.com", "accounts.google.com", "mail.google.com", "gemini.google.com"} {
		if !IsStrictCleanHost(mustClean) {
			t.Errorf("expected %q to stay StrictClean", mustClean)
		}
	}
	for _, mustNotClean := range []string{"mtalk.google.com", "connectivitycheck.google.com", "play.google.com"} {
		if IsStrictCleanHost(mustNotClean) {
			t.Errorf("expected background host %q NOT to be StrictClean", mustNotClean)
		}
	}
}

func TestTelegramCIDR95_161_76_Recognized(t *testing.T) {
	if !IsTelegramIP("95.161.76.100") {
		t.Fatal("expected 95.161.76.100 recognized as Telegram DC CIDR")
	}
}

func TestRUDirectIncludesMIUIRUBackends(t *testing.T) {
	r := NewRouter(Config{Mode: ModeSmartSplit, BypassRUDomains: true})
	if r.Decide("rus-api-bak.ot.miui.com", "") != ActionDirect {
		t.Fatal("expected rus-api-bak.ot.miui.com routed Direct when BypassRUDomains is enabled")
	}
}

func TestClassifyMidStreamPreserves4KVideoCDN(t *testing.T) {
	fc := NewFlowProfileCache()
	got := fc.ClassifyMidStream("cdn-video.example.org", 12*1024*1024, 32*1024, 4_000_000_000)
	if got != ClassVideoStream {
		t.Fatalf("expected 4K video CDN preserved as ClassVideoStream, got %v", got)
	}
}

func TestRecordShortFlowAvoidsFalsePositive(t *testing.T) {
	fc := NewFlowProfileCache()
	for i := 0; i < 6; i++ {
		if got := fc.RecordShortFlow("static-site.example.org"); got != ClassDefault {
			t.Fatalf("6 small assets must not trigger SocialBurst (threshold=8), got %v at %d", got, i+1)
		}
	}
	for i := 0; i < 10; i++ {
		if got := fc.RecordShortFlow("api.googleapis.com"); got != ClassDefault {
			t.Fatalf("ignored OS/telemetry host must never trigger SocialBurst, got %v", got)
		}
	}
}
