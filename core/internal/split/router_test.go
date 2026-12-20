package split

import (
	"encoding/binary"
	"testing"
)

func buildClientHelloWithSNI(host string) []byte {
	nameBytes := []byte(host)
	// server_name entry: type(1)=0 + len(2) + name
	entry := make([]byte, 3+len(nameBytes))
	entry[0] = 0x00
	binary.BigEndian.PutUint16(entry[1:3], uint16(len(nameBytes)))
	copy(entry[3:], nameBytes)

	// server_name list: listLen(2) + entry
	sniExtData := make([]byte, 2+len(entry))
	binary.BigEndian.PutUint16(sniExtData[0:2], uint16(len(entry)))
	copy(sniExtData[2:], entry)

	// extension: type(2)=0 + extLen(2) + sniExtData
	ext := make([]byte, 4+len(sniExtData))
	binary.BigEndian.PutUint16(ext[0:2], 0x0000)
	binary.BigEndian.PutUint16(ext[2:4], uint16(len(sniExtData)))
	copy(ext[4:], sniExtData)

	// ClientHello body: version(2) + random(32) + sessLen(1) + csLen(2)+cs(2) + compLen(1)+comp(1) + extsLen(2) + ext
	body := make([]byte, 0, 64+len(ext))
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)             // session id len
	body = append(body, 0x00, 0x02, 0x13, 0x01) // 1 cipher suite
	body = append(body, 0x01, 0x00)       // 1 compression method
	var extLen [2]byte
	binary.BigEndian.PutUint16(extLen[:], uint16(len(ext)))
	body = append(body, extLen[:]...)
	body = append(body, ext...)

	// Handshake header: type(1)=1 + len(3)
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	// TLS record: type(1)=0x16 + version(2) + len(2)
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1], rec[2] = 0x03, 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func TestExtractTLSSNI(t *testing.T) {
	pkt := buildClientHelloWithSNI("api.openai.com")
	got := ExtractTLSSNI(pkt)
	if got != "api.openai.com" {
		t.Fatalf("expected api.openai.com, got %q", got)
	}
	if ExtractTLSSNI([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")) != "" {
		t.Fatalf("expected empty SNI for plain HTTP")
	}
}

func TestExtractHTTPHost(t *testing.T) {
	req := []byte("GET /v1/models HTTP/1.1\r\nHost: api.anthropic.com:443\r\nUser-Agent: test\r\n\r\n")
	if got := ExtractHTTPHost(req); got != "api.anthropic.com" {
		t.Fatalf("expected api.anthropic.com, got %q", got)
	}
}

func TestRouterDecisions(t *testing.T) {
	r := NewRouter(Config{
		Mode:            ModeSmartSplit,
		BypassLAN:       true,
		BypassRUDomains: true,
		ProxyAIServices: true,
		CustomRules: []Rule{
			{Type: "domain", Value: "ads.tracker.net", Action: ActionBlock},
			{Type: "cidr", Value: "203.0.113.0/24", Action: ActionDirect},
		},
	})

	cases := []struct {
		host string
		ip   string
		want Action
	}{
		{"localhost", "127.0.0.1", ActionDirect},
		{"", "192.168.1.50", ActionDirect},
		{"ozon.ru", "", ActionDirect},
		{"chat.openai.com", "", ActionProxy},
		{"ads.tracker.net", "", ActionBlock},
		{"", "203.0.113.42", ActionDirect},
		{"example.org", "93.184.216.34", ActionProxy},
	}
	for _, tc := range cases {
		if got := r.Decide(tc.host, tc.ip); got != tc.want {
			t.Errorf("Decide(%q, %q) = %s, want %s", tc.host, tc.ip, got, tc.want)
		}
	}
}

func TestAdBlockAndStreamingClassification(t *testing.T) {
	r := NewRouter(Config{
		Mode:            ModeSmartSplit,
		BlockAds:        true,
		BypassRUDomains: true,
		CustomRules: []Rule{
			{Type: "domain", Value: "metrics.my-app.example", Action: ActionProxy},
			{Type: "domain", Value: "doubleclick.net", Action: ActionDirect}, // explicit override wins
		},
	})

	if got := r.Decide("pagead2.googlesyndication.com", ""); got != ActionBlock {
		t.Fatalf("expected ActionBlock for ad host, got %s", got)
	}
	if got := r.Decide("r3---sn-abc.googlevideo.com", ""); got != ActionProxy {
		t.Fatalf("expected ActionProxy for video stream host, got %s", got)
	}
	if got := r.Decide("doubleclick.net", ""); got != ActionDirect {
		t.Fatalf("expected custom rule override ActionDirect, got %s", got)
	}
	if !IsStreamingOrCDNHost("rr1---sn-gvnuxaxjvh.googlevideo.com") {
		t.Fatalf("expected googlevideo CDN host to be classified for multipath striping")
	}
	if IsStreamingOrCDNHost("online.sberbank.ru") {
		t.Fatalf("expected non-CDN host not to trigger multipath striping")
	}
	if !IsYouTubeHost("rr1---sn-gvnuxaxjvh.googlevideo.com") || !IsYouTubeHost("youtubei.googleapis.com") {
		t.Fatalf("expected YouTube host classification")
	}
	if !IsNoAdsYouTubeCountry("AL") || !IsNoAdsYouTubeCountry("mm") || !IsNoAdsYouTubeCountry("RU") || IsNoAdsYouTubeCountry("US") || IsNoAdsYouTubeCountry("MD") || IsNoAdsYouTubeCountry("BY") {
		t.Fatalf("unexpected YouTube no-ads country classification")
	}
	if !IsTelegramIP("149.154.167.50") || !IsTelegramIP("91.108.56.100:443") || IsTelegramIP("8.8.8.8") {
		t.Fatalf("unexpected Telegram DC IP classification")
	}
	if got := r.Decide("dns.google", ""); got != ActionBlock {
		t.Fatalf("expected DoH bypass host to be blocked when BlockAds=true, got %s", got)
	}
}

func TestSmartTierRoleClassification(t *testing.T) {
	r := NewRouter(Config{SmartTierRouting: true})
	if !r.SmartTierRoutingEnabled() {
		t.Fatalf("expected SmartTierRoutingEnabled=true")
	}
	for _, strict := range []string{"chatgpt.com", "api.openai.com", "claude.ai", "accounts.google.com", "paypal.com", "challenges.cloudflare.com"} {
		if !IsStrictCleanHost(strict) {
			t.Errorf("expected %q to classify as strict clean host", strict)
		}
	}
	if IsStrictCleanHost("notgoogle.com") {
		t.Errorf("suffix boundary violation: notgoogle.com must not match google.com")
	}
	for _, bulk := range []string{"rr2---sn.googlevideo.com", "video-weaver.twitch.tv", "cache.steamcontent.com", "149.154.167.50", "cdn.discordapp.com"} {
		if !IsMediaOrBulkHost(bulk) {
			t.Errorf("expected %q to classify as media/bulk host", bulk)
		}
	}
}
