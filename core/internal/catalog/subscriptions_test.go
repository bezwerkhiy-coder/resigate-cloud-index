package catalog

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func TestIsSafePublicProxyHostSSRFDefense(t *testing.T) {
	blocked := []struct {
		host string
		port int
	}{
		{"127.0.0.1", 443},
		{"10.0.0.1", 443},
		{"192.168.1.1", 443},
		{"172.16.0.5", 443},
		{"169.254.169.254", 80},
		{"100.64.0.1", 443},
		{"localhost", 443},
		{"router.local", 443},
		{"::1", 443},
		{"fe80::1", 443},
		{"fc00::1", 443},
		{"1.1.1.1", 0},
		{"1.1.1.1", 70000},
	}
	for _, tc := range blocked {
		if IsSafePublicProxyHost(tc.host, tc.port) {
			t.Fatalf("expected %s:%d to be blocked by SSRF guard", tc.host, tc.port)
		}
	}
	allowed := []struct {
		host string
		port int
	}{
		{"198.51.100.25", 443},
		{"1.1.1.1", 8443},
		{"edge.example.com", 443},
		{"2606:4700:4700::1111", 443},
	}
	for _, tc := range allowed {
		if !IsSafePublicProxyHost(tc.host, tc.port) {
			t.Fatalf("expected %s:%d to be allowed", tc.host, tc.port)
		}
	}
}

func TestParseSubscriptionAllFourFormatsAndDedupe(t *testing.T) {
	pbkRaw := make([]byte, 32)
	_, _ = rand.Read(pbkRaw)
	pbk := base64.RawURLEncoding.EncodeToString(pbkRaw)

	// 1. Plaintext + Vision support + unknown-flow filtering + SSRF filtering + /24 cap
	plain := strings.Join([]string{
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=reality&type=tcp&sni=www.microsoft.com&pbk=" + pbk + "&sid=a1b2#R1",
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.2:443?security=reality&type=tcp&flow=xtls-rprx-vision&sni=www.microsoft.com&pbk=" + pbk + "#VisionOK",
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.3:443?security=reality&flow=xtls-rprx-direct&pbk=" + pbk + "#UnsupportedFlowSkipped",
		"vless://11111111-2222-3333-4444-555555555555@192.168.1.50:443?security=tls&type=ws#SSRFBlocked",
		"hy2://secretpass@203.0.113.5:443?sni=cdn.example.com&obfs=salamander&obfs-password=xyz#HY2Node",
		"hy2://secretpass@203.0.113.5:443?sni=cdn.example.com&obfs=salamander&obfs-password=xyz#Duplicate",
	}, "\n")

	cands, total := ParseSubscriptionPayload([]byte(plain), "test_plain", false, false)
	if total != 6 {
		t.Fatalf("expected 6 total URIs seen, got %d", total)
	}
	if len(cands) != 3 {
		t.Fatalf("expected 3 valid unique (R1 + VisionOK + HY2Node) candidates, got %d", len(cands))
	}

	// 2. Base64 subscription
	b64 := base64.StdEncoding.EncodeToString([]byte(plain))
	candsB64, _ := ParseSubscriptionPayload([]byte(b64), "test_b64", false, false)
	if len(candsB64) != 3 {
		t.Fatalf("expected 3 candidates from base64 sub, got %d", len(candsB64))
	}

	// 3. Sing-box JSON subscription
	sbJSON := `{
		"outbounds": [
			{"type":"vless","tag":"SB-Real","server":"198.51.100.9","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":{"enabled":true,"server_name":"www.microsoft.com","reality":{"enabled":true,"public_key":"` + pbk + `","short_id":"1122"}}},
			{"type":"hysteria2","tag":"SB-HY2","server":"203.0.113.9","server_port":8443,"password":"pw1","tls":{"server_name":"s.example.com"}}
		]
	}`
	candsSB, _ := ParseSubscriptionPayload([]byte(sbJSON), "test_sb", true, false)
	if len(candsSB) != 2 || candsSB[0].Security != "reality" || candsSB[1].Protocol != "hysteria2" {
		t.Fatalf("unexpected sing-box parse result: %+v", candsSB)
	}

	// 4. Clash / Mihomo YAML (inline & block)
	clashYAML := `proxies:
  - {name: Clash-GRPC, type: vless, server: 198.51.100.11, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, network: grpc, servername: example.com, grpc-service-name: gun}
  - name: Clash-HY2
    type: hysteria2
    server: 203.0.113.11
    port: 443
    password: abc
    sni: hy2.example.com
`
	candsClash, _ := ParseSubscriptionPayload([]byte(clashYAML), "test_clash", true, false)
	if len(candsClash) != 2 || candsClash[0].TransportType != "grpc" || candsClash[1].Protocol != "hysteria2" {
		t.Fatalf("unexpected clash yaml parse result: %+v", candsClash)
	}
}

func TestGitHubRawToJsDelivrAndHeaders(t *testing.T) {
	got := GitHubRawToJsDelivr("https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt")
	want := "https://cdn.jsdelivr.net/gh/Au1rxx/free-vpn-subscriptions@main/output/v2ray-base64.txt"
	if got != want {
		t.Fatalf("mirror mismatch: got %q want %q", got, want)
	}
	title := decodeProfileTitleHeader("base64:" + base64.StdEncoding.EncodeToString([]byte("Моя Подписка")))
	if title != "Моя Подписка" {
		t.Fatalf("unexpected profile title: %q", title)
	}
	ui := formatSubscriptionUserInfo("upload=1073741824; download=2147483648; total=10737418240; expire=1893456000")
	if !strings.Contains(ui, "3.0 / 10.0 ГБ") {
		t.Fatalf("unexpected userinfo: %q", ui)
	}
}
