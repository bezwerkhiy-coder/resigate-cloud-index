package catalog

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"resigate/core/third_party/minivpn/pkg/config"
)

func TestParseVPNGateCSVFiltersTsukubaAndUDP(t *testing.T) {
	tcpCfg := base64.StdEncoding.EncodeToString([]byte("dev tun\nproto tcp\nremote 121.135.10.22 443\ncipher AES-128-CBC\nauth SHA1\n"))
	udpCfg := base64.StdEncoding.EncodeToString([]byte("dev tun\nproto udp\nremote 121.135.10.23 1194\ncipher AES-128-CBC\nauth SHA1\n"))
	tsukubaCfg := base64.StdEncoding.EncodeToString([]byte("dev tun\nproto tcp\nremote 219.100.37.25 443\ncipher AES-128-CBC\nauth SHA1\n"))

	sampleCSV := "*vpn_servers\n" +
		"#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n" +
		"tsukuba-1,219.100.37.25,999999,5,100000000,Japan,JP,100,9999,1000,1000,2weeks,Daiyuu Nobori_ Japan. Academic Use Only.,," + tsukubaCfg + "\n" +
		"home-kr-tcp,121.135.10.22,500000,25,80000000,Korea Republic of,KR,12,5000,300,5000,2weeks,HomeVolunteer,," + tcpCfg + "\n" +
		"home-kr-udp,121.135.10.23,600000,20,90000000,Korea Republic of,KR,10,5000,200,4000,2weeks,HomeVolunteer,," + udpCfg + "\n" +
		"*\n"

	got, err := ParseVPNGateCSV([]byte(sampleCSV), FilterOptions{ExcludeTsukuba: true}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 filtered TCP residential candidate, got %d", len(got))
	}
	if got[0].EntryIP != "121.135.10.22" || got[0].Port != 443 || got[0].CountryShort != "KR" {
		t.Fatalf("unexpected candidate: %+v", got[0])
	}
	if !strings.Contains(string(got[0].OVPNRaw), "<ca>") {
		t.Fatalf("expected minimal OVPN config to be auto-completed with default PKI tail")
	}

	gotWithUDP, err := ParseVPNGateCSV([]byte(sampleCSV), FilterOptions{ExcludeTsukuba: true, IncludeUDP: true}, nil)
	if err != nil {
		t.Fatalf("unexpected error with IncludeUDP: %v", err)
	}
	if len(gotWithUDP) != 2 {
		t.Fatalf("expected 2 candidates (TCP + UDP) when IncludeUDP=true, got %d", len(gotWithUDP))
	}
}

func TestParseVPNGateJSONFormatsAndFetchMerge(t *testing.T) {
	oaJSON := `[
	  {"HostName":"oa-kr","IP":"112.165.64.104","Score":400,"Ping":25,"Speed":10000000,"CountryLong":"Korea","CountryShort":"KR","NumVpnSessions":5,"test":{"alive":true,"via":"112.165.64.104:995","proto":"tcp","download_mbps":22.5}},
	  {"HostName":"oa-dead","IP":"1.2.3.4","Score":400,"Ping":25,"Speed":10000000,"CountryLong":"Japan","CountryShort":"JP","test":{"alive":false,"via":"1.2.3.4:443","proto":"tcp"}},
	  {"HostName":"oa-ru","IP":"5.6.7.8","Score":400,"Ping":25,"Speed":10000000,"CountryLong":"Russia","CountryShort":"RU","test":{"alive":true,"via":"5.6.7.8:443","proto":"tcp"}}
	]`
	cands, err := ParseVPNGateJSON([]byte(oaJSON), FilterOptions{ExcludeTsukuba: true, ExcludedCountries: []string{"RU"}}, nil, "")
	if err != nil {
		t.Fatalf("ParseVPNGateJSON error: %v", err)
	}
	if len(cands) != 1 || cands[0].ID != "112.165.64.104:995" {
		t.Fatalf("expected 1 live non-RU TCP node, got %+v", cands)
	}

	b64GX := base64.StdEncoding.EncodeToString([]byte("dev tun\nproto tcp\nremote 180.198.201.15 1640\ncipher AES-128-CBC\nauth SHA1\n"))
	gxJSON := `{"servers":[{"hostname":"gx-jp","ip":"180.198.201.15","country_name":"Japan","country_code":"JP","ping_ms":30,"speed_bps":50000000,"score":900,"openvpn_config_base64":"` + b64GX + `"}]}`
	srvJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(gxJSON))
	}))
	defer srvJSON.Close()

	// Ensure direct parse handles object JSON too
	gxCands, err := ParseVPNGateJSON([]byte(gxJSON), FilterOptions{ExcludeTsukuba: true}, nil, "")
	if err != nil || len(gxCands) != 1 || gxCands[0].Port != 1640 {
		t.Fatalf("unexpected GeorgeXie JSON parse result: %+v err=%v", gxCands, err)
	}
	_ = srvJSON

	// Verify shadow YouTube slice & loader preserve RU + AL/MD nodes even when main pool excludes RU.
	dir := t.TempDir()
	rawList := []Candidate{
		{ID: "ru1", EntryIP: "5.6.7.8", Port: 443, Proto: "tcp", CountryShort: "RU", SpeedBps: 90_000_000, OVPNBase64: b64GX},
		{ID: "us1", EntryIP: "1.1.1.1", Port: 443, Proto: "tcp", CountryShort: "US", SpeedBps: 50_000_000, OVPNBase64: b64GX},
		{ID: "al1", EntryIP: "9.9.9.9", Port: 443, Proto: "tcp", CountryShort: "AL", SpeedBps: 30_000_000, OVPNBase64: b64GX},
	}
	shadowList := pickShadowYouTubeSlice(rawList)
	if len(shadowList) != 3 || shadowList[0].CountryShort != "RU" || shadowList[1].CountryShort != "AL" {
		t.Fatalf("expected RU + AL prioritized in shadow YouTube slice, got %+v", shadowList)
	}
	sb, _ := json.Marshal(shadowList)
	_ = os.WriteFile(filepath.Join(dir, "catalog_shadow_yt.json"), sb, 0o600)
	loaded, ok := LoadShadowYouTubeCandidates(FilterOptions{
		CachePath:         filepath.Join(dir, "catalog_cache.csv"),
		ExcludedCountries: []string{"RU"},
	}, nil)
	if !ok || len(loaded) != 3 {
		t.Fatalf("expected LoadShadowYouTubeCandidates to preserve RU nodes regardless of ExcludedCountries, ok=%v len=%d", ok, len(loaded))
	}
}

func TestParseVPNBookLineFeedAndKiehr1Index(t *testing.T) {
	// 1. VPNBook catalog + live password override + inline <auth-user-pass> + 3-arg remote
	vbJSON := `{
		"password": "oldpassword",
		"servers": [{
			"id": "de20.vpnbook.com",
			"name": "DE Server 1",
			"country": "Germany",
			"countryCode": "",
			"configs": {
				"tcp443": {"config": "client\ndev tun\nremote de20.vpnbook.com 443 tcp-client\ncipher AES-256-GCM\nauth SHA256\nauth-user-pass\n<ca>\nCERT\n</ca>\n"},
				"udp53": {"config": "client\ndev tun\nproto udp\nremote de20.vpnbook.com 53\ncipher AES-256-GCM\nauth SHA256\nauth-user-pass\n<ca>\nCERT\n</ca>\n"}
			}
		}]
	}`
	vbTCP, err := ParseVPNBookCatalog([]byte(vbJSON), "freshpwd99", FilterOptions{IncludeUDP: false}, nil)
	if err != nil || len(vbTCP) != 1 {
		t.Fatalf("expected 1 TCP VPNBook node, got len=%d err=%v", len(vbTCP), err)
	}
	if vbTCP[0].CountryShort != "DE" || vbTCP[0].Source != "vpnbook" || vbTCP[0].Port != 443 {
		t.Fatalf("unexpected VPNBook candidate: %+v", vbTCP[0])
	}
	parsedOpts, err := config.ReadConfigBytes(vbTCP[0].OVPNRaw)
	if err != nil {
		t.Fatalf("minivpn failed to parse VPNBook inline auth config: %v", err)
	}
	if parsedOpts.Username != "vpnbook" || parsedOpts.Password != "freshpwd99" || parsedOpts.Proto != config.ProtoTCP {
		t.Fatalf("expected vpnbook/freshpwd99/tcp, got %q/%q/%q", parsedOpts.Username, parsedOpts.Password, parsedOpts.Proto)
	}

	vbAll, err := ParseVPNBookCatalog([]byte(vbJSON), "", FilterOptions{IncludeUDP: true}, nil)
	if err != nil || len(vbAll) != 2 {
		t.Fatalf("expected 2 VPNBook nodes with IncludeUDP=true, got len=%d err=%v", len(vbAll), err)
	}

	// 2. CafeWhale proto:CC:base64 feed
	rawLineCfg := base64.StdEncoding.EncodeToString([]byte("client\ndev tun\nproto tcp\nremote 95.85.10.20 443\ncipher AES-128-CBC\nauth SHA1\n"))
	lineFeed := "tcp:NL:" + rawLineCfg + "\n"
	lfNodes, err := ParseLineBase64Feed([]byte(lineFeed), FilterOptions{ExcludeTsukuba: true}, nil, "")
	if err != nil || len(lfNodes) != 1 || lfNodes[0].CountryShort != "NL" || lfNodes[0].Source != "external" {
		t.Fatalf("unexpected ParseLineBase64Feed result: %+v err=%v", lfNodes, err)
	}

	// 3. kiehr1/vpngate index.json schema
	kiehrJSON := `{"countries":{"PL":{"protocols":{"tcp":{"servers":[{"hostname":"pl-1","ip":"83.10.20.30","port":"1194","protocol":"tcp","speed":85.5}]}}}}}`
	kNodes, err := ParseVPNGateJSON([]byte(kiehrJSON), FilterOptions{ExcludeTsukuba: true}, nil, "")
	if err != nil || len(kNodes) != 1 || kNodes[0].CountryShort != "PL" || kNodes[0].Port != 1194 {
		t.Fatalf("unexpected kiehr1 JSON parse result: %+v err=%v", kNodes, err)
	}
}
