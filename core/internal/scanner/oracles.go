package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// OracleVerdict represents the result of one of the 5 independent Exit-IP reputation oracles.
type OracleVerdict struct {
	Name    string `json:"name"`
	Clean   bool   `json:"clean"`
	Checked bool   `json:"checked"`
	Detail  string `json:"detail"`
	Risk    int    `json:"risk,omitempty"`
}

// ReputationReport aggregates all 5 independent Exit-IP checks + real in-tunnel functional check
// and assigns a tier: GOLD, SILVER, BRONZE (residential), FAST (verified datacenter/media), or REJECTED.
type ReputationReport struct {
	ExitIP           string          `json:"exitIp"`
	Tier             string          `json:"tier"` // GOLD, SILVER, BRONZE, FAST, REJECTED
	CleanCount       int             `json:"cleanCount"`
	TotalCount       int             `json:"totalCount"`
	HardFlags        int             `json:"hardFlags"`
	FunctionalOK     bool            `json:"functionalOk,omitempty"`
	FunctionalDetail string          `json:"functionalDetail,omitempty"`
	Oracles          []OracleVerdict `json:"oracles"`
}

// IPAPIInfo holds fields retrieved from ip-api.com from INSIDE the tunnel.
type IPAPIInfo struct {
	Status      string `json:"status"`
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	RegionName  string `json:"regionName"`
	City        string `json:"city"`
	Timezone    string `json:"timezone,omitempty"`
	Offset      int    `json:"offset,omitempty"`
	ISP         string `json:"isp"`
	Org         string `json:"org"`
	AS          string `json:"as"`
	Proxy       bool   `json:"proxy"`
	Hosting     bool   `json:"hosting"`
	Query       string `json:"query"`
}

// KnownHostingASNs contains major datacenter / VPS / cloud provider ASN numbers & keywords
// used by Oracle #5 alongside Shodan InternetDB tags.
var KnownHostingASNPrefixes = []string{
	"AS24940", // Hetzner
	"AS14061", // DigitalOcean
	"AS16276", // OVH
	"AS16509", // Amazon AWS
	"AS14618", // Amazon AWS
	"AS15169", // Google Cloud
	"AS396982", // Google Cloud
	"AS8075",  // Microsoft Azure
	"AS20473", // Vultr / Choopa
	"AS63949", // Linode / Akamai
	"AS51167", // Contabo
	"AS31898", // Oracle Cloud
	"AS45102", // Alibaba Cloud
	"AS132203", // Tencent Cloud
	"AS9009",  // M247
	"AS60781", // LeaseWeb
	"AS12876", // Scaleway
	"AS13335", // Cloudflare
	"AS62563", // GTHost
	"AS36352", // ColoCrossing
	"AS46562", // Performive
	"AS212238", // Datacamp / CDN77
	"AS398101", // GoDaddy
	"AS197540", // netcup
	"AS49981", // WorldStream
}

var hostingKeywords = []string{
	"hetzner", "digitalocean", "ovh", "amazon", "aws", "google cloud", "microsoft azure",
	"vultr", "choopa", "linode", "contabo", "oracle", "alibaba", "tencent", "m247",
	"leaseweb", "scaleway", "cloudflare", "gthost", "datacamp", "colocrossing",
	"netcup", "hosting", "datacenter", "vps", "vpn", "proxy", "dedicated",
}

var badShodanTags = map[string]bool{
	"vpn":        true,
	"proxy":      true,
	"cloud":      true,
	"tor":        true,
	"open-proxy": true,
	"honeypot":   true,
}

// EvaluateFiveOracles runs the 5 independent Exit-IP reputation checks in parallel.
// Oracle 1 uses the in-tunnel ip-api.com result directly (avoiding local ISP blocks);
// Oracles 2-5 query external reputation endpoints (via client) and local ASN rules.
func EvaluateFiveOracles(ctx context.Context, client *http.Client, exitIP string, ipInfo *IPAPIInfo) ReputationReport {
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}

	verdicts := make([]OracleVerdict, 5)
	var wg sync.WaitGroup

	// Oracle 1: ip-api.com (proxy=false && hosting=false)
	verdicts[0] = evaluateIPAPI(ipInfo)

	// Oracle 2: api.ipquery.io
	wg.Add(1)
	go func() {
		defer wg.Done()
		verdicts[1] = checkIPQuery(ctx, client, exitIP)
	}()

	// Oracle 3: proxycheck.io
	wg.Add(1)
	go func() {
		defer wg.Done()
		verdicts[2] = checkProxyCheck(ctx, client, exitIP)
	}()

	// Oracle 4: blackbox.ipinfo.app
	wg.Add(1)
	go func() {
		defer wg.Done()
		verdicts[3] = checkBlackbox(ctx, client, exitIP)
	}()

	// Oracle 5: Hosting ASN filter + Shodan InternetDB
	wg.Add(1)
	go func() {
		defer wg.Done()
		verdicts[4] = checkASNAndShodan(ctx, client, exitIP, ipInfo)
	}()

	wg.Wait()

	return buildReport(exitIP, verdicts)
}

// RetryUncheckedOracles retries ONLY the external oracles that failed due to local ISP blocks
// (Checked == false) using the in-tunnel HTTP client, then recomputes the tier cleanly.
func RetryUncheckedOracles(ctx context.Context, inTunnelClient *http.Client, rep ReputationReport, ipInfo *IPAPIInfo) ReputationReport {
	if inTunnelClient == nil || len(rep.Oracles) < 5 {
		return rep
	}
	verdicts := append([]OracleVerdict(nil), rep.Oracles...)
	var wg sync.WaitGroup

	if !verdicts[1].Checked {
		wg.Add(1)
		go func() {
			defer wg.Done()
			verdicts[1] = checkIPQuery(ctx, inTunnelClient, rep.ExitIP)
		}()
	}
	if !verdicts[2].Checked {
		wg.Add(1)
		go func() {
			defer wg.Done()
			verdicts[2] = checkProxyCheck(ctx, inTunnelClient, rep.ExitIP)
		}()
	}
	if !verdicts[3].Checked {
		wg.Add(1)
		go func() {
			defer wg.Done()
			verdicts[3] = checkBlackbox(ctx, inTunnelClient, rep.ExitIP)
		}()
	}
	if !verdicts[4].Checked {
		wg.Add(1)
		go func() {
			defer wg.Done()
			verdicts[4] = checkASNAndShodan(ctx, inTunnelClient, rep.ExitIP, ipInfo)
		}()
	}
	wg.Wait()
	return buildReport(rep.ExitIP, verdicts)
}

func buildReport(exitIP string, verdicts []OracleVerdict) ReputationReport {
	cleanCount := 0
	hardFlags := 0
	for _, v := range verdicts {
		if v.Clean {
			cleanCount++
		} else if v.Checked {
			hardFlags++
		}
	}

	tier := "REJECTED"
	switch {
	case cleanCount == 5 && hardFlags == 0:
		tier = "GOLD"
	case cleanCount >= 4 && hardFlags == 0:
		tier = "SILVER"
	case cleanCount >= 3 && hardFlags <= 1:
		tier = "BRONZE"
	}

	return ReputationReport{
		ExitIP:     exitIP,
		Tier:       tier,
		CleanCount: cleanCount,
		TotalCount: 5,
		HardFlags:  hardFlags,
		Oracles:    verdicts,
	}
}

// HasAbuseRisk returns true if any oracle flagged severe abuse (Tor exit, honeypot, or compromised host).
// Such nodes are never promoted to FAST even if a basic HTTPS probe succeeds.
func HasAbuseRisk(rep ReputationReport) bool {
	for _, o := range rep.Oracles {
		if o.Clean || !o.Checked {
			continue
		}
		low := strings.ToLower(o.Detail)
		if strings.Contains(low, "tor") ||
			strings.Contains(low, "honeypot") ||
			strings.Contains(low, "compromised") {
			return true
		}
	}
	return false
}

// ApplyFunctionalTier replaces blind oracle rejection with real in-tunnel functional verification:
// - Residential GOLD/SILVER/BRONZE nodes that fail real HTTPS/CAPTCHA checks are demoted to REJECTED.
// - Datacenter/VPS nodes flagged by residential oracles (without Tor/honeypot/compromised abuse)
//   that pass the real HTTPS functional check are promoted to FAST (usable for Smart Tier Routing media/countries).
func ApplyFunctionalTier(rep ReputationReport, functionalOK bool, functionalDetail string) ReputationReport {
	rep.FunctionalOK = functionalOK
	rep.FunctionalDetail = functionalDetail
	if !functionalOK {
		if rep.Tier != "REJECTED" {
			rep.Tier = "REJECTED"
		}
		return rep
	}
	if rep.Tier == "REJECTED" && !HasAbuseRisk(rep) {
		rep.Tier = "FAST"
	}
	return rep
}

func evaluateIPAPI(info *IPAPIInfo) OracleVerdict {
	v := OracleVerdict{Name: "ip-api.com"}
	if info == nil || info.Status != "success" {
		v.Detail = "unavailable"
		return v
	}
	v.Checked = true
	if !info.Proxy && !info.Hosting {
		v.Clean = true
		v.Detail = fmt.Sprintf("residential (%s)", info.ISP)
	} else {
		flags := []string{}
		if info.Proxy {
			flags = append(flags, "proxy=true")
		}
		if info.Hosting {
			flags = append(flags, "hosting=true")
		}
		v.Detail = strings.Join(flags, ", ")
	}
	return v
}

func checkIPQuery(ctx context.Context, client *http.Client, ip string) OracleVerdict {
	v := OracleVerdict{Name: "ipquery.io"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipquery.io/"+ip, nil)
	if err != nil {
		v.Detail = err.Error()
		return v
	}
	resp, err := client.Do(req)
	if err != nil {
		v.Detail = "request failed"
		return v
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		v.Detail = fmt.Sprintf("http %d", resp.StatusCode)
		return v
	}
	var payload struct {
		Risk struct {
			IsMobile     bool `json:"is_mobile"`
			IsVPN        bool `json:"is_vpn"`
			IsTor        bool `json:"is_tor"`
			IsProxy      bool `json:"is_proxy"`
			IsDatacenter bool `json:"is_datacenter"`
			RiskScore    int  `json:"risk_score"`
		} `json:"risk"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		v.Detail = "decode error"
		return v
	}
	v.Checked = true
	v.Risk = payload.Risk.RiskScore
	r := payload.Risk
	if !r.IsDatacenter && !r.IsVPN && !r.IsProxy && !r.IsTor && r.RiskScore < 20 {
		v.Clean = true
		v.Detail = fmt.Sprintf("clean (risk=%d)", r.RiskScore)
		return v
	}
	reasons := []string{}
	if r.IsDatacenter {
		reasons = append(reasons, "datacenter")
	}
	if r.IsVPN {
		reasons = append(reasons, "vpn")
	}
	if r.IsProxy {
		reasons = append(reasons, "proxy")
	}
	if r.IsTor {
		reasons = append(reasons, "tor")
	}
	if r.RiskScore >= 20 {
		reasons = append(reasons, fmt.Sprintf("risk=%d", r.RiskScore))
	}
	v.Detail = strings.Join(reasons, ", ")
	return v
}

func checkProxyCheck(ctx context.Context, client *http.Client, ip string) OracleVerdict {
	v := OracleVerdict{Name: "proxycheck.io"}
	u := fmt.Sprintf("https://proxycheck.io/v2/%s?vpn=1&asn=1&risk=1", ip)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		v.Detail = err.Error()
		return v
	}
	resp, err := client.Do(req)
	if err != nil {
		v.Detail = "request failed"
		return v
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		v.Detail = fmt.Sprintf("http %d", resp.StatusCode)
		return v
	}
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&raw); err != nil {
		v.Detail = "decode error"
		return v
	}
	ipBlock, ok := raw[ip]
	if !ok {
		v.Detail = "rate-limited or empty"
		return v
	}
	var entry struct {
		Proxy string `json:"proxy"`
		Type  string `json:"type"`
		Risk  int    `json:"risk"`
	}
	if err := json.Unmarshal(ipBlock, &entry); err != nil {
		v.Detail = "parse error"
		return v
	}
	v.Checked = true
	v.Risk = entry.Risk
	lowType := strings.ToLower(entry.Type)
	badType := strings.Contains(lowType, "vpn") ||
		strings.Contains(lowType, "socks") ||
		strings.Contains(lowType, "hosting") ||
		strings.Contains(lowType, "tor") ||
		strings.Contains(lowType, "compromised")

	if strings.EqualFold(entry.Proxy, "no") && entry.Risk < 25 && !badType {
		v.Clean = true
		v.Detail = fmt.Sprintf("clean (%s, risk=%d)", nonEmpty(entry.Type, "residential"), entry.Risk)
		return v
	}
	v.Detail = fmt.Sprintf("proxy=%s type=%s risk=%d", entry.Proxy, entry.Type, entry.Risk)
	return v
}

func checkBlackbox(ctx context.Context, client *http.Client, ip string) OracleVerdict {
	v := OracleVerdict{Name: "blackbox.ipinfo.app"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://blackbox.ipinfo.app/lookup/"+ip, nil)
	if err != nil {
		v.Detail = err.Error()
		return v
	}
	resp, err := client.Do(req)
	if err != nil {
		v.Detail = "request failed"
		return v
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		v.Detail = fmt.Sprintf("http %d", resp.StatusCode)
		return v
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		v.Detail = "read error"
		return v
	}
	ans := strings.TrimSpace(string(body))
	v.Checked = true
	if ans == "N" {
		v.Clean = true
		v.Detail = "N (clean)"
	} else {
		v.Detail = fmt.Sprintf("flagged (%s)", ans)
	}
	return v
}

func checkASNAndShodan(ctx context.Context, client *http.Client, ip string, ipInfo *IPAPIInfo) OracleVerdict {
	v := OracleVerdict{Name: "ASN + Shodan InternetDB"}
	v.Checked = true

	// Step A: Hosting ASN / ISP keyword check.
	if ipInfo != nil {
		combined := strings.ToLower(ipInfo.AS + " " + ipInfo.ISP + " " + ipInfo.Org)
		for _, asn := range KnownHostingASNPrefixes {
			if strings.HasPrefix(strings.ToUpper(ipInfo.AS), asn+" ") || strings.EqualFold(ipInfo.AS, asn) {
				v.Detail = "hosting ASN " + asn
				return v
			}
		}
		for _, kw := range hostingKeywords {
			if strings.Contains(combined, kw) {
				v.Detail = "hosting keyword: " + kw
				return v
			}
		}
	}

	// Step B: Shodan InternetDB tags check.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://internetdb.shodan.io/"+ip, nil)
	if err != nil {
		v.Clean = true
		v.Detail = "ASN clean (shodan skipped)"
		return v
	}
	resp, err := client.Do(req)
	if err != nil {
		v.Clean = true
		v.Detail = "ASN clean (shodan timeout)"
		return v
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		// 404 on Shodan InternetDB means no open exposed services / clean home NAT IP!
		v.Clean = true
		v.Detail = "ASN clean, no Shodan exposure"
		return v
	}
	if resp.StatusCode != http.StatusOK {
		v.Clean = true
		v.Detail = fmt.Sprintf("ASN clean (shodan http %d)", resp.StatusCode)
		return v
	}
	var shodan struct {
		Tags  []string `json:"tags"`
		Ports []int    `json:"ports"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&shodan); err != nil {
		v.Clean = true
		v.Detail = "ASN clean"
		return v
	}
	flagged := []string{}
	for _, tag := range shodan.Tags {
		low := strings.ToLower(tag)
		if badShodanTags[low] {
			flagged = append(flagged, low)
		}
	}
	if len(flagged) > 0 {
		v.Detail = "shodan tags: " + strings.Join(flagged, ",")
		return v
	}
	v.Clean = true
	v.Detail = fmt.Sprintf("ASN+Shodan clean (ports=%d)", len(shodan.Ports))
	return v
}

func nonEmpty(val, fallback string) string {
	if strings.TrimSpace(val) == "" {
		return fallback
	}
	return val
}
