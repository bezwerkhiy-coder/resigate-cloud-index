package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"resigate/core/internal/netbridge"
	"strings"
	"sync"
	"time"

	"resigate/core/internal/transport"
)

// DefaultCommunityFeedURLs lists live-verified public VLESS, Hysteria2 & Trojan community sources
// ordered by signal-to-noise ratio (active GitHub filtered lists first, cyb-portal fallbacks after).
var DefaultCommunityFeedURLs = []string{
	"https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
	"https://raw.githubusercontent.com/aviamastersgh/vpn-free-russia/main/verified_configs.txt",
	"https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/hysteria2.txt",
	"https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt",
	"https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt",
	"https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt",
	"https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt",
	"https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt",
	"https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/trojan.txt",
	"https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub",
	"https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/vless.txt",
	"https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt",
	"https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vless.txt",
	"https://raw.githubusercontent.com/aneek0/goida-vpn-configs/main/githubmirror/26.txt",
	"https://warp-gen.cyb-portal.org/CP-020",
	"https://warp-gen.cyb-portal.org/CP-012",
	"https://warp-gen.cyb-portal.org/CP-024",
}

// DefaultRUWhitelistFeedURLs lists specialized Russian mobile/CIDR whitelist bypass VLESS/HY2 feeds.
var DefaultRUWhitelistFeedURLs = []string{
	"https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
	"https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/WHITE-CIDR-RU-all.txt",
	"https://warp-gen.cyb-portal.org/CP-007",
	"https://warp-gen.cyb-portal.org/CP-042",
}

// ShadowYouTubeFeed defines an isolated country-specific feed used strictly for Shadow #99
// ad-free YouTube verification (NEVER merged into general pool catalogs or community_cache.json).
type ShadowYouTubeFeed struct {
	URL         string
	CountryHint string
}

// DefaultShadowYouTubeFeeds lists isolated country-specific feeds targeting unmonetized YouTube regions.
var DefaultShadowYouTubeFeeds = []ShadowYouTubeFeed{
	{
		URL:         "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Russia.txt",
		CountryHint: "RU",
	},
	{
		URL:         "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Albania.txt",
		CountryHint: "AL",
	},
}

// UserSubscription configures a user-supplied subscription URL (Plain/Base64/Clash/Sing-box).
type UserSubscription struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	URL         string `json:"url"`
	Enabled     bool   `json:"enabled"`
	Trusted     bool   `json:"trusted"`     // true -> GOLD/StrictClean allowed; false -> COMMUNITY FAST only
	UpdateHours int    `json:"updateHours"` // default 6
}

// SubscriptionStatus exposes live sanitized per-subscription telemetry in Engine.Snapshot.
type SubscriptionStatus struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	URLHost         string `json:"urlHost,omitempty"`
	Enabled         bool   `json:"enabled"`
	Trusted         bool   `json:"trusted"`
	TotalCount      int    `json:"totalCount"`
	SupportedCount  int    `json:"supportedCount"`
	AliveCount      int    `json:"aliveCount"`
	BestSummary     string `json:"bestSummary,omitempty"`
	UserInfo        string `json:"userInfo,omitempty"`
	LastUpdatedUnix int64  `json:"lastUpdatedUnix"`
	LastError       string `json:"lastError,omitempty"`
}

// ProxyCandidate represents one normalized, SSRF-safe VLESS, Hysteria2, or WebTunnel proxy candidate.
type ProxyCandidate struct {
	URI           string `json:"uri"`
	Protocol      string `json:"protocol"` // vless | hysteria2 | webtunnel
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Remark        string `json:"remark,omitempty"`
	SourceName    string `json:"sourceName,omitempty"`
	Trusted       bool   `json:"trusted"`
	WhitelistFeed bool   `json:"whitelistFeed,omitempty"`
	Security      string `json:"security,omitempty"`      // reality | tls | none | quic
	TransportType string `json:"transportType,omitempty"` // tcp | ws | xhttp | grpc | quic
	AdFreeYT      bool   `json:"adFreeYt,omitempty"`      // verified Google GL unmonetized + 0 ads
	CountryHint   string `json:"countryHint,omitempty"`   // ISO-2 country hint from index/cache/remark
	DedupKey      string `json:"-"`
}

// FetchSubscriptionMeta holds parsed response headers from a subscription HTTP fetch.
type FetchSubscriptionMeta struct {
	ProfileTitle string
	UserInfo     string
	UsedVia      string // direct | jsdelivr | vpn_pool
}

// IsSafePublicProxyHost blocks loopback, RFC1918, CGNAT, link-local, multicast, and internal hostnames
// so untrusted community feeds can never probe LAN routers or local device ports (SSRF defense).
func IsSafePublicProxyHost(host string, port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]")))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".internal") ||
		strings.HasSuffix(h, ".lan") || strings.HasSuffix(h, ".home.arpa") {
		return false
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		u := addr.Unmap()
		if !u.IsValid() || u.IsLoopback() || u.IsPrivate() || u.IsLinkLocalUnicast() ||
			u.IsLinkLocalMulticast() || u.IsMulticast() || u.IsUnspecified() {
			return false
		}
		if u.Is4() {
			b := u.As4()
			// Block 0.0.0.0/8, 100.64.0.0/10 (CGNAT), 192.0.0.0/24, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4
			if b[0] == 0 || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) ||
				(b[0] == 198 && (b[1] == 18 || b[1] == 19)) || b[0] >= 224 {
				return false
			}
		}
		return true
	}
	// Must be a plausible public DNS hostname with at least one dot and no whitespace/control chars.
	if !strings.Contains(h, ".") || len(h) > 253 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// GitHubRawToJsDelivr converts raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}
// into its cdn.jsdelivr.net mirror URL, or returns "" if not a GitHub raw URL.
func GitHubRawToJsDelivr(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Hostname(), "raw.githubusercontent.com") {
		return ""
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) < 4 {
		return ""
	}
	owner, repo, branch := parts[0], parts[1], parts[2]
	rest := strings.Join(parts[3:], "/")
	if owner == "" || repo == "" || branch == "" || rest == "" {
		return ""
	}
	return fmt.Sprintf("https://cdn.jsdelivr.net/gh/%s/%s@%s/%s", owner, repo, branch, rest)
}

type subETagEntry struct {
	etag         string
	lastModified string
	body         []byte
	meta         FetchSubscriptionMeta
	savedAt      time.Time
}

var (
	subCacheMu sync.RWMutex
	subCache   = make(map[string]subETagEntry, 32)
)

func getSubCache(u string) (subETagEntry, bool) {
	subCacheMu.RLock()
	en, ok := subCache[u]
	subCacheMu.RUnlock()
	if !ok || time.Since(en.savedAt) > 6*time.Hour {
		return subETagEntry{}, false
	}
	return en, true
}

func putSubCache(u string, en subETagEntry) {
	subCacheMu.Lock()
	if len(subCache) > 48 {
		clear(subCache)
	}
	subCache[u] = en
	subCacheMu.Unlock()
}

// FetchSubscription downloads a subscription payload via hybrid dual-path strategy:
//  1. Direct HTTP (3.5s) — zero tunnel overhead when ISP allows direct access
//  2. cdn.jsdelivr.net mirror (3.5s) for raw.githubusercontent.com URLs
//  3. Active VPN pool fallback (7s) when operator blocks GitHub / subscription domain
// Supports conditional ETag / If-Modified-Since caching to save mobile bandwidth on refreshes.
func FetchSubscription(
	ctx context.Context,
	rawURL string,
	poolDialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) ([]byte, FetchSubscriptionMeta, error) {
	u := strings.TrimSpace(rawURL)
	if !strings.HasPrefix(strings.ToLower(u), "https://") && !strings.HasPrefix(strings.ToLower(u), "http://") {
		return nil, FetchSubscriptionMeta{}, errors.New("subscription URL must start with http:// or https://")
	}
	cached, hasCached := getSubCache(u)

	doFetch := func(targetURL string, timeout time.Duration, dialFn func(context.Context, string, string) (net.Conn, error)) ([]byte, FetchSubscriptionMeta, error) {
		fCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		tr := &http.Transport{
			DialContext: func(dCtx context.Context, network, address string) (net.Conn, error) {
				return netbridge.DirectDialContext(dCtx, 4*time.Second, 20*time.Second, network, address)
			},
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   3 * time.Second,
			ResponseHeaderTimeout: timeout,
		}
		if dialFn != nil {
			tr.DialContext = dialFn
		}
		defer tr.CloseIdleConnections()
		hc := &http.Client{Timeout: timeout, Transport: tr}
		req, err := http.NewRequestWithContext(fCtx, http.MethodGet, targetURL, nil)
		if err != nil {
			return nil, FetchSubscriptionMeta{}, err
		}
		req.Header.Set("User-Agent", "v2rayN/6.60")
		req.Header.Set("Accept", "*/*")
		if hasCached {
			if cached.etag != "" {
				req.Header.Set("If-None-Match", cached.etag)
			}
			if cached.lastModified != "" {
				req.Header.Set("If-Modified-Since", cached.lastModified)
			}
		}
		resp, err := hc.Do(req)
		if err != nil {
			return nil, FetchSubscriptionMeta{}, err
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotModified && hasCached && len(cached.body) > 0 {
			return cached.body, cached.meta, nil
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, FetchSubscriptionMeta{}, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		// Bound payload to 4 MiB so giant repos never blow low-RAM Android TV heap.
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err != nil {
			return nil, FetchSubscriptionMeta{}, err
		}
		meta := FetchSubscriptionMeta{
			ProfileTitle: decodeProfileTitleHeader(resp.Header.Get("Profile-Title")),
			UserInfo:     formatSubscriptionUserInfo(resp.Header.Get("Subscription-Userinfo")),
		}
		if etag, lm := strings.TrimSpace(resp.Header.Get("ETag")), strings.TrimSpace(resp.Header.Get("Last-Modified")); (etag != "" || lm != "") && len(body) > 0 && len(body) <= 2<<20 {
			putSubCache(u, subETagEntry{etag: etag, lastModified: lm, body: body, meta: meta, savedAt: time.Now()})
		}
		return body, meta, nil
	}

	// 1. Direct path
	if body, meta, err := doFetch(u, 3500*time.Millisecond, nil); err == nil && len(body) > 0 {
		meta.UsedVia = "direct"
		return body, meta, nil
	}
	if ctx.Err() != nil {
		return nil, FetchSubscriptionMeta{}, ctx.Err()
	}

	// 2. jsDelivr CDN mirror for raw.githubusercontent.com
	if mirror := GitHubRawToJsDelivr(u); mirror != "" {
		if body, meta, err := doFetch(mirror, 3500*time.Millisecond, nil); err == nil && len(body) > 0 {
			meta.UsedVia = "jsdelivr"
			return body, meta, nil
		}
	}
	if ctx.Err() != nil {
		return nil, FetchSubscriptionMeta{}, ctx.Err()
	}

	// 3. Fallback via active VPN pool
	if poolDialFn != nil {
		body, meta, err := doFetch(u, 7*time.Second, poolDialFn)
		if err == nil && len(body) > 0 {
			meta.UsedVia = "vpn_pool"
			return body, meta, nil
		}
		return nil, FetchSubscriptionMeta{}, err
	}
	return nil, FetchSubscriptionMeta{}, errors.New("subscription fetch failed directly and no VPN pool fallback provided")
}

func decodeProfileTitleHeader(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(s), "base64:") {
		b64 := strings.TrimSpace(s[7:])
		if dec, err := decodeSubscriptionBase64(b64); err == nil && len(dec) > 0 {
			return strings.TrimSpace(string(dec))
		}
	}
	return s
}

func formatSubscriptionUserInfo(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var up, down, total, expire int64
	for _, part := range strings.Split(s, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		val, err := strconv.ParseInt(strings.TrimSpace(kv[1]), 10, 64)
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(kv[0])) {
		case "upload":
			up = val
		case "download":
			down = val
		case "total":
			total = val
		case "expire":
			expire = val
		}
	}
	var out []string
	if total > 0 {
		usedGB := float64(up+down) / (1024 * 1024 * 1024)
		totalGB := float64(total) / (1024 * 1024 * 1024)
		out = append(out, fmt.Sprintf("%.1f / %.1f ГБ", usedGB, totalGB))
	}
	if expire > 0 {
		out = append(out, "до "+time.Unix(expire, 0).Format("02.01.2006"))
	}
	return strings.Join(out, " • ")
}

// ParseSubscriptionPayload parses Plain URI lists, Base64 subscriptions, Clash/Mihomo YAML,
// and Sing-box JSON into deduplicated, SSRF-checked ProxyCandidate entries.
// Returns (candidates, totalRawProxyURIsSeen).
func ParseSubscriptionPayload(raw []byte, sourceName string, trusted bool, whitelistFeed bool) ([]ProxyCandidate, int) {
	text := strings.TrimSpace(strings.TrimPrefix(string(raw), "\xef\xbb\xbf"))
	if text == "" {
		return nil, 0
	}

	var uris []string
	switch {
	case (strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[")) && strings.Contains(text, "\"outbounds\""):
		uris = parseSingboxJSONToURIs([]byte(text))
	case strings.Contains(text, "\nproxies:") || strings.HasPrefix(text, "proxies:"):
		uris = parseClashYAMLToURIs(text)
	default:
		if !strings.Contains(text, "://") {
			if dec, err := decodeSubscriptionBase64(text); err == nil && strings.Contains(string(dec), "://") {
				text = string(dec)
			}
		}
		uris = extractProxyURILines(text)
	}

	return FilterAndDedupeProxyURIs(uris, sourceName, trusted, whitelistFeed)
}

// FilterAndDedupeProxyURIs validates, filters unsupported/SSRF entries, deduplicates, and applies
// per-/24 diversity capping for untrusted community sources.
func FilterAndDedupeProxyURIs(uris []string, sourceName string, trusted bool, whitelistFeed bool) ([]ProxyCandidate, int) {
	seen := make(map[string]struct{}, len(uris))
	subnetCount := make(map[string]int, 64)
	out := make([]ProxyCandidate, 0, min(len(uris), 512))
	totalSeen := 0

	for _, rawURI := range uris {
		clean := strings.TrimSpace(rawURI)
		if clean == "" || strings.HasPrefix(clean, "#") || strings.HasPrefix(clean, "//") {
			continue
		}
		low := strings.ToLower(clean)
		var cand *ProxyCandidate
		switch {
		case strings.HasPrefix(low, "vless://"):
			totalSeen++
			vc, err := transport.ParseVlessURI(clean)
			if err != nil || !vc.IsSupported() {
				continue
			}
			if !IsSafePublicProxyHost(vc.Host, vc.Port) {
				continue
			}
			dedupCred := hex.EncodeToString(vc.UUID[:])
			if vc.TransportType == "ws" || vc.TransportType == "xhttp" || vc.TransportType == "grpc" {
				dedupCred = dedupCred + "|" + strings.ToLower(vc.HostHeader) + "|" + vc.Path + "|" + strings.ToLower(vc.SNI)
			}
			cand = &ProxyCandidate{
				URI:           vc.RawURI,
				Protocol:      "vless",
				Host:          vc.Host,
				Port:          vc.Port,
				Remark:        vc.Remark,
				SourceName:    sourceName,
				Trusted:       trusted,
				WhitelistFeed: whitelistFeed,
				Security:      vc.Security,
				TransportType: vc.TransportType,
				DedupKey:      dedupHash("vless", vc.Host, vc.Port, dedupCred, vc.Security, vc.TransportType),
			}
		case strings.HasPrefix(low, "trojan://"):
			totalSeen++
			tc, err := transport.ParseTrojanURI(clean)
			if err != nil {
				continue
			}
			if !IsSafePublicProxyHost(tc.Host, tc.Port) {
				continue
			}
			dedupCred := string(tc.PasswordHash[:16]) + "|" + strings.ToLower(tc.HostHeader) + "|" + tc.Path
			cand = &ProxyCandidate{
				URI:           tc.RawURI,
				Protocol:      "trojan",
				Host:          tc.Host,
				Port:          tc.Port,
				Remark:        tc.Remark,
				SourceName:    sourceName,
				Trusted:       trusted,
				WhitelistFeed: whitelistFeed,
				Security:      "tls",
				TransportType: tc.TransportType,
				DedupKey:      dedupHash("trojan", tc.Host, tc.Port, dedupCred, "tls", tc.TransportType),
			}
		case strings.HasPrefix(low, "hy2://"), strings.HasPrefix(low, "hysteria2://"):
			totalSeen++
			hc, err := transport.ParseHysteria2URI(clean)
			if err != nil {
				continue
			}
			if !IsSafePublicProxyHost(hc.Host, hc.Port) {
				continue
			}
			cand = &ProxyCandidate{
				URI:           hc.RawURI,
				Protocol:      "hysteria2",
				Host:          hc.Host,
				Port:          hc.Port,
				Remark:        hc.Remark,
				SourceName:    sourceName,
				Trusted:       trusted,
				WhitelistFeed: whitelistFeed,
				Security:      "quic",
				TransportType: "quic",
				DedupKey:      dedupHash("hy2", hc.Host, hc.Port, hc.Password, hc.ObfsType, ""),
			}
		case strings.HasPrefix(low, "webtunnel://"):
			totalSeen++
			wc, err := transport.ParseWebTunnelURI(clean)
			if err != nil {
				continue
			}
			if !IsSafePublicProxyHost(wc.Host, wc.Port) {
				continue
			}
			cand = &ProxyCandidate{
				URI:           clean,
				Protocol:      "webtunnel",
				Host:          wc.Host,
				Port:          wc.Port,
				Remark:        wc.Remark,
				SourceName:    sourceName,
				Trusted:       trusted,
				WhitelistFeed: whitelistFeed,
				Security:      "tls",
				TransportType: "ws",
				DedupKey:      dedupHash("wt", wc.Host, wc.Port, wc.Path, "", ""),
			}
		default:
			continue
		}

		if _, dup := seen[cand.DedupKey]; dup {
			continue
		}
		// Cap /24 subnet dominance on untrusted public feeds so one VPS farm cannot dominate scanning,
		// while allowing higher diversity (up to 12) for CDN-fronted ws/xhttp/grpc endpoints that share anycast IPs.
		if !trusted {
			if pfx := ipv4Prefix24(cand.Host); pfx != "" {
				isCDN := cand.Security == "tls" && (cand.TransportType == "ws" || cand.TransportType == "xhttp" || cand.TransportType == "grpc")
				capPer24 := 3
				if isCDN {
					capPer24 = 12
				}
				if subnetCount[pfx] >= capPer24 {
					continue
				}
				subnetCount[pfx]++
			}
		}
		seen[cand.DedupKey] = struct{}{}
		out = append(out, *cand)
	}
	return out, totalSeen
}

func dedupHash(proto, host string, port int, cred, sec, tt string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%s|%s|%s", proto, strings.ToLower(host), port, cred, sec, tt)))
	return hex.EncodeToString(sum[:12])
}

func ipv4Prefix24(host string) string {
	if a, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil && a.Unmap().Is4() {
		b := a.Unmap().As4()
		return fmt.Sprintf("%d.%d.%d", b[0], b[1], b[2])
	}
	return ""
}

func decodeSubscriptionBase64(s string) ([]byte, error) {
	cleaned := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if cleaned == "" {
		return nil, errors.New("empty base64")
	}
	for _, enc := range []*base64.Encoding{
		base64.RawStdEncoding,
		base64.StdEncoding,
		base64.RawURLEncoding,
		base64.URLEncoding,
	} {
		if b, err := enc.DecodeString(cleaned); err == nil && len(b) > 0 {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64 payload")
}

func extractProxyURILines(text string) []string {
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		s := strings.TrimSpace(ln)
		if s == "" {
			continue
		}
		low := strings.ToLower(s)
		if strings.HasPrefix(low, "vless://") || strings.HasPrefix(low, "hy2://") ||
			strings.HasPrefix(low, "hysteria2://") || strings.HasPrefix(low, "trojan://") ||
			strings.HasPrefix(low, "webtunnel://") {
			// Strip trailing whitespace-delimited comments if any
			if sp := strings.IndexAny(s, " \t"); sp > 0 && !strings.Contains(s[:sp], "#") {
				s = s[:sp]
			}
			out = append(out, s)
		}
	}
	return out
}

// parseSingboxJSONToURIs extracts VLESS and Hysteria2 outbound objects from Sing-box JSON subscriptions.
func parseSingboxJSONToURIs(raw []byte) []string {
	var doc struct {
		Outbounds []struct {
			Type        string `json:"type"`
			Tag         string `json:"tag"`
			Server      string `json:"server"`
			ServerPort  int    `json:"server_port"`
			UUID        string `json:"uuid"`
			Flow        string `json:"flow"`
			Password    string `json:"password"`
			TLS         *struct {
				Enabled    bool   `json:"enabled"`
				ServerName string `json:"server_name"`
				Insecure   bool   `json:"insecure"`
				UTLS       *struct {
					Fingerprint string `json:"fingerprint"`
				} `json:"utls"`
				Reality *struct {
					Enabled   bool   `json:"enabled"`
					PublicKey string `json:"public_key"`
					ShortID   string `json:"short_id"`
				} `json:"reality"`
			} `json:"tls"`
			Transport *struct {
				Type        string            `json:"type"`
				Path        string            `json:"path"`
				ServiceName string            `json:"service_name"`
				Headers     map[string]string `json:"headers"`
				Host        any               `json:"host"`
			} `json:"transport"`
			Obfs *struct {
				Type     string `json:"type"`
				Password string `json:"password"`
			} `json:"obfs"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	out := make([]string, 0, len(doc.Outbounds))
	for _, ob := range doc.Outbounds {
		if ob.Server == "" || ob.ServerPort <= 0 {
			continue
		}
		switch strings.ToLower(ob.Type) {
		case "vless":
			if ob.UUID == "" {
				continue
			}
			q := url.Values{}
			sec := "none"
			if ob.TLS != nil && ob.TLS.Enabled {
				sec = "tls"
				if ob.TLS.ServerName != "" {
					q.Set("sni", ob.TLS.ServerName)
				}
				if ob.TLS.Insecure {
					q.Set("allowInsecure", "1")
				}
				if ob.TLS.UTLS != nil && ob.TLS.UTLS.Fingerprint != "" {
					q.Set("fp", ob.TLS.UTLS.Fingerprint)
				}
				if ob.TLS.Reality != nil && ob.TLS.Reality.Enabled && ob.TLS.Reality.PublicKey != "" {
					sec = "reality"
					q.Set("pbk", ob.TLS.Reality.PublicKey)
					if ob.TLS.Reality.ShortID != "" {
						q.Set("sid", ob.TLS.Reality.ShortID)
					}
				}
			}
			q.Set("security", sec)
			if ob.Flow != "" {
				q.Set("flow", ob.Flow)
			}
			tt := "tcp"
			if ob.Transport != nil && ob.Transport.Type != "" {
				tt = strings.ToLower(ob.Transport.Type)
				if ob.Transport.Path != "" {
					q.Set("path", ob.Transport.Path)
				}
				if ob.Transport.ServiceName != "" {
					q.Set("serviceName", ob.Transport.ServiceName)
				}
				if h := ob.Transport.Headers["Host"]; h != "" {
					q.Set("host", h)
				} else if hs, ok := ob.Transport.Host.(string); ok && hs != "" {
					q.Set("host", hs)
				}
			}
			q.Set("type", tt)
			u := fmt.Sprintf("vless://%s@%s?%s#%s",
				url.PathEscape(ob.UUID),
				net.JoinHostPort(ob.Server, strconv.Itoa(ob.ServerPort)),
				q.Encode(),
				url.PathEscape(ob.Tag))
			out = append(out, u)
		case "hysteria2":
			q := url.Values{}
			if ob.TLS != nil {
				if ob.TLS.ServerName != "" {
					q.Set("sni", ob.TLS.ServerName)
				}
				if ob.TLS.Insecure {
					q.Set("insecure", "1")
				}
			}
			if ob.Obfs != nil && strings.EqualFold(ob.Obfs.Type, "salamander") && ob.Obfs.Password != "" {
				q.Set("obfs", "salamander")
				q.Set("obfs-password", ob.Obfs.Password)
			}
			u := fmt.Sprintf("hy2://%s@%s?%s#%s",
				url.User(ob.Password).String(),
				net.JoinHostPort(ob.Server, strconv.Itoa(ob.ServerPort)),
				q.Encode(),
				url.PathEscape(ob.Tag))
			out = append(out, u)
		case "trojan":
			if ob.Password == "" {
				continue
			}
			q := url.Values{}
			if ob.TLS != nil {
				if ob.TLS.ServerName != "" {
					q.Set("sni", ob.TLS.ServerName)
				}
				if ob.TLS.Insecure {
					q.Set("allowInsecure", "1")
				}
				if ob.TLS.UTLS != nil && ob.TLS.UTLS.Fingerprint != "" {
					q.Set("fp", ob.TLS.UTLS.Fingerprint)
				}
			}
			tt := "tcp"
			if ob.Transport != nil && ob.Transport.Type != "" {
				tt = strings.ToLower(ob.Transport.Type)
				if ob.Transport.Path != "" {
					q.Set("path", ob.Transport.Path)
				}
				if ob.Transport.ServiceName != "" {
					q.Set("serviceName", ob.Transport.ServiceName)
				}
				if h := ob.Transport.Headers["Host"]; h != "" {
					q.Set("host", h)
				} else if hs, ok := ob.Transport.Host.(string); ok && hs != "" {
					q.Set("host", hs)
				}
			}
			q.Set("type", tt)
			u := fmt.Sprintf("trojan://%s@%s?%s#%s",
				url.User(ob.Password).String(),
				net.JoinHostPort(ob.Server, strconv.Itoa(ob.ServerPort)),
				q.Encode(),
				url.PathEscape(ob.Tag))
			out = append(out, u)
		}
	}
	return out
}

// parseClashYAMLToURIs extracts VLESS and Hysteria2 proxy entries from Clash / Mihomo YAML subscriptions
// without adding an external YAML dependency. Supports both inline `{...}` items and multi-line YAML blocks.
func parseClashYAMLToURIs(text string) []string {
	lines := strings.Split(text, "\n")
	inProxies := false
	var out []string
	var cur map[string]string
	flushCur := func() {
		if len(cur) == 0 {
			return
		}
		if uri := clashMapToURI(cur); uri != "" {
			out = append(out, uri)
		}
		cur = nil
	}

	for _, rawLine := range lines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(rawLine, " ") && !strings.HasPrefix(rawLine, "\t") && !strings.HasPrefix(rawLine, "-") {
			if strings.HasPrefix(trimmed, "proxies:") {
				inProxies = true
				continue
			}
			if inProxies {
				flushCur()
				inProxies = false
			}
			continue
		}
		if !inProxies {
			continue
		}
		// Inline JSON-like flow mapping: - {name: Foo, type: vless, server: 1.2.3.4, port: 443, ...}
		if strings.HasPrefix(trimmed, "-") && strings.Contains(trimmed, "{") && strings.Contains(trimmed, "}") {
			flushCur()
			if m := parseClashInlineMapping(trimmed); len(m) > 0 {
				if uri := clashMapToURI(m); uri != "" {
					out = append(out, uri)
				}
			}
			continue
		}
		if strings.HasPrefix(trimmed, "- ") {
			flushCur()
			cur = make(map[string]string, 12)
			trimmed = strings.TrimSpace(trimmed[2:])
		}
		if cur == nil {
			continue
		}
		if idx := strings.IndexByte(trimmed, ':'); idx > 0 {
			k := strings.ToLower(strings.TrimSpace(trimmed[:idx]))
			v := strings.Trim(strings.TrimSpace(trimmed[idx+1:]), `"'`)
			if v != "" {
				cur[k] = v
			}
		}
	}
	flushCur()
	return out
}

func parseClashInlineMapping(line string) map[string]string {
	start := strings.IndexByte(line, '{')
	end := strings.LastIndexByte(line, '}')
	if start < 0 || end <= start {
		return nil
	}
	body := line[start+1 : end]
	m := make(map[string]string, 12)
	// Flatten simple nested braces like reality-opts: {public-key: xxx, short-id: yyy}
	body = strings.ReplaceAll(body, "{", ",")
	body = strings.ReplaceAll(body, "}", ",")
	for _, seg := range strings.Split(body, ",") {
		seg = strings.TrimSpace(seg)
		idx := strings.IndexByte(seg, ':')
		if idx <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(seg[:idx]))
		v := strings.Trim(strings.TrimSpace(seg[idx+1:]), `"'`)
		if k != "" && v != "" {
			m[k] = v
		}
	}
	return m
}

func clashMapToURI(m map[string]string) string {
	typ := strings.ToLower(m["type"])
	server := strings.TrimSpace(m["server"])
	port, err := strconv.Atoi(strings.TrimSpace(m["port"]))
	if server == "" || err != nil || port <= 0 || port > 65535 {
		return ""
	}
	name := m["name"]
	switch typ {
	case "vless":
		uuid := strings.TrimSpace(m["uuid"])
		if uuid == "" {
			return ""
		}
		q := url.Values{}
		sec := "none"
		if strings.EqualFold(m["tls"], "true") {
			sec = "tls"
		}
		if pbk := strings.TrimSpace(m["public-key"]); pbk != "" {
			sec = "reality"
			q.Set("pbk", pbk)
			if sid := strings.TrimSpace(m["short-id"]); sid != "" {
				q.Set("sid", sid)
			}
		}
		q.Set("security", sec)
		if sni := firstNonEmpty(m["servername"], m["sni"]); sni != "" {
			q.Set("sni", sni)
		}
		if fp := firstNonEmpty(m["client-fingerprint"], m["fp"]); fp != "" {
			q.Set("fp", fp)
		}
		if flow := strings.TrimSpace(m["flow"]); flow != "" {
			q.Set("flow", flow)
		}
		netw := strings.ToLower(firstNonEmpty(m["network"], "tcp"))
		q.Set("type", netw)
		if p := strings.TrimSpace(m["path"]); p != "" {
			q.Set("path", p)
		}
		if svc := strings.TrimSpace(m["grpc-service-name"]); svc != "" {
			q.Set("serviceName", svc)
		}
		if h := strings.TrimSpace(m["host"]); h != "" {
			q.Set("host", h)
		}
		if strings.EqualFold(m["skip-cert-verify"], "true") {
			q.Set("allowInsecure", "1")
		}
		return fmt.Sprintf("vless://%s@%s?%s#%s",
			url.PathEscape(uuid),
			net.JoinHostPort(server, strconv.Itoa(port)),
			q.Encode(),
			url.PathEscape(name))
	case "hysteria2":
		pass := strings.TrimSpace(m["password"])
		q := url.Values{}
		if sni := firstNonEmpty(m["sni"], m["servername"]); sni != "" {
			q.Set("sni", sni)
		}
		if strings.EqualFold(m["skip-cert-verify"], "true") {
			q.Set("insecure", "1")
		}
		if strings.EqualFold(m["obfs"], "salamander") && m["obfs-password"] != "" {
			q.Set("obfs", "salamander")
			q.Set("obfs-password", m["obfs-password"])
		}
		return fmt.Sprintf("hy2://%s@%s?%s#%s",
			url.User(pass).String(),
			net.JoinHostPort(server, strconv.Itoa(port)),
			q.Encode(),
			url.PathEscape(name))
	case "trojan":
		pass := strings.TrimSpace(m["password"])
		if pass == "" {
			return ""
		}
		q := url.Values{}
		if sni := firstNonEmpty(m["sni"], m["servername"]); sni != "" {
			q.Set("sni", sni)
		}
		if fp := firstNonEmpty(m["client-fingerprint"], m["fp"]); fp != "" {
			q.Set("fp", fp)
		}
		netw := strings.ToLower(firstNonEmpty(m["network"], "tcp"))
		q.Set("type", netw)
		if p := strings.TrimSpace(m["path"]); p != "" {
			q.Set("path", p)
		}
		if svc := strings.TrimSpace(m["grpc-service-name"]); svc != "" {
			q.Set("serviceName", svc)
		}
		if h := strings.TrimSpace(m["host"]); h != "" {
			q.Set("host", h)
		}
		if strings.EqualFold(m["skip-cert-verify"], "true") {
			q.Set("allowInsecure", "1")
		}
		return fmt.Sprintf("trojan://%s@%s?%s#%s",
			url.User(pass).String(),
			net.JoinHostPort(server, strconv.Itoa(port)),
			q.Encode(),
			url.PathEscape(name))
	default:
		return ""
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// SanitizeSubscriptionHost extracts only the hostname of a subscription URL so secret paths/tokens
// never leak into Snapshot JSON, UI cards, or diagnostic exports.
func SanitizeSubscriptionHost(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	return u.Hostname()
}
