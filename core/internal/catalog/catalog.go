package catalog

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"resigate/core/internal/netbridge"
	"strings"
	"sync"
	"time"

	"resigate/core/third_party/minivpn/pkg/config"
)

// DefaultMirrorURLs lists live VPNGate CSV mirrors merged concurrently in Phase 1.
var DefaultMirrorURLs = []string{
	"https://fastly.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@main/data/vpngate.csv",
	"https://cdn.jsdelivr.net/gh/ezedin63/vpngate-mirror@main/data/vpngate.csv",
	"https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/vpngate.csv",
	"https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv",
	"https://raw.githubusercontent.com/rainsstory/vpngate-mirror/main/api/iphone/index.html",
	"https://raw.githubusercontent.com/ezedin63/vpngate-mirror/main/data/vpngate.csv",
	"https://raw.githubusercontent.com/Ahriman117/vpngate-cache/main/servers.csv",
	"https://raw.githubusercontent.com/thihabobo/vpngate-cache/main/servers.csv",
	"https://raw.githubusercontent.com/sinspired/VpngateAPI/main/servers.csv",
	"https://raw.githubusercontent.com/2061969365/my-vpngate-pool/main/nodes.txt",
	"https://raw.githubusercontent.com/hadi3146/vpngate-mirrors/main/servers.csv",
	"https://raw.githubusercontent.com/svg8bit/vpngate-pool/main/servers.csv",
	"http://www.vpngate.net/api/iphone/",
}

// DefaultJSONMirrorURLs lists structured JSON VPNGate feeds (including pre-verified live nodes)
// fetched in parallel alongside DefaultMirrorURLs to maximize unique residential pool size.
var DefaultJSONMirrorURLs = []string{
	"https://fastly.jsdelivr.net/gh/onlyactions/vpngate-monitor@main/data/latest.json",
	"https://cdn.jsdelivr.net/gh/onlyactions/vpngate-monitor@main/data/latest.json",
	"https://raw.githubusercontent.com/onlyactions/vpngate-monitor/main/data/latest.json",
	"https://raw.githubusercontent.com/badlucknoman/vpngate-api/main/servers.json",
	"https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/data/servers.json",
	"https://raw.githubusercontent.com/fdciabdul/Vpngate-Scraper-API/main/json/data.json",
	"https://raw.githubusercontent.com/taqiin/Vpngate-Scraper-API/main/json/data.json",
	"https://cdn.jsdelivr.net/gh/taqiin/Vpngate-Scraper-API@main/json/data.json",
	"https://fastly.jsdelivr.net/gh/9xN/auto-ovpn@main/json/data.json",
	"https://raw.githubusercontent.com/9xN/auto-ovpn/main/json/data.json",
	"https://fastly.jsdelivr.net/gh/kiehr1/vpngate@main/index.json",
	"https://raw.githubusercontent.com/kiehr1/vpngate/main/index.json",
}

// DefaultVPNBookCatalogURLs lists verified mirrors of free VPNBook OpenVPN configs (US/CA/GB/DE/FR).
var DefaultVPNBookCatalogURLs = []string{
	"https://fastly.jsdelivr.net/gh/fasofts/vpnbook-catalog@main/public/servers.json",
	"https://raw.githubusercontent.com/fasofts/vpnbook-catalog/main/public/servers.json",
}

// DefaultVPNBookPasswordURLs lists live mirrors of the rotating weekly VPNBook password.
var DefaultVPNBookPasswordURLs = []string{
	"https://fastly.jsdelivr.net/gh/ERM073/vpnbook-password@main/vpn_password.txt",
	"https://raw.githubusercontent.com/ERM073/vpnbook-password/main/vpn_password.txt",
}

// DefaultLineBase64FeedURLs lists verified daily-updated proto:CC:base64 OpenVPN feeds.
var DefaultLineBase64FeedURLs = []string{
	"https://fastly.jsdelivr.net/gh/CafeWhale/ovpn-sstp-l2tp@main/UcOvpn.txt",
	"https://raw.githubusercontent.com/CafeWhale/ovpn-sstp-l2tp/main/UcOvpn.txt",
}

// Candidate represents a single filtered OpenVPN node (VPNGate, VPNBook, external feed, or custom profile).
type Candidate struct {
	ID            string `json:"id"`
	HostName      string `json:"hostName"`
	EntryIP       string `json:"entryIp"`
	Port          int    `json:"port"`
	Proto         string `json:"proto,omitempty"`
	Source        string `json:"source,omitempty"`
	CountryShort  string `json:"countryShort"`
	CountryLong   string `json:"countryLong"`
	Score         int64  `json:"score"`
	CatalogPingMs int    `json:"catalogPingMs"`
	SpeedBps      int64  `json:"speedBps"`
	Sessions      int    `json:"sessions"`
	Operator      string `json:"operator"`
	OVPNRaw       []byte `json:"-"`
	OVPNBase64    string `json:"ovpnBase64,omitempty"`
	ProxyURI      string `json:"proxyUri,omitempty"` // vless:// | hy2:// | hysteria2:// | webtunnel://
	IsCustom      bool   `json:"isCustom,omitempty"`
}

// Endpoint returns host:port for TCP dialing.
func (c Candidate) Endpoint() string {
	return net.JoinHostPort(c.EntryIP, strconv.Itoa(c.Port))
}

// IsMobileFriendlyPort returns true for common HTTPS/mail/VPN ports rarely blocked by mobile carriers.
func IsMobileFriendlyPort(port int) bool {
	switch port {
	case 443, 995, 992, 80, 8080, 8443, 1194, 5555:
		return true
	default:
		return false
	}
}

// FilterOptions controls Phase 1 catalog filtering and optional signed cloud index sources.
type FilterOptions struct {
	MirrorURLs         []string `json:"mirrorUrls"`
	AllowedCountries   []string `json:"allowedCountries"`
	ExcludedCountries  []string `json:"excludedCountries"`
	ExcludeTsukuba     bool     `json:"excludeTsukuba"`
	IncludeUDP         bool     `json:"includeUdp"`
	CustomOVPNProfiles   []string           `json:"customOvpnProfiles"`
	CustomProxyURIs      []string           `json:"customProxyUris,omitempty"`
	CustomWireGuardConfs []string           `json:"customWireGuardConfs,omitempty"`
	UserSubscriptions    []UserSubscription `json:"userSubscriptions,omitempty"`
	IndexURLs          []string           `json:"indexUrls,omitempty"`
	IndexPath          string   `json:"indexPath,omitempty"`
	IndexPublicKeyHex  string   `json:"indexPublicKeyHex,omitempty"`
	CachePath          string   `json:"-"`
}

// BlacklistEntry stores a banned entry/exit IP with optional expiration.
type BlacklistEntry struct {
	IP        string    `json:"ip"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"` // zero means permanent
}

// Blacklist manages persistent blacklisted entry & exit IPs.
type Blacklist struct {
	mu      sync.RWMutex
	path    string
	entries map[string]BlacklistEntry
}

// NewBlacklist loads or initializes a JSON-backed blacklist at path (if non-empty).
func NewBlacklist(path string) *Blacklist {
	bl := &Blacklist{
		path:    path,
		entries: make(map[string]BlacklistEntry),
	}
	if path != "" {
		_ = bl.Load()
	}
	return bl
}

// Load restores blacklist entries from disk, pruning expired entries.
func (b *Blacklist) Load() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.path == "" {
		return nil
	}
	raw, err := os.ReadFile(b.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var list []BlacklistEntry
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	now := time.Now()
	b.entries = make(map[string]BlacklistEntry, len(list))
	for _, e := range list {
		if e.IP == "" {
			continue
		}
		if !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt) {
			continue
		}
		b.entries[e.IP] = e
	}
	return nil
}

// Save writes active blacklist entries to disk atomically.
func (b *Blacklist) Save() error {
	b.mu.RLock()
	path := b.path
	if path == "" {
		b.mu.RUnlock()
		return nil
	}
	list := make([]BlacklistEntry, 0, len(b.entries))
	now := time.Now()
	for _, e := range b.entries {
		if !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt) {
			continue
		}
		list = append(list, e)
	}
	b.mu.RUnlock()

	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.After(list[j].CreatedAt) })
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Add inserts an IP into the blacklist with an optional TTL (0 = permanent).
func (b *Blacklist) Add(ip, reason string, ttl time.Duration) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return
	}
	now := time.Now()
	entry := BlacklistEntry{
		IP:        ip,
		Reason:    reason,
		CreatedAt: now,
	}
	if ttl > 0 {
		entry.ExpiresAt = now.Add(ttl)
	}
	b.mu.Lock()
	b.entries[ip] = entry
	b.mu.Unlock()
	_ = b.Save()
}

// Remove deletes an IP from the blacklist.
func (b *Blacklist) Remove(ip string) {
	b.mu.Lock()
	delete(b.entries, strings.TrimSpace(ip))
	b.mu.Unlock()
	_ = b.Save()
}

// Clear empties the entire blacklist.
func (b *Blacklist) Clear() {
	b.mu.Lock()
	b.entries = make(map[string]BlacklistEntry)
	b.mu.Unlock()
	_ = b.Save()
}

// Contains reports whether the IP is currently blacklisted.
func (b *Blacklist) Contains(ip string) bool {
	if b == nil || ip == "" {
		return false
	}
	b.mu.RLock()
	e, ok := b.entries[ip]
	b.mu.RUnlock()
	if !ok {
		return false
	}
	if !e.ExpiresAt.IsZero() && time.Now().After(e.ExpiresAt) {
		b.Remove(ip)
		return false
	}
	return true
}

// List returns all active blacklist entries sorted newest-first.
func (b *Blacklist) List() []BlacklistEntry {
	if b == nil {
		return nil
	}
	b.mu.RLock()
	now := time.Now()
	out := make([]BlacklistEntry, 0, len(b.entries))
	for _, e := range b.entries {
		if !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt) {
			continue
		}
		out = append(out, e)
	}
	b.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// IsTsukubaRelay identifies University of Tsukuba academic relays (219.100.37.*),
// which are widely listed in commercial VPN databases.
func IsTsukubaRelay(ip, operator string) bool {
	if strings.HasPrefix(ip, "219.100.37.") || strings.HasPrefix(ip, "219.100.36.") {
		return true
	}
	lowOp := strings.ToLower(operator)
	return strings.Contains(lowOp, "daiyuu nobori") || strings.Contains(lowOp, "academic use only")
}

// Fetch downloads and merges Phase 1 candidates from ALL reachable CSV and JSON mirrors concurrently
// (with a short grace window after the first response so multi-mirror snapshots yield 500-800+ unique IPs)
// and falls back to the local cache if all online mirrors are blocked on the current network.
func Fetch(ctx context.Context, client *http.Client, opts FilterOptions, bl *Blacklist) ([]Candidate, string, error) {
	if client == nil {
		tr := &http.Transport{
			DialContext: func(dCtx context.Context, network, address string) (net.Conn, error) {
				return netbridge.DirectDialContext(dCtx, 4*time.Second, 20*time.Second, network, address)
			},
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   3 * time.Second,
			ResponseHeaderTimeout: 6 * time.Second,
		}
		client = &http.Client{Timeout: 8 * time.Second, Transport: tr}
	}
	type feedSpec struct {
		url  string
		kind string // "csv" | "json" | "vpnbook" | "vpnbook_pwd" | "lineb64"
	}
	feeds := make([]feedSpec, 0, len(opts.MirrorURLs)+len(DefaultMirrorURLs)+len(DefaultJSONMirrorURLs)+len(DefaultVPNBookCatalogURLs)+len(DefaultVPNBookPasswordURLs)+len(DefaultLineBase64FeedURLs))
	seenMirror := make(map[string]struct{})
	addFeed := func(u, kind string) {
		u = strings.TrimSpace(u)
		if u == "" {
			return
		}
		key := strings.ToLower(u)
		if _, exists := seenMirror[key]; exists {
			return
		}
		seenMirror[key] = struct{}{}
		feeds = append(feeds, feedSpec{url: u, kind: kind})
	}
	for _, m := range opts.MirrorURLs {
		kind := "csv"
		if strings.HasSuffix(strings.ToLower(strings.TrimSpace(m)), ".json") {
			kind = "json"
		}
		addFeed(m, kind)
	}
	if len(feeds) == 0 {
		for _, def := range DefaultMirrorURLs {
			addFeed(def, "csv")
		}
		for _, jurl := range DefaultJSONMirrorURLs {
			addFeed(jurl, "json")
		}
		for _, vb := range DefaultVPNBookCatalogURLs {
			addFeed(vb, "vpnbook")
		}
		for _, vbp := range DefaultVPNBookPasswordURLs {
			addFeed(vbp, "vpnbook_pwd")
		}
		for _, lb := range DefaultLineBase64FeedURLs {
			addFeed(lb, "lineb64")
		}
	}

	type mirrorResult struct {
		url  string
		kind string
		body []byte
		err  error
	}

	var rawFeeds []mirrorResult
	var largestCSVBody []byte
	var okCSV, okJSON, okExternal int
	var vpnbookPwdOverride string
	var lastErr error

	if len(feeds) > 0 {
		raceCtx, raceCancel := context.WithTimeout(ctx, 8*time.Second)
		resCh := make(chan mirrorResult, len(feeds))
		for _, f := range feeds {
			go func(spec feedSpec) {
				req, err := http.NewRequestWithContext(raceCtx, http.MethodGet, spec.url, nil)
				if err != nil {
					resCh <- mirrorResult{url: spec.url, kind: spec.kind, err: err}
					return
				}
				req.Header.Set("User-Agent", "ResiGateVPN/1.4")
				resp, err := client.Do(req)
				if err != nil {
					resCh <- mirrorResult{url: spec.url, kind: spec.kind, err: err}
					return
				}
				maxBytes := int64(16 << 20)
				if spec.kind == "vpnbook_pwd" {
					maxBytes = 256
				}
				body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
				resp.Body.Close()
				if readErr != nil {
					resCh <- mirrorResult{url: spec.url, kind: spec.kind, err: readErr}
					return
				}
				minLen := 128
				if spec.kind == "vpnbook_pwd" {
					minLen = 4
				}
				if resp.StatusCode != http.StatusOK || len(bytes.TrimSpace(body)) < minLen {
					resCh <- mirrorResult{url: spec.url, kind: spec.kind, err: fmt.Errorf("зеркало %s вернуло HTTP %d", spec.url, resp.StatusCode)}
					return
				}
				resCh <- mirrorResult{url: spec.url, kind: spec.kind, body: body}
			}(f)
		}

		// After the first valid mirror responds, collect remaining full mirrors for up to 3.0s
		// so full CSV + JSON + external (VPNBook/lineb64) feeds finish merging without stalling startup.
		var graceTimer *time.Timer
		var graceCh <-chan time.Time
		received := 0
	collectLoop:
		for received < len(feeds) {
			select {
			case <-ctx.Done():
				break collectLoop
			case <-graceCh:
				break collectLoop
			case res := <-resCh:
				received++
				if res.err == nil && len(res.body) > 0 {
					switch res.kind {
					case "vpnbook_pwd":
						candPwd := strings.TrimSpace(string(res.body))
						if len(candPwd) >= 4 && len(candPwd) <= 48 && !strings.ContainsAny(candPwd, "\r\n <>") {
							vpnbookPwdOverride = candPwd
						}
					case "csv":
						rawFeeds = append(rawFeeds, res)
						okCSV++
						if len(res.body) > len(largestCSVBody) {
							largestCSVBody = res.body
						}
					case "json":
						rawFeeds = append(rawFeeds, res)
						okJSON++
					default:
						rawFeeds = append(rawFeeds, res)
						okExternal++
					}
					if okCSV >= 3 && okJSON >= 3 && okExternal >= 1 && len(largestCSVBody) >= 512*1024 {
						break collectLoop
					}
					if graceTimer == nil && (okCSV+okJSON+okExternal) > 0 {
						graceTimer = time.NewTimer(3000 * time.Millisecond)
						graceCh = graceTimer.C
					}
				} else if res.err != nil {
					lastErr = res.err
				}
			}
		}
		if graceTimer != nil {
			graceTimer.Stop()
		}
		raceCancel()
		client.CloseIdleConnections()
		if len(rawFeeds) == 0 && ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
	}

	// Merge candidates from all responding CSV, JSON, VPNBook, and line-base64 feeds.
	merged := make([]Candidate, 0, 768)
	seenEp := make(map[string]struct{}, 768)
	pkiTail := defaultVPNGatePKI
	okSources := 0

	appendMerged := func(parsed []Candidate) {
		for _, c := range parsed {
			dedupKey := strings.ToLower(c.Proto) + ":" + c.ID
			if _, dup := seenEp[dedupKey]; dup {
				continue
			}
			seenEp[dedupKey] = struct{}{}
			merged = append(merged, c)
		}
	}

	// Prefer CSV bodies first so any live VPNGate PKI tail overrides fallback immediately.
	for _, res := range rawFeeds {
		if res.kind != "csv" {
			continue
		}
		parsed, err := parseVPNGateCSVWithPKI(res.body, opts, bl, &pkiTail)
		if err != nil || len(parsed) == 0 {
			if err != nil {
				lastErr = err
			}
			continue
		}
		okSources++
		appendMerged(parsed)
	}
	for _, res := range rawFeeds {
		if res.kind != "json" {
			continue
		}
		parsed, err := ParseVPNGateJSON(res.body, opts, bl, pkiTail)
		if err != nil || len(parsed) == 0 {
			if err != nil {
				lastErr = err
			}
			continue
		}
		okSources++
		appendMerged(parsed)
	}
	vpnbookAdded := false
	for _, res := range rawFeeds {
		switch res.kind {
		case "vpnbook":
			if vpnbookAdded {
				continue
			}
			parsed, err := ParseVPNBookCatalog(res.body, vpnbookPwdOverride, opts, bl)
			if err != nil || len(parsed) == 0 {
				continue
			}
			vpnbookAdded = true
			okSources++
			appendMerged(parsed)
		case "lineb64":
			parsed, err := ParseLineBase64Feed(res.body, opts, bl, pkiTail)
			if err != nil || len(parsed) == 0 {
				continue
			}
			okSources++
			appendMerged(parsed)
		}
	}

	var usedMirror string
	if okSources > 0 && len(merged) > 0 {
		merged = sortAndInterleaveCandidates(merged)
		usedMirror = fmt.Sprintf("%d источников (%d узлов)", okSources, len(merged))
		if opts.CachePath != "" {
			_ = os.MkdirAll(filepath.Dir(opts.CachePath), 0o755)
			if len(largestCSVBody) > 0 {
				_ = os.WriteFile(opts.CachePath, largestCSVBody, 0o600)
			}
			// Keep merged JSON cache compact (top 480 interleaved across countries) for fast mobile startup.
			cacheSubset := merged
			if len(cacheSubset) > 480 {
				cacheSubset = cacheSubset[:480]
			}
			mergedCachePath := filepath.Join(filepath.Dir(opts.CachePath), "catalog_merged_cache.json")
			if cacheBytes, err := json.Marshal(cacheSubset); err == nil {
				_ = os.WriteFile(mergedCachePath, cacheBytes, 0o600)
			}
			// Build compact shadow YouTube pool cache BEFORE ExcludedCountries (includes RU + AL/MD/GE/AM + top speed).
			var shadowRaw []Candidate
			if len(opts.AllowedCountries) == 0 && len(opts.ExcludedCountries) == 0 {
				shadowRaw = merged
			} else {
				shadowOpts := opts
				shadowOpts.AllowedCountries = nil
				shadowOpts.ExcludedCountries = nil
				shadowSeen := make(map[string]struct{}, 192)
				for _, res := range rawFeeds {
					var parsed []Candidate
					var perr error
					switch res.kind {
					case "json":
						parsed, perr = ParseVPNGateJSON(res.body, shadowOpts, bl, pkiTail)
					case "csv":
						parsed, perr = parseVPNGateCSVWithPKI(res.body, shadowOpts, bl, &pkiTail)
					case "lineb64":
						parsed, perr = ParseLineBase64Feed(res.body, shadowOpts, bl, pkiTail)
					default:
						continue
					}
					if perr != nil {
						continue
					}
					for _, c := range parsed {
						dedupKey := strings.ToLower(c.Proto) + ":" + c.ID
						if _, dup := shadowSeen[dedupKey]; dup {
							continue
						}
						shadowSeen[dedupKey] = struct{}{}
						shadowRaw = append(shadowRaw, c)
					}
				}
			}
			if shadowSlice := pickShadowYouTubeSlice(shadowRaw); len(shadowSlice) > 0 {
				shadowPath := filepath.Join(filepath.Dir(opts.CachePath), "catalog_shadow_yt.json")
				if sBytes, err := json.Marshal(shadowSlice); err == nil {
					_ = os.WriteFile(shadowPath, sBytes, 0o600)
				}
			}
		}
	}

	// Fallback to local cached merged JSON / raw CSV catalog if all online mirrors failed.
	if len(merged) == 0 && opts.CachePath != "" {
		mergedCachePath := filepath.Join(filepath.Dir(opts.CachePath), "catalog_merged_cache.json")
		if cachedJSON, err := os.ReadFile(mergedCachePath); err == nil && len(cachedJSON) > 2 {
			var cached []Candidate
			if json.Unmarshal(cachedJSON, &cached) == nil && len(cached) > 0 {
				for _, c := range filterCachedCandidates(cached, opts, bl) {
					dedupKey := strings.ToLower(c.Proto) + ":" + c.ID
					if _, dup := seenEp[dedupKey]; !dup {
						seenEp[dedupKey] = struct{}{}
						merged = append(merged, c)
					}
				}
				if len(merged) > 0 {
					usedMirror = fmt.Sprintf("Локальный кэш (%d узлов)", len(merged))
				}
			}
		}
		if len(merged) == 0 {
			if cachedCSV, err := os.ReadFile(opts.CachePath); err == nil && len(cachedCSV) > 128 {
				if parsed, err := parseVPNGateCSVWithPKI(cachedCSV, opts, bl, &pkiTail); err == nil && len(parsed) > 0 {
					merged = parsed
					usedMirror = "Локальный CSV-кэш"
				}
			}
		}
	}

	candidates := make([]Candidate, 0, len(merged)+len(opts.CustomOVPNProfiles))
	candidates = append(candidates, merged...)

	// Merge custom imported .ovpn configs (highest priority; supports both TCP and UDP).
	for i, rawStr := range opts.CustomOVPNProfiles {
		rawStr = strings.TrimSpace(rawStr)
		if rawStr == "" {
			continue
		}
		ovpnOpts, err := config.ReadConfigBytes([]byte(rawStr))
		if err != nil || (ovpnOpts.Proto != config.ProtoTCP && ovpnOpts.Proto != config.ProtoUDP) || ovpnOpts.Remote == "" {
			continue
		}
		port, err := strconv.Atoi(ovpnOpts.Port)
		if err != nil || port <= 0 || port > 65535 {
			continue
		}
		if bl != nil && bl.Contains(ovpnOpts.Remote) {
			continue
		}
		candidates = append([]Candidate{{
			ID:           fmt.Sprintf("custom-%d-%s:%d", i+1, ovpnOpts.Remote, port),
			HostName:     fmt.Sprintf("custom-%d", i+1),
			EntryIP:      ovpnOpts.Remote,
			Port:         port,
			Proto:        strings.ToLower(string(ovpnOpts.Proto)),
			CountryShort: "CUSTOM",
			CountryLong:  "Свой профиль",
			Score:        999999999,
			SpeedBps:     500_000_000,
			OVPNRaw:      []byte(rawStr),
			OVPNBase64:   base64.StdEncoding.EncodeToString([]byte(rawStr)),
			IsCustom:     true,
		}}, candidates...)
	}

	if len(candidates) == 0 {
		if lastErr == nil {
			lastErr = errors.New("нет подходящих TCP-узлов VPNGate по выбранным фильтрам")
		}
		return nil, usedMirror, lastErr
	}

	return candidates, usedMirror, nil
}

// LoadShadowYouTubeCandidates reads the compact cached pool of Russia + Ad-Free + top-speed nodes
// without paying any 12MB JSON unmarshal cost or being stripped by main-pool ExcludedCountries.
func LoadShadowYouTubeCandidates(opts FilterOptions, bl *Blacklist) ([]Candidate, bool) {
	if opts.CachePath == "" {
		return nil, false
	}
	shadowOpts := opts
	shadowOpts.AllowedCountries = nil
	shadowOpts.ExcludedCountries = nil

	shadowPath := filepath.Join(filepath.Dir(opts.CachePath), "catalog_shadow_yt.json")
	if raw, err := os.ReadFile(shadowPath); err == nil && len(raw) > 2 {
		var cached []Candidate
		if json.Unmarshal(raw, &cached) == nil && len(cached) > 0 {
			filtered := filterCachedCandidates(cached, shadowOpts, bl)
			if len(filtered) > 0 {
				return filtered, true
			}
		}
	}
	if cachedCSV, err := os.ReadFile(opts.CachePath); err == nil && len(cachedCSV) > 128 {
		pkiTail := defaultVPNGatePKI
		if parsed, err := parseVPNGateCSVWithPKI(cachedCSV, shadowOpts, bl, &pkiTail); err == nil && len(parsed) > 0 {
			return pickShadowYouTubeSlice(parsed), true
		}
	}
	return LoadCachedMerged(shadowOpts, bl)
}

func pickShadowYouTubeSlice(all []Candidate) []Candidate {
	if len(all) == 0 {
		return nil
	}
	var ru, adFreeCand, rest []Candidate
	for _, c := range all {
		cc := strings.ToUpper(strings.TrimSpace(c.CountryShort))
		switch cc {
		case "RU":
			ru = append(ru, c)
		case "KG", "MM", "UZ", "TJ", "TM", "MN", "KH", "LA", "CU", "AF", "SY", "AL", "MD", "AD", "MC", "BT", "ET", "AO":
			adFreeCand = append(adFreeCand, c)
		default:
			rest = append(rest, c)
		}
	}
	bySpeed := func(list []Candidate) {
		sort.Slice(list, func(i, j int) bool {
			return list[i].SpeedBps > list[j].SpeedBps
		})
	}
	bySpeed(ru)
	bySpeed(adFreeCand)
	bySpeed(rest)
	// Cap RU relays so TSPU-blocked Russian nodes never starve clean non-monetized regions (KG/MM/etc.) or fast Turbo nodes.
	if len(ru) > 12 {
		ru = ru[:12]
	}
	if len(adFreeCand) > 32 {
		adFreeCand = adFreeCand[:32]
	}
	if len(rest) > 28 {
		rest = rest[:28]
	}
	out := make([]Candidate, 0, len(ru)+len(adFreeCand)+len(rest))
	out = append(out, ru...)
	out = append(out, adFreeCand...)
	out = append(out, rest...)
	return out
}

// LoadCachedMerged reads locally cached merged catalog candidates (without hitting network mirrors)
// filtered by opts & blacklist, falling back to cached CSV if JSON cache is absent.
func LoadCachedMerged(opts FilterOptions, bl *Blacklist) ([]Candidate, bool) {
	if opts.CachePath == "" {
		return nil, false
	}
	mergedCachePath := filepath.Join(filepath.Dir(opts.CachePath), "catalog_merged_cache.json")
	if cachedJSON, err := os.ReadFile(mergedCachePath); err == nil && len(cachedJSON) > 2 {
		var cached []Candidate
		if json.Unmarshal(cachedJSON, &cached) == nil && len(cached) > 0 {
			filtered := filterCachedCandidates(cached, opts, bl)
			if len(filtered) > 0 {
				return filtered, true
			}
		}
	}
	if cachedCSV, err := os.ReadFile(opts.CachePath); err == nil && len(cachedCSV) > 128 {
		pkiTail := defaultVPNGatePKI
		if parsed, err := parseVPNGateCSVWithPKI(cachedCSV, opts, bl, &pkiTail); err == nil && len(parsed) > 0 {
			return sortAndInterleaveCandidates(parsed), true
		}
	}
	return nil, false
}

// ParseVPNGateCSV parses raw VPNGate CSV bytes and applies Phase 1 filtering rules.
func ParseVPNGateCSV(data []byte, opts FilterOptions, bl *Blacklist) ([]Candidate, error) {
	pkiTail := defaultVPNGatePKI
	out, err := parseVPNGateCSVWithPKI(data, opts, bl, &pkiTail)
	if err != nil {
		return nil, err
	}
	return sortAndInterleaveCandidates(out), nil
}

func parseVPNGateCSVWithPKI(data []byte, opts FilterOptions, bl *Blacklist, pkiTail *string) ([]Candidate, error) {
	allowedSet := toUpperSet(opts.AllowedCountries)
	excludedSet := toUpperSet(opts.ExcludedCountries)

	lines := bytes.Split(data, []byte("\n"))
	headerIdx := -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(string(line))
		if strings.HasPrefix(trimmed, "#HostName,") || strings.HasPrefix(trimmed, "HostName,") {
			headerIdx = i
			break
		}
	}
	if headerIdx < 0 {
		return nil, errors.New("заголовок CSV VPNGate не найден")
	}

	cleaned := make([][]byte, 0, len(lines)-headerIdx)
	for i := headerIdx; i < len(lines); i++ {
		trimmed := bytes.TrimSpace(lines[i])
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("*")) {
			continue
		}
		cleaned = append(cleaned, trimmed)
	}
	if len(cleaned) < 2 {
		return nil, errors.New("в каталоге VPNGate нет серверов")
	}

	reader := csv.NewReader(bytes.NewReader(bytes.Join(cleaned, []byte("\n"))))
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true
	records, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("ошибка разбора CSV VPNGate: %w", err)
	}
	if len(records) < 2 {
		return nil, errors.New("каталог VPNGate пуст")
	}

	col := make(map[string]int, len(records[0]))
	for idx, name := range records[0] {
		col[strings.TrimPrefix(strings.TrimSpace(name), "#")] = idx
	}
	get := func(row []string, key string) string {
		idx, ok := col[key]
		if !ok || idx >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[idx])
	}

	seen := make(map[string]struct{}, len(records))
	out := make([]Candidate, 0, len(records))

	for _, row := range records[1:] {
		ip := get(row, "IP")
		if net.ParseIP(ip) == nil {
			continue
		}
		operator := get(row, "Operator")
		if opts.ExcludeTsukuba && IsTsukubaRelay(ip, operator) {
			continue
		}
		if bl != nil && bl.Contains(ip) {
			continue
		}

		cc := strings.ToUpper(get(row, "CountryShort"))
		if len(allowedSet) > 0 {
			if _, ok := allowedSet[cc]; !ok {
				continue
			}
		}
		if _, banned := excludedSet[cc]; banned {
			continue
		}

		b64 := get(row, "OpenVPN_ConfigData_Base64")
		if b64 == "" {
			continue
		}
		rawOVPN, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		if pkiTail != nil {
			if tail := extractPKITail(rawOVPN); tail != "" {
				*pkiTail = tail
			} else {
				rawOVPN = completeMinimalOVPN(rawOVPN, ip, 0, *pkiTail)
				b64 = base64.StdEncoding.EncodeToString(rawOVPN)
			}
		}

		ovpnOpts, err := config.ReadConfigBytes(rawOVPN)
		if err != nil || (ovpnOpts.Proto != config.ProtoTCP && (!opts.IncludeUDP || ovpnOpts.Proto != config.ProtoUDP)) {
			continue
		}
		remoteIP := ovpnOpts.Remote
		if remoteIP == "" {
			remoteIP = ip
		}
		port, err := strconv.Atoi(ovpnOpts.Port)
		if err != nil || port <= 0 || port > 65535 {
			continue
		}
		if bl != nil && bl.Contains(remoteIP) {
			continue
		}

		protoStr := strings.ToLower(string(ovpnOpts.Proto))
		epKey := fmt.Sprintf("%s:%d", remoteIP, port)
		seenKey := protoStr + ":" + epKey
		if _, dup := seen[seenKey]; dup {
			continue
		}
		seen[seenKey] = struct{}{}

		score, _ := strconv.ParseInt(get(row, "Score"), 10, 64)
		pingMs, _ := strconv.Atoi(get(row, "Ping"))
		speedBps, _ := strconv.ParseInt(get(row, "Speed"), 10, 64)
		sessions, _ := strconv.Atoi(get(row, "NumVpnSessions"))

		out = append(out, Candidate{
			ID:            epKey,
			HostName:      get(row, "HostName"),
			EntryIP:       remoteIP,
			Port:          port,
			Proto:         protoStr,
			CountryShort:  cc,
			CountryLong:   get(row, "CountryLong"),
			Score:         score,
			CatalogPingMs: pingMs,
			SpeedBps:      speedBps,
			Sessions:      sessions,
			Operator:      operator,
			OVPNRaw:       rawOVPN,
			OVPNBase64:    b64,
		})
	}

	return out, nil
}

// ParseVPNGateJSON parses structured VPNGate mirror JSON formats (onlyactions, badlucknoman,
// GeorgeXie2333 servers.json, and fdciabdul) into validated Candidate records.
func ParseVPNGateJSON(data []byte, opts FilterOptions, bl *Blacklist, pkiTail string) ([]Candidate, error) {
	if pkiTail == "" {
		pkiTail = defaultVPNGatePKI
	}
	allowedSet := toUpperSet(opts.AllowedCountries)
	excludedSet := toUpperSet(opts.ExcludedCountries)

	trimmed := bytes.TrimSpace(data)
	if len(trimmed) < 2 {
		return nil, errors.New("пустой JSON каталога")
	}

	seen := make(map[string]struct{}, 256)
	out := make([]Candidate, 0, 256)

	appendNode := func(hostName, ip, countryLong, cc, operator, b64 string, remoteHost string, port int, protoHint string, score, speedBps int64, pingMs, sessions int) {
		cc = strings.ToUpper(strings.TrimSpace(cc))
		ip = strings.TrimSpace(ip)
		if net.ParseIP(ip) == nil {
			return
		}
		if opts.ExcludeTsukuba && IsTsukubaRelay(ip, operator) {
			return
		}
		if bl != nil && bl.Contains(ip) {
			return
		}
		if len(allowedSet) > 0 {
			if _, ok := allowedSet[cc]; !ok {
				return
			}
		}
		if _, banned := excludedSet[cc]; banned {
			return
		}

		var rawOVPN []byte
		if b64 != "" {
			dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
			if err != nil {
				return
			}
			rawOVPN = dec
			if extractPKITail(rawOVPN) == "" {
				rawOVPN = completeMinimalOVPN(rawOVPN, ip, port, pkiTail)
				b64 = base64.StdEncoding.EncodeToString(rawOVPN)
			}
		} else if remoteHost != "" && port > 0 && port <= 65535 {
			rawOVPN = synthesizeProfile(remoteHost, port, protoHint, pkiTail)
			b64 = base64.StdEncoding.EncodeToString(rawOVPN)
		} else {
			return
		}

		ovpnOpts, err := config.ReadConfigBytes(rawOVPN)
		if err != nil || (ovpnOpts.Proto != config.ProtoTCP && (!opts.IncludeUDP || ovpnOpts.Proto != config.ProtoUDP)) {
			return
		}
		remoteIP := ovpnOpts.Remote
		if remoteIP == "" {
			remoteIP = ip
		}
		p, err := strconv.Atoi(ovpnOpts.Port)
		if err != nil || p <= 0 || p > 65535 {
			return
		}
		if bl != nil && bl.Contains(remoteIP) {
			return
		}

		protoStr := strings.ToLower(string(ovpnOpts.Proto))
		epKey := fmt.Sprintf("%s:%d", remoteIP, p)
		seenKey := protoStr + ":" + epKey
		if _, dup := seen[seenKey]; dup {
			return
		}
		seen[seenKey] = struct{}{}

		out = append(out, Candidate{
			ID:            epKey,
			HostName:      strings.TrimSpace(hostName),
			EntryIP:       remoteIP,
			Port:          p,
			Proto:         protoStr,
			CountryShort:  cc,
			CountryLong:   strings.TrimSpace(countryLong),
			Score:         score,
			CatalogPingMs: pingMs,
			SpeedBps:      speedBps,
			Sessions:      sessions,
			Operator:      operator,
			OVPNRaw:       rawOVPN,
			OVPNBase64:    b64,
		})
	}

	if trimmed[0] == '[' {
		// 1) Try onlyactions/vpngate-monitor latest.json array first
		var oaItems []struct {
			HostName     string `json:"HostName"`
			IP           string `json:"IP"`
			Score        int64  `json:"Score"`
			Ping         int    `json:"Ping"`
			Speed        int64  `json:"Speed"`
			CountryLong  string `json:"CountryLong"`
			CountryShort string `json:"CountryShort"`
			Sessions     int    `json:"NumVpnSessions"`
			Operator     string `json:"Operator"`
			Test         struct {
				Alive        bool    `json:"alive"`
				Via          string  `json:"via"`
				Proto        string  `json:"proto"`
				DownloadMbps float64 `json:"download_mbps"`
			} `json:"test"`
		}
		if json.Unmarshal(trimmed, &oaItems) == nil && len(oaItems) > 0 && oaItems[0].IP != "" {
			for _, it := range oaItems {
				protoOK := strings.EqualFold(it.Test.Proto, "tcp") || (opts.IncludeUDP && strings.EqualFold(it.Test.Proto, "udp"))
				if !it.Test.Alive || !protoOK || it.Test.Via == "" {
					continue
				}
				host, portStr, err := net.SplitHostPort(strings.TrimSpace(it.Test.Via))
				if err != nil {
					continue
				}
				port, _ := strconv.Atoi(portStr)
				speedBps := it.Speed
				if measured := int64(it.Test.DownloadMbps * 1_000_000); measured > 0 {
					// Pre-tested live throughput gets a strong priority boost over stale catalog numbers.
					speedBps += measured * 4
				}
				appendNode(it.HostName, it.IP, it.CountryLong, it.CountryShort, it.Operator, "", host, port, it.Test.Proto, it.Score+200_000, speedBps, it.Ping, it.Sessions)
			}
			return out, nil
		}

		// 2) Try fdciabdul JSON array: [{"servers": [{...strings...}]}]
		var fdBatches []struct {
			Servers []struct {
				HostName     string `json:"hostname"`
				IP           string `json:"ip"`
				Score        string `json:"score"`
				Ping         string `json:"ping"`
				Speed        string `json:"speed"`
				CountryLong  string `json:"countrylong"`
				CountryShort string `json:"countryshort"`
				Sessions     string `json:"numvpnsessions"`
				Operator     string `json:"operator"`
				OVPNB64      string `json:"openvpn_configdata_base64"`
			} `json:"servers"`
		}
		if json.Unmarshal(trimmed, &fdBatches) == nil && len(fdBatches) > 0 {
			for _, batch := range fdBatches {
				for _, s := range batch.Servers {
					sc, _ := strconv.ParseInt(s.Score, 10, 64)
					pg, _ := strconv.Atoi(s.Ping)
					sp, _ := strconv.ParseInt(s.Speed, 10, 64)
					se, _ := strconv.Atoi(s.Sessions)
					appendNode(s.HostName, s.IP, s.CountryLong, s.CountryShort, s.Operator, s.OVPNB64, "", 0, "", sc, sp, pg, se)
				}
			}
			return out, nil
		}
		return out, nil
	}

	// 3) Object schema: GeorgeXie2333 servers.json / badlucknoman servers.json / kiehr1 index.json
	var obj struct {
		Servers []struct {
			Host        string `json:"host"`
			HostName    string `json:"hostname"`
			IP          string `json:"ip"`
			Country     string `json:"country"`
			CountryName string `json:"country_name"`
			CountryCode string `json:"country_code"`
			Ping        int    `json:"ping"`
			PingMs      int    `json:"ping_ms"`
			Speed       int64  `json:"speed"`
			SpeedBps    int64  `json:"speed_bps"`
			Score       int64  `json:"score"`
			Sessions    int    `json:"sessions"`
			NumSessions int    `json:"num_vpn_sessions"`
			OVPNB64     string `json:"ovpn_base64"`
			GXOVPNB64   string `json:"openvpn_config_base64"`
		} `json:"servers"`
		Countries map[string]struct {
			Protocols map[string]struct {
				Servers []struct {
					HostName string  `json:"hostname"`
					IP       string  `json:"ip"`
					Port     string  `json:"port"`
					Protocol string  `json:"protocol"`
					Speed    float64 `json:"speed"`
				} `json:"servers"`
			} `json:"protocols"`
		} `json:"countries"`
	}
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, err
	}
	for _, s := range obj.Servers {
		h := s.HostName
		if h == "" {
			h = s.Host
		}
		cn := s.CountryName
		if cn == "" {
			cn = s.Country
		}
		pg := s.PingMs
		if pg == 0 {
			pg = s.Ping
		}
		sp := s.SpeedBps
		if sp == 0 {
			sp = s.Speed
		}
		se := s.NumSessions
		if se == 0 {
			se = s.Sessions
		}
		b64 := s.GXOVPNB64
		if b64 == "" {
			b64 = s.OVPNB64
		}
		appendNode(h, s.IP, cn, s.CountryCode, "", b64, "", 0, "", s.Score, sp, pg, se)
	}
	for cc, cData := range obj.Countries {
		for protoName, pData := range cData.Protocols {
			for _, s := range pData.Servers {
				port, err := strconv.Atoi(strings.TrimSpace(s.Port))
				if err != nil || port <= 0 || port > 65535 {
					continue
				}
				proto := strings.TrimSpace(s.Protocol)
				if proto == "" {
					proto = protoName
				}
				speedBps := int64(s.Speed * 1_000_000)
				appendNode(s.HostName, s.IP, cc, cc, "kiehr1/vpngate", "", s.IP, port, proto, 250_000, speedBps, 0, 0)
			}
		}
	}
	return out, nil
}

// ParseVPNBookCatalog parses fasofts/vpnbook-catalog servers.json and injects live VPNBook credentials
// inline (<auth-user-pass>) so every config is self-contained in memory for minivpn.
func ParseVPNBookCatalog(data []byte, passwordOverride string, opts FilterOptions, bl *Blacklist) ([]Candidate, error) {
	var payload struct {
		Password string `json:"password"`
		Servers  []struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Country     string `json:"country"`
			CountryCode string `json:"countryCode"`
			Configs     map[string]struct {
				Config string `json:"config"`
			} `json:"configs"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(data), &payload); err != nil {
		return nil, err
	}
	pwd := strings.TrimSpace(passwordOverride)
	if pwd == "" {
		pwd = strings.TrimSpace(payload.Password)
	}
	if pwd == "" {
		return nil, errors.New("vpnbook password missing")
	}

	allowedSet := toUpperSet(opts.AllowedCountries)
	excludedSet := toUpperSet(opts.ExcludedCountries)
	seen := make(map[string]struct{}, len(payload.Servers)*4)
	out := make([]Candidate, 0, len(payload.Servers)*4)

	for _, srv := range payload.Servers {
		cc := normalizeCountryCode(srv.CountryCode, srv.Country, srv.ID)
		if len(allowedSet) > 0 {
			if _, ok := allowedSet[cc]; !ok {
				continue
			}
		}
		if _, banned := excludedSet[cc]; banned {
			continue
		}
		for protoKey, cfgObj := range srv.Configs {
			rawStr := strings.TrimSpace(cfgObj.Config)
			if rawStr == "" {
				continue
			}
			// Inject inline <auth-user-pass> block for minivpn (username is always "vpnbook").
			withAuth := rawStr + "\n<auth-user-pass>\nvpnbook\n" + pwd + "\n</auth-user-pass>\n"
			rawBytes := []byte(withAuth)
			ovpnOpts, err := config.ReadConfigBytes(rawBytes)
			if err != nil {
				continue
			}
			if ovpnOpts.Proto != config.ProtoTCP && (!opts.IncludeUDP || ovpnOpts.Proto != config.ProtoUDP) {
				continue
			}
			port, err := strconv.Atoi(ovpnOpts.Port)
			if err != nil || port <= 0 || port > 65535 || ovpnOpts.Remote == "" {
				continue
			}
			if bl != nil && bl.Contains(ovpnOpts.Remote) {
				continue
			}
			protoStr := strings.ToLower(string(ovpnOpts.Proto))
			epKey := fmt.Sprintf("%s:%d", ovpnOpts.Remote, port)
			dedup := protoStr + ":" + epKey
			if _, dup := seen[dedup]; dup {
				continue
			}
			seen[dedup] = struct{}{}
			hostLabel := strings.TrimSpace(srv.ID)
			if hostLabel == "" {
				hostLabel = ovpnOpts.Remote
			}
			out = append(out, Candidate{
				ID:           epKey,
				HostName:     hostLabel + "-" + protoKey,
				EntryIP:      ovpnOpts.Remote,
				Port:         port,
				Proto:        protoStr,
				Source:       "vpnbook",
				CountryShort: cc,
				CountryLong:  strings.TrimSpace(srv.Country),
				Score:        600_000,
				SpeedBps:     40_000_000,
				Operator:     "VPNBook",
				OVPNRaw:      rawBytes,
				OVPNBase64:   base64.StdEncoding.EncodeToString(rawBytes),
			})
		}
	}
	return out, nil
}

// ParseLineBase64Feed parses "proto:CC:base64_ovpn" line-delimited feeds (e.g. CafeWhale/ovpn-sstp-l2tp).
func ParseLineBase64Feed(data []byte, opts FilterOptions, bl *Blacklist, pkiTail string) ([]Candidate, error) {
	if pkiTail == "" {
		pkiTail = defaultVPNGatePKI
	}
	allowedSet := toUpperSet(opts.AllowedCountries)
	excludedSet := toUpperSet(opts.ExcludedCountries)
	seen := make(map[string]struct{}, 256)
	out := make([]Candidate, 0, 256)

	lines := bytes.Split(data, []byte("\n"))
	for _, rawLine := range lines {
		line := strings.TrimSpace(string(rawLine))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(parts[1]))
		if len(allowedSet) > 0 {
			if _, ok := allowedSet[cc]; !ok {
				continue
			}
		}
		if _, banned := excludedSet[cc]; banned {
			continue
		}
		b64 := strings.TrimSpace(parts[2])
		if len(b64) < 64 {
			continue
		}
		rawOVPN, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			continue
		}
		if extractPKITail(rawOVPN) == "" {
			rawOVPN = completeMinimalOVPN(rawOVPN, "", 0, pkiTail)
			b64 = base64.StdEncoding.EncodeToString(rawOVPN)
		}
		ovpnOpts, err := config.ReadConfigBytes(rawOVPN)
		if err != nil {
			continue
		}
		if ovpnOpts.Proto != config.ProtoTCP && (!opts.IncludeUDP || ovpnOpts.Proto != config.ProtoUDP) {
			continue
		}
		port, err := strconv.Atoi(ovpnOpts.Port)
		if err != nil || port <= 0 || port > 65535 || ovpnOpts.Remote == "" {
			continue
		}
		if opts.ExcludeTsukuba && IsTsukubaRelay(ovpnOpts.Remote, "") {
			continue
		}
		if bl != nil && bl.Contains(ovpnOpts.Remote) {
			continue
		}
		protoStr := strings.ToLower(string(ovpnOpts.Proto))
		epKey := fmt.Sprintf("%s:%d", ovpnOpts.Remote, port)
		dedup := protoStr + ":" + epKey
		if _, dup := seen[dedup]; dup {
			continue
		}
		seen[dedup] = struct{}{}
		out = append(out, Candidate{
			ID:           epKey,
			HostName:     "ext-" + ovpnOpts.Remote,
			EntryIP:      ovpnOpts.Remote,
			Port:         port,
			Proto:        protoStr,
			Source:       "external",
			CountryShort: cc,
			CountryLong:  cc,
			Score:        200_000,
			SpeedBps:     15_000_000,
			Operator:     "External OVPN",
			OVPNRaw:      rawOVPN,
			OVPNBase64:   b64,
		})
	}
	return out, nil
}

func normalizeCountryCode(code, countryName, hostHint string) string {
	c := strings.ToUpper(strings.TrimSpace(code))
	if len(c) == 2 {
		if c == "UK" {
			return "GB"
		}
		return c
	}
	low := strings.ToLower(strings.TrimSpace(countryName))
	switch {
	case strings.Contains(low, "united states") || strings.Contains(low, "usa"):
		return "US"
	case strings.Contains(low, "united kingdom") || strings.Contains(low, "britain"):
		return "GB"
	case strings.Contains(low, "canada"):
		return "CA"
	case strings.Contains(low, "germany"):
		return "DE"
	case strings.Contains(low, "france"):
		return "FR"
	case strings.Contains(low, "poland"):
		return "PL"
	case strings.Contains(low, "netherlands"):
		return "NL"
	case strings.Contains(low, "singapore"):
		return "SG"
	case strings.Contains(low, "sweden"):
		return "SE"
	case strings.Contains(low, "switzerland"):
		return "CH"
	case strings.Contains(low, "japan"):
		return "JP"
	}
	lowHost := strings.ToLower(strings.TrimSpace(hostHint))
	for prefix, mapped := range map[string]string{
		"us": "US", "ca": "CA", "uk": "GB", "gb": "GB", "de": "DE", "fr": "FR", "pl": "PL", "nl": "NL",
	} {
		if strings.HasPrefix(lowHost, prefix) {
			return mapped
		}
	}
	return "ZZ"
}

func filterCachedCandidates(in []Candidate, opts FilterOptions, bl *Blacklist) []Candidate {
	allowedSet := toUpperSet(opts.AllowedCountries)
	excludedSet := toUpperSet(opts.ExcludedCountries)
	out := make([]Candidate, 0, len(in))
	for _, c := range in {
		if !opts.IncludeUDP && strings.EqualFold(c.Proto, "udp") {
			continue
		}
		if opts.ExcludeTsukuba && IsTsukubaRelay(c.EntryIP, c.Operator) {
			continue
		}
		if bl != nil && bl.Contains(c.EntryIP) {
			continue
		}
		cc := strings.ToUpper(c.CountryShort)
		if len(allowedSet) > 0 {
			if _, ok := allowedSet[cc]; !ok {
				continue
			}
		}
		if _, banned := excludedSet[cc]; banned {
			continue
		}
		if len(c.OVPNRaw) == 0 && c.OVPNBase64 != "" {
			raw, err := base64.StdEncoding.DecodeString(c.OVPNBase64)
			if err != nil {
				continue
			}
			c.OVPNRaw = raw
		}
		if len(c.OVPNRaw) == 0 {
			continue
		}
		out = append(out, c)
	}
	return sortAndInterleaveCandidates(out)
}

func sortAndInterleaveCandidates(out []Candidate) []Candidate {
	sort.Slice(out, func(i, j int) bool {
		scoreI := float64(out[i].SpeedBps/2_000_000) + float64(out[i].Score)/500_000.0
		scoreJ := float64(out[j].SpeedBps/2_000_000) + float64(out[j].Score)/500_000.0
		if strings.EqualFold(out[i].Proto, "udp") {
			scoreI += 28
		}
		if strings.EqualFold(out[j].Proto, "udp") {
			scoreJ += 28
		}
		if IsMobileFriendlyPort(out[i].Port) {
			scoreI += 15
		}
		if IsMobileFriendlyPort(out[j].Port) {
			scoreJ += 15
		}
		// Give non-VPNGate external sources a fair visibility boost so early-stopping mobile scans sample them too.
		if out[i].Source != "" {
			scoreI += 35
		}
		if out[j].Source != "" {
			scoreJ += 35
		}
		return scoreI > scoreJ
	})
	return interleaveByCountry(out)
}

func extractPKITail(raw []byte) string {
	idx := bytes.Index(raw, []byte("<ca>"))
	if idx < 0 {
		return ""
	}
	return string(raw[idx:])
}

func synthesizeProfile(host string, port int, protoHint string, pkiTail string) []byte {
	proto := "tcp"
	if strings.EqualFold(strings.TrimSpace(protoHint), "udp") {
		proto = "udp"
	}
	return []byte(fmt.Sprintf(
		"client\ndev tun\nproto %s\nremote %s %d\ncipher AES-128-CBC\nauth SHA1\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\nverb 3\n%s",
		proto, host, port, pkiTail,
	))
}

func completeMinimalOVPN(raw []byte, fallbackIP string, fallbackPort int, pkiTail string) []byte {
	s := string(raw)
	low := strings.ToLower(s)
	var b strings.Builder
	if !strings.Contains(low, "client") {
		b.WriteString("client\n")
	}
	if !strings.Contains(low, "dev tun") {
		b.WriteString("dev tun\n")
	}
	b.WriteString(strings.TrimSpace(s))
	b.WriteByte('\n')
	if !strings.Contains(low, "remote ") && fallbackIP != "" && fallbackPort > 0 {
		b.WriteString(fmt.Sprintf("remote %s %d\n", fallbackIP, fallbackPort))
	}
	if !strings.Contains(low, "cipher ") {
		b.WriteString("cipher AES-128-CBC\n")
	}
	if !strings.Contains(low, "auth ") {
		b.WriteString("auth SHA1\n")
	}
	b.WriteString(pkiTail)
	return []byte(b.String())
}

// Default VPNGate CA + dummy client cert/key shared across VPNGate volunteer servers (for minimal feeds like onlyactions / svg8bit).
const defaultVPNGatePKI = `<ca>
-----BEGIN CERTIFICATE-----
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4
WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu
ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY
MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc
h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+
0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U
A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW
T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH
B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC
B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv
KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn
OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn
jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw
qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI
rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV
HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq
hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL
ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ
3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK
NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5
ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur
TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC
jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc
oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq
4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA
mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d
emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
MIICxjCCAa4CAQAwDQYJKoZIhvcNAQEFBQAwKTEaMBgGA1UEAxMRVlBOR2F0ZUNs
aWVudENlcnQxCzAJBgNVBAYTAkpQMB4XDTEzMDIxMTAzNDk0OVoXDTM3MDExOTAz
MTQwN1owKTEaMBgGA1UEAxMRVlBOR2F0ZUNsaWVudENlcnQxCzAJBgNVBAYTAkpQ
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA5h2lgQQYUjwoKYJbzVZA
5VcIGd5otPc/qZRMt0KItCFA0s9RwReNVa9fDRFLRBhcITOlv3FBcW3E8h1Us7RD
4W8GmJe8zapJnLsD39OSMRCzZJnczW4OCH1PZRZWKqDtjlNca9AF8a65jTmlDxCQ
CjntLIWk5OLLVkFt9/tScc1GDtci55ofhaNAYMPiH7V8+1g66pGHXAoWK6AQVH67
XCKJnGB5nlQ+HsMYPV/O49Ld91ZN/2tHkcaLLyNtywxVPRSsRh480jju0fcCsv6h
p/0yXnTB//mWutBGpdUlIbwiITbAmrsbYnjigRvnPqX1RNJUbi9Fp6C2c/HIFJGD
ywIDAQABMA0GCSqGSIb3DQEBBQUAA4IBAQChO5hgcw/4oWfoEFLu9kBa1B//kxH8
hQkChVNn8BRC7Y0URQitPl3DKEed9URBDdg2KOAz77bb6ENPiliD+a38UJHIRMqe
UBHhllOHIzvDhHFbaovALBQceeBzdkQxsKQESKmQmR832950UCovoyRB61UyAV7h
+mZhYPGRKXKSJI6s0Egg/Cri+Cwk4bjJfrb5hVse11yh4D9MHhwSfCOH+0z4hPUT
Fku7dGavURO5SVxMn/sL6En5D+oSeXkadHpDs+Airym2YHh15h0+jPSOoR6yiVp/
6zZeZkrN43kuS73KpKDFjfFPh8t4r1gOIjttkNcQqBccusnplQ7HJpsk
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA5h2lgQQYUjwoKYJbzVZA5VcIGd5otPc/qZRMt0KItCFA0s9R
wReNVa9fDRFLRBhcITOlv3FBcW3E8h1Us7RD4W8GmJe8zapJnLsD39OSMRCzZJnc
zW4OCH1PZRZWKqDtjlNca9AF8a65jTmlDxCQCjntLIWk5OLLVkFt9/tScc1GDtci
55ofhaNAYMPiH7V8+1g66pGHXAoWK6AQVH67XCKJnGB5nlQ+HsMYPV/O49Ld91ZN
/2tHkcaLLyNtywxVPRSsRh480jju0fcCsv6hp/0yXnTB//mWutBGpdUlIbwiITbA
mrsbYnjigRvnPqX1RNJUbi9Fp6C2c/HIFJGDywIDAQABAoIBAERV7X5AvxA8uRiK
k8SIpsD0dX1pJOMIwakUVyvc4EfN0DhKRNb4rYoSiEGTLyzLpyBc/A28Dlkm5eOY
fjzXfYkGtYi/Ftxkg3O9vcrMQ4+6i+uGHaIL2rL+s4MrfO8v1xv6+Wky33EEGCou
QiwVGRFQXnRoQ62NBCFbUNLhmXwdj1akZzLU4p5R4zA3QhdxwEIatVLt0+7owLQ3
lP8sfXhppPOXjTqMD4QkYwzPAa8/zF7acn4kryrUP7Q6PAfd0zEVqNy9ZCZ9ffho
zXedFj486IFoc5gnTp2N6jsnVj4LCGIhlVHlYGozKKFqJcQVGsHCqq1oz2zjW6LS
oRYIHgECgYEA8zZrkCwNYSXJuODJ3m/hOLVxcxgJuwXoiErWd0E42vPanjjVMhnt
KY5l8qGMJ6FhK9LYx2qCrf/E0XtUAZ2wVq3ORTyGnsMWre9tLYs55X+ZN10Tc75z
4hacbU0hqKN1HiDmsMRY3/2NaZHoy7MKnwJJBaG48l9CCTlVwMHocIECgYEA8jby
dGjxTH+6XHWNizb5SRbZxAnyEeJeRwTMh0gGzwGPpH/sZYGzyu0SySXWCnZh3Rgq
5uLlNxtrXrljZlyi2nQdQgsq2YrWUs0+zgU+22uQsZpSAftmhVrtvet6MjVjbByY
DADciEVUdJYIXk+qnFUJyeroLIkTj7WYKZ6RjksCgYBoCFIwRDeg42oK89RFmnOr
LymNAq4+2oMhsWlVb4ejWIWeAk9nc+GXUfrXszRhS01mUnU5r5ygUvRcarV/T3U7
TnMZ+I7Y4DgWRIDd51znhxIBtYV5j/C/t85HjqOkH+8b6RTkbchaX3mau7fpUfds
Fq0nhIq42fhEO8srfYYwgQKBgQCyhi1N/8taRwpk+3/IDEzQwjbfdzUkWWSDk9Xs
H/pkuRHWfTMP3flWqEYgW/LW40peW2HDq5imdV8+AgZxe/XMbaji9Lgwf1RY005n
KxaZQz7yqHupWlLGF68DPHxkZVVSagDnV/sztWX6SFsCqFVnxIXifXGC4cW5Nm9g
va8q4QKBgQCEhLVeUfdwKvkZ94g/GFz731Z2hrdVhgMZaU/u6t0V95+YezPNCQZB
wmE9Mmlbq1emDeROivjCfoGhR3kZXW1pTKlLh6ZMUQUOpptdXva8XxfoqQwa3enA
M7muBbF0XN7VO80iJPv+PmIZdEIAkpwKfi201YB+BafCIuGxIF50Vg==
-----END RSA PRIVATE KEY-----
</key>
`

// interleaveByCountry round-robins top candidates across distinct countries so the scanner
// discovers geographically diverse residential IPs right in the first wave.
func interleaveByCountry(in []Candidate) []Candidate {
	if len(in) <= 2 {
		return in
	}
	buckets := make(map[string][]Candidate)
	order := make([]string, 0, 16)
	for _, c := range in {
		cc := c.CountryShort
		if _, ok := buckets[cc]; !ok {
			order = append(order, cc)
		}
		buckets[cc] = append(buckets[cc], c)
	}
	out := make([]Candidate, 0, len(in))
	for len(out) < len(in) {
		progressed := false
		for _, cc := range order {
			list := buckets[cc]
			if len(list) == 0 {
				continue
			}
			out = append(out, list[0])
			buckets[cc] = list[1:]
			progressed = true
		}
		if !progressed {
			break
		}
	}
	return out
}

func toUpperSet(items []string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(items))
	for _, s := range items {
		s = strings.ToUpper(strings.TrimSpace(s))
		if s != "" {
			m[s] = struct{}{}
		}
	}
	return m
}
