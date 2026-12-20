package split

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// Action defines how a matched flow should be routed.
type Action string

const (
	ActionProxy  Action = "proxy"
	ActionDirect Action = "direct"
	ActionBlock  Action = "block"
)

// Mode defines the top-level routing profile (inspired by Happ routing modes).
type Mode string

const (
	ModeGlobal     Mode = "global"      // Proxy everything except LAN & explicit direct rules
	ModeSmartSplit Mode = "smart_split" // Bypass LAN/Local presets, proxy everything else (or proxy rules)
	ModeWhitelist  Mode = "whitelist"   // Direct by default; proxy ONLY matched proxy rules/presets
	ModeDirect     Mode = "direct"      // All direct (diagnostic bypass)
)

// Rule represents a single user or preset routing rule.
type Rule struct {
	Type   string `json:"type"`   // domain, suffix, keyword, cidr
	Value  string `json:"value"`
	Action Action `json:"action"` // proxy, direct, block
}

// LoadBalanceMode controls how the gateway spreads connections across healthy pool slots.
const (
	LoadBalanceBalanced   = "balanced"   // Balanced anonymity + speed + stability: clean per-domain spread + fast CDN/YT
	LoadBalanceAggressive = "aggressive" // Spread every flow across healthy slots for maximum aggregate throughput
	LoadBalanceSticky     = "sticky"     // Pin all flows to primary slot unless failover triggers
	LoadBalanceIsolated   = "isolated"   // Privacy circuit isolation: deterministic distinct exit per eTLD+1 domain
)

// Config configures the split-tunnel router.
type Config struct {
	Mode            Mode     `json:"mode"`
	LoadBalanceMode string   `json:"loadBalanceMode"` // balanced | aggressive | sticky
	BypassLAN       bool     `json:"bypassLan"`
	BypassRUDomains bool     `json:"bypassRuDomains"`
	ProxyAIServices bool     `json:"proxyAiServices"`
	ProxyStreaming  bool     `json:"proxyStreaming"`
	ProxySocial     bool     `json:"proxySocial"`
	BlockAds               bool   `json:"blockAds"`
	PrivacyTelemetryShield bool   `json:"privacyTelemetryShield"`
	YouTubeNoAds           bool   `json:"youtubeNoAds"`
	SmartTierRouting       bool   `json:"smartTierRouting"`
	CustomRules            []Rule `json:"customRules"`
}

var (
	presetAIDomains = []string{
		"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
		"anthropic.com", "claude.ai", "gemini.google.com", "generativelanguage.googleapis.com",
		"aistudio.google.com", "perplexity.ai", "copilot.microsoft.com", "x.ai", "grok.com",
		"midjourney.com", "huggingface.co", "cursor.sh", "cursor.com",
	}
	presetStreamingDomains = []string{
		"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com",
		"netflix.com", "nflxvideo.net", "spotify.com", "scdn.co", "twitch.tv",
		"disneyplus.com", "hulu.com", "primevideo.com", "soundcloud.com",
	}
	presetSocialDomains = []string{
		"instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net",
		"twitter.com", "x.com", "twimg.com", "discord.com", "discord.gg", "discordapp.com",
		"linkedin.com", "reddit.com", "redd.it", "medium.com", "patreon.com",
	}
	presetRUDirectSuffixes = []string{
		"ru", "su", "xn--p1ai", "yandex.net", "yandex.com", "vk.com", "vk.me",
		"userapi.com", "gosuslugi.ru", "sberbank.ru", "tbank.ru", "ozon.ru", "wildberries.ru",
		// Non-.ru domains of Russian banks, payments, state services, marketplaces & media:
		"tinkoff.com", "tcdn.co", "tinkoff-static.com",
		"nspk.ru", "sbp.nspk.ru", "mirconnect.ru",
		"sber.ru", "sberbank.com", "vtb.com", "alfabank.com",
		"gosuslugi.com", "nalog.gov.ru", "cbr.ru",
		"ozonusercontent.com", "wbstatic.net", "wildberries.com",
		"kinopoisk.ru", "okko.tv", "ivi.ru",
		"rus-api-bak.ot.miui.com", "ru.api.miui.com",
	}
	lanCIDRs = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
	}
	telegramCIDRs = []netip.Prefix{
		netip.MustParsePrefix("149.154.160.0/20"),
		netip.MustParsePrefix("91.108.4.0/22"),
		netip.MustParsePrefix("91.108.8.0/22"),
		netip.MustParsePrefix("91.108.12.0/22"),
		netip.MustParsePrefix("91.108.16.0/22"),
		netip.MustParsePrefix("91.108.20.0/22"),
		netip.MustParsePrefix("91.108.56.0/22"),
		netip.MustParsePrefix("91.105.192.0/23"),
		netip.MustParsePrefix("185.76.151.0/24"),
		netip.MustParsePrefix("95.161.76.0/24"),
	}
)

type compiledRule struct {
	rule   Rule
	prefix netip.Prefix
	hasPfx bool
	valLow string
}

// Router evaluates domains and IPs against split-tunnel policies thread-safely.
type Router struct {
	mu          sync.RWMutex
	cfg         Config
	rules       []compiledRule
	ipToDomain  map[string]string
}

// NewRouter creates a Router with the given config.
func NewRouter(cfg Config) *Router {
	r := &Router{
		ipToDomain: make(map[string]string, 1024),
	}
	r.Update(cfg)
	return r
}

// Update atomically recompiles the routing table.
func (r *Router) Update(cfg Config) {
	if cfg.Mode == "" {
		cfg.Mode = ModeSmartSplit
	}

	compiled := make([]compiledRule, 0, len(cfg.CustomRules)+64)
	add := func(rule Rule) {
		v := strings.ToLower(strings.TrimSpace(rule.Value))
		v = strings.TrimPrefix(v, ".")
		if v == "" {
			return
		}
		cr := compiledRule{rule: rule, valLow: v}
		if rule.Type == "cidr" {
			if pfx, err := netip.ParsePrefix(v); err == nil {
				cr.prefix = pfx
				cr.hasPfx = true
			} else if addr, err := netip.ParseAddr(v); err == nil {
				cr.prefix = netip.PrefixFrom(addr, addr.BitLen())
				cr.hasPfx = true
			} else {
				return
			}
		}
		compiled = append(compiled, cr)
	}

	// Custom user rules take top priority.
	for _, cr := range cfg.CustomRules {
		add(cr)
	}

	// Presets
	if cfg.ProxyAIServices {
		for _, d := range presetAIDomains {
			add(Rule{Type: "suffix", Value: d, Action: ActionProxy})
		}
	}
	if cfg.ProxyStreaming {
		for _, d := range presetStreamingDomains {
			add(Rule{Type: "suffix", Value: d, Action: ActionProxy})
		}
	}
	if cfg.ProxySocial {
		for _, d := range presetSocialDomains {
			add(Rule{Type: "suffix", Value: d, Action: ActionProxy})
		}
	}
	if cfg.BypassRUDomains {
		for _, sfx := range presetRUDirectSuffixes {
			add(Rule{Type: "suffix", Value: sfx, Action: ActionDirect})
		}
	}

	r.mu.Lock()
	r.cfg = cfg
	r.rules = compiled
	r.mu.Unlock()
}

// RememberDNS caches an IP -> domain mapping learned from intercepted DNS responses.
func (r *Router) RememberDNS(ip, domain string) {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if ip == "" || domain == "" {
		return
	}
	r.mu.Lock()
	if len(r.ipToDomain) > 8192 {
		r.ipToDomain = make(map[string]string, 1024)
	}
	r.ipToDomain[ip] = domain
	r.mu.Unlock()
}

// LookupCachedDomain returns a previously resolved domain for an IP, if known.
func (r *Router) LookupCachedDomain(ip string) string {
	r.mu.RLock()
	dom := r.ipToDomain[ip]
	r.mu.RUnlock()
	return dom
}

// BypassRUDomainsEnabled returns whether RU direct suffix bypassing is currently enabled.
func (r *Router) BypassRUDomainsEnabled() bool {
	r.mu.RLock()
	enabled := r.cfg.BypassRUDomains
	r.mu.RUnlock()
	return enabled
}

// BlockAdsEnabled returns whether DNS/SNI ad & tracker blocking is enabled.
func (r *Router) BlockAdsEnabled() bool {
	r.mu.RLock()
	enabled := r.cfg.BlockAds
	r.mu.RUnlock()
	return enabled
}

// YouTubeNoAdsEnabled returns whether regional YouTube ad-free exit routing is preferred.
func (r *Router) YouTubeNoAdsEnabled() bool {
	r.mu.RLock()
	enabled := r.cfg.YouTubeNoAds
	r.mu.RUnlock()
	return enabled
}

// SmartTierRoutingEnabled returns whether role-based routing (GOLD/SILVER for strict domains,
// FAST datacenter slots for media/CDN/extended countries) is active.
func (r *Router) SmartTierRoutingEnabled() bool {
	r.mu.RLock()
	enabled := r.cfg.SmartTierRouting
	r.mu.RUnlock()
	return enabled
}

// Mode returns the active routing mode (smart_split, global, whitelist, direct).
func (r *Router) Mode() Mode {
	r.mu.RLock()
	m := r.cfg.Mode
	r.mu.RUnlock()
	if m == "" {
		return ModeSmartSplit
	}
	return m
}

// CustomRules returns a snapshot copy of user-defined split-tunnel rules.
func (r *Router) CustomRules() []Rule {
	r.mu.RLock()
	out := append([]Rule(nil), r.cfg.CustomRules...)
	r.mu.RUnlock()
	return out
}

// LoadBalanceMode returns the configured slot load balancing strategy.
func (r *Router) LoadBalanceMode() string {
	r.mu.RLock()
	mode := r.cfg.LoadBalanceMode
	r.mu.RUnlock()
	if mode == "" {
		return LoadBalanceBalanced
	}
	return mode
}

// Decide returns ActionProxy, ActionDirect, or ActionBlock for a destination host (domain or IP).
func (r *Router) Decide(host string, dstIP string) Action {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" && dstIP != "" {
		host = r.LookupCachedDomain(dstIP)
	}

	r.mu.RLock()
	cfg := r.cfg
	rules := r.rules
	r.mu.RUnlock()

	if cfg.Mode == ModeDirect {
		return ActionDirect
	}

	// Parse IP if either host or dstIP is an IP literal.
	var addr netip.Addr
	var hasAddr bool
	if a, err := netip.ParseAddr(dstIP); err == nil {
		addr, hasAddr = a.Unmap(), true
	} else if a, err := netip.ParseAddr(host); err == nil {
		addr, hasAddr = a.Unmap(), true
	}

	// Always bypass loopback/LAN/private addresses when BypassLAN is enabled.
	if cfg.BypassLAN {
		if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".lan") {
			return ActionDirect
		}
		if hasAddr && isLAN(addr) {
			return ActionDirect
		}
	}

	// Evaluate custom rules first (highest priority, allowing explicit overrides over presets & adblock).
	customCount := len(cfg.CustomRules)
	shouldBlockPrivacyHost := func(h string) bool {
		if h == "" {
			return false
		}
		if cfg.BlockAds && (IsAdTrackerDomain(h) || IsDoHBypassDomain(h)) {
			return true
		}
		if cfg.PrivacyTelemetryShield && IsPrivacyTelemetryDomain(h) {
			return true
		}
		return false
	}
	for idx, cr := range rules {
		if idx == customCount && shouldBlockPrivacyHost(host) {
			return ActionBlock
		}
		switch cr.rule.Type {
		case "domain":
			if host != "" && host == cr.valLow {
				return cr.rule.Action
			}
		case "suffix":
			if host != "" && (host == cr.valLow || strings.HasSuffix(host, "."+cr.valLow)) {
				return cr.rule.Action
			}
		case "keyword":
			if host != "" && strings.Contains(host, cr.valLow) {
				return cr.rule.Action
			}
		case "cidr":
			if hasAddr && cr.hasPfx && cr.prefix.Contains(addr) {
				return cr.rule.Action
			}
		}
	}
	if customCount >= len(rules) && shouldBlockPrivacyHost(host) {
		return ActionBlock
	}

	switch cfg.Mode {
	case ModeWhitelist:
		return ActionDirect
	case ModeGlobal, ModeSmartSplit:
		return ActionProxy
	default:
		return ActionProxy
	}
}

func isLAN(addr netip.Addr) bool {
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsPrivate() {
		return true
	}
	for _, pfx := range lanCIDRs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// IsTelegramIP returns true when dstIP belongs to an official Telegram MTProto data-center subnet
// (which frequently dials raw IPs without DNS or TLS SNI).
func IsTelegramIP(dstIP string) bool {
	if dstIP == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(dstIP); err == nil {
		dstIP = h
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(dstIP))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range telegramCIDRs {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// IsStrictCleanHost returns true for reputation-sensitive destinations (AI services, search/auth,
// banks/payments, anti-bot challenge domains) that should always prefer clean residential slots.
func IsStrictCleanHost(host string) bool {
	h := normalizeHostForRole(host)
	if h == "" {
		return false
	}
	for _, ex := range strictCleanExact {
		if h == ex {
			return true
		}
	}
	for _, sfx := range strictCleanSuffixes {
		if h == sfx || strings.HasSuffix(h, "."+sfx) {
			return true
		}
	}
	return false
}

// IsMediaOrBulkHost returns true for high-bandwidth media, CDN, messenger, gaming, and download
// destinations that perform best on high-speed FAST/datacenter slots without needing residential IP trust.
func IsMediaOrBulkHost(host string) bool {
	if IsTelegramIP(host) || IsStreamingOrCDNHost(host) {
		return true
	}
	h := normalizeHostForRole(host)
	if h == "" {
		return false
	}
	for _, sfx := range mediaBulkSuffixes {
		if h == sfx || strings.HasSuffix(h, "."+sfx) {
			return true
		}
	}
	return false
}

func normalizeHostForRole(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if splitHost, _, err := net.SplitHostPort(h); err == nil {
		h = splitHost
	}
	return h
}

var strictCleanExact = []string{
	"google.com",
}

var strictCleanSuffixes = []string{
	// AI platforms (strict ASN / datacenter blocks)
	"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
	"anthropic.com", "claude.ai", "gemini.google.com", "aistudio.google.com",
	"generativelanguage.googleapis.com", "perplexity.ai", "copilot.microsoft.com",
	"x.ai", "grok.com", "midjourney.com", "cursor.sh", "cursor.com",
	// Search, accounts, anti-bot challenges (exact google.com matched above; avoid mtalk/play/connectivitycheck)
	"www.google.com", "accounts.google.com", "mail.google.com", "pay.google.com",
	"myaccount.google.com", "colab.research.google.com", "recaptcha.net",
	"challenges.cloudflare.com", "hcaptcha.com", "turnstile.cloudflare.com",
	"appleid.apple.com", "login.microsoftonline.com", "login.live.com",
	// Finance & payments
	"paypal.com", "stripe.com", "wise.com", "revolut.com", "binance.com",
	"bybit.com", "okx.com", "coinbase.com", "kraken.com", "visa.com", "mastercard.com",
}

var mediaBulkSuffixes = []string{
	// Video & live streaming
	"googlevideo.com", "ytimg.com", "twitch.tv", "ttvnw.net", "jtvnw.net",
	"nflxvideo.net", "scdn.co", "soundcloud.com", "vimeo.com", "vimeocdn.com", "dailymotion.com",
	// Messengers & gaming CDN / downloads
	"telegram.org", "t.me", "cdn-telegram.org", "telesco.pe",
	"discord.gg", "discordapp.net", "discordapp.com",
	"steamcontent.com", "steampowered.com", "steamstatic.com", "epicgames.com",
	"xboxlive.com", "playstation.net", "battle.net", "riotgames.com",
	// Large CDNs & app/file downloads
	"akamaized.net", "fastly.net", "cloudfront.net", "edgecastcdn.net",
	"play.googleapis.com", "dl.google.com", "gvt1.com", "gvt2.com",
	"githubassets.com", "objects.githubusercontent.com", "releases.githubusercontent.com",
}

// ExtractTLSSNI parses a TLS ClientHello record and returns the SNI hostname if present.
// Pure function suitable for unit testing without live sockets.
func ExtractTLSSNI(payload []byte) string {
	// TLS record header: 1 byte content type (0x16 = Handshake), 2 bytes version, 2 bytes length.
	if len(payload) < 43 || payload[0] != 0x16 {
		return ""
	}
	recordLen := int(binary.BigEndian.Uint16(payload[3:5]))
	if recordLen <= 0 {
		return ""
	}
	end := 5 + recordLen
	if end > len(payload) {
		end = len(payload)
	}
	data := payload[5:end]
	if len(data) < 38 || data[0] != 0x01 { // HandshakeType ClientHello = 1
		return ""
	}
	pos := 4 // type(1) + length(3)
	if pos+2+32 > len(data) {
		return ""
	}
	pos += 2 + 32 // client_version(2) + random(32)

	// Session ID
	if pos >= len(data) {
		return ""
	}
	sessLen := int(data[pos])
	pos += 1 + sessLen

	// Cipher Suites
	if pos+2 > len(data) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + csLen

	// Compression Methods
	if pos >= len(data) {
		return ""
	}
	compLen := int(data[pos])
	pos += 1 + compLen

	// Extensions
	if pos+2 > len(data) {
		return ""
	}
	extTotalLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > len(data) {
		extEnd = len(data)
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return ""
		}
		if extType == 0x0000 { // server_name extension
			sniData := data[pos : pos+extLen]
			if len(sniData) < 5 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(sniData[0:2]))
			if 2+listLen > len(sniData) {
				listLen = len(sniData) - 2
			}
			p := 2
			for p+3 <= 2+listLen {
				nameType := sniData[p]
				nameLen := int(binary.BigEndian.Uint16(sniData[p+1 : p+3]))
				p += 3
				if p+nameLen > len(sniData) {
					return ""
				}
				if nameType == 0x00 { // host_name
					return strings.ToLower(string(sniData[p : p+nameLen]))
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return ""
}

// ExtractHTTPHost parses an HTTP/1.x request preamble and extracts the Host header.
func ExtractHTTPHost(payload []byte) string {
	idx := bytes.Index(payload, []byte("\r\n\r\n"))
	if idx < 0 {
		idx = len(payload)
		if idx > 2048 {
			idx = 2048
		}
	}
	lines := bytes.Split(payload[:idx], []byte("\r\n"))
	if len(lines) < 2 {
		return ""
	}
	for _, line := range lines[1:] {
		if len(line) > 5 && bytes.EqualFold(line[:5], []byte("host:")) {
			val := strings.TrimSpace(string(line[5:]))
			if h, _, err := net.SplitHostPort(val); err == nil {
				return strings.ToLower(h)
			}
			return strings.ToLower(val)
		}
	}
	return ""
}

// IsTLSClientHello reports whether payload starts with a valid TLS 1.0–1.3 ClientHello handshake record.
func IsTLSClientHello(payload []byte) bool {
	return len(payload) >= 6 &&
		payload[0] == 0x16 &&
		payload[1] == 0x03 &&
		payload[2] <= 0x04 &&
		payload[5] == 0x01
}

// IsIdempotentEarlyPayload reports whether the first client packet can be safely replayed across
// a backup VPN slot during Early-Byte Failover (TLS ClientHello or safe HTTP GET/HEAD/OPTIONS).
// Never returns true for POST/PUT/DELETE/PATCH or unknown stateful binary protocols.
func IsIdempotentEarlyPayload(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	if IsTLSClientHello(payload) {
		return true
	}
	return bytes.HasPrefix(payload, []byte("GET ")) ||
		bytes.HasPrefix(payload, []byte("HEAD ")) ||
		bytes.HasPrefix(payload, []byte("OPTIONS "))
}

// IsYouTubeMediaHost reports whether host serves heavy YouTube video/thumbnail media shards.
func IsYouTubeMediaHost(host string) bool {
	h := normalizeHostForRole(host)
	return h == "googlevideo.com" || strings.HasSuffix(h, ".googlevideo.com") ||
		h == "ytimg.com" || strings.HasSuffix(h, ".ytimg.com") ||
		h == "ggpht.com" || strings.HasSuffix(h, ".ggpht.com")
}

// IsYouTubeControlHost reports whether host serves YouTube control/API/watch pages
// (kept on Smart-Path with Early-Byte Failover rather than raw L3 NAT Fast-Path).
func IsYouTubeControlHost(host string) bool {
	h := normalizeHostForRole(host)
	return h == "youtube.com" || strings.HasSuffix(h, ".youtube.com") ||
		h == "youtu.be" || strings.HasSuffix(h, ".youtu.be") ||
		h == "youtube-nocookie.com" || strings.HasSuffix(h, ".youtube-nocookie.com") ||
		h == "youtubei.googleapis.com" || strings.HasSuffix(h, ".youtubei.googleapis.com") ||
		h == "youtube.googleapis.com" || strings.HasSuffix(h, ".youtube.googleapis.com") ||
		h == "jnn-pa.googleapis.com" || strings.HasSuffix(h, ".jnn-pa.googleapis.com")
}

// IsRUBankOrPaymentHost reports whether host belongs to Russian banking or SBP/Mir payment infrastructure.
func IsRUBankOrPaymentHost(host string) bool {
	h := normalizeHostForRole(host)
	if h == "" {
		return false
	}
	for _, sfx := range []string{
		"sberbank.ru", "sber.ru", "sberbank.com",
		"tbank.ru", "tinkoff.ru", "tinkoff.com", "tcdn.co", "tinkoff-static.com",
		"vtb.ru", "vtb.com", "alfabank.ru", "alfabank.com",
		"gazprombank.ru", "psbank.ru", "rshb.ru", "raiffeisen.ru",
		"sovcombank.ru", "halvacard.ru", "gosuslugi.ru", "gosuslugi.com",
		"nalog.ru", "nalog.gov.ru", "nspk.ru", "mirconnect.ru", "cbr.ru",
	} {
		if h == sfx || strings.HasSuffix(h, "."+sfx) {
			return true
		}
	}
	return false
}
