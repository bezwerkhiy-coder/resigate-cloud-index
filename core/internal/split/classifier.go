package split

import (
	"strings"
	"sync"
	"time"
)

// TrafficClass categorizes connections so the pool & gateway automatically optimize
// throughput, jitter, RTT, or IP cleanliness per real user activity.
type TrafficClass int

const (
	ClassDefault TrafficClass = iota
	ClassVideoStream
	ClassBulkDownload
	ClassSocialBurst
	ClassVoiceGame
	ClassStrictClean
)

func (c TrafficClass) String() string {
	switch c {
	case ClassVideoStream:
		return "VIDEO_STREAM"
	case ClassBulkDownload:
		return "BULK_DOWNLOAD"
	case ClassSocialBurst:
		return "SOCIAL_MEDIA_BURST"
	case ClassVoiceGame:
		return "VOICE_GAME"
	case ClassStrictClean:
		return "STRICT_CLEAN"
	default:
		return "DEFAULT"
	}
}

// HumanLabel returns a user-friendly Russian label for the live Adaptation banner.
func (c TrafficClass) HumanLabel() string {
	switch c {
	case ClassVideoStream:
		return "Видео"
	case ClassBulkDownload:
		return "Загрузка файлов"
	case ClassSocialBurst:
		return "Telegram и соцсети"
	case ClassVoiceGame:
		return "Звонки и игры"
	case ClassStrictClean:
		return "Чистый IP (Банки / ИИ)"
	default:
		return "Умный баланс"
	}
}

type cachedProfile struct {
	class     TrafficClass
	expiresAt time.Time
}

type burstWindow struct {
	count   int
	resetAt time.Time
}

// FlowProfileCache classifies domains via static CDN/service signatures and learns
// behavioral traffic profiles (video streams, bulk downloads, social bursts) per host/domain.
type FlowProfileCache struct {
	mu       sync.Mutex
	profiles map[string]cachedProfile
	bursts   map[string]burstWindow
}

// NewFlowProfileCache initializes a bounded traffic-class behavioral cache.
func NewFlowProfileCache() *FlowProfileCache {
	return &FlowProfileCache{
		profiles: make(map[string]cachedProfile, 256),
		bursts:   make(map[string]burstWindow, 128),
	}
}

var (
	videoStreamSuffixes = []string{
		"googlevideo.com", "twitch.tv", "ttvnw.net", "jtvnw.net", "kick.com",
		"nflxvideo.net", "vimeo.com", "vimeocdn.com", "dailymotion.com", "akamaized.net",
		"tiktokcdn.com", "tiktokv.com", "byteoversea.com", "muscdn.com",
		"dssott.com", "hulu.com", "cdn.jwplayer.com",
	}
	bulkDownloadSuffixes = []string{
		"steamcontent.com", "steampowered.com", "steamstatic.com", "epicgames.com",
		"githubassets.com", "objects.githubusercontent.com", "releases.githubusercontent.com",
		"codeload.github.com", "mega.nz", "drive.google.com", "dl.google.com",
		"gvt1.com", "gvt2.com", "play.googleapis.com", "dropboxusercontent.com",
		"mediafire.com", "backblazeb2.com", "r2.cloudflarestorage.com",
		"apkmirror.com", "f-droid.org", "archive.org",
	}
	socialBurstSuffixes = []string{
		"telegram.org", "t.me", "cdn-telegram.org", "telesco.pe",
		"instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net", "threads.net",
		"twitter.com", "x.com", "twimg.com",
		"discord.com", "discord.gg", "discordapp.com", "discordapp.net",
		"reddit.com", "redd.it", "whatsapp.net", "whatsapp.com", "signal.org",
		"snapchat.com", "bsky.app", "bsky.social", "pinterest.com", "pinimg.com",
	}
)

// ClassifyStaticHost returns the static TrafficClass for host without touching dynamic caches.
func ClassifyStaticHost(host string) TrafficClass {
	h := normalizeHostForRole(host)
	if IsTelegramIP(host) || strings.Contains(h, "telegram") {
		return ClassSocialBurst
	}
	if h != "" {
		if IsStrictCleanHost(h) {
			return ClassStrictClean
		}
		for _, sfx := range videoStreamSuffixes {
			if h == sfx || strings.HasSuffix(h, "."+sfx) {
				return ClassVideoStream
			}
		}
		for _, sfx := range bulkDownloadSuffixes {
			if h == sfx || strings.HasSuffix(h, "."+sfx) {
				return ClassBulkDownload
			}
		}
		for _, sfx := range socialBurstSuffixes {
			if h == sfx || strings.HasSuffix(h, "."+sfx) {
				return ClassSocialBurst
			}
		}
	}
	return ClassDefault
}

// Classify returns the static or behaviorally learned TrafficClass for a flow.
func (f *FlowProfileCache) Classify(host string, dstPort uint16, isUDP bool) TrafficClass {
	if staticCls := ClassifyStaticHost(host); staticCls != ClassDefault {
		return staticCls
	}
	h := normalizeHostForRole(host)
	if isUDP && dstPort != 53 && dstPort != 443 {
		return ClassVoiceGame
	}
	if f != nil && h != "" {
		now := time.Now()
		f.mu.Lock()
		ent, ok := f.profiles[h]
		if ok {
			if now.Before(ent.expiresAt) {
				f.mu.Unlock()
				return ent.class
			}
			delete(f.profiles, h)
		}
		f.mu.Unlock()
	}
	return ClassDefault
}

var shortFlowIgnoreSuffixes = []string{
	"googleapis.com", "gstatic.com", "miui.com", "xiaomi.com", "apple.com",
}

func isShortFlowIgnoredHost(h string) bool {
	if IsStrictCleanHost(h) {
		return true
	}
	for _, sfx := range shortFlowIgnoreSuffixes {
		if h == sfx || strings.HasSuffix(h, "."+sfx) {
			return true
		}
	}
	return false
}

var videoCDNHostTokens = []string{
	"video", "stream", "hls", "dash", "media", "vod", "cdn",
	"akamaized", "cloudfront", "fastly", "fbcdn", "cdninstagram", "tiktok", "ttvnw",
}

func isLikelyVideoCDNHost(h string) bool {
	if h == "" {
		return false
	}
	if IsStreamingOrCDNHost(h) {
		return true
	}
	for _, tok := range videoCDNHostTokens {
		if strings.Contains(h, tok) {
			return true
		}
	}
	return false
}

// RecordShortFlow tracks rapid small requests to detect social/messenger media feed bursts (>=8 flows in 8s).
func (f *FlowProfileCache) RecordShortFlow(host string) TrafficClass {
	if f == nil {
		return ClassDefault
	}
	h := normalizeHostForRole(host)
	if h == "" || isShortFlowIgnoredHost(h) {
		return ClassDefault
	}
	now := time.Now()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.bursts) > 1024 {
		clear(f.bursts)
	}
	w := f.bursts[h]
	if now.After(w.resetAt) {
		w = burstWindow{count: 1, resetAt: now.Add(8 * time.Second)}
	} else {
		w.count++
	}
	f.bursts[h] = w
	if w.count >= 8 {
		f.putLocked(h, ClassSocialBurst, 5*time.Minute, now)
		return ClassSocialBurst
	}
	return ClassDefault
}

// ClassifyMidStream promotes an active, still-open flow from ClassDefault into BULK_DOWNLOAD
// or VIDEO_STREAM before it closes so concurrent Telegram/Instagram bursts dodge saturated slots immediately.
// Preserves 4K video CDNs as ClassVideoStream rather than demoting them into ClassBulkDownload.
func (f *FlowProfileCache) ClassifyMidStream(host string, rxBytes, txBytes uint64, dur time.Duration) TrafficClass {
	if dur < 1200*time.Millisecond || rxBytes < 512*1024 {
		return ClassDefault
	}
	h := normalizeHostForRole(host)
	if h != "" && IsStrictCleanHost(h) {
		return ClassStrictClean
	}
	now := time.Now()
	isVideoCDN := isLikelyVideoCDNHost(h)
	ms := uint64(dur.Milliseconds())
	if isVideoCDN && ((ms > 0 && (rxBytes*8)/ms >= 1500) || rxBytes >= 4*1024*1024) {
		if f != nil && h != "" {
			f.mu.Lock()
			f.putLocked(h, ClassVideoStream, 20*time.Minute, now)
			f.mu.Unlock()
		}
		return ClassVideoStream
	}
	if !isVideoCDN && rxBytes >= 8*1024*1024 && rxBytes > txBytes*15 {
		if f != nil && h != "" {
			f.mu.Lock()
			f.putLocked(h, ClassBulkDownload, 20*time.Minute, now)
			f.mu.Unlock()
		}
		return ClassBulkDownload
	}
	// Fast 1.2s–3s bulk protection for unknown non-video downloads only.
	if dur < 3*time.Second {
		if !isVideoCDN && rxBytes >= 2*1024*1024 && rxBytes > txBytes*15 {
			return ClassBulkDownload
		}
		return ClassDefault
	}
	if ms > 0 {
		kbps := (rxBytes * 8) / ms
		if kbps >= 1500 {
			if f != nil && h != "" {
				f.mu.Lock()
				f.putLocked(h, ClassVideoStream, 20*time.Minute, now)
				f.mu.Unlock()
			}
			return ClassVideoStream
		}
	}
	return ClassDefault
}

// ClassifyApp infers a coarse TrafficClass from an Android originating package name resolved via UID (API 29+).
func ClassifyApp(pkg string, isUDP bool) TrafficClass {
	p := strings.ToLower(strings.TrimSpace(pkg))
	if p == "" {
		return ClassDefault
	}
	gamePrefixes := []string{
		"com.tencent.ig", "com.pubg.", "com.mobile.legends", "com.supercell.",
		"com.dts.freefireth", "com.mihoyo.", "com.activision.callofduty",
		"com.garena.", "com.roblox.client", "com.innersloth.",
		"com.mojang.minecraftpe", "com.epicgames.fortnite", "com.valvesoftware.",
	}
	for _, gp := range gamePrefixes {
		if strings.HasPrefix(p, gp) {
			return ClassVoiceGame
		}
	}
	socialPkgs := []string{
		"org.telegram.messenger", "org.thunderdog.challegram", "org.telegram.plus",
		"com.whatsapp", "com.viber.voip", "jp.naver.line.android",
		"com.instagram.android", "com.discord", "com.vkontakte.android",
		"com.twitter.android",
	}
	for _, sp := range socialPkgs {
		if p == sp || strings.HasPrefix(p, sp) {
			if isUDP {
				// UDP from Telegram/WhatsApp/Discord indicates active voice/video calls.
				return ClassVoiceGame
			}
			return ClassSocialBurst
		}
	}
	videoPkgs := []string{
		"com.google.android.youtube", "com.google.android.youtube.tv",
		"com.google.android.apps.youtube.kids", "tv.twitch.android.app",
		"com.netflix.mediaclient", "com.zhiliaoapp.musically", "com.ss.android.ugc.trill",
		"org.videolan.vlc", "com.vk.vkvideo", "ru.rutube.app",
	}
	for _, vp := range videoPkgs {
		if p == vp || strings.HasPrefix(p, vp) {
			return ClassVideoStream
		}
	}
	if strings.Contains(p, "sberbank") || strings.Contains(p, "tinkoff") ||
		strings.Contains(p, "idamob.tinkoff") || strings.Contains(p, "alfabank") ||
		strings.Contains(p, "vtb") || strings.Contains(p, "gosuslugi") ||
		strings.HasPrefix(p, "com.openai.") || strings.HasPrefix(p, "com.anthropic.") {
		return ClassStrictClean
	}
	return ClassDefault
}

// ClassifyEarlyUDP inspects the first 3–4 UDP datagram lengths and inter-packet intervals (ms)
// to recognize isochronous VoIP/game ticks (40–360 B every 10–65 ms) vs bulk/QUIC media bursts (>=1000 B avg).
func ClassifyEarlyUDP(pktLens []int, intervalsMs []int64) TrafficClass {
	if len(pktLens) < 3 {
		return ClassDefault
	}
	sumLen := 0
	allSmall := true
	for _, l := range pktLens {
		sumLen += l
		if l < 36 || l > 360 {
			allSmall = false
		}
	}
	if allSmall && len(intervalsMs) >= 2 {
		isochronousCount := 0
		for _, dt := range intervalsMs {
			if dt >= 10 && dt <= 65 {
				isochronousCount++
			}
		}
		if isochronousCount >= len(intervalsMs)-1 {
			return ClassVoiceGame
		}
	}
	avgLen := sumLen / len(pktLens)
	if avgLen >= 1000 {
		return ClassVideoStream
	}
	return ClassDefault
}

var sdkWaterfallKeywords = []string{
	"applovin", "unityads", "vungle", "ironsrc", "isprog", "chartboost",
	"pangleglobal", "pangle", "mbridge", "inmobi", "adcolony", "mopub",
	"fyber", "bidswitch", "rubicon", "pubmatic", "appnexus", "adnxs",
	"criteo", "outbrain", "taboola", "smaato", "digitalturbine",
	"adjust.com", "appsflyer", "branch.io", "rtb", "prebid", "mediation",
}

type adWaterfallWindow struct {
	start time.Time
	hosts map[string]struct{}
}

var (
	adWaterfallMu      sync.Mutex
	adWaterfallWinMap  = make(map[string]*adWaterfallWindow, 16)
	adWaterfallBlocked = make(map[string]time.Time, 128)
)

// ObserveAdWaterfall detects rapid multi-SDK RTB waterfall bursts (3+ distinct ad/tracking SDK hosts
// queried within 900ms, e.g. at game launch), never affecting allowlisted, YouTube, CDN, or StrictClean hosts.
func ObserveAdWaterfall(host, srcPkg string, now time.Time) bool {
	h := normalizeHostForRole(host)
	if h == "" || IsAdblockAllowed(h) || IsYouTubeHost(h) || IsStrictCleanHost(h) || IsStreamingOrCDNHost(h) || IsMediaOrBulkHost(h) {
		return false
	}
	if IsAdWaterfallBlocked(h, now) {
		return true
	}
	matchedHint := false
	for _, kw := range sdkWaterfallKeywords {
		if strings.Contains(h, kw) {
			matchedHint = true
			break
		}
	}
	// Require explicit ad/tracker keyword signature even for games so benign game API/CDN/login hosts
	// opening 3 connections in <900ms at launch are never false-positive blocked.
	if !matchedHint {
		return false
	}

	winKey := srcPkg
	if winKey == "" {
		winKey = "__global__"
	}
	adWaterfallMu.Lock()
	defer adWaterfallMu.Unlock()
	if len(adWaterfallBlocked) > 512 {
		clear(adWaterfallBlocked)
	}
	w, ok := adWaterfallWinMap[winKey]
	if !ok || now.Sub(w.start) > 900*time.Millisecond {
		w = &adWaterfallWindow{start: now, hosts: make(map[string]struct{}, 8)}
		adWaterfallWinMap[winKey] = w
	}
	w.hosts[h] = struct{}{}
	if len(w.hosts) >= 3 && matchedHint {
		exp := now.Add(15 * time.Minute)
		for bh := range w.hosts {
			adWaterfallBlocked[bh] = exp
		}
		return true
	}
	return false
}

// IsAdWaterfallBlocked returns true if host was flagged by recent Ad-Waterfall SDK burst detection.
func IsAdWaterfallBlocked(host string, now time.Time) bool {
	h := normalizeHostForRole(host)
	if h == "" {
		return false
	}
	adWaterfallMu.Lock()
	exp, ok := adWaterfallBlocked[h]
	if ok && now.After(exp) {
		delete(adWaterfallBlocked, h)
		ok = false
	}
	adWaterfallMu.Unlock()
	return ok
}

// RecordTransferCompleted learns VIDEO_STREAM (>1.5 Mbps sustained >3s) or BULK_DOWNLOAD (>4 MB with RX/TX > 10).
func (f *FlowProfileCache) RecordTransferCompleted(host string, rxBytes, txBytes uint64, dur time.Duration) TrafficClass {
	if f == nil {
		return ClassDefault
	}
	h := normalizeHostForRole(host)
	if h == "" || IsStrictCleanHost(h) {
		return ClassDefault
	}
	now := time.Now()
	// Short burst transfer (20..400 KB) counts toward social/media feed burst heuristic.
	if rxBytes >= 20*1024 && rxBytes <= 450*1024 && dur < 5*time.Second {
		return f.RecordShortFlow(h)
	}
	isVideoCDN := isLikelyVideoCDNHost(h)
	ms := uint64(dur.Milliseconds())
	if isVideoCDN && ((ms > 0 && (rxBytes*8)/ms >= 1500) || rxBytes >= 4*1024*1024) {
		f.mu.Lock()
		f.putLocked(h, ClassVideoStream, 20*time.Minute, now)
		f.mu.Unlock()
		return ClassVideoStream
	}
	if !isVideoCDN && rxBytes >= 8*1024*1024 && rxBytes > txBytes*15 {
		f.mu.Lock()
		f.putLocked(h, ClassBulkDownload, 20*time.Minute, now)
		f.mu.Unlock()
		return ClassBulkDownload
	}
	if dur >= 3*time.Second {
		if ms > 0 {
			kbps := (rxBytes * 8) / ms
			if kbps >= 1500 {
				f.mu.Lock()
				f.putLocked(h, ClassVideoStream, 20*time.Minute, now)
				f.mu.Unlock()
				return ClassVideoStream
			}
		}
	}
	return ClassDefault
}

func (f *FlowProfileCache) putLocked(host string, cls TrafficClass, ttl time.Duration, now time.Time) {
	if len(f.profiles) >= 1024 {
		clear(f.profiles)
	}
	f.profiles[host] = cachedProfile{
		class:     cls,
		expiresAt: now.Add(ttl),
	}
}
