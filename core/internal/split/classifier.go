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

// RecordShortFlow tracks rapid small requests to detect social/messenger media feed bursts (>=5 flows in 10s).
func (f *FlowProfileCache) RecordShortFlow(host string) TrafficClass {
	if f == nil {
		return ClassDefault
	}
	h := normalizeHostForRole(host)
	if h == "" {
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
		w = burstWindow{count: 1, resetAt: now.Add(10 * time.Second)}
	} else {
		w.count++
	}
	f.bursts[h] = w
	if w.count >= 5 {
		f.putLocked(h, ClassSocialBurst, 15*time.Minute, now)
		return ClassSocialBurst
	}
	return ClassDefault
}

// ClassifyMidStream promotes an active, still-open flow from ClassDefault into BULK_DOWNLOAD
// or VIDEO_STREAM before it closes so concurrent Telegram/Instagram bursts dodge saturated slots immediately.
func (f *FlowProfileCache) ClassifyMidStream(host string, rxBytes, txBytes uint64, dur time.Duration) TrafficClass {
	if dur < 3*time.Second || rxBytes < 512*1024 {
		return ClassDefault
	}
	h := normalizeHostForRole(host)
	if h != "" && IsStrictCleanHost(h) {
		return ClassStrictClean
	}
	now := time.Now()
	if rxBytes >= 4*1024*1024 && rxBytes > txBytes*8 {
		if f != nil && h != "" {
			f.mu.Lock()
			f.putLocked(h, ClassBulkDownload, 20*time.Minute, now)
			f.mu.Unlock()
		}
		return ClassBulkDownload
	}
	ms := uint64(dur.Milliseconds())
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
	if rxBytes >= 4*1024*1024 && rxBytes > txBytes*10 {
		f.mu.Lock()
		f.putLocked(h, ClassBulkDownload, 20*time.Minute, now)
		f.mu.Unlock()
		return ClassBulkDownload
	}
	if dur >= 3*time.Second {
		ms := uint64(dur.Milliseconds())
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
