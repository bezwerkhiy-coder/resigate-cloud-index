package split

import "strings"

// adblockAllowlist protects critical playback, authentication, and connectivity hosts so neither
// built-in lists, heuristic patterns, nor downloaded GitHub filters can ever break YouTube or login flows.
var adblockAllowlist = map[string]struct{}{
	"static.doubleclick.net":       {}, // Required by YouTube player to avoid "Video unavailable" errors
	"s.youtube.com":                {}, // YouTube watch history / playback progress
	"jnn-pa.googleapis.com":        {}, // YouTube botguard / playback attestation
	"youtubei.googleapis.com":      {},
	"www.youtube.com":              {},
	"m.youtube.com":                {},
	"tv.youtube.com":               {},
	"music.youtube.com":            {},
	"youtube.com":                  {},
	"youtu.be":                     {},
	"googlevideo.com":              {},
	"ytimg.com":                    {},
	"ggpht.com":                    {},
	"connectivitycheck.gstatic.com": {},
	"www.gstatic.com":              {},
	"gstatic.com":                  {},
	"play.googleapis.com":          {},
	"android.clients.google.com":   {},
	"accounts.google.com":          {},
	"oauth2.googleapis.com":        {},
	"clients4.google.com":          {},
	"clients3.google.com":          {},
}

// Curated high-confidence ad, telemetry, Smart-TV ACR, Russian/CIS ad network & mobile SDK tracker suffixes
// blocked cleanly at DNS/CNAME/SNI level without breaking video playback, auth providers, or messengers.
var adTrackerSuffixes = map[string]struct{}{
	// Google / YouTube safe ad, IMA, companion & measurement endpoints (never blocks googlevideo.com or static.doubleclick.net)
	"doubleclick.net":                    {},
	"pubads.g.doubleclick.net":           {},
	"securepubads.g.doubleclick.net":     {},
	"googleads.g.doubleclick.net":        {},
	"adclick.g.doubleclick.net":          {},
	"ad.doubleclick.net":                 {},
	"pagead.l.doubleclick.net":           {},
	"googlesyndication.com":              {},
	"googleadservices.com":               {},
	"www.googletagservices.com":          {},
	"adservice.google.com":               {},
	"ads.google.com":                     {},
	"pagead2.googlesyndication.com":      {},
	"tpc.googlesyndication.com":          {},
	"fundingchoicesmessages.google.com":  {},
	"imasdk.googleapis.com":              {},
	"dai.google.com":                     {},
	"s0.2mdn.net":                        {},
	"app-measurement.com":                {},
	"ads.youtube.com":                    {},
	"ad.youtube.com":                     {},
	"youtubeadss.com":                    {},
	// Mobile attribution, rewarded video & mediation SDKs (games / Android apps)
	"appsflyer.com":                 {},
	"appsflyersdk.com":              {},
	"adjust.com":                    {},
	"adjust.io":                     {},
	"branch.io":                     {},
	"kochava.com":                   {},
	"singular.net":                  {},
	"tenjin.com":                    {},
	"unityads.unity3d.com":          {},
	"ads.unity3d.com":               {},
	"applovin.com":                  {},
	"applvn.com":                    {},
	"ironsrc.com":                   {},
	"is.com":                        {},
	"vungle.com":                    {},
	"chartboost.com":                {},
	"inmobi.com":                    {},
	"smaato.net":                    {},
	"adcolony.com":                  {},
	"startappservice.com":           {},
	"pangle.io":                     {},
	"pangleglobal.com":              {},
	"liftoff.io":                    {},
	"mintegral.com":                 {},
	"fyber.com":                     {},
	"tapjoy.com":                    {},
	"mytarget.com":                  {},
	"moloco.com":                    {},
	"ogury.io":                      {},
	"ogury.co":                      {},
	"ad.bigo.sg":                    {},
	"api.ad.bigo.sg":                {},
	"ads.hicloud.com":               {},
	"sdkserver.op.hicloud.com":      {},
	// Programmatic & web ad exchanges
	"taboola.com":                   {},
	"outbrain.com":                  {},
	"criteo.com":                    {},
	"criteo.net":                    {},
	"pubmatic.com":                  {},
	"rubiconproject.com":            {},
	"openx.net":                     {},
	"adnxs.com":                     {},
	"casalemedia.com":               {},
	"indexww.com":                   {},
	"3lift.com":                     {},
	"bidswitch.net":                 {},
	"moatads.com":                   {},
	"doubleverify.com":              {},
	"adsafeprotected.com":           {},
	"demdex.net":                    {},
	"omtrdc.net":                    {},
	"krxd.net":                      {},
	"rlcdn.com":                     {},
	"bluekai.com":                   {},
	"scorecardresearch.com":         {},
	"quantserve.com":                {},
	"hotjar.com":                    {},
	"mixpanel.com":                  {},
	"amplitude.com":                 {},
	"segment.io":                    {},
	"segment.com":                   {},
	"fullstory.com":                 {},
	"clarity.ms":                    {},
	"bat.bing.com":                  {},
	"eulerian.net":                  {},
	// Yandex / VK / Mail / Russian & CIS ad networks (safe for core Yandex/VK apps)
	"yandexadexchange.net":          {},
	"adfox.ru":                      {},
	"banners.adfox.ru":              {},
	"an.yandex.ru":                  {},
	"mc.yandex.ru":                  {},
	"mc.yandex.com":                 {},
	"bs.yandex.ru":                  {},
	"awaps.yandex.ru":               {},
	"appmetrica.yandex.ru":          {},
	"report.appmetrica.yandex.net":  {},
	"ads.vk.com":                    {},
	"r.vk.com":                      {},
	"target.my.com":                 {},
	"tracker-api.my.com":            {},
	"ad.mail.ru":                    {},
	"r.mail.ru":                     {},
	"rs.mail.ru":                    {},
	"top-fwz1.mail.ru":              {},
	"adriver.ru":                    {},
	"ad.adriver.ru":                 {},
	"smi2.ru":                       {},
	"smi2.net":                      {},
	"lentainform.com":               {},
	"marketgid.com":                 {},
	"directadvert.ru":               {},
	"begun.ru":                      {},
	"soloway.ru":                    {},
	"hybrid.ai":                     {},
	"otm-r.com":                     {},
	"buzzoola.com":                  {},
	"nativeroll.tv":                 {},
	"viqeo.tv":                      {},
	"relap.io":                      {},
	"rtb.sape.ru":                   {},
	"betweenx.com":                  {},
	"betweendigital.com":            {},
	"my.rtmark.net":                 {},
	// Social / Retail / OEM / Smart TV ACR & launcher ads
	"ads.tiktok.com":                {},
	"analytics.tiktok.com":          {},
	"byteoversea-trk.com":           {},
	"amazon-adsystem.com":           {},
	"aax.amazon-adsystem.com":       {},
	"mads.amazon.com":               {},
	"ads-twitter.com":               {},
	"ads-api.twitter.com":           {},
	"pixel.facebook.com":            {},
	"an.facebook.com":               {},
	"ads.pinterest.com":             {},
	"ct.pinterest.com":              {},
	"ads.snapchat.com":              {},
	"sc-analytics.com":              {},
	"crashlytics.com":               {},
	"bugsnag.com":                   {},
	"smartadserver.com":             {},
	"advertising.com":               {},
	"adform.net":                    {},
	"mediavine.com":                 {},
	"adthrive.com":                  {},
	"revcontent.com":                {},
	"mgid.com":                      {},
	"propellerads.com":              {},
	"exoclick.com":                  {},
	"popads.net":                    {},
	"tracking.miui.com":             {},
	"tracking.intl.miui.com":        {},
	"adv.sec.miui.com":              {},
	"ad.xiaomi.com":                 {},
	"ad.mi.com":                     {},
	"api.ad.xiaomi.com":             {},
	"globalapi.ad.xiaomi.com":       {},
	"sdkconfig.ad.xiaomi.com":       {},
	"data.mistat.xiaomi.com":        {},
	"data.mistat.rus.xiaomi.com":    {},
	"log.tv.xiaomi.com":             {},
	"ad.tv.xiaomi.com":              {},
	"metrics.icloud.com":            {},
	"samsungads.com":                {},
	"ad.samsungadhub.com":           {},
	"gpm.samsungqbe.com":            {},
	"ads.lgappstv.com":              {},
	"ad.lgappstv.com":               {},
	"ngfts.lge.com":                 {},
	"ads.roku.com":                  {},
	"scribe.logs.roku.com":          {},
	"ads.vizio.com":                 {},
	"t.myvisualiq.net":              {},
}

// PrivacyTelemetrySuffixes extends ad blocking with OS/OEM/browser telemetry & beacon collectors
// when PrivacyTelemetryShield is enabled (safe for normal browsing, banking, YouTube, and Play Store).
var privacyTelemetrySuffixes = map[string]struct{}{
	"vortex.data.microsoft.com":         {},
	"telemetry.microsoft.com":           {},
	"watson.telemetry.microsoft.com":    {},
	"events.data.microsoft.com":         {},
	"browser.events.data.msn.com":       {},
	"settings-win.data.microsoft.com":   {},
	"incoming.telemetry.mozilla.org":    {},
	"telemetry.mozilla.org":             {},
	"firebaselogging-pa.googleapis.com": {},
	"app-analytics-services.com":        {},
	"log.byteoversea.com":               {},
	"mon.byteoversea.com":               {},
	"metrics.data.hicloud.com":          {},
	"logservice.hicloud.com":            {},
	"api.ad.xiaomi.com":                 {},
	"data.mistat.intl.xiaomi.com":       {},
	"tracking.intl.miui.com":            {},
	"diag-collector.samsungcloud.com":   {},
	"analytics.s3.amazonaws.com":        {},
	"browser-intake-datadoghq.com":      {},
	"sentry.io":                         {},
}

// Public third-party DoH & RFC 9462 DDR bootstrap hosts blocked when BlockAds is active
// so browsers & Cronet fall back to our encrypted filtered DNS instead of bypassing filters.
var dohBypassHosts = map[string]struct{}{
	"_dns.resolver.arpa":              {}, // RFC 9462 Discovery of Designated Resolvers (auto-DoH upgrade)
	"dns.google":                      {},
	"dns.google.com":                  {},
	"cloudflare-dns.com":              {},
	"mozilla.cloudflare-dns.com":      {},
	"1dot1dot1dot1.cloudflare-dns.com": {},
	"odoh.cloudflare-dns.com":         {},
	"doh.opendns.com":                 {},
	"dns.quad9.net":                   {},
	"dns.nextdns.io":                  {},
	"doh.dns.sb":                      {},
	"dns.alidns.com":                  {},
	"dns.pub":                         {},
	"dns.switch.ch":                   {},
	"doh.cleanbrowsing.org":           {},
	"mask.icloud.com":                 {},
	"mask-h2.icloud.com":              {},
}

// Strictly curated structural ad-subdomain prefixes (zero false positives on admin.*, address.*, adobe.*, addon.*).
var heuristicAdPrefixes = []string{
	"adserver.",
	"adservice.",
	"adtrack.",
	"adtracker.",
	"ads-api.",
	"adclick.",
	"admetrics.",
	"pixel-ads.",
	"banner-ads.",
	"telemetry-ads.",
	"ads-cdn.",
	"ad-delivery.",
	"adsystem.",
	"adnetwork.",
	"pagead.",
	"pagead2.",
}

var youtubeHosts = []string{
	"youtube.com",
	"youtu.be",
	"googlevideo.com",
	"youtubei.googleapis.com",
	"ytimg.com",
	"ggpht.com",
	"youtube-nocookie.com",
}

// Candidate territories where YouTube ad monetization is disabled or absent.
// Actual ad-free delivery is verified at runtime by inspecting InnerTube / watch adPlacements;
// "RU" nodes are isolated strictly inside the Shadow YouTube Pool and probed for TSPU access.
var noAdsYouTubeCountries = map[string]bool{
	"RU": true,
	"BY": true,
	"AL": true,
	"MD": true,
	"AM": true,
	"GE": true,
	"MM": true,
	"BS": true,
	"MN": true,
	"KH": true,
	"LA": true,
	"MG": true,
	"CI": true,
	"KG": true,
	"UZ": true,
	"TJ": true,
	"TM": true,
	"CU": true,
	"AF": true,
	"SY": true,
	"BT": true,
	"ET": true,
	"AO": true,
	"SO": true,
	"YE": true,
	"HT": true,
	"MC": true,
	"AD": true,
	"KP": true,
}

// IsStreamingOrCDNHost returns true for high-bandwidth video/CDN/download hosts that benefit
// from parallel multi-slot striping across healthy tunnels rather than single-slot pinning.
var streamingCDNSubstrings = []string{
	"googlevideo.com",
	"ytimg.com",
	"ggpht.com",
	"youtube.com",
	"youtu.be",
	"nflxvideo.net",
	"twitch.tv",
	"ttvnw.net",
	"cdninstagram.com",
	"fbcdn.net",
	"twimg.com",
	"scdn.co",
	"cloudfront.net",
	"akamaized.net",
	"fastly.net",
	"cdn.cloudflare.net",
	"r2.cloudflarestorage.com",
	"githubusercontent.com",
	"github.com",
	"tiktokcdn.com",
	"byteoversea.com",
}

func IsStreamingOrCDNHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	for _, s := range streamingCDNSubstrings {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// IsAdblockAllowed returns true for protected playback/connectivity/auth hosts that must never be blocked.
func IsAdblockAllowed(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return false
	}
	if _, ok := adblockAllowlist[h]; ok {
		return true
	}
	// Protect all googlevideo.com / ytimg.com / ggpht.com shards from accidental over-blocking.
	return strings.HasSuffix(h, ".googlevideo.com") ||
		strings.HasSuffix(h, ".ytimg.com") ||
		strings.HasSuffix(h, ".ggpht.com")
}

// IsHeuristicAdHost detects newly spawned ad/telemetry hostnames using zero-false-positive prefixes.
func IsHeuristicAdHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || IsAdblockAllowed(h) {
		return false
	}
	for _, pfx := range heuristicAdPrefixes {
		if strings.HasPrefix(h, pfx) {
			return true
		}
	}
	return false
}

// IsAdTrackerDomain returns true if host matches the built-in curated list, the 95k+ dynamic
// zero-GC GitHub filter set (HaGeZi/Xiaomi/Samsung/LG/Peter Lowe), or safe structural ad heuristics.
func IsAdTrackerDomain(host string) bool {
	if IsAdblockAllowed(host) {
		return false
	}
	if matchDomainMap(host, adTrackerSuffixes) {
		return true
	}
	if IsDynamicAdBlocked(host) {
		return true
	}
	return IsHeuristicAdHost(host)
}

// IsPrivacyTelemetryDomain returns true for OS/OEM/browser telemetry collectors blocked by PrivacyTelemetryShield.
func IsPrivacyTelemetryDomain(host string) bool {
	if IsAdblockAllowed(host) {
		return false
	}
	return matchDomainMap(host, privacyTelemetrySuffixes)
}

// IsDoHBypassDomain returns true for external DoH/DDR endpoints blocked when BlockAds is enabled
// so browsers/SDKs resolve through the encrypted tunnel DNS filter instead of bypassing it.
func IsDoHBypassDomain(host string) bool {
	if matchDomainMap(host, dohBypassHosts) {
		return true
	}
	return IsDynamicDoHBlocked(host)
}

// IsYouTubeHost returns true for core YouTube / googlevideo / youtubei domains.
func IsYouTubeHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	for _, s := range youtubeHosts {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// IsNoAdsYouTubeCountry returns true for clean countries where YouTube disables video ad monetization.
func IsNoAdsYouTubeCountry(cc string) bool {
	return noAdsYouTubeCountries[strings.ToUpper(strings.TrimSpace(cc))]
}

func matchDomainMap(host string, table map[string]struct{}) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	for {
		if _, ok := table[host]; ok {
			return true
		}
		dot := strings.IndexByte(host, '.')
		if dot < 0 || dot+1 >= len(host) {
			return false
		}
		host = host[dot+1:]
	}
}
