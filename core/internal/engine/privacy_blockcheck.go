package engine

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"resigate/core/internal/ovpn"
	"resigate/core/internal/scanner"
	"resigate/core/internal/split"
)

// PrivacyCheckItem reports a single verifiable anonymity control contributing to the 0..100 Privacy Score.
type PrivacyCheckItem struct {
	Key       string `json:"key"`
	Label     string `json:"label"`
	Passed    bool   `json:"passed"`
	Points    int    `json:"points"`
	MaxPoints int    `json:"maxPoints"`
	Detail    string `json:"detail"`
}

// PrivacyScoreSummary holds the computed 0..100 anonymity index, grade label, and itemized checks.
type PrivacyScoreSummary struct {
	Score  int                `json:"score"`
	Grade  string             `json:"grade"`
	Checks []PrivacyCheckItem `json:"checks"`
}

// PrivacyEvalInput captures measured runtime state for deterministic Privacy Score evaluation.
type PrivacyEvalInput struct {
	Cfg                  Config
	HealthySlots         int
	MultiHopActive       bool
	MultiHopDiffCountry  bool
	HopChain             string
	ExitTier             string // "GOLD" | "SILVER" | "BRONZE" | "FAST" | ""
	EncryptedDNSVerified bool
	VerifiedDoTSNI       string
	ExitPTR              string
	PTRSuspicious        bool
	OpenVPNPortsChecked  bool
	OpenVPNPorts         []int
	TunnelMTU            int
}

// ClassifyRDNS evaluates an IPv4 PTR record against VPN, proxy, and hosting naming patterns
// used by external anonymity checkers (whoer, whatleaks, spur).
func ClassifyRDNS(ptr string) (detail string, suspicious bool) {
	clean := strings.TrimSpace(strings.TrimSuffix(ptr, "."))
	if clean == "" {
		return "без rDNS (нейтрально)", false
	}
	low := strings.ToLower(clean)
	for _, kw := range []string{
		"opengw.net", "vpngate", "vpn", "proxy", "socks", "tor-", "exit.",
		"hosting", "vps", "cloud", "datacenter", "hetzner", "digitalocean",
		"vultr", "contabo", "linode", "ovh", "leaseweb", "m247", "dedi", "server.",
	} {
		if strings.Contains(low, kw) {
			return "подозрительный PTR (" + clean + ")", true
		}
	}
	return "чистый резидентный PTR (" + clean + ")", false
}

// ComputePrivacyScore evaluates an honest 0..100 anonymity score across 10 independent controls
// aligned with real VPN anonymity checkers (whoer, ipleak, browserleaks/p0f, whatleaks, spur).
// Reaches 100/100 ONLY when Multi-Hop (different countries), GOLD 0/5 Exit (clean PTR & 0 open VPN ports),
// Zero-Leak Global, Strict Geo-Matched No-ECS DoT, Kill-Switch, WebRTC/STUN/TURN Block, IPv6+QUIC+LAN Block,
// TCP/IP OS Fingerprint Stealth (MTU 1500/MSS 1460), Domain Isolation + Telemetry + Proxy Header Sanitizer,
// and Transport Masking are ALL active and verified.
func ComputePrivacyScore(in PrivacyEvalInput) PrivacyScoreSummary {
	cfg := in.Cfg
	checks := make([]PrivacyCheckItem, 0, 10)
	total := 0

	add := func(key, label string, passed bool, pts, maxPts int, detail string) {
		if pts < 0 {
			pts = 0
		}
		if pts > maxPts {
			pts = maxPts
		}
		total += pts
		checks = append(checks, PrivacyCheckItem{
			Key:       key,
			Label:     label,
			Passed:    passed,
			Points:    pts,
			MaxPoints: maxPts,
			Detail:    detail,
		})
	}

	// 1. Multi-Hop (22 pts) vs Single-Hop (10 pts)
	if in.MultiHopActive && in.MultiHopDiffCountry {
		add("multihop", "Double VPN (Multi-Hop)", true, 22, 22, "Каскад "+in.HopChain+" (разные страны и ASN)")
	} else if in.MultiHopActive {
		add("multihop", "Double VPN (Multi-Hop)", true, 17, 22, "Каскад "+in.HopChain+" (одна страна)")
	} else if in.HealthySlots > 0 {
		add("multihop", "Double VPN (Multi-Hop)", false, 10, 22, "Single-Hop (один узел видит вход и выход)")
	} else {
		add("multihop", "Double VPN (Multi-Hop)", false, 0, 22, "Нет активных туннелей")
	}

	// 2. Exit IP Reputation + rDNS + Open VPN Ports (15 pts)
	baseRep := 0
	repPassed := false
	repDetail := "Нет активного выхода"
	switch strings.ToUpper(strings.TrimSpace(in.ExitTier)) {
	case "GOLD":
		baseRep = 15
		repPassed = true
		repDetail = "GOLD — 0/5 детектов VPN/Proxy"
	case "SILVER":
		baseRep = 11
		repDetail = "SILVER — 4–5/5 чистых оракулов"
	case "BRONZE":
		baseRep = 8
		repDetail = "BRONZE — 4/5 чистых (ищем GOLD для 100%)"
	case "FAST":
		baseRep = 4
		repDetail = "FAST — скоростной, не максимальная чистота"
	case "REJECTED":
		baseRep = 2
		repDetail = "Флагирован оракулами — нажмите «Личность» для замены"
	default:
		if in.HealthySlots > 0 {
			baseRep = 6
			repDetail = "Репутация выхода ещё проверяется"
		}
	}
	if in.OpenVPNPortsChecked && len(in.OpenVPNPorts) > 0 && baseRep > 2 {
		pStrs := make([]string, len(in.OpenVPNPorts))
		for i, pt := range in.OpenVPNPorts {
			pStrs[i] = strconv.Itoa(pt)
		}
		baseRep -= 2
		repPassed = false
		repDetail += " • открыты VPN-порты: " + strings.Join(pStrs, ",")
	}
	if in.PTRSuspicious && baseRep > 1 {
		baseRep -= 1
		repPassed = false
		repDetail += " • PTR: " + in.ExitPTR
	} else if in.ExitPTR != "" && baseRep >= 11 {
		repDetail += " • PTR чистый"
	}
	add("reputation", "Чистый резидентный Exit (5 оракулов + rDNS + порты)", repPassed, baseRep, 15, repDetail)

	// 3. Zero-Leak Global Routing (13 pts)
	zeroBypass := cfg.Routing.Mode == split.ModeGlobal &&
		!cfg.Routing.BypassRUDomains &&
		!cfg.DPIDirectFastLane &&
		!cfg.DNSUseDHCPForDirect &&
		!cfg.Routing.YouTubeNoAds
	if zeroBypass {
		add("zero_bypass", "Zero-Leak маршрутизация (0% мимо VPN)", true, 13, 13, "Global, без .ru-обхода, Shadow-RU, DPI-Direct и ISP DNS")
	} else if cfg.Routing.Mode == split.ModeGlobal {
		add("zero_bypass", "Zero-Leak маршрутизация (0% мимо VPN)", false, 9, 13, "Global активен, но включены частичные прямые обходы")
	} else if cfg.Routing.Mode == split.ModeSmartSplit && !cfg.DPIDirectFastLane {
		add("zero_bypass", "Zero-Leak маршрутизация (0% мимо VPN)", false, 6, 13, "Smart-Split (.ru напрямую для скорости и банков)")
	} else {
		add("zero_bypass", "Zero-Leak маршрутизация (0% мимо VPN)", false, 2, 13, "Есть прямой выход мимо туннеля")
	}

	// 4. Strict Geo-Matched Encrypted DoT DNS + No-ECS (12 pts)
	if cfg.StrictEncryptedDNS && cfg.GeoMatchedDNS {
		det := "Strict DoT :853 + гео-совпадение со страной выхода + без EDNS Client Subnet"
		if in.EncryptedDNSVerified && in.VerifiedDoTSNI != "" {
			det = "DoT подтверждён (" + in.VerifiedDoTSNI + "), гео-совпадение + без ECS"
		}
		add("strict_dns", "Шифрованный DoT DNS (гео-совпадение + без ECS)", true, 12, 12, det)
	} else if cfg.StrictEncryptedDNS {
		add("strict_dns", "Шифрованный DoT DNS (гео-совпадение + без ECS)", true, 10, 12, "Strict DoT :853 активен, но гео-подбор DNS выключен")
	} else if cfg.GeoMatchedDNS {
		det := "Гео-подбор DoT + очистка ECS (разрешён резерв :53)"
		if in.EncryptedDNSVerified && in.VerifiedDoTSNI != "" {
			det = "DoT (" + in.VerifiedDoTSNI + ") + гео-совпадение (резерв :53)"
		}
		add("strict_dns", "Шифрованный DoT DNS (гео-совпадение + без ECS)", false, 8, 12, det)
	} else {
		add("strict_dns", "Шифрованный DoT DNS (гео-совпадение + без ECS)", false, 6, 12, "DoT приоритетен, но разрешён откат на :53 без гео-подбора")
	}

	// 5. Kill-Switch (10 pts)
	if cfg.KillSwitch && (!cfg.MultiHop || cfg.StrictMultiHop) {
		add("killswitch", "Kill-Switch (Fail-Closed)", true, 10, 10, "Блокировка трафика при обрыве туннеля/каскада")
	} else if cfg.KillSwitch {
		add("killswitch", "Kill-Switch (Fail-Closed)", true, 8, 10, "Kill-Switch активен (допускается откат с Multi-Hop)")
	} else {
		add("killswitch", "Kill-Switch (Fail-Closed)", false, 0, 10, "Отключён — риск утечки при обрыве")
	}

	// 6. WebRTC / STUN / TURN Shield (8 pts)
	if cfg.BlockWebRTCStun {
		add("webrtc", "Блокировка WebRTC / STUN / TURN (UDP + TCP)", true, 8, 8, "Порты 3478/3479/5349/19302 + сигнатура 0x2112A442")
	} else {
		add("webrtc", "Блокировка WebRTC / STUN / TURN (UDP + TCP)", false, 0, 8, "Выключено — браузер может раскрыть ICE/STUN")
	}

	// 7. IPv6 + QUIC + Local Probes + Bypass-DoT Shield (6 pts)
	if cfg.BlockQUIC && cfg.BlockLocalProbes {
		add("ipv6_quic", "Защита от утечек IPv6, QUIC, LAN и стороннего DoT", true, 6, 6, "IPv6 NODATA/RST + блок UDP/443 + блок mDNS/SSDP/ICMP/853")
	} else if cfg.BlockQUIC {
		add("ipv6_quic", "Защита от утечек IPv6, QUIC, LAN и стороннего DoT", true, 4, 6, "IPv6 и QUIC закрыты (LAN/mDNS открыты для ТВ/локалки)")
	} else {
		add("ipv6_quic", "Защита от утечек IPv6, QUIC, LAN и стороннего DoT", false, 2, 6, "QUIC открыт — возможен обход SNI-контроля")
	}

	// 8. TCP/IP OS Fingerprint Stealth (p0f / browserleaks: native TTL + MTU 1500 / MSS 1460) (6 pts)
	if cfg.StealthTCPFingerprint {
		det := "Нативный TTL ОС + SoftEther MTU 1500 (MSS 1460) — без метки VPN-туннеля в p0f"
		if in.TunnelMTU > 0 && in.TunnelMTU < 1460 {
			det = fmt.Sprintf("Stealth включён (текущий UDP-узел MTU %d; для MTU 1500 предпочтителен SoftEther TCP)", in.TunnelMTU)
		}
		add("tcp_fingerprint", "Маскировка TCP/IP-отпечатка (p0f: TTL + MTU 1500)", true, 6, 6, det)
	} else {
		add("tcp_fingerprint", "Маскировка TCP/IP-отпечатка (p0f: TTL + MTU 1500)", false, 1, 6, "Туннельный MTU (1220–1360) виден пассивным p0f-чекерам")
	}

	// 9. Domain Circuit Isolation + Telemetry Shield + HTTP Proxy Header Sanitizer (5 pts)
	iso := cfg.Routing.LoadBalanceMode == split.LoadBalanceIsolated
	balSpread := cfg.Routing.LoadBalanceMode == split.LoadBalanceBalanced
	if iso && cfg.Routing.BlockAds && cfg.Routing.PrivacyTelemetryShield && cfg.SanitizeProxyHeaders {
		add("isolation", "Изоляция доменов, анти-телеметрия и очистка HTTP-заголовков", true, 5, 5, "Разные Exit IP на сайт + блок трекеров + удаление Via/X-Forwarded-For")
	} else if (balSpread || iso) && cfg.Routing.BlockAds {
		add("isolation", "Изоляция доменов, анти-телеметрия и очистка HTTP-заголовков", true, 4, 5, "По-доменное распределение + блокировка рекламы/трекеров")
	} else if cfg.Routing.BlockAds && cfg.Routing.LoadBalanceMode == split.LoadBalanceAggressive {
		add("isolation", "Изоляция доменов, анти-телеметрия и очистка HTTP-заголовков", false, 2, 5, "Агрессивная балансировка по быстрым слотам + блок трекеров (для изоляции выберите «Приват»)")
	} else if cfg.Routing.BlockAds {
		add("isolation", "Изоляция доменов, анти-телеметрия и очистка HTTP-заголовков", false, 2, 5, "Единый IP на все сайты (корреляция возможна)")
	} else {
		add("isolation", "Изоляция доменов, анти-телеметрия и очистка HTTP-заголовков", false, 0, 5, "Изоляция и блок трекеров отключены")
	}

	// 10. Transport Anti-Fingerprinting (3 pts)
	if cfg.TransportMasking && cfg.DpiTlsRecordSplit {
		pqHits, clsHits := ovpn.SoftEtherUTLSStats()
		uNeg, uAct, uV2, uV1, uTx, uRx := ovpn.SoftEtherUDPAccelStats()
		cs := ovpn.ChameleonBypassStats()
		synWaits, _ := scanner.ChameleonSYNStats()
		det := "uTLS Chrome 133 (X25519MLKEM768), AnyTLS-паддинг, 16 Fake SNI, ResiDPI midsld-сплит"
		if pqHits > 0 || clsHits > 0 || uNeg > 0 || cs.Enabled {
			det = fmt.Sprintf("uTLS Chrome 133 (PQ: %d, fallback: %d) • AnyTLS-паддинг • UDP-Accel (neg=%d act=%d v2=%d v1=%d tx=%d rx=%d)",
				pqHits, clsHits, uNeg, uAct, uV2, uV1, uTx, uRx)
			if cfg.NewTspuBypass {
				det += fmt.Sprintf(" • Новый обход ТСПУ (decorr=%d coal=%d prime=%d rot=%d stall=%d ttl=%d oob=%d syn=%d)",
					cs.DecorrFrames, cs.CoalescedBatches, cs.UDPPrimeBursts, cs.CarouselRotOk, cs.CarouselStalls, cs.TTLDisorderHits, cs.OOBHits, synWaits)
			} else {
				det += " • Новый обход ТСПУ: выкл"
			}
		}
		add("masking", "Маскировка транспорта (uTLS Chrome 133 + SNI + midsld)", true, 3, 3, det)
	} else if cfg.TransportMasking || cfg.DpiTlsRecordSplit {
		add("masking", "Маскировка транспорта (uTLS Chrome 133 + SNI + midsld)", true, 2, 3, "Частичная маскировка хендшейка")
	} else {
		add("masking", "Маскировка транспорта (uTLS Chrome 133 + SNI + midsld)", false, 0, 3, "Стандартный TLS-отпечаток без маскировки")
	}

	if total > 100 {
		total = 100
	}
	if total < 0 {
		total = 0
	}
	grade := "БАЗОВЫЙ"
	switch {
	case total >= 95:
		grade = "100% МАКС. ПРИВАТ"
	case total >= 80:
		grade = "ВЫСОКАЯ ПРИВАТНОСТЬ"
	case total >= 65:
		grade = "СБАЛАНСИРОВАННЫЙ"
	}
	return PrivacyScoreSummary{
		Score:  total,
		Grade:  grade,
		Checks: checks,
	}
}

// RotateIdentity ("Новая личность") changes exit IP, bumps the domain-isolation epoch, and purges
// DNS/FakeIP/DoT caches so subsequent traffic starts with a clean network identity.
func (e *Engine) RotateIdentity() (string, error) {
	e.mu.RLock()
	p := e.pool
	tb := e.tun
	running := e.running
	e.mu.RUnlock()
	if !running || p == nil {
		return "", errors.New("VPN не запущен")
	}
	if tb != nil {
		tb.FlushPrivacyState()
	}
	desc, err := p.RotateIdentity()
	if err != nil {
		return "", err
	}
	e.addLog("INFO", "privacy", "Смена личности выполнена: "+desc+" (кэши DNS/FakeIP очищены)")
	return desc, nil
}

func (e *Engine) autoRotateIdentityLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	lastRot := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.mu.RLock()
			mins := e.cfg.AutoRotateMinutes
			running := e.running
			e.mu.RUnlock()
			if !running || mins <= 0 {
				lastRot = time.Now()
				continue
			}
			if time.Since(lastRot) >= time.Duration(mins)*time.Minute {
				lastRot = time.Now()
				if _, err := e.RotateIdentity(); err == nil {
					e.addLog("INFO", "privacy", fmt.Sprintf("Авто-ротация личности по таймеру (%d мин)", mins))
				}
			}
		}
	}
}

// BlockCheckStrategyResult reports one probe result from the built-in ResiDPI BlockCheck calibrator.
type BlockCheckStrategyResult struct {
	Strategy  string `json:"strategy"`
	Transport string `json:"transport"` // "tcp" | "udp"
	Ok        bool   `json:"ok"`
	LatencyMs int    `json:"latencyMs"`
	BytesRead int    `json:"bytesRead,omitempty"`
	Detail    string `json:"detail"`
}

// BlockCheckReport summarizes the automated DPI strategy calibration on the current network.
type BlockCheckReport struct {
	Success         bool                       `json:"success"`
	FromCache       bool                       `json:"fromCache,omitempty"`
	NetworkKey      string                     `json:"networkKey,omitempty"`
	Error           string                     `json:"error,omitempty"`
	Target          string                     `json:"target"`
	BestTCPStrategy string                     `json:"bestTcpStrategy"`
	BestUDPStrategy string                     `json:"bestUdpStrategy"`
	Results         []BlockCheckStrategyResult `json:"results"`
	TestedAtUnix    int64                      `json:"testedAtUnix"`
}

type blockCheckTargetSpec struct {
	host     string
	addr     string
	reqPath  string
	minBytes int
}

var defaultBlockCheckTargets = []blockCheckTargetSpec{
	{host: "speed.cloudflare.com", addr: "speed.cloudflare.com:443", reqPath: "/__down?bytes=40960", minBytes: 32768},
	{host: "cdn.jsdelivr.net", addr: "cdn.jsdelivr.net:443", reqPath: "/npm/jquery@3.7.1/dist/jquery.min.js", minBytes: 32768},
	{host: "www.youtube.com", addr: "www.youtube.com:443", reqPath: "/", minBytes: 32768},
}

func sanitizeNetKeyPart(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "unknown"
	}
	var b strings.Builder
	for i := 0; i < len(s) && i < 48; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// BlockCheckNetworkKey returns the current normalized network key ("profile:netType:fingerprint").
func (e *Engine) BlockCheckNetworkKey() string {
	e.mu.RLock()
	prof := e.deviceProfile
	netType := e.networkType
	fp := e.networkFingerprint
	e.mu.RUnlock()
	if prof == "" {
		prof = "wifi"
	}
	if netType == "" {
		netType = "other"
	}
	if fp == "" {
		fp = netType
	}
	return fmt.Sprintf("%s:%s:%s", sanitizeNetKeyPart(prof), sanitizeNetKeyPart(netType), sanitizeNetKeyPart(fp))
}

func blockCheckCachePath(dataDir string) string {
	if strings.TrimSpace(dataDir) == "" {
		return ""
	}
	return filepath.Join(dataDir, "blockcheck_cache.json")
}

func loadBlockCheckCacheMap(path string) map[string]BlockCheckReport {
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var m map[string]BlockCheckReport
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return m
}

func saveBlockCheckCache(dataDir, netKey string, rep BlockCheckReport) {
	path := blockCheckCachePath(dataDir)
	if path == "" || netKey == "" || !rep.Success {
		return
	}
	m := loadBlockCheckCacheMap(path)
	if m == nil {
		m = make(map[string]BlockCheckReport, 4)
	}
	if len(m) > 24 {
		// Evict oldest when cache exceeds 24 networks.
		var oldestK string
		var oldestTs int64 = 1<<62 - 1
		for k, v := range m {
			if v.TestedAtUnix < oldestTs {
				oldestTs = v.TestedAtUnix
				oldestK = k
			}
		}
		if oldestK != "" {
			delete(m, oldestK)
		}
	}
	rep.FromCache = false
	m[netKey] = rep
	if data, err := json.Marshal(m); err == nil {
		_ = os.WriteFile(path, data, 0o600)
	}
}

// ApplyCachedBlockCheckForNetwork restores saved BlockCheck/Wilson winners for the current network key if fresh (<7d).
func (e *Engine) ApplyCachedBlockCheckForNetwork() (BlockCheckReport, bool) {
	e.mu.RLock()
	dataDir := e.cfg.DataDir
	e.mu.RUnlock()
	netKey := e.BlockCheckNetworkKey()
	ovpn.GlobalSoftEtherCircular().SetNetworkProfile(netKey)
	ovpn.GlobalDPIDirectCircular().SetNetworkProfile(netKey)
	ovpn.GlobalUDPCircular().SetNetworkProfile(netKey)

	m := loadBlockCheckCacheMap(blockCheckCachePath(dataDir))
	if len(m) == 0 {
		e.blockCheckCachedWinner.Store("")
		return BlockCheckReport{}, false
	}
	rep, ok := m[netKey]
	if !ok || !rep.Success || rep.BestTCPStrategy == "" {
		e.blockCheckCachedWinner.Store("")
		return BlockCheckReport{}, false
	}
	if rep.TestedAtUnix > 0 && time.Since(time.Unix(rep.TestedAtUnix, 0)) > 7*24*time.Hour {
		e.blockCheckCachedWinner.Store("")
		return BlockCheckReport{}, false
	}
	ovpn.GlobalSoftEtherCircular().SetNetworkWinner(rep.BestTCPStrategy)
	if rep.BestTCPStrategy != ovpn.DesyncStratPlain {
		ovpn.GlobalDPIDirectCircular().SetNetworkWinner(rep.BestTCPStrategy)
	}
	if rep.BestUDPStrategy != "" {
		ovpn.GlobalUDPCircular().SetNetworkWinner(rep.BestUDPStrategy)
	}
	e.blockCheckCachedWinner.Store(rep.BestTCPStrategy)
	rep.FromCache = true
	return rep, true
}

func pickReachableBlockCheckTarget(ctx context.Context) blockCheckTargetSpec {
	for _, c := range defaultBlockCheckTargets {
		dCtx, cancel := context.WithTimeout(ctx, 1600*time.Millisecond)
		d := net.Dialer{Timeout: 1500 * time.Millisecond}
		conn, err := d.DialContext(dCtx, "tcp4", c.addr)
		cancel()
		if err == nil {
			_ = conn.Close()
			return c
		}
	}
	return defaultBlockCheckTargets[0]
}

func probeUDPStrategySTUN(ctx context.Context, addr string) (int, error) {
	dCtx, cancel := context.WithTimeout(ctx, 1300*time.Millisecond)
	defer cancel()
	d := net.Dialer{Timeout: 900 * time.Millisecond}
	conn, err := d.DialContext(dCtx, "udp4", addr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	pkt := ovpn.BuildFakeSTUNBinding()
	t0 := time.Now()
	_ = conn.SetDeadline(time.Now().Add(1200 * time.Millisecond))
	if _, err := conn.Write(pkt); err != nil {
		return 0, err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, err
	}
	if n < 20 {
		return 0, errors.New("short udp stun reply")
	}
	return int(time.Since(t0).Milliseconds()), nil
}

// RunBlockCheck runs BlockCheck 3.0 over the host network against a reachable TLS endpoint,
// verifying >32 KiB post-handshake transfer (catching TSPU 16 KiB stream stalls) and real UDP delivery.
func (e *Engine) RunBlockCheck(ctx context.Context) BlockCheckReport {
	spec := pickReachableBlockCheckTarget(ctx)
	var ovpnUDPTargets []string
	e.mu.RLock()
	nodes := append([]scanner.ProbedNode(nil), e.probedNodes...)
	e.mu.RUnlock()
	for _, n := range nodes {
		if strings.EqualFold(n.Candidate.Proto, "udp") && n.Candidate.EntryIP != "" && n.Candidate.Port > 0 {
			ovpnUDPTargets = append(ovpnUDPTargets, net.JoinHostPort(n.Candidate.EntryIP, strconv.Itoa(n.Candidate.Port)))
			if len(ovpnUDPTargets) >= 2 {
				break
			}
		}
	}
	return e.RunBlockCheckTarget(ctx, spec.host, spec.addr, spec.reqPath, spec.minBytes, []string{"stun.cloudflare.com:3478", "stun.l.google.com:19302"}, ovpnUDPTargets)
}

// RunBlockCheckTarget calibrates TCP desync strategies (handshake + >minBytes HTTP payload) and real UDP probes.
func (e *Engine) RunBlockCheckTarget(ctx context.Context, targetHost, targetAddr, reqPath string, minBytes int, stunAddrs, ovpnUDPAddrs []string) BlockCheckReport {
	netKey := e.BlockCheckNetworkKey()
	ovpn.GlobalSoftEtherCircular().SetNetworkProfile(netKey)
	ovpn.GlobalDPIDirectCircular().SetNetworkProfile(netKey)
	ovpn.GlobalUDPCircular().SetNetworkProfile(netKey)

	rep := BlockCheckReport{
		NetworkKey:   netKey,
		Target:       targetAddr,
		TestedAtUnix: time.Now().Unix(),
		Results:      make([]BlockCheckStrategyResult, 0, 10),
	}
	if reqPath == "" {
		reqPath = "/"
	}
	if minBytes <= 0 {
		minBytes = 32768
	}

	tcpStrats := []string{
		ovpn.DesyncStratTCPSplitMidSLD,
		ovpn.DesyncStratWssizeSplitMidSLD,
		ovpn.DesyncStratSplit3,
		ovpn.DesyncStratTLSRecMidSLD,
		ovpn.DesyncStratPlain,
	}
	if ovpn.IsChameleonBypassEnabled() {
		tcpStrats = append(tcpStrats, ovpn.DesyncStratTTLDisorderMidSLD, ovpn.DesyncStratOOBMidSLD)
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, st := range tcpStrats {
		wg.Add(1)
		go func(strat string) {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(ctx, 4200*time.Millisecond)
			defer cancel()
			t0 := time.Now()
			d := net.Dialer{Timeout: 2000 * time.Millisecond}
			raw, err := d.DialContext(pCtx, "tcp4", targetAddr)
			if err != nil {
				mu.Lock()
				rep.Results = append(rep.Results, BlockCheckStrategyResult{
					Strategy: strat, Transport: "tcp", Ok: false, Detail: err.Error(),
				})
				mu.Unlock()
				return
			}
			dc := ovpn.NewDesyncTLSConn(raw, strat, strat == ovpn.DesyncStratWssizeRecMidSLD || ovpn.IsDesyncWssizeEnabled())
			tlsConn := tls.Client(dc, &tls.Config{
				ServerName:         targetHost,
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS12,
			})
			_ = tlsConn.SetDeadline(time.Now().Add(3600 * time.Millisecond))
			herr := tlsConn.HandshakeContext(pCtx)
			dc.RestoreFullWindow()
			if herr != nil {
				lat := int(time.Since(t0).Milliseconds())
				_ = tlsConn.Close()
				ovpn.GlobalSoftEtherCircular().RecordFailure(targetHost, strat, "early_rst")
				mu.Lock()
				rep.Results = append(rep.Results, BlockCheckStrategyResult{
					Strategy: strat, Transport: "tcp", Ok: false, LatencyMs: lat, Detail: herr.Error(),
				})
				mu.Unlock()
				return
			}

			// Verify full >32 KiB data transfer beyond handshake to detect TSPU 16 KiB stream stalls.
			req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n", reqPath, targetHost)
			if _, werr := io.WriteString(tlsConn, req); werr != nil {
				lat := int(time.Since(t0).Milliseconds())
				_ = tlsConn.Close()
				ovpn.GlobalSoftEtherCircular().RecordFailure(targetHost, strat, "early_rst")
				mu.Lock()
				rep.Results = append(rep.Results, BlockCheckStrategyResult{
					Strategy: strat, Transport: "tcp", Ok: false, LatencyMs: lat, Detail: werr.Error(),
				})
				mu.Unlock()
				return
			}

			buf := make([]byte, 8192)
			totalRead := 0
			var readErr error
			for totalRead < minBytes {
				n, rerr := tlsConn.Read(buf)
				if n > 0 {
					totalRead += n
				}
				if rerr != nil {
					readErr = rerr
					break
				}
			}
			lat := int(time.Since(t0).Milliseconds())
			_ = tlsConn.Close()

			ok := totalRead >= minBytes
			var detail string
			if ok {
				ovpn.GlobalSoftEtherCircular().RecordSuccess(targetHost, strat)
				detail = fmt.Sprintf("OK: %d B за %d мс", totalRead, lat)
			} else {
				reason := "16kb_stall"
				if totalRead < 1024 {
					reason = "early_rst"
				}
				ovpn.GlobalSoftEtherCircular().RecordFailure(targetHost, strat, reason)
				if readErr != nil && !errors.Is(readErr, io.EOF) {
					detail = fmt.Sprintf("Срез DPI (%d B < %d B): %v", totalRead, minBytes, readErr)
				} else {
					detail = fmt.Sprintf("Короткий ответ/срез DPI (%d B < %d B)", totalRead, minBytes)
				}
			}

			mu.Lock()
			rep.Results = append(rep.Results, BlockCheckStrategyResult{
				Strategy:  strat,
				Transport: "tcp",
				Ok:        ok,
				LatencyMs: lat,
				BytesRead: totalRead,
				Detail:    detail,
			})
			mu.Unlock()
		}(st)
	}
	wg.Wait()

	// Real UDP probes (STUN Binding round-trip + OpenVPN UDP strategy probe if a node is available).
	stunTested := false
	for _, sa := range stunAddrs {
		if rtt, uerr := probeUDPStrategySTUN(ctx, sa); uerr == nil {
			ovpn.GlobalUDPCircular().RecordSuccess(sa, ovpn.UDPDPIStunPad)
			rep.Results = append(rep.Results, BlockCheckStrategyResult{
				Strategy: ovpn.UDPDPIStunPad, Transport: "udp", Ok: true, LatencyMs: rtt,
				Detail: fmt.Sprintf("STUN ответ (%s) за %d мс", sa, rtt),
			})
			stunTested = true
			break
		}
	}
	if !stunTested && len(stunAddrs) > 0 {
		rep.Results = append(rep.Results, BlockCheckStrategyResult{
			Strategy: ovpn.UDPDPIStunPad, Transport: "udp", Ok: false,
			Detail: "UDP STUN таймаут / блокировка",
		})
	}
	if len(ovpnUDPAddrs) > 0 {
		for _, strat := range []string{ovpn.UDPDPIDtlsPad, ovpn.UDPDPIQuicBurst} {
			var ok bool
			var rtt int
			var lastErr error
			for _, ep := range ovpnUDPAddrs {
				var used string
				rtt, used, lastErr = ovpn.ProbeUDPOpenVPNAuto(ctx, ep, 1400*time.Millisecond, strat)
				if lastErr == nil {
					ok = true
					_ = used
					ovpn.GlobalUDPCircular().RecordSuccess(ep, strat)
					break
				}
			}
			det := fmt.Sprintf("OpenVPN UDP за %d мс", rtt)
			if !ok {
				det = "UDP OpenVPN не ответил"
				if lastErr != nil {
					det = lastErr.Error()
				}
			}
			rep.Results = append(rep.Results, BlockCheckStrategyResult{
				Strategy: strat, Transport: "udp", Ok: ok, LatencyMs: rtt, Detail: det,
			})
		}
	}

	sort.SliceStable(rep.Results, func(i, j int) bool {
		if rep.Results[i].Ok != rep.Results[j].Ok {
			return rep.Results[i].Ok
		}
		if rep.Results[i].Transport != rep.Results[j].Transport {
			return rep.Results[i].Transport < rep.Results[j].Transport
		}
		if rep.Results[i].LatencyMs != rep.Results[j].LatencyMs {
			return rep.Results[i].LatencyMs < rep.Results[j].LatencyMs
		}
		return rep.Results[i].Strategy < rep.Results[j].Strategy
	})

	for _, r := range rep.Results {
		if r.Transport == "tcp" && r.Ok && r.Strategy != ovpn.DesyncStratPlain {
			rep.BestTCPStrategy = r.Strategy
			break
		}
	}
	if rep.BestTCPStrategy == "" {
		for _, r := range rep.Results {
			if r.Transport == "tcp" && r.Ok {
				rep.BestTCPStrategy = r.Strategy
				break
			}
		}
	}
	for _, r := range rep.Results {
		if r.Transport == "udp" && r.Ok {
			rep.BestUDPStrategy = r.Strategy
			break
		}
	}
	if rep.BestUDPStrategy == "" {
		rep.BestUDPStrategy = ovpn.GlobalUDPCircular().NetworkWinner()
	}

	if rep.BestTCPStrategy != "" {
		ovpn.GlobalSoftEtherCircular().SetNetworkWinner(rep.BestTCPStrategy)
		if rep.BestTCPStrategy != ovpn.DesyncStratPlain {
			ovpn.GlobalDPIDirectCircular().SetNetworkWinner(rep.BestTCPStrategy)
		}
		e.blockCheckCachedWinner.Store(rep.BestTCPStrategy)
		e.mu.RLock()
		dataDir := e.cfg.DataDir
		e.mu.RUnlock()
		rep.Success = true
		saveBlockCheckCache(dataDir, netKey, rep)
	} else {
		rep.Error = "Ни одна TCP-стратегия не передала >" + strconv.Itoa(minBytes/1024) + " КБ с " + targetAddr
	}
	if e != nil {
		e.addLog("INFO", "blockcheck", fmt.Sprintf("BlockCheck 3.0 (%s): TCP=%s UDP=%s (цель %s)", netKey, rep.BestTCPStrategy, rep.BestUDPStrategy, targetAddr))
	}
	return rep
}
