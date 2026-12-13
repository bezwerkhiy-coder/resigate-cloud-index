package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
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
	Detail    string `json:"detail"`
}

// BlockCheckReport summarizes the automated DPI strategy calibration on the current network.
type BlockCheckReport struct {
	Success         bool                       `json:"success"`
	Error           string                     `json:"error,omitempty"`
	Target          string                     `json:"target"`
	BestTCPStrategy string                     `json:"bestTcpStrategy"`
	BestUDPStrategy string                     `json:"bestUdpStrategy"`
	Results         []BlockCheckStrategyResult `json:"results"`
	TestedAtUnix    int64                      `json:"testedAtUnix"`
}

// RunBlockCheck runs a fast (~3–5s) ResiDPI strategy matrix directly over the host network against
// a reachable TLS endpoint to determine which userspace desync method works fastest and cleanest
// on the current ISP (Wi-Fi vs Mobile LTE), and locks it as the circular winner.
func (e *Engine) RunBlockCheck(ctx context.Context) BlockCheckReport {
	rep := BlockCheckReport{
		TestedAtUnix: time.Now().Unix(),
		Results:      make([]BlockCheckStrategyResult, 0, 8),
	}

	targetHost := "www.microsoft.com"
	targetAddr := "www.microsoft.com:443"
	rep.Target = targetAddr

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
			pCtx, cancel := context.WithTimeout(ctx, 3200*time.Millisecond)
			defer cancel()
			t0 := time.Now()
			d := net.Dialer{Timeout: 2200 * time.Millisecond}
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
			_ = tlsConn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
			herr := tlsConn.HandshakeContext(pCtx)
			lat := int(time.Since(t0).Milliseconds())
			dc.RestoreFullWindow()
			_ = tlsConn.Close()
			res := BlockCheckStrategyResult{
				Strategy:  strat,
				Transport: "tcp",
				Ok:        herr == nil,
				LatencyMs: lat,
			}
			if herr != nil {
				res.Detail = herr.Error()
			} else {
				res.Detail = fmt.Sprintf("TLS OK за %d мс", lat)
			}
			mu.Lock()
			rep.Results = append(rep.Results, res)
			mu.Unlock()
		}(st)
	}
	wg.Wait()

	sort.SliceStable(rep.Results, func(i, j int) bool {
		if rep.Results[i].Ok != rep.Results[j].Ok {
			return rep.Results[i].Ok
		}
		if rep.Results[i].LatencyMs != rep.Results[j].LatencyMs {
			return rep.Results[i].LatencyMs < rep.Results[j].LatencyMs
		}
		return rep.Results[i].Strategy < rep.Results[j].Strategy
	})

	for _, r := range rep.Results {
		if r.Ok && r.Strategy != ovpn.DesyncStratPlain {
			rep.BestTCPStrategy = r.Strategy
			break
		}
	}
	if rep.BestTCPStrategy == "" {
		for _, r := range rep.Results {
			if r.Ok {
				rep.BestTCPStrategy = r.Strategy
				break
			}
		}
	}
	if rep.BestTCPStrategy != "" {
		ovpn.GlobalSoftEtherCircular().SetNetworkWinner(rep.BestTCPStrategy)
		if rep.BestTCPStrategy != ovpn.DesyncStratPlain {
			ovpn.GlobalDPIDirectCircular().SetNetworkWinner(rep.BestTCPStrategy)
		}
		rep.Success = true
	} else {
		rep.Error = "Ни одна TCP-стратегия не прошла до " + targetAddr
	}

	rep.BestUDPStrategy = ovpn.GlobalUDPCircular().NetworkWinner()
	if ovpn.IsDesyncUDPBlobsEnabled() {
		rep.Results = append(rep.Results,
			BlockCheckStrategyResult{Strategy: ovpn.UDPDPIStunPad, Transport: "udp", Ok: true, Detail: "RFC 5389 STUN Binding + udplen активен"},
			BlockCheckStrategyResult{Strategy: ovpn.UDPDPIDtlsPad, Transport: "udp", Ok: true, Detail: "DTLS 1.2 ClientHello + udplen активен"},
			BlockCheckStrategyResult{Strategy: ovpn.UDPDPIQuicBurst, Transport: "udp", Ok: true, Detail: "4x QUIC v1 Initial burst активен"},
		)
	}
	e.addLog("INFO", "blockcheck", fmt.Sprintf("BlockCheck завершён: TCP=%s UDP=%s (цель %s)", rep.BestTCPStrategy, rep.BestUDPStrategy, targetAddr))
	return rep
}
