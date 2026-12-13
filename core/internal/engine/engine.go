package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/downloader"
	"resigate/core/internal/gateway"
	"resigate/core/internal/ovpn"
	"resigate/core/internal/pool"
	"resigate/core/internal/scanner"
	"resigate/core/internal/split"
	"resigate/core/internal/transport"
	"resigate/core/internal/tunbridge"
	"sync/atomic"
)

// Config is the complete JSON-serializable runtime configuration passed from Android UI or CLI.
type Config struct {
	DataDir            string                `json:"dataDir"`
	GatewayPort        int                   `json:"gatewayPort"`        // default 17890
	SlotBasePort       int                   `json:"slotBasePort"`       // default 17891 (17891..17898)
	AllowLANShare      bool                  `json:"allowLanShare"`      // bind 0.0.0.0:17890 instead of 127.0.0.1:17890
	TVRemoteEnabled    bool                  `json:"tvRemoteEnabled"`    // LAN web UI on :17899
	TVRemotePort       int                   `json:"tvRemotePort"`       // default 17899
	MaxSlots           int                   `json:"maxSlots"`                // 1..8 (default 6; 3 on LTE battery; 4 on <=2GB TV; 8 high-RAM TV/AC)
	DeviceProfile      string                `json:"deviceProfile,omitempty"` // auto | tv | wifi | cellular
	LowRAMMode         bool                  `json:"lowRamMode,omitempty"`    // compact pool & scanner budget for <=2 GB Android TVs
	NetworkType        string                `json:"networkType,omitempty"`   // optional initial network type: wifi | cellular | other
	KillSwitch         bool                  `json:"killSwitch"`         // block traffic if 0 healthy slots
	BlockQUIC          bool                  `json:"blockQuic"`          // drop UDP/443 for reliable TCP+SNI failover
	DNSServers         []string              `json:"dnsServers"`         // e.g. ["1.1.1.1", "8.8.8.8"]
	TargetProbeURL     string                `json:"targetProbeUrl"`     // default https://www.google.com/generate_204
	AutoRefreshMinutes int                   `json:"autoRefreshMinutes"` // default 45
	DirectDNSServer    string                `json:"directDnsServer,omitempty"`
	// Stage 1–4 individual runtime feature toggles (all default true except dpiDirectFastLane=false).
	DeadPeerDetection      bool `json:"deadPeerDetection"`
	ShadowYTAutoHeal       bool `json:"shadowYtAutoHeal"`
	DNSStripHTTPSECH       bool `json:"dnsStripHttpsEch"`
	DNSHedgedRace          bool `json:"dnsHedgedRace"`
	DNSUseDHCPForDirect    bool `json:"dnsUseDhcpForDirect"`
	PreferUDPForVoiceGames bool `json:"preferUdpForVoiceGames"`
	EarlyByteFailover      bool `json:"earlyByteFailover"`
	LiveSpeedEWMA          bool `json:"liveSpeedEwma"`
	InSessionRekey         bool `json:"inSessionRekey"`
	UseFakeIP              bool `json:"useFakeIp"`
	DPIDirectFastLane      bool `json:"dpiDirectFastLane"`
	SoftEtherSSLVPN        bool `json:"softetherSslVpn"`
	SoftEtherMultiTCP      int  `json:"softetherMultiTcp"` // 1..8 (default 4)
	SoftEtherUDPAccel      bool `json:"softetherUdpAccel"` // Native Ethernet-over-UDP v2 (ChaCha20-Poly1305) / v1 fallback
	TunFastPathNAT         bool `json:"tunFastPathNat"`
	// Privacy & Anonymity ("Приват 100%") + ResiDPI Userspace Desync switches (every toggle exposed individually).
	MultiHop                bool `json:"multiHop"`                // Double VPN Entry A -> Exit B
	StrictMultiHop          bool `json:"strictMultiHop"`          // Fail-closed: block traffic if 0 Multi-Hop circuits ready
	StrictEncryptedDNS      bool `json:"strictEncryptedDns"`      // Strictly DoT :853, zero plaintext :53 fallback
	GeoMatchedDNS           bool `json:"geoMatchedDns"`           // Pick No-ECS DoT matching Exit country + strip EDNS0 Client Subnet
	BlockWebRTCStun         bool `json:"blockWebrtcStun"`         // Drop STUN/TURN UDP+TCP ports + 0x2112A442 signature on any UDP port
	BlockLocalProbes        bool `json:"blockLocalProbes"`        // Drop mDNS/SSDP/NetBIOS/ICMP OS-fingerprinting probes
	AutoRotateMinutes       int  `json:"autoRotateMinutes"`       // 0=off, or 10/20/30/60 min auto RotateIdentity
	StrictGoldExitOnly      bool `json:"strictGoldExitOnly"`      // Require GOLD (0/5) exits in Multi-Hop / Privacy
	TransportMasking        bool `json:"transportMasking"`        // 16 Fake SNI + ALPN + random SoftEther keepalive padding
	StealthTCPFingerprint   bool `json:"stealthTcpFingerprint"`   // Native OS TTL + SoftEther MTU 1500/MSS 1460 (defeats p0f VPN MTU flag)
	SanitizeProxyHeaders    bool `json:"sanitizeProxyHeaders"`    // Strip Via / X-Forwarded-For / Forwarded / Proxy-* headers on HTTP
	DpiTlsRecordSplit       bool `json:"dpiTlsRecordSplit"`       // Split TLS ClientHello at midsld
	DpiCircularOrchestrator bool `json:"dpiCircularOrchestrator"` // Per-target circular strategy rotation + 16KiB stall detector
	DpiWssizeHandshake      bool `json:"dpiWssizeHandshake"`      // Shrink TCP recv window during handshake, restore 1 MiB after
	DpiUdpBlobs             bool `json:"dpiUdpBlobs"`             // Extended STUN/DTLS/QUIC+udplen priming blobs for OpenVPN-UDP
	NewTspuBypass           bool `json:"newTspuBypass"`           // Unified Track A ("Новый обход ТСПУ": A1-A5 Chameleon-Split)
	AutoDetectBlocks         bool                  `json:"autoDetectBlocks"`         // Opt-in 2-step DomainBlockCache (OFF by default, disabled in Global/Multi-Hop)
	EnableWarpFastLayer      bool                  `json:"enableWarpFastLayer"`      // Cloudflare WARP/MASQUE as secondary FAST lane (never StrictClean/MultiHop)
	EnableCommunityAutoScan  bool                  `json:"enableCommunityAutoScan"`  // Silent background VLESS/Hysteria2 discovery after pool startup
	EnableRUWhitelistSources bool                  `json:"enableRuWhitelistSources"` // Include RU mobile whitelist VLESS/HY2 feeds in silent scan
	WhitelistLadderEnabled   bool                  `json:"whitelistLadderEnabled"`   // Escalate SoftEther/WARP -> WebTunnel/XHTTP -> TURN -> DNSTT when blocked
	AntiAIPadding            bool                  `json:"antiAiPadding"`            // Pure-Go anti-AI timing/padding defense (OFF by default in speed mode)
	Filter                   catalog.FilterOptions `json:"filter"`
	Routing                  split.Config          `json:"routing"`
}

// DefaultConfig returns sensible production defaults.
func DefaultConfig() Config {
	return Config{
		GatewayPort:            17890,
		SlotBasePort:           17891,
		TVRemotePort:           17899,
		MaxSlots:               8,
		KillSwitch:             true,
		BlockQUIC:              true,
		DNSServers:             []string{"1.1.1.1", "8.8.8.8"},
		TargetProbeURL:         "https://www.google.com/generate_204",
		AutoRefreshMinutes:     45,
		DeadPeerDetection:      true,
		ShadowYTAutoHeal:       true,
		DNSStripHTTPSECH:       true,
		DNSHedgedRace:          true,
		DNSUseDHCPForDirect:    true,
		PreferUDPForVoiceGames: true,
		EarlyByteFailover:      true,
		LiveSpeedEWMA:          true,
		InSessionRekey:         true,
		UseFakeIP:              true,
		DPIDirectFastLane:      false,
		SoftEtherSSLVPN:            true,
		SoftEtherMultiTCP:          4,
		SoftEtherUDPAccel:          true,
		TunFastPathNAT:             true,
		MultiHop:                false,
		StrictMultiHop:          false,
		StrictEncryptedDNS:      false,
		GeoMatchedDNS:           true,
		BlockWebRTCStun:         false,
		BlockLocalProbes:        false,
		AutoRotateMinutes:       0,
		StrictGoldExitOnly:      false,
		TransportMasking:        true,
		StealthTCPFingerprint:   true,
		SanitizeProxyHeaders:    true,
		DpiTlsRecordSplit:       true,
		DpiCircularOrchestrator: true,
		DpiWssizeHandshake:      true,
		DpiUdpBlobs:             true,
		NewTspuBypass:           true,
		AutoDetectBlocks:         false,
		EnableWarpFastLayer:      true,
		EnableCommunityAutoScan:  true,
		EnableRUWhitelistSources: true,
		WhitelistLadderEnabled:   true,
		AntiAIPadding:            false,
		Filter: catalog.FilterOptions{
			ExcludeTsukuba:    true,
			IncludeUDP:        true,
			ExcludedCountries: []string{"RU", "CN", "IR", "KP"},
		},
		Routing: split.Config{
			Mode:                   split.ModeSmartSplit,
			LoadBalanceMode:        split.LoadBalanceAggressive,
			BypassLAN:              true,
			BypassRUDomains:        true,
			ProxyAIServices:        true,
			ProxyStreaming:         true,
			ProxySocial:            true,
			BlockAds:               true,
			PrivacyTelemetryShield: true,
			SmartTierRouting:       true,
		},
	}
}

// LogLine is a structured log entry streamed into the ring buffer for Diagnostics UI.
type LogLine struct {
	Timestamp int64  `json:"ts"`
	Level     string `json:"level"`
	Component string `json:"component"`
	Message   string `json:"message"`
}

// LeakTestResult reports a live anonymity, DNS/WebRTC/Multi-Hop & 5-oracle self-test through the active gateway.
type LeakTestResult struct {
	Success                bool                     `json:"success"`
	Error                  string                   `json:"error,omitempty"`
	ExitIP                 string                   `json:"exitIp"`
	Country                string                   `json:"country"`
	CountryCode            string                   `json:"countryCode"`
	City                   string                   `json:"city"`
	ISP                    string                   `json:"isp"`
	ASN                    string                   `json:"asn"`
	LatencyMs              int                      `json:"latencyMs"`
	Reputation             scanner.ReputationReport `json:"reputation"`
	MultiHopActive         bool                     `json:"multiHopActive"`
	EntryIP                string                   `json:"entryIp,omitempty"`
	EntryCountryCode       string                   `json:"entryCountryCode,omitempty"`
	HopChain               string                   `json:"hopChain,omitempty"`
	EncryptedDNSVerified   bool                     `json:"encryptedDnsVerified"`
	VerifiedDoTSNI         string                   `json:"verifiedDotSni,omitempty"`
	DoTLatencyMs           int                      `json:"dotLatencyMs,omitempty"`
	IPv6Blocked            bool                     `json:"ipv6Blocked"`
	WebRTCStunBlocked      bool                     `json:"webrtcStunBlocked"`
	KillSwitchArmed        bool                     `json:"killSwitchArmed"`
	ZeroDirectBypass       bool                     `json:"zeroDirectBypass"`
	DomainIsolationActive  bool                     `json:"domainIsolationActive"`
	TransportMaskingActive bool                     `json:"transportMaskingActive"`
	StealthTCPActive       bool                     `json:"stealthTcpActive,omitempty"`
	GeoMatchedDNSActive    bool                     `json:"geoMatchedDnsActive,omitempty"`
	TunnelMTU              int                      `json:"tunnelMtu,omitempty"`
	ExitPTR                string                   `json:"exitPtr,omitempty"`
	PTRSuspicious          bool                     `json:"ptrSuspicious,omitempty"`
	OpenVPNPorts           []int                    `json:"openVpnPorts,omitempty"`
	ExitTimezone           string                   `json:"exitTimezone,omitempty"`
	ExitUTCOffsetSec       int                      `json:"exitUtcOffsetSec,omitempty"`
	LocalUTCOffsetSec      int                      `json:"localUtcOffsetSec,omitempty"`
	TimezoneMismatch       bool                     `json:"timezoneMismatch,omitempty"`
	PrivacyScore           int                      `json:"privacyScore"`
	PrivacyGrade           string                   `json:"privacyGrade,omitempty"`
	Checks                 []PrivacyCheckItem       `json:"checks,omitempty"`
	TestedAtUnix           int64                    `json:"testedAtUnix"`
}

// Snapshot is the complete real-time telemetry state consumed by Android UI & TV Web Companion.
type Snapshot struct {
	Running         bool                     `json:"running"`
	TunAttached     bool                     `json:"tunAttached"`
	Scanning        bool                     `json:"scanning"`
	ConnectionStage string                   `json:"connectionStage"` // disconnected|starting|catalog|pinging|probing|connecting_slot|connected|error|stopping
	StatusText      string                   `json:"statusText"`
	LastError       string                   `json:"lastError"`
	ErrorCategory   string                   `json:"errorCategory,omitempty"` // ""|no_internet|catalog_blocked|ports_blocked|nodes_dead
	UserHint        string                   `json:"userHint"`
	CatalogCount    int                      `json:"catalogCount"`
	ReachableCount  int                      `json:"reachableCount"`
	ProbedCount     int                      `json:"probedCount"`
	GoldCount       int                      `json:"goldCount"`
	SilverCount     int                      `json:"silverCount"`
	FastCount       int                      `json:"fastCount"`
	GatewayAddr     string                   `json:"gatewayAddr"`
	LANShareAddr    string                   `json:"lanShareAddr,omitempty"`
	TVRemoteURL     string                   `json:"tvRemoteUrl,omitempty"`
	UsedMirror      string                   `json:"usedMirror,omitempty"`
	PrimarySlot     int                      `json:"primarySlot"`
	HealthySlots    int                      `json:"healthySlots"`
	MaxSlots        int                      `json:"maxSlots"`
	Slots           []pool.SlotState         `json:"slots"`
	ProbedNodes     []scanner.ProbedNode     `json:"probedNodes"`
	ScanProgress    scanner.ProgressEvent    `json:"scanProgress"`
	TotalTxBytes    uint64                   `json:"totalTxBytes"`
	TotalRxBytes    uint64                   `json:"totalRxBytes"`
	TxBytesPerSec   uint64                   `json:"txBytesPerSec"`
	RxBytesPerSec   uint64                   `json:"rxBytesPerSec"`
	ActiveConns     int64                    `json:"activeConns"`
	ProxiedConns    uint64                   `json:"proxiedConns"`
	DirectConns     uint64                   `json:"directConns"`
	BlockedConns    uint64                   `json:"blockedConns"`
	TotalFailovers  uint64                   `json:"totalFailovers"`
	StallHeals      int                      `json:"stallHeals,omitempty"`
	HedgedWins      uint64                   `json:"hedgedWins,omitempty"`
	DPIStrategy     string                   `json:"dpiStrategy,omitempty"`
	NetworkType     string                   `json:"networkType,omitempty"`
	DeviceProfile   string                   `json:"deviceProfile,omitempty"`
	YouTubeStatus   string                   `json:"youtubeStatus,omitempty"` // ""|fast_pool|hunting|ad_free|turbo
	YouTubeSlot     int                      `json:"youtubeSlot"`
	YouTubeShadow   bool                     `json:"youtubeShadow,omitempty"`
	YouTubeExitIP   string                   `json:"youtubeExitIp,omitempty"`
	YouTubeCountry  string                   `json:"youtubeCountryCode,omitempty"`
	YouTubeSpeed     int                         `json:"youtubeSpeedKbps,omitempty"`
	YouTubeLatency   int                         `json:"youtubeLatencyMs,omitempty"`
	MultiHopEnabled  bool                        `json:"multiHopEnabled,omitempty"`
	MultiHopActive   bool                        `json:"multiHopActive,omitempty"`
	MultiHopCircuits []pool.MultiHopCircuitState `json:"multiHopCircuits,omitempty"`
	PrivacyScore     int                         `json:"privacyScore,omitempty"`
	PrivacyGrade     string                      `json:"privacyGrade,omitempty"`
	IdentityEpoch     uint64                      `json:"identityEpoch,omitempty"`
	DpiDesyncStrategy string                      `json:"dpiDesyncStrategy,omitempty"`
	NetProbeSummary   string                      `json:"netProbeSummary,omitempty"`
	ActiveAdaptation     string                       `json:"activeAdaptation,omitempty"`
	WhitelistStage       string                       `json:"whitelistStage,omitempty"`
	CommunityAliveCount  int                          `json:"communityAliveCount,omitempty"`
	AdblockRulesCount    int                          `json:"adblockRulesCount,omitempty"`
	SubscriptionStatuses []catalog.SubscriptionStatus `json:"subscriptionStatuses,omitempty"`
	DownloadState        *downloader.State            `json:"downloadState,omitempty"`
	Blacklist         []catalog.BlacklistEntry    `json:"blacklist"`
	Logs            []LogLine                `json:"logs"`
	UptimeSeconds   int64                    `json:"uptimeSeconds"`
	LastScanUnix    int64                    `json:"lastScanUnix"`
}

// NotificationSummary is a compact (~250-byte) status payload for background Android notification updates,
// avoiding full 100 KB EngineSnapshot serialization/parsing when the UI is not visible.
type NotificationSummary struct {
	Running            bool   `json:"running"`
	Scanning           bool   `json:"scanning"`
	HealthySlots       int    `json:"healthySlots"`
	MaxSlots           int    `json:"maxSlots"`
	StatusText         string `json:"statusText"`
	ActiveCountryCode  string `json:"activeCountryCode"`
	ActiveExitIP       string `json:"activeExitIp"`
	ActiveTier         string `json:"activeTier"`
	ActiveCleanOracles int    `json:"activeCleanOracles"`
	RxBytesPerSec      uint64 `json:"rxBytesPerSec"`
	TxBytesPerSec      uint64 `json:"txBytesPerSec"`
	ReachableCount     int    `json:"reachableCount"`
	CatalogCount       int    `json:"catalogCount"`
	GoldCount          int    `json:"goldCount"`
}

func minHealthyShadowKbps(deviceProfile string) int {
	if strings.EqualFold(strings.TrimSpace(deviceProfile), "tv") {
		return 4500
	}
	return 2200
}

func shadowCacheHardFloorKbps(deviceProfile string) int {
	if strings.EqualFold(strings.TrimSpace(deviceProfile), "tv") {
		return 2500
	}
	return 1400
}

func shouldAcceptCachedShadowKbps(deviceProfile string, liveKbps, bestMainSpeedKbps int) bool {
	if liveKbps <= 0 {
		return false
	}
	if liveKbps >= minHealthyShadowKbps(deviceProfile) {
		return true
	}
	// Accept an ad-free cached relay below ideal target when it clears the hard floor
	// AND is already at least as fast as the best healthy main slot (avoids 90s re-hunt loops).
	return liveKbps >= shadowCacheHardFloorKbps(deviceProfile) && bestMainSpeedKbps > 0 && liveKbps >= bestMainSpeedKbps
}

// shadowHealCooldownSec applies true exponential backoff after consecutive empty YouTube hunts
// (up to 45 min on repeated misses) so neither phones nor low-RAM TVs burn CPU/battery every 10 minutes.
func shadowHealCooldownSec(lowRam bool, failStreak int32) int64 {
	if lowRam {
		switch {
		case failStreak <= 0:
			return 240
		case failStreak == 1:
			return 480
		case failStreak == 2:
			return 900
		case failStreak == 3:
			return 1800
		default:
			return 2700
		}
	}
	switch {
	case failStreak <= 0:
		return 90
	case failStreak == 1:
		return 240
	case failStreak == 2:
		return 900
	case failStreak == 3:
		return 1800
	default:
		return 2700
	}
}

// isPoolQualityDegraded detects when all healthy slots are stuck on low-tier BRONZE or
// severely slow/high-latency tunnels (e.g. after recovering from an offline gap).
func isPoolQualityDegraded(states []pool.SlotState) (bool, string) {
	healthyCnt := 0
	cleanHighTier := 0
	fastGood := 0
	bestSpeed := 0
	bestPing := 1 << 30
	for _, st := range states {
		if !st.Healthy {
			continue
		}
		healthyCnt++
		tier := strings.ToUpper(strings.TrimSpace(st.Tier))
		if tier == "GOLD" || tier == "SILVER" {
			cleanHighTier++
		} else if tier == "FAST" && st.SpeedKbps >= 1800 {
			fastGood++
		}
		if st.SpeedKbps > bestSpeed {
			bestSpeed = st.SpeedKbps
		}
		if st.LatencyMs > 0 && st.LatencyMs < bestPing {
			bestPing = st.LatencyMs
		}
	}
	if healthyCnt == 0 {
		return false, ""
	}
	if cleanHighTier == 0 && fastGood == 0 {
		return true, fmt.Sprintf("0 GOLD/SILVER среди %d слотов", healthyCnt)
	}
	if bestSpeed > 0 && bestSpeed < 1500 {
		return true, fmt.Sprintf("макс. скорость пула %d кбит/с (<1500)", bestSpeed)
	}
	if bestPing < (1<<30) && bestPing > 900 {
		return true, fmt.Sprintf("мин. пинг пула %d мс (>900)", bestPing)
	}
	return false, ""
}

// Engine is the master ResiGate VPN controller.
type Engine struct {
	mu              sync.RWMutex
	cfg             Config
	running         bool
	scanning        bool
	connectionStage string
	statusText      string
	lastError       string
	errorCategory   string
	userHint        string
	startedAt       time.Time
	lastScanAt      time.Time
	usedMirror      string
	tvRemoteURL     string
	dpiStrategy     string
	networkType     string
	deviceProfile   string
	screenOn        bool
	deviceOnline    atomic.Bool

	ytHunting           atomic.Bool
	ytTriggeredByUser   atomic.Bool
	ytLastHunt          atomic.Int64
	ytHuntFailStreak    atomic.Int32
	ytHuntCancel        context.CancelFunc
	lastZeroRecover     atomic.Int64
	lastQualityHealUnix atomic.Int64
	lastWakeupMs        atomic.Int64
	pendingRefresh      atomic.Bool
	powerWakeCh         chan struct{}

	netProbeMu       sync.RWMutex
	lastNetProbe     scanner.NetProbeReport
	lastNetProbeUnix atomic.Int64
	netProbeRunning  atomic.Bool
	scanFailStreak   atomic.Int32
	scanRetryPending atomic.Bool

	catalogCount   int
	reachableCount int
	probedCount    int
	goldCount      int
	silverCount    int
	fastCount      int

	blacklist   *catalog.Blacklist
	reliability *ReliabilityStore
	router      *split.Router
	blockCache  *split.DomainBlockCache
	dlMgr       *downloader.Manager
	pool        *pool.Pool
	gateway     *gateway.Gateway
	tun         *tunbridge.Bridge

	whitelistStage    atomic.Value
	ladder            *transport.WhitelistLadder
	antiAI            *transport.AntiAIPaddingMachine
	modularOnceMu       sync.Mutex
	bootstrappedURIs    string
	bootstrappedWGConfs string
	warpBootstrapping   atomic.Bool
	warpRegenMu         sync.Mutex
	warpFailedEndpoints []string
	warpRegenStreak     atomic.Int32
	warpLastRegenUnix   atomic.Int64
	communityMu        sync.RWMutex
	communityCancel    context.CancelFunc
	communityRunning   atomic.Bool
	communityAlive     atomic.Int32
	subStatuses        []catalog.SubscriptionStatus
	indexCommunityURIs []catalog.ProxyCandidate

	probedNodes       []scanner.ProbedNode
	probedNodesUI     []scanner.ProbedNode
	probedNodesUIHead *scanner.ProbedNode
	scanProgress      scanner.ProgressEvent

	logMu sync.Mutex
	logs  []LogLine

	txPerSec uint64
	rxPerSec uint64
	prevTx   uint64
	prevRx   uint64

	ctx            context.Context
	cancel         context.CancelFunc
	scanCancel     context.CancelFunc
	explorerCancel context.CancelFunc
	scanGen        uint64
	scanStartedAt  time.Time
}

// New creates a new unstarted Engine.
func New() *Engine {
	e := &Engine{
		cfg:             DefaultConfig(),
		connectionStage: "disconnected",
		statusText:      "Отключено",
		screenOn:        true,
		powerWakeCh:     make(chan struct{}, 1),
		blockCache:      split.NewDomainBlockCache(),
		dlMgr:           downloader.NewManager(),
		ladder:          transport.NewWhitelistLadder(true),
		antiAI:          transport.NewAntiAIPaddingMachine(false),
		logs:            make([]LogLine, 0, 400),
	}
	e.deviceOnline.Store(true)
	e.whitelistStage.Store("normal")
	return e
}

func effectiveAutoDetectBlocks(cfg Config) bool {
	return cfg.AutoDetectBlocks && !cfg.MultiHop && !cfg.StrictMultiHop && cfg.Routing.Mode == split.ModeSmartSplit
}

func (e *Engine) setProbedNodesLocked(nodes []scanner.ProbedNode) {
	e.probedNodes = nodes
	e.probedCount = len(nodes)
	e.goldCount, e.silverCount, e.fastCount = countTiers(nodes)
	if len(nodes) == 0 {
		e.probedNodesUI = nil
		e.probedNodesUIHead = nil
		return
	}
	ui := make([]scanner.ProbedNode, len(nodes))
	copy(ui, nodes)
	for i := range ui {
		ui[i].Candidate.OVPNBase64 = ""
		ui[i].Candidate.OVPNRaw = nil
		ui[i].Candidate.ProxyURI = ""
	}
	e.probedNodesUI = ui
	e.probedNodesUIHead = &nodes[0]
}

func (e *Engine) addLog(level, component, msg string) {
	e.logMu.Lock()
	entry := LogLine{
		Timestamp: time.Now().UnixMilli(),
		Level:     level,
		Component: component,
		Message:   msg,
	}
	if len(e.logs) >= 400 {
		e.logs = append(e.logs[1:], entry)
	} else {
		e.logs = append(e.logs, entry)
	}
	e.logMu.Unlock()
	emitPlatformLog(level, component, msg)
}

// Start initializes Android DNS, warm node cache, router, blacklist, multi-slot pool,
// unified gateway, auto-heal, and launches streaming fast-connect discovery.
func (e *Engine) Start(cfg Config) error {
	initAndroidDNS()

	e.mu.Lock()
	if e.running {
		e.mu.Unlock()
		return e.UpdateConfig(cfg)
	}
	cfg = normalizeConfig(cfg)
	if cfg.DataDir != "" {
		cfg.Filter.CachePath = filepath.Join(cfg.DataDir, "catalog_cache.csv")
	}
	e.cfg = cfg

	blPath := ""
	relPath := ""
	if cfg.DataDir != "" {
		blPath = filepath.Join(cfg.DataDir, "blacklist.json")
		relPath = filepath.Join(cfg.DataDir, "node_stats.json")
	}
	bl := catalog.NewBlacklist(blPath)
	rel := NewReliabilityStore(relPath)
	e.blacklist = bl
	e.reliability = rel
	e.router = split.NewRouter(cfg.Routing)
	if e.dpiStrategy == "" {
		e.dpiStrategy = ovpn.DPIStrategySplit3Delay
	}
	if nt := strings.ToLower(strings.TrimSpace(cfg.NetworkType)); nt != "" {
		e.networkType = nt
	}
	if e.networkType == "" {
		e.networkType = "wifi"
	}
	effProf := strings.ToLower(strings.TrimSpace(cfg.DeviceProfile))
	if effProf != "tv" {
		if e.networkType == "cellular" {
			effProf = "cellular"
		} else {
			effProf = "wifi"
		}
	}
	e.deviceProfile = effProf
	e.screenOn = true

	dnsAddrs := parseDNSAddrs(cfg.DNSServers)
	ovpn.SetRuntimeTunnelFlags(cfg.DeadPeerDetection, cfg.InSessionRekey, cfg.SoftEtherSSLVPN, cfg.SoftEtherMultiTCP)
	ovpn.SetSoftEtherUDPAccelEnabled(cfg.SoftEtherUDPAccel)
	applyRuntimeNetworkProfile(effProf, nil)
	ovpn.SetDesyncRuntimeFlags(cfg.DpiTlsRecordSplit, cfg.DpiCircularOrchestrator, cfg.DpiWssizeHandshake, cfg.DpiUdpBlobs, cfg.TransportMasking, cfg.StealthTCPFingerprint)
	ovpn.SetChameleonBypassEnabled(cfg.NewTspuBypass)

	ctx, cancel := context.WithCancel(context.Background())
	e.ctx = ctx
	e.cancel = cancel

	var gw *gateway.Gateway
	p := pool.New(pool.Config{
		MaxSlots:         cfg.MaxSlots,
		BasePort:         cfg.SlotBasePort,
		DNSServers:       dnsAddrs,
		Blacklist:        bl,
		DeviceProfile:    effProf,
		LowRAMMode:       cfg.LowRAMMode,
		ScreenOn:         e.screenOn,
		YouTubeNoAds:     cfg.Routing.YouTubeNoAds,
		SmartTierRouting: cfg.Routing.SmartTierRouting,
		OnLog:            e.addLog,
		OnSlotProxy: func(ln net.Listener, slotIdx int) {
			if gw != nil {
				gw.ServeSingleSlot(ln, slotIdx)
			}
		},
		OnSlotOutcome: func(cand catalog.Candidate, exitIP string, ok bool, latencyMs, speedKbps int) {
			if rel != nil {
				rel.Record(cand.Endpoint(), exitIP, ok, latencyMs, speedKbps)
			}
		},
		OnSlotUptime: func(endpoint string, uptimeSecs uint64) {
			if rel != nil {
				rel.RecordSessionUptime(endpoint, uptimeSecs)
			}
		},
		OnSlotClosed: func(slotIdx int) {
			if gw != nil {
				gw.CloseSlotConns(slotIdx)
			}
			e.mu.RLock()
			tb := e.tun
			e.mu.RUnlock()
			if tb != nil {
				tb.InvalidateSlot(slotIdx)
			}
		},
		OnWarpSlotDied: func(endpoint, transportKind, reason string) {
			go e.handleWarpSlotDied(endpoint, transportKind, reason)
		},
		OnZeroHealthy: func() {
			go e.recoverFromZeroHealthySlots()
		},
	})
	gw = gateway.New(gateway.Config{
		Pool:            p,
		Router:          e.router,
		KillSwitch:      cfg.KillSwitch,
		LoadBalanceMode: cfg.Routing.LoadBalanceMode,
		OnLog:           e.addLog,
		OnYouTubeHost: func(host string) {
			e.NotifyYouTubeActive(host)
		},
	})
	gw.SetNetworkProfile(effProf)
	if e.blockCache == nil {
		e.blockCache = split.NewDomainBlockCache()
	}
	e.blockCache.SetEnabled(effectiveAutoDetectBlocks(cfg))
	gw.SetBlockCache(e.blockCache)
	p.SetDeviceOnline(e.deviceOnline.Load())
	speedPriority := strings.EqualFold(cfg.Routing.LoadBalanceMode, split.LoadBalanceAggressive) && !cfg.MultiHop && !cfg.StrictMultiHop && !cfg.StrictGoldExitOnly
	p.SetSpeedPriority(speedPriority)
	p.SetFeatureFlags(cfg.LiveSpeedEWMA, cfg.PreferUDPForVoiceGames, cfg.DeadPeerDetection)
	p.SetPrivacyFlags(cfg.MultiHop, cfg.StrictMultiHop, cfg.StrictGoldExitOnly)
	gw.SetFeatureFlags(cfg.EarlyByteFailover, cfg.DPIDirectFastLane, cfg.DirectDNSServer)
	gw.SetSanitizeProxyHeaders(cfg.SanitizeProxyHeaders)

	bindHost := "127.0.0.1"
	if cfg.AllowLANShare {
		bindHost = "0.0.0.0"
	}
	bindAddr := fmt.Sprintf("%s:%d", bindHost, cfg.GatewayPort)
	if err := gw.ListenAndServe(bindAddr); err != nil {
		// Retry on ephemeral loopback if custom port was occupied.
		if err2 := gw.ListenAndServe("127.0.0.1:0"); err2 != nil {
			cancel()
			_ = p.Close()
			e.lastError = "Не удалось открыть локальный шлюз: " + err.Error()
			e.connectionStage = "error"
			e.mu.Unlock()
			return fmt.Errorf("engine: start gateway: %w", err)
		}
	}

	e.pool = p
	e.gateway = gw
	e.running = true
	e.startedAt = time.Now()
	e.lastZeroRecover.Store(e.startedAt.Unix())
	e.lastError = ""
	e.errorCategory = ""
	e.connectionStage = "starting"
	e.statusText = "Запуск ядра и поиск резидентных узлов..."
	e.userHint = "Проверяем сохранённые быстрые узлы и загружаем свежий каталог VPNGate."
	e.catalogCount = 0
	e.reachableCount = 0
	e.probedCount = 0
	e.goldCount = 0
	e.silverCount = 0
	startNetType := e.networkType
	e.mu.Unlock()

	p.StartAutoHeal()
	go e.bandwidthLoop(ctx)
	go e.autoRotateIdentityLoop(ctx)
	if cfg.AutoRefreshMinutes > 0 {
		go e.periodicRefreshLoop(ctx, time.Duration(cfg.AutoRefreshMinutes)*time.Minute)
	}

	e.scanFailStreak.Store(0)
	e.addLog("INFO", "engine", fmt.Sprintf("Ядро ResiGate запущено (шлюз=%s слотов=%d multiTcp=%d lowRam=%v killSwitch=%v)", gw.ListenAddr(), cfg.MaxSlots, cfg.SoftEtherMultiTCP, cfg.LowRAMMode, cfg.KillSwitch))
	if effProf == "cellular" {
		e.addLog("INFO", "engine", "Профиль мобильной сети (LTE/4G): UDP≤1340 B, MSS≤1232, TCP-таймаут 3.0 с/8.0 с, DNS-hedge 260 мс, keepalive 4.5 с")
	}

	if !e.deviceOnline.Load() {
		e.mu.Lock()
		e.errorCategory = "no_internet"
		e.connectionStage = "error"
		e.lastError = "На устройстве отсутствует подключение к интернету"
		e.statusText = "Нет интернета на устройстве"
		e.userHint = "Проверьте Wi-Fi или мобильную передачу данных (авиарежим, баланс, сигнал). Узлы VPN начнут подключаться сразу после появления сети."
		e.mu.Unlock()
	}

	// Warm fast-connect: race top cached / Ed25519-signed index endpoints concurrently so Slot 0 comes up in <1.5s,
	// immediately prewarming Telegram/YouTube/Android DNS paths while live discovery runs!
	cachedNodes := e.loadWarmNodes(cfg)
	if idxNodes := e.loadSignedIndexNodes(cfg); len(idxNodes) > 0 {
		seenEP := make(map[string]struct{}, len(cachedNodes)+len(idxNodes))
		for _, n := range cachedNodes {
			seenEP[n.Candidate.Endpoint()] = struct{}{}
		}
		for _, n := range idxNodes {
			if _, dup := seenEP[n.Candidate.Endpoint()]; !dup {
				seenEP[n.Candidate.Endpoint()] = struct{}{}
				cachedNodes = append(cachedNodes, n)
			}
		}
	}
	if len(cachedNodes) > 0 {
		if speedPriority {
			sortWarmNodesForSpeedPriority(cachedNodes)
		}
		e.mu.Lock()
		e.setProbedNodesLocked(cachedNodes)
		e.connectionStage = "connecting_slot"
		e.statusText = fmt.Sprintf("Быстрый старт: подключаем проверенный кэш (%d узлов)...", len(cachedNodes))
		e.userHint = "Параллельный старт проверенных узлов для мгновенного запуска мессенджеров и видео."
		e.mu.Unlock()
		e.addLog("INFO", "engine", fmt.Sprintf("Загружено %d свежих узлов из кэша — параллельная гонка быстрого старта", len(cachedNodes)))
		raceCount := 12
		raceConc := 8
		if effProf == "cellular" && cfg.NewTspuBypass {
			// Track A5: avoid simultaneous mobile CGNAT SYN shock by racing top 6 warm endpoints at 4 concurrency.
			raceCount = 6
			raceConc = 4
		}
		if len(cachedNodes) < raceCount {
			raceCount = len(cachedNodes)
		}
		p.SeedCandidates(cachedNodes)
		p.RaceWarmCandidates(cachedNodes[:raceCount], raceConc, e.warmCriticalPaths)
	}
	e.ladder.SetEnabled(cfg.WhitelistLadderEnabled)
	e.ladder.ResetNormal()
	e.SetWhitelistStage("normal")
	e.antiAI.SetEnabled(cfg.AntiAIPadding && !cfg.LowRAMMode)
	e.launchNetProbeAsync(ctx, cfg, startNetType, cachedNodes, true)
	go e.bootstrapModularTransports(ctx, cfg)
	go e.startSilentCommunityScanner(ctx, cfg, false)
	go e.initDynamicAdblockAsync(ctx, cfg)

	if effProf == "cellular" && cfg.NewTspuBypass && len(cachedNodes) > 0 {
		// Give warm LTE endpoints a brief head-start before launching the catalog TCP sweep.
		go func() {
			tm := time.NewTimer(1200 * time.Millisecond)
			defer tm.Stop()
			select {
			case <-ctx.Done():
				return
			case <-tm.C:
				e.TriggerScan()
			}
		}()
	} else {
		go e.TriggerScan()
	}
	if cfg.Routing.ProxyStreaming && cfg.Routing.YouTubeNoAds {
		go e.warmShadowYouTubeDelayed(ctx)
	}
	return nil
}

// AttachTun binds an Android VpnService TUN file descriptor to the live engine without
// holding e.mu across bridge startup or teardown (eliminating Shutdown/Snapshot deadlocks).
func (e *Engine) AttachTun(tunFD, mtu int) error {
	e.mu.Lock()
	if !e.running || e.gateway == nil || e.pool == nil {
		e.mu.Unlock()
		tunbridge.CloseFD(tunFD)
		return errors.New("ядро VPN не запущено")
	}
	old := e.tun
	e.tun = nil
	cfg := e.cfg
	gw := e.gateway
	p := e.pool
	rtr := e.router
	e.mu.Unlock()

	if old != nil {
		_ = old.Close()
	}

	dnsServer := "1.1.1.1:53"
	if len(cfg.DNSServers) > 0 && strings.TrimSpace(cfg.DNSServers[0]) != "" {
		dnsServer = strings.TrimSpace(cfg.DNSServers[0])
	}
	bridge, err := tunbridge.Start(tunbridge.Config{
		TunFD:      tunFD,
		MTU:        mtu,
		DNSServer:  dnsServer,
		DNSServers: cfg.DNSServers,
		BlockQUIC:  cfg.BlockQUIC,
		KillSwitch: cfg.KillSwitch,
		Gateway:    gw,
		Pool:       p,
		Router:     rtr,
		OnLog:      e.addLog,
		OnYouTubeHost: func(host string) {
			e.NotifyYouTubeActive(host)
		},
	})
	if err != nil {
		return err
	}
	bridge.SetFeatureFlags(
		cfg.DNSStripHTTPSECH,
		cfg.DNSHedgedRace,
		cfg.DNSUseDHCPForDirect,
		cfg.UseFakeIP,
		cfg.TunFastPathNAT,
		cfg.DirectDNSServer,
	)
	bridge.SetPrivacyFlags(
		cfg.StrictEncryptedDNS,
		cfg.BlockWebRTCStun,
		cfg.BlockLocalProbes,
		cfg.GeoMatchedDNS,
	)
	e.mu.RLock()
	curProf := e.deviceProfile
	e.mu.RUnlock()
	bridge.SetNetworkProfile(curProf)

	e.mu.Lock()
	if !e.running {
		e.mu.Unlock()
		_ = bridge.Close()
		return errors.New("ядро VPN остановлено")
	}
	e.tun = bridge
	e.mu.Unlock()

	if _, _, healthy, _, _, _ := p.Snapshot(); healthy > 0 {
		e.warmCriticalPaths()
	}
	return nil
}

// DetachTun closes the Android TUN bridge without tearing down the gateway/pool.
func (e *Engine) DetachTun() {
	e.mu.Lock()
	bridge := e.tun
	e.tun = nil
	e.mu.Unlock()
	if bridge != nil {
		_ = bridge.Close()
		e.addLog("INFO", "engine", "Android TUN отключён")
	}
}

// UpdateConfig hot-reloads routing rules, DNS, countries, kill switch, QUIC blocking, pool size,
// and LAN share without dropping valid tunnels or restarting applications.
func (e *Engine) UpdateConfig(cfg Config) error {
	cfg = normalizeConfig(cfg)
	if cfg.DataDir != "" {
		cfg.Filter.CachePath = filepath.Join(cfg.DataDir, "catalog_cache.csv")
	}
	e.mu.Lock()
	prevLAN := e.cfg.AllowLANShare
	prevPort := e.cfg.GatewayPort
	prevSmartTier := e.cfg.Routing.SmartTierRouting
	prevBlockAds := e.cfg.Routing.BlockAds
	prevYTNoAds := e.cfg.Routing.YouTubeNoAds
	prevWarp := e.cfg.EnableWarpFastLayer
	prevCommScan := e.cfg.EnableCommunityAutoScan
	prevRUWL := e.cfg.EnableRUWhitelistSources
	prevSubsJSON, _ := json.Marshal(e.cfg.Filter.UserSubscriptions)
	nextSubsJSON, _ := json.Marshal(cfg.Filter.UserSubscriptions)
	subsChanged := string(prevSubsJSON) != string(nextSubsJSON)
	prevURIs := strings.Join(e.cfg.Filter.CustomProxyURIs, "|")
	nextURIs := strings.Join(cfg.Filter.CustomProxyURIs, "|")
	prevWGs := strings.Join(e.cfg.Filter.CustomWireGuardConfs, "|")
	nextWGs := strings.Join(cfg.Filter.CustomWireGuardConfs, "|")
	filterChanged := filterOptionsChanged(e.cfg.Filter, cfg.Filter)
	e.cfg = cfg
	effProf := strings.ToLower(strings.TrimSpace(cfg.DeviceProfile))
	if effProf != "tv" {
		if e.networkType == "cellular" {
			effProf = "cellular"
		} else {
			effProf = "wifi"
		}
	}
	e.deviceProfile = effProf
	screenOn := e.screenOn
	router := e.router
	gw := e.gateway
	p := e.pool
	tb := e.tun
	running := e.running
	prevScanCancel := e.scanCancel
	prevExplorerCancel := e.explorerCancel
	var probedCopy []scanner.ProbedNode
	if !prevSmartTier && cfg.Routing.SmartTierRouting {
		probedCopy = append([]scanner.ProbedNode(nil), e.probedNodes...)
	}
	e.mu.Unlock()

	dnsAddrs := parseDNSAddrs(cfg.DNSServers)
	ovpn.SetRuntimeTunnelFlags(cfg.DeadPeerDetection, cfg.InSessionRekey, cfg.SoftEtherSSLVPN, cfg.SoftEtherMultiTCP)
	ovpn.SetSoftEtherUDPAccelEnabled(cfg.SoftEtherUDPAccel)
	applyRuntimeNetworkProfile(effProf, tb)
	ovpn.SetDesyncRuntimeFlags(cfg.DpiTlsRecordSplit, cfg.DpiCircularOrchestrator, cfg.DpiWssizeHandshake, cfg.DpiUdpBlobs, cfg.TransportMasking, cfg.StealthTCPFingerprint)
	ovpn.SetChameleonBypassEnabled(cfg.NewTspuBypass)
	if isPrivacyNetProbeBlocked(cfg) {
		ovpn.SetUDPPathHealthy(true)
		e.netProbeMu.Lock()
		e.lastNetProbe = scanner.NetProbeReport{
			SkippedPrivacy: true,
			Summary:        "отключён в приватном режиме",
		}
		e.netProbeMu.Unlock()
	}

	if router != nil {
		router.Update(cfg.Routing)
	}
	blockAdsChanged := prevBlockAds != cfg.Routing.BlockAds
	ytNoAdsChanged := prevYTNoAds != cfg.Routing.YouTubeNoAds
	if (blockAdsChanged || ytNoAdsChanged) && tb != nil {
		tb.ClearDNSCache()
	}
	if running && blockAdsChanged && cfg.Routing.BlockAds && split.DynamicAdblockRuleCount() < 1000 {
		e.mu.RLock()
		engCtx := e.ctx
		e.mu.RUnlock()
		go e.initDynamicAdblockAsync(engCtx, cfg)
	}
	if p != nil {
		p.SetYouTubeNoAds(cfg.Routing.YouTubeNoAds)
	}
	if running && ytNoAdsChanged {
		if cfg.Routing.YouTubeNoAds {
			if p != nil {
				p.ResetYouTubePin(true)
			}
			e.addLog("INFO", "youtube", "Режим YouTube → Без рекламы (поиск лучшего сервера без рекламы)")
			go e.ForceYouTubeHunt()
		} else {
			if p != nil {
				p.ClearShadowYouTube()
				p.ResetYouTubePin(false)
			}
			if tb != nil {
				tb.FlushSlotNAT(pool.ShadowSlotIndex)
			}
			if gw != nil {
				gw.CloseSlotConns(pool.ShadowSlotIndex)
				gw.CloseYouTubeNonShadowConns()
			}
			e.addLog("INFO", "youtube", "Режим YouTube → 4K (максимальная скорость без теневого ограничения)")
		}
	}
	if e.ladder != nil {
		e.ladder.SetEnabled(cfg.WhitelistLadderEnabled)
		if !cfg.WhitelistLadderEnabled {
			e.SetWhitelistStage("normal")
		}
	}
	if e.antiAI != nil {
		e.antiAI.SetEnabled(cfg.AntiAIPadding && !cfg.LowRAMMode)
	}
	if e.blockCache != nil {
		e.blockCache.SetEnabled(effectiveAutoDetectBlocks(cfg))
	}
	needWarpBootstrap := cfg.EnableWarpFastLayer && !cfg.MultiHop && !cfg.StrictMultiHop && !cfg.StrictGoldExitOnly &&
		((!prevWarp) || (p != nil && !p.HasAnyWarpSlot() && !transport.IsWarpSkipped(time.Now())))
	if running && (prevURIs != nextURIs || prevWGs != nextWGs || needWarpBootstrap) {
		e.mu.RLock()
		engCtx := e.ctx
		e.mu.RUnlock()
		go e.bootstrapModularTransports(engCtx, cfg)
	}
	if running && (subsChanged || prevCommScan != cfg.EnableCommunityAutoScan || prevRUWL != cfg.EnableRUWhitelistSources) {
		e.mu.RLock()
		engCtx := e.ctx
		e.mu.RUnlock()
		if !cfg.EnableCommunityAutoScan && len(cfg.Filter.UserSubscriptions) == 0 {
			e.communityMu.Lock()
			if e.communityCancel != nil {
				e.communityCancel()
				e.communityCancel = nil
			}
			e.communityMu.Unlock()
		} else {
			go e.startSilentCommunityScanner(engCtx, cfg, subsChanged)
		}
	}
	if gw != nil {
		gw.SetBlockCache(e.blockCache)
		gw.SetKillSwitch(cfg.KillSwitch)
		gw.SetLoadBalanceMode(cfg.Routing.LoadBalanceMode)
		gw.SetNetworkProfile(effProf)
		gw.SetFeatureFlags(cfg.EarlyByteFailover, cfg.DPIDirectFastLane, cfg.DirectDNSServer)
		gw.SetSanitizeProxyHeaders(cfg.SanitizeProxyHeaders)
		if running && (prevLAN != cfg.AllowLANShare || prevPort != cfg.GatewayPort) {
			bindHost := "127.0.0.1"
			if cfg.AllowLANShare {
				bindHost = "0.0.0.0"
			}
			_ = gw.ListenAndServe(fmt.Sprintf("%s:%d", bindHost, cfg.GatewayPort))
		}
	}
	if p != nil {
		p.SetDNSServers(dnsAddrs)
		p.SetYouTubeNoAds(cfg.Routing.YouTubeNoAds)
		p.SetSmartTierRouting(cfg.Routing.SmartTierRouting)
		speedPriority := strings.EqualFold(cfg.Routing.LoadBalanceMode, split.LoadBalanceAggressive) && !cfg.MultiHop && !cfg.StrictMultiHop && !cfg.StrictGoldExitOnly
		p.SetSpeedPriority(speedPriority)
		p.SetFeatureFlags(cfg.LiveSpeedEWMA, cfg.PreferUDPForVoiceGames, cfg.DeadPeerDetection)
		p.SetPrivacyFlags(cfg.MultiHop, cfg.StrictMultiHop, cfg.StrictGoldExitOnly)
		p.SetPowerProfile(effProf, screenOn)
		p.SetLowRAMMode(cfg.LowRAMMode)
		p.Resize(cfg.MaxSlots)
		if filterChanged {
			p.PruneDisallowedCountries(cfg.Filter.AllowedCountries, cfg.Filter.ExcludedCountries)
		} else if !prevSmartTier && cfg.Routing.SmartTierRouting && len(probedCopy) > 0 {
			p.SetCandidates(probedCopy)
		}
	}
	if tb != nil {
		tb.SetBlockQUIC(cfg.BlockQUIC)
		tb.SetKillSwitch(cfg.KillSwitch)
		tb.SetDNSServers(cfg.DNSServers)
		tb.SetFeatureFlags(
			cfg.DNSStripHTTPSECH,
			cfg.DNSHedgedRace,
			cfg.DNSUseDHCPForDirect,
			cfg.UseFakeIP,
			cfg.TunFastPathNAT,
			cfg.DirectDNSServer,
		)
		tb.SetPrivacyFlags(
			cfg.StrictEncryptedDNS,
			cfg.BlockWebRTCStun,
			cfg.BlockLocalProbes,
			cfg.GeoMatchedDNS,
		)
	}
	if running && filterChanged {
		e.addLog("INFO", "engine", "Изменён фильтр стран/источников — запускаем свежее сканирование пула")
		if prevExplorerCancel != nil {
			prevExplorerCancel()
		}
		if prevScanCancel != nil {
			prevScanCancel()
		}
		go func() {
			time.Sleep(150 * time.Millisecond)
			e.TriggerScan()
		}()
	} else {
		e.addLog("INFO", "engine", "Настройки применены на лету без перезапуска")
	}
	return nil
}

func filterOptionsChanged(a, b catalog.FilterOptions) bool {
	return a.ExcludeTsukuba != b.ExcludeTsukuba ||
		a.IncludeUDP != b.IncludeUDP ||
		!stringSlicesEqualIgnoreOrder(a.AllowedCountries, b.AllowedCountries) ||
		!stringSlicesEqualIgnoreOrder(a.ExcludedCountries, b.ExcludedCountries) ||
		len(a.CustomOVPNProfiles) != len(b.CustomOVPNProfiles) ||
		len(a.MirrorURLs) != len(b.MirrorURLs)
}

func stringSlicesEqualIgnoreOrder(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ma := make(map[string]int, len(a))
	for _, s := range a {
		ma[strings.ToUpper(strings.TrimSpace(s))]++
	}
	for _, s := range b {
		k := strings.ToUpper(strings.TrimSpace(s))
		if ma[k] <= 0 {
			return false
		}
		ma[k]--
	}
	return true
}

func (e *Engine) SetTVRemoteURL(u string) {
	e.mu.Lock()
	e.tvRemoteURL = u
	e.mu.Unlock()
}

// TriggerScan runs the streaming 4-phase 5-oracle residential scanner.
// As soon as the FIRST clean node is discovered, OnNodeReady pushes it straight into Slot #1!
func (e *Engine) TriggerScan() {
	e.mu.Lock()
	if !e.running || e.scanning {
		e.mu.Unlock()
		return
	}
	e.scanning = true
	e.scanGen++
	myScanGen := e.scanGen
	e.scanStartedAt = time.Now()
	e.lastError = ""
	if e.connectionStage != "connected" {
		e.connectionStage = "catalog"
		e.statusText = "Шаг 1/4: загрузка каталога VPNGate..."
	}
	cfg := e.cfg
	bl := e.blacklist
	rel := e.reliability
	p := e.pool
	curDPI := e.dpiStrategy
	effProf := e.deviceProfile
	scanCtx, scanCancel := context.WithTimeout(e.ctx, 95*time.Second)
	e.scanCancel = scanCancel
	e.mu.Unlock()

	tcpWorkers := 80
	probeWorkers := 14
	tcpTimeout := 1800 * time.Millisecond
	probeTimeout := 10 * time.Second
	kaInterval := 3500 * time.Millisecond
	synPacingPerSec := 0
	synPacingBurst := 0
	interleaveSubnets := false
	var warmEndpoints map[string]bool
	if cfg.LowRAMMode {
		// Low-RAM Android TV (<= 2 GB): keep concurrent TLS handshakes tight to protect video decoder buffers.
		tcpWorkers = 40
		probeWorkers = 6
		kaInterval = 3500 * time.Millisecond
	} else if effProf == "tv" {
		tcpWorkers = 110
		probeWorkers = 20
		kaInterval = 3 * time.Second
	} else if effProf == "cellular" {
		// Cellular LTE/4G: avoid CGNAT/modem SYN floods and allow wider RTT margins (300-600ms).
		tcpWorkers = 28
		probeWorkers = 8
		tcpTimeout = 3000 * time.Millisecond
		probeTimeout = 13 * time.Second
		kaInterval = 4500 * time.Millisecond
		if cfg.NewTspuBypass {
			// Track A5: polite LTE token-bucket SYN pacer + /16 subnet interleaving + warm endpoint head-start.
			tcpWorkers = 12
			probeWorkers = 6
			synPacingPerSec = 6
			synPacingBurst = 6
			interleaveSubnets = true
			warmList := e.loadWarmNodes(cfg)
			if len(warmList) > 0 {
				warmEndpoints = make(map[string]bool, len(warmList))
				for _, wn := range warmList {
					if ep := wn.Candidate.Endpoint(); ep != "" {
						warmEndpoints[ep] = true
					}
				}
			}
			e.addLog("INFO", "scanner", fmt.Sprintf("Новый обход ТСПУ (LTE): SYN-пейсер %d/с (burst %d, %d воркеров) + перемешивание /16 (кэш: %d)",
				synPacingPerSec, synPacingBurst, tcpWorkers, len(warmEndpoints)))
		}
	}

	var remainingSweep []catalog.Candidate
	var remMu sync.Mutex

	defer func() {
		scanCancel()
		e.mu.Lock()
		if e.scanGen == myScanGen {
			e.scanning = false
			e.scanStartedAt = time.Time{}
		}
		e.mu.Unlock()
		if rel != nil {
			rel.Save()
		}
		if cfg.LowRAMMode {
			// Return transient scan handshake/buffer pages to Android kernel promptly on <=2 GB TVs.
			debug.FreeOSMemory()
		}
	}()

	nodes, mirror, err := scanner.Run(scanCtx, scanner.Config{
		Filter:             cfg.Filter,
		TargetURL:          cfg.TargetProbeURL,
		DPIStrategy:        curDPI,
		TCPWorkers:         tcpWorkers,
		ProbeWorkers:       probeWorkers,
		TCPTimeout:         tcpTimeout,
		ProbeTimeout:       probeTimeout,
		TargetSlots:        cfg.MaxSlots,
		KeepaliveInterval:  kaInterval,
		PreferNoAdsYouTube: cfg.Routing.YouTubeNoAds,
		AllowFastTier:      cfg.Routing.SmartTierRouting,
		SYNPacingPerSec:    synPacingPerSec,
		SYNPacingBurst:     synPacingBurst,
		InterleaveSubnets:  interleaveSubnets,
		WarmEndpoints:      warmEndpoints,
		GetNetProbe: func() *scanner.NetProbeReport {
			return e.currentNetProbeCopy(cfg)
		},
		DNSServers:         parseDNSAddrs(cfg.DNSServers),
		OnSweepRemaining: func(rem []catalog.Candidate) {
			remMu.Lock()
			remainingSweep = rem
			remMu.Unlock()
		},
		OnDPIStrategy: func(st string) {
			e.mu.Lock()
			e.dpiStrategy = st
			e.mu.Unlock()
			e.addLog("WARN", "scanner", fmt.Sprintf("Автокалибровка DPI-обхода → %s", st))
		},
		OnNodeReady: func(node scanner.ProbedNode, liveTun *ovpn.Tunnel) bool {
			// Immediately stream verified node into UI list, reliability store v2, & warm cache.
			if rel != nil && node.Reputation.Tier != "REJECTED" {
				rel.RecordWithDPI(node.Candidate.Endpoint(), node.ExitIP, true, node.TargetPingMs, node.SpeedKbps, node.DPIStrategy)
			}
			e.recordLiveProbedNode(cfg, node)
			if p != nil {
				var slotTun transport.TransportSlot
				if liveTun != nil {
					slotTun = liveTun
				}
				adopted := p.AdoptLiveTunnel(node, slotTun)
				if adopted {
					_, _, h, _, _, _ := p.Snapshot()
					if h == 1 {
						e.warmCriticalPaths()
					}
				}
				return adopted
			}
			return false
		},
		OnProgress: func(ev scanner.ProgressEvent) {
			e.mu.Lock()
			if !e.running || e.scanGen != myScanGen {
				e.mu.Unlock()
				return
			}
			e.scanProgress = ev
			if ev.CatalogCount > 0 {
				e.catalogCount = ev.CatalogCount
			}
			if ev.ReachableCount > 0 {
				e.reachableCount = ev.ReachableCount
			}
			if ev.ProbedCount > 0 {
				e.probedCount = ev.ProbedCount
			}
			if ev.GoldFound > 0 {
				e.goldCount = ev.GoldFound
			}
			if ev.SilverFound > 0 {
				e.silverCount = ev.SilverFound
			}
			switch ev.Phase {
			case 1:
				e.connectionStage = "catalog"
			case 2:
				e.connectionStage = "pinging"
			case 3, 4:
				e.connectionStage = "probing"
			}
			e.statusText = fmt.Sprintf("Шаг %d/4 (%s): %s", ev.Phase, ev.PhaseName, ev.Message)
			if ev.OracleViaTun {
				e.userHint = "Оператор ограничил прямой доступ к оракулам — проверка репутации автоматически переключена внутрь туннеля."
			} else if ev.ReachableCount > 0 {
				e.userHint = fmt.Sprintf("Доступно %d узлов из %d. Первый проверенный узел подключается автоматически.", ev.ReachableCount, ev.CatalogCount)
			}
			e.mu.Unlock()
			e.addLog("INFO", "scanner", fmt.Sprintf("[Ф%d] %s", ev.Phase, ev.Message))
		},
	}, bl)

	if err != nil {
		if errors.Is(err, context.Canceled) || scanCtx.Err() != nil {
			return
		}
		healthyNow := 0
		if p != nil {
			_, _, healthyNow, _, _, _ = p.Snapshot()
		}
		e.mu.Lock()
		if !e.running || scanCtx.Err() != nil {
			e.mu.Unlock()
			return
		}
		engCtx := e.ctx
		if healthyNow == 0 {
			e.lastError = err.Error()
			e.connectionStage = "error"
			e.errorCategory, e.statusText, e.userHint = classifyConnectionFailure(e.deviceOnline.Load(), err.Error(), e.catalogCount, e.reachableCount)
		}
		e.mu.Unlock()
		e.addLog("ERROR", "scanner", err.Error())
		streak := e.scanFailStreak.Add(1)
		e.scheduleScanRetry(engCtx, streak)
		return
	}

	usable := make([]scanner.ProbedNode, 0, len(nodes))
	for _, n := range nodes {
		if n.Reputation.Tier == "REJECTED" && !n.Candidate.IsCustom {
			continue
		}
		if n.Reputation.Tier == "FAST" && !cfg.Routing.SmartTierRouting && !n.Candidate.IsCustom {
			continue
		}
		usable = append(usable, n)
	}

	gold, silver, fastCnt := countTiers(nodes)
	udpCnt, seCnt := 0, 0
	for _, n := range usable {
		if strings.HasPrefix(strings.ToLower(n.DPIStrategy), "se_") {
			seCnt++
		} else if strings.EqualFold(n.Candidate.Proto, "udp") {
			udpCnt++
		}
	}
	e.mu.Lock()
	if !e.running || scanCtx.Err() != nil {
		e.mu.Unlock()
		return
	}
	if len(usable) > 0 {
		e.scanFailStreak.Store(0)
	}
	engCtxDone := e.ctx
	// Merge newly scanned nodes with any currently healthy cached nodes so UI never loses active slots.
	e.setProbedNodesLocked(mergeProbedNodes(e.probedNodes, nodes))
	e.usedMirror = mirror
	e.lastScanAt = time.Now()
	healthyNow := 0
	if p != nil {
		_, _, healthyNow, _, _, _ = p.Snapshot()
	}
	if len(usable) == 0 && healthyNow == 0 {
		e.connectionStage = "error"
		e.errorCategory, e.statusText, e.userHint = classifyConnectionFailure(e.deviceOnline.Load(), "timeout/dpi", e.catalogCount, e.reachableCount)
		e.lastError = e.statusText
	} else {
		e.errorCategory = ""
		if fastCnt > 0 && cfg.Routing.SmartTierRouting {
			e.statusText = fmt.Sprintf("Готово • найдено %d узлов (GOLD: %d, SILVER: %d, FAST: %d)", len(usable), gold, silver, fastCnt)
		} else {
			e.statusText = fmt.Sprintf("Готово • найдено %d рабочих узлов (GOLD: %d, SILVER: %d)", len(usable), gold, silver)
		}
		if mirror == "Локальный кэш каталога" {
			e.userHint = "Онлайн-зеркала были недоступны — использован сохранённый локальный каталог."
		} else {
			e.userHint = ""
		}
	}
	e.mu.Unlock()
	if len(usable) > 0 {
		e.addLog("INFO", "scanner", fmt.Sprintf("Итог скана: %d узлов (GOLD: %d, SILVER: %d, FAST: %d, UDP: %d, SE Multi-TCP: %d)",
			len(usable), gold, silver, fastCnt, udpCnt, seCnt))
	} else {
		streak := e.scanFailStreak.Add(1)
		e.scheduleScanRetry(engCtxDone, streak)
	}

	if len(usable) > 0 {
		e.mu.RLock()
		mergedCopy := append([]scanner.ProbedNode(nil), e.probedNodes...)
		e.mu.RUnlock()
		e.saveWarmNodes(cfg, mergedCopy)
		if p != nil {
			p.SetCandidates(usable)
		}
	}

	remMu.Lock()
	remCopy := append([]catalog.Candidate(nil), remainingSweep...)
	remMu.Unlock()
	if len(remCopy) > 0 {
		e.startBackgroundCountryExplorer(cfg, remCopy)
	}
}

// startBackgroundCountryExplorer probes underrepresented/rare countries at low concurrency (1-3 workers)
// after initial fast startup completes, expanding the live country catalog without disrupting active streams.
func (e *Engine) startBackgroundCountryExplorer(cfg Config, remaining []catalog.Candidate) {
	e.mu.Lock()
	if !e.running || e.ctx == nil || e.ctx.Err() != nil {
		e.mu.Unlock()
		return
	}
	if e.explorerCancel != nil {
		e.explorerCancel()
		e.explorerCancel = nil
	}
	rootCtx := e.ctx
	p := e.pool
	bl := e.blacklist
	curDPI := e.dpiStrategy
	effProf := e.deviceProfile
	existingByCC := make(map[string]int, 32)
	existingExit := make(map[string]struct{}, len(e.probedNodes))
	for _, n := range e.probedNodes {
		if n.Reputation.Tier != "REJECTED" {
			cc := strings.ToUpper(strings.TrimSpace(n.ExitCountryCC))
			if cc != "" {
				existingByCC[cc]++
			}
		}
		if n.Candidate.Endpoint() != "" {
			existingExit[strings.ToLower(n.Candidate.Proto)+":"+n.Candidate.ID] = struct{}{}
		}
	}
	expCtx, expCancel := context.WithTimeout(rootCtx, 110*time.Second)
	e.explorerCancel = expCancel
	e.mu.Unlock()

	// Build a compact, country-fair queue targeting countries with < 3 verified nodes (max 3 attempts/country, max 55 total; 20 on low-RAM TV).
	maxQueue := 55
	if cfg.LowRAMMode {
		maxQueue = 20
	}
	perCCBudget := make(map[string]int, 32)
	queue := make([]catalog.Candidate, 0, maxQueue)
	for _, c := range remaining {
		if len(queue) >= maxQueue {
			break
		}
		k := strings.ToLower(c.Proto) + ":" + c.ID
		if _, dup := existingExit[k]; dup {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(c.CountryShort))
		if cc == "" {
			cc = "ZZ"
		}
		if existingByCC[cc] >= 3 {
			continue
		}
		if perCCBudget[cc] >= 3 {
			continue
		}
		perCCBudget[cc]++
		existingExit[k] = struct{}{}
		queue = append(queue, c)
	}
	if len(queue) == 0 {
		expCancel()
		return
	}

	workers := 2
	ka := 3500 * time.Millisecond
	if cfg.LowRAMMode {
		workers = 1
		ka = 3500 * time.Millisecond
	} else if effProf == "tv" {
		workers = 3
		ka = 3 * time.Second
	} else if effProf == "cellular" {
		workers = 1
		ka = 4500 * time.Millisecond
	}
	dnsAddrs := parseDNSAddrs(cfg.DNSServers)

	go func() {
		defer expCancel()
		expTransport := &http.Transport{
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 6 * time.Second,
		}
		defer expTransport.CloseIdleConnections()
		directHTTP := &http.Client{Timeout: 6 * time.Second, Transport: expTransport}

		oracleCache := make(map[string]scanner.ReputationReport, 64)
		var cacheMu sync.Mutex
		var oracleViaTun atomic.Bool

		jobs := make(chan catalog.Candidate, len(queue))
		for _, c := range queue {
			jobs <- c
		}
		close(jobs)

		var foundCount atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for cand := range jobs {
					if expCtx.Err() != nil {
						return
					}
					e.mu.RLock()
					stillRunning := e.running
					screenOn := e.screenOn
					curCfg := e.cfg
					allowFast := curCfg.Routing.SmartTierRouting
					e.mu.RUnlock()
					if !stillRunning || !screenOn || !e.deviceOnline.Load() {
						return
					}
					pCtx, pCancel := context.WithTimeout(expCtx, 13*time.Second)
					node, tun, err := scanner.ProbeSingleCandidate(
						pCtx, cand, curCfg.TargetProbeURL, curDPI, ka, dnsAddrs,
						directHTTP, bl, oracleCache, &cacheMu, &oracleViaTun,
					)
					pCancel()
					if err != nil || node == nil {
						if tun != nil {
							_ = tun.Close()
						}
						continue
					}
					adopted := false
					usableNode := node.Reputation.Tier != "REJECTED" && (node.Reputation.Tier != "FAST" || allowFast || node.Candidate.IsCustom)
					e.recordLiveProbedNode(curCfg, *node)
					if usableNode {
						foundCount.Add(1)
						if p != nil {
							adopted = p.AdoptIdleTunnel(*node, tun)
							if !adopted {
								p.SeedCandidates([]scanner.ProbedNode{*node})
							}
						}
					}
					if !adopted && tun != nil {
						_ = tun.Close()
					}
				}
			}()
		}
		wg.Wait()
		if n := foundCount.Load(); n > 0 {
			e.addLog("INFO", "explorer", fmt.Sprintf("Фоновая разведка редких стран: добавлено %d новых узлов", n))
		}
	}()
}

func (e *Engine) recordLiveProbedNode(cfg Config, node scanner.ProbedNode) {
	e.mu.Lock()
	e.setProbedNodesLocked(mergeProbedNodes(e.probedNodes, []scanner.ProbedNode{node}))
	snapshotCopy := append([]scanner.ProbedNode(nil), e.probedNodes...)
	e.mu.Unlock()

	if node.Reputation.Tier != "REJECTED" {
		e.saveWarmNodes(cfg, snapshotCopy)
	}
}

func mergeProbedNodes(existing, incoming []scanner.ProbedNode) []scanner.ProbedNode {
	byExit := make(map[string]scanner.ProbedNode, len(existing)+len(incoming))
	for _, n := range existing {
		if n.ExitIP != "" {
			byExit[n.ExitIP] = n
		}
	}
	for _, n := range incoming {
		if n.ExitIP != "" {
			byExit[n.ExitIP] = n
		}
	}
	out := make([]scanner.ProbedNode, 0, len(byExit))
	for _, n := range byExit {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := tierRankVal(out[i].Reputation.Tier), tierRankVal(out[j].Reputation.Tier)
		if ri != rj {
			return ri < rj
		}
		if out[i].Reputation.CleanCount != out[j].Reputation.CleanCount {
			return out[i].Reputation.CleanCount > out[j].Reputation.CleanCount
		}
		return out[i].TargetPingMs < out[j].TargetPingMs
	})
	return capNodesCountryFair(out, 240, 3)
}

// capNodesCountryFair caps a sorted node list while guaranteeing up to minPerCountry best nodes
// per distinct country so high-volume JP/KR relays never evict rare European/worldwide regions.
func capNodesCountryFair(sorted []scanner.ProbedNode, maxTotal, minPerCountry int) []scanner.ProbedNode {
	if len(sorted) <= maxTotal {
		return sorted
	}
	picked := make([]bool, len(sorted))
	out := make([]scanner.ProbedNode, 0, maxTotal)
	perCC := make(map[string]int, 32)
	for i, n := range sorted {
		if len(out) >= maxTotal {
			break
		}
		cc := strings.ToUpper(strings.TrimSpace(n.ExitCountryCC))
		if cc == "" {
			cc = strings.ToUpper(strings.TrimSpace(n.Candidate.CountryShort))
		}
		if perCC[cc] < minPerCountry {
			perCC[cc]++
			picked[i] = true
			out = append(out, n)
		}
	}
	for i, n := range sorted {
		if len(out) >= maxTotal {
			break
		}
		if !picked[i] {
			out = append(out, n)
		}
	}
	return out
}

func tierRankVal(tier string) int {
	switch tier {
	case "GOLD":
		return 0
	case "SILVER":
		return 1
	case "BRONZE":
		return 2
	case "FAST":
		return 3
	default:
		return 4
	}
}

func classifyConnectionFailure(deviceOnline bool, errMsg string, catalogCnt, reachCnt int) (category, statusText, userHint string) {
	if !deviceOnline {
		return "no_internet",
			"Нет интернета на устройстве",
			"На телефоне или ТВ сейчас нет выхода в сеть (Wi-Fi без интернета, авиарежим или отключён мобильный интернет). Проверьте подключение — VPN включится автоматически."
	}
	low := strings.ToLower(errMsg)
	switch {
	case catalogCnt == 0:
		return "catalog_blocked",
			"Каталог серверов недоступен",
			"Интернет на устройстве есть, но провайдер блокирует зеркала VPNGate. Переключите Wi-Fi/4G или добавьте свой .ovpn во вкладке «Узлы»."
	case reachCnt == 0 || strings.Contains(low, "tcp") || strings.Contains(low, "timeout") || strings.Contains(low, "dpi"):
		return "ports_blocked",
			"Оператор блокирует VPN-порты",
			"Список серверов получен, но провайдер/DPI режет соединения OpenVPN. Смените сеть (Wi-Fi ↔ 4G), снимите фильтр стран или добавьте .ovpn на порту 443."
	default:
		return "nodes_dead",
			"Узлы недоступны или перегружены",
			"Проверенные узлы сейчас не отвечают или не прошли отбор. Нажмите «Поиск» ещё раз или расширьте список стран."
	}
}

func (e *Engine) saveWarmNodes(cfg Config, nodes []scanner.ProbedNode) {
	if cfg.DataDir == "" || len(nodes) == 0 {
		return
	}
	// Never persist REJECTED nodes into the warm cache; deduplicate by ExitIP and sort best-first.
	filtered := make([]scanner.ProbedNode, 0, len(nodes))
	seenExit := make(map[string]struct{}, len(nodes))
	for _, n := range nodes {
		if n.Reputation.Tier == "REJECTED" || n.ExitIP == "" {
			continue
		}
		if len(n.Candidate.OVPNRaw) == 0 && strings.TrimSpace(n.Candidate.OVPNBase64) == "" {
			continue
		}
		if _, dup := seenExit[n.ExitIP]; dup {
			continue
		}
		seenExit[n.ExitIP] = struct{}{}
		if n.Candidate.OVPNBase64 == "" && len(n.Candidate.OVPNRaw) > 0 {
			n.Candidate.OVPNBase64 = base64.StdEncoding.EncodeToString(n.Candidate.OVPNRaw)
		}
		if n.ProbedAt.IsZero() {
			n.ProbedAt = time.Now()
		}
		filtered = append(filtered, n)
	}
	if len(filtered) == 0 {
		return
	}
	sort.Slice(filtered, func(i, j int) bool {
		ri, rj := tierRankVal(filtered[i].Reputation.Tier), tierRankVal(filtered[j].Reputation.Tier)
		if ri != rj {
			return ri < rj
		}
		return scanner.QualityCompositeScore(filtered[i]) > scanner.QualityCompositeScore(filtered[j])
	})
	filtered = capNodesCountryFair(filtered, 180, 3)
	raw, err := json.Marshal(filtered)
	if err != nil {
		return
	}
	path := filepath.Join(cfg.DataDir, "nodes_cache.json")
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	_ = os.WriteFile(path, raw, 0o600)

	e.mu.RLock()
	netType := e.networkType
	e.mu.RUnlock()
	if netType == "wifi" || netType == "cellular" {
		_ = os.WriteFile(filepath.Join(cfg.DataDir, "nodes_cache_"+netType+".json"), raw, 0o600)
	}
}

func (e *Engine) loadSignedIndexNodes(cfg Config) []scanner.ProbedNode {
	if cfg.Filter.IndexPath == "" && len(cfg.Filter.IndexURLs) == 0 && cfg.DataDir == "" {
		return nil
	}
	e.mu.RLock()
	bl := e.blacklist
	e.mu.RUnlock()

	cachePath := ""
	if cfg.DataDir != "" {
		cachePath = filepath.Join(cfg.DataDir, "cloud_index_v1.json.gz")
	}
	idxCtx, cancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
	idx, src, err := catalog.LoadSignedIndex(idxCtx, cfg.Filter, cachePath)
	cancel()
	if err != nil || idx == nil {
		return nil
	}
	if commFromIdx := extractIndexCommunityCandidates(idx); len(commFromIdx) > 0 {
		e.mu.Lock()
		e.indexCommunityURIs = commFromIdx
		e.mu.Unlock()
	}
	cands := catalog.CandidatesFromIndex(idx, cfg.Filter, bl)
	if len(cands) == 0 {
		return nil
	}
	candByID := make(map[string]catalog.Candidate, len(cands))
	for _, c := range cands {
		candByID[c.ID] = c
	}
	out := make([]scanner.ProbedNode, 0, len(idx.Nodes))
	for _, n := range idx.Nodes {
		c, ok := candByID[n.IP+":"+strconvItoaSafe(n.Port)]
		if !ok {
			continue
		}
		tier := strings.ToUpper(strings.TrimSpace(n.Tier))
		if tier == "" {
			tier = "SILVER"
		}
		if tier == "FAST" && !cfg.Routing.SmartTierRouting {
			continue
		}
		out = append(out, scanner.ProbedNode{
			Candidate:     c,
			TCPPingMs:     n.PingMs,
			TargetPingMs:  n.PingMs,
			SpeedKbps:     n.SpeedKbps,
			ExitIP:        n.IP,
			ExitCountry:   n.Country,
			ExitCountryCC: n.CC,
			ExitCity:      n.City,
			ExitISP:       n.ISP,
			AdFreeYT:      n.AdFreeYT,
			Reputation: scanner.ReputationReport{
				ExitIP:     n.IP,
				Tier:       tier,
				CleanCount: n.CleanOracles,
				TotalCount: 5,
			},
			ProbedAt: time.Unix(idx.GeneratedAtUnix, 0),
		})
	}
	if len(out) > 0 {
		e.addLog("INFO", "catalog", fmt.Sprintf("Подписанный Ed25519-индекс (%s): загружено %d узлов (РФ-пакетов: %d)", src, len(out), len(idx.RUBypassPackages)))
	}
	return out
}

func strconvItoaSafe(v int) string {
	if v <= 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

func (e *Engine) loadWarmNodes(cfg Config) []scanner.ProbedNode {
	return e.loadWarmNodesWithTTL(cfg, true)
}

func (e *Engine) loadWarmNodesWithTTL(cfg Config, enforceTTL bool) []scanner.ProbedNode {
	if cfg.DataDir == "" {
		return nil
	}
	e.mu.RLock()
	netType := e.networkType
	bl := e.blacklist
	rel := e.reliability
	e.mu.RUnlock()
	var raw []byte
	var err error
	if netType == "wifi" || netType == "cellular" {
		raw, err = os.ReadFile(filepath.Join(cfg.DataDir, "nodes_cache_"+netType+".json"))
	}
	if err != nil || len(raw) == 0 {
		raw, err = os.ReadFile(filepath.Join(cfg.DataDir, "nodes_cache.json"))
	}
	if err != nil {
		return nil
	}
	var cached []scanner.ProbedNode
	if err := json.Unmarshal(raw, &cached); err != nil {
		return nil
	}
	allowed := map[string]bool{}
	for _, cc := range cfg.Filter.AllowedCountries {
		cc = strings.ToUpper(strings.TrimSpace(cc))
		if cc != "" {
			allowed[cc] = true
		}
	}
	excluded := map[string]bool{}
	for _, cc := range cfg.Filter.ExcludedCountries {
		cc = strings.ToUpper(strings.TrimSpace(cc))
		if cc != "" {
			excluded[cc] = true
		}
	}

	const cacheTTL = 3 * time.Hour
	const cellularExtendedTTL = 12 * time.Hour
	out := make([]scanner.ProbedNode, 0, len(cached))
	var extended []scanner.ProbedNode
	allowExtended := enforceTTL && netType == "cellular" && cfg.NewTspuBypass
	for _, n := range cached {
		if n.Reputation.Tier == "REJECTED" || n.Candidate.OVPNBase64 == "" {
			continue
		}
		if n.Reputation.Tier == "FAST" && !cfg.Routing.SmartTierRouting {
			continue
		}
		isExtended := false
		if enforceTTL && !n.ProbedAt.IsZero() && time.Since(n.ProbedAt) > cacheTTL {
			if allowExtended && time.Since(n.ProbedAt) <= cellularExtendedTTL {
				isExtended = true
			} else {
				continue
			}
		}
		ovpnBytes, err := base64.StdEncoding.DecodeString(n.Candidate.OVPNBase64)
		if err != nil || len(ovpnBytes) < 32 {
			continue
		}
		n.Candidate.OVPNRaw = ovpnBytes
		if bl != nil && (bl.Contains(n.ExitIP) || bl.Contains(n.Candidate.EntryIP)) {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(n.ExitCountryCC))
		if len(allowed) > 0 && !allowed[cc] {
			continue
		}
		if excluded[cc] {
			continue
		}
		if isExtended {
			extended = append(extended, n)
			continue
		}
		out = append(out, n)
	}
	if allowExtended && len(out) < 4 && len(extended) > 0 {
		out = append(out, extended...)
	}

	// Group by tier and boost proven fast endpoints while shuffling peers with equal reliability bands.
	byTier := make([][]scanner.ProbedNode, 5)
	for _, n := range out {
		r := tierRankVal(n.Reputation.Tier)
		if r < 0 {
			r = 0
		} else if r >= len(byTier) {
			r = len(byTier) - 1
		}
		byTier[r] = append(byTier[r], n)
	}
	shuffled := make([]scanner.ProbedNode, 0, len(out))
	for _, bucket := range byTier {
		if len(bucket) > 1 {
			rand.Shuffle(len(bucket), func(i, j int) { bucket[i], bucket[j] = bucket[j], bucket[i] })
			sort.SliceStable(bucket, func(i, j int) bool {
				bi, bj := 0, 0
				if rel != nil {
					bi = rel.BoostScore(bucket[i].Candidate.Endpoint()) / 100
					bj = rel.BoostScore(bucket[j].Candidate.Endpoint()) / 100
				}
				if bi != bj {
					return bi > bj
				}
				qi, qj := scanner.QualityCompositeScore(bucket[i]), scanner.QualityCompositeScore(bucket[j])
				if qi != qj {
					return qi > qj
				}
				return bucket[i].SpeedKbps > bucket[j].SpeedKbps
			})
		}
	}
	// When Smart Tier Routing is enabled, interleave up to 3 fast FAST relays (>=2500 kbps)
	// into the front of the warm-start race so Speed/Media lanes initialize alongside GOLD slots.
	var fastPromoted []scanner.ProbedNode
	var fastRest []scanner.ProbedNode
	if cfg.Routing.SmartTierRouting && len(byTier[3]) > 0 {
		for _, fn := range byTier[3] {
			if len(fastPromoted) < 3 && fn.SpeedKbps >= 2500 {
				fastPromoted = append(fastPromoted, fn)
			} else {
				fastRest = append(fastRest, fn)
			}
		}
		byTier[3] = fastRest
	}
	fpIdx := 0
	for bIdx, bucket := range byTier {
		for _, n := range bucket {
			shuffled = append(shuffled, n)
			if bIdx < 3 && fpIdx < len(fastPromoted) && (len(shuffled) == 2 || len(shuffled) == 5 || len(shuffled) == 8) {
				shuffled = append(shuffled, fastPromoted[fpIdx])
				fpIdx++
			}
		}
	}
	for ; fpIdx < len(fastPromoted); fpIdx++ {
		shuffled = append(shuffled, fastPromoted[fpIdx])
	}
	return shuffled
}

// RunSpeedTest benchmarks all currently healthy pool slots concurrently (512KB HTTPS burst + DNS RTT),
// updates live slot telemetry, promotes the fastest clean slot as primary, and persists stats.
func (e *Engine) RunSpeedTest(ctx context.Context) []pool.SlotSpeedResult {
	e.mu.RLock()
	p := e.pool
	rel := e.reliability
	e.mu.RUnlock()
	if p == nil {
		return nil
	}
	res := p.RunLiveSpeedBenchmark(ctx)
	if rel != nil {
		rel.Save()
	}
	return res
}

// SetPowerState switches adaptive TV / Wi-Fi / Cellular power management and keepalive cadence live.
func (e *Engine) SetPowerState(profile string, screenOn bool) {
	profile = strings.ToLower(strings.TrimSpace(profile))
	e.mu.Lock()
	prevScreen := e.screenOn
	eff := e.deviceProfile
	if profile == "tv" || e.cfg.DeviceProfile == "tv" {
		eff = "tv"
	} else if profile == "cellular" || profile == "wifi" {
		eff = profile
	} else if eff == "" {
		eff = "wifi"
	}
	e.deviceProfile = eff
	e.screenOn = screenOn
	p := e.pool
	gw := e.gateway
	tb := e.tun
	running := e.running
	e.mu.Unlock()

	ovpn.SetSoftEtherPowerIdle(!screenOn)
	if e.antiAI != nil {
		e.antiAI.SetIdle(!screenOn)
	}
	if !running {
		return
	}
	applyRuntimeNetworkProfile(eff, tb)
	if p != nil {
		p.SetPowerProfile(eff, screenOn)
	}
	if gw != nil {
		gw.SetNetworkProfile(eff)
	}
	if screenOn && e.powerWakeCh != nil {
		select {
		case e.powerWakeCh <- struct{}{}:
		default:
		}
	}
	if screenOn && e.pendingRefresh.Swap(false) && e.deviceOnline.Load() {
		go e.TriggerScan()
	}
	if !prevScreen && screenOn {
		e.NotifyWakeup()
	}
}

// SetDeviceOnline records whether Android ConnectivityManager sees validated device internet.
func (e *Engine) SetDeviceOnline(online bool) {
	prev := e.deviceOnline.Swap(online)
	e.mu.RLock()
	p := e.pool
	e.mu.RUnlock()
	if p != nil {
		p.SetDeviceOnline(online)
	}
	if !online {
		e.mu.Lock()
		if e.running {
			healthy := 0
			if e.pool != nil {
				_, _, healthy, _, _, _ = e.pool.Snapshot()
			}
			if healthy == 0 {
				e.errorCategory = "no_internet"
				e.statusText = "Нет интернета на устройстве"
				e.userHint = "Пропал доступ к интернету на самом устройстве (Wi-Fi/4G)."
			}
		}
		e.mu.Unlock()
		return
	}
	if !prev && online {
		e.ytHuntFailStreak.Store(0)
		e.mu.Lock()
		if e.errorCategory == "no_internet" {
			e.errorCategory = ""
			e.lastError = ""
		}
		e.mu.Unlock()
		e.NotifyWakeup()
	}
}

// maybeHealDegradedPool performs a rate-limited Make-Before-Break upgrade toward GOLD/SILVER
// when all active healthy slots are stuck on slow BRONZE or >900ms relays (e.g. post-offline recovery).
func (e *Engine) maybeHealDegradedPool(trigger string) {
	if !e.deviceOnline.Load() {
		return
	}
	e.mu.RLock()
	running := e.running
	scanning := e.scanning
	p := e.pool
	cfg := e.cfg
	startedAt := e.startedAt
	lastScan := e.lastScanAt
	e.mu.RUnlock()
	if !running || p == nil || scanning || p.InLocalNetBackoff() || p.IsVideoStreamActive() {
		return
	}
	if !startedAt.IsZero() && time.Since(startedAt) < 45*time.Second {
		return
	}
	states, _, healthyCnt, _, _, _ := p.Snapshot()
	if healthyCnt == 0 {
		return
	}
	degraded, reason := isPoolQualityDegraded(states)
	if !degraded {
		return
	}
	cooldownSec := int64(300)
	if cfg.LowRAMMode {
		cooldownSec = 600
	}
	now := time.Now().Unix()
	prev := e.lastQualityHealUnix.Load()
	if now-prev < cooldownSec || !e.lastQualityHealUnix.CompareAndSwap(prev, now) {
		return
	}
	e.addLog("INFO", "engine", fmt.Sprintf("Деградация качества пула (%s, %s) — фоновый Make-Before-Break апгрейд до GOLD/SILVER", trigger, reason))
	p.ClearCooldowns()
	warm := e.loadWarmNodes(cfg)
	highTier := make([]scanner.ProbedNode, 0, 12)
	for _, n := range warm {
		tier := strings.ToUpper(strings.TrimSpace(n.Reputation.Tier))
		if tier == "GOLD" || tier == "SILVER" || (tier == "FAST" && cfg.Routing.SmartTierRouting && n.SpeedKbps >= 2500) {
			highTier = append(highTier, n)
			if len(highTier) >= 10 {
				break
			}
		}
	}
	if len(highTier) > 0 {
		p.SeedCandidates(highTier)
		conc := 4
		if cfg.LowRAMMode {
			conc = 2
		}
		p.RaceWarmUpgrade(highTier, conc)
	}
	if len(highTier) < 2 || lastScan.IsZero() || time.Since(lastScan) >= 6*time.Minute {
		go e.TriggerScan()
	}
}

// NotifyWakeup immediately verifies and heals idle-dropped tunnels when the device wakes
// from deep Doze sleep so Wi-Fi never stays stuck showing "No internet".
func (e *Engine) NotifyWakeup() {
	nowMs := time.Now().UnixMilli()
	prevMs := e.lastWakeupMs.Load()
	if nowMs-prevMs < 2000 || !e.lastWakeupMs.CompareAndSwap(prevMs, nowMs) {
		return
	}
	e.mu.RLock()
	running := e.running
	p := e.pool
	tb := e.tun
	cfg := e.cfg
	e.mu.RUnlock()
	if !running || p == nil {
		return
	}
	e.addLog("INFO", "engine", "Пробуждение экрана — проверка и быстрое восстановление сокетов после сна")
	if tb != nil {
		tb.PrewarmDomains([]string{"connectivitycheck.gstatic.com", "api.telegram.org"})
	}
	go func() {
		p.ProbeActiveSlots(true)
		_, _, healthyCnt, _, _, _ := p.Snapshot()
		if healthyCnt < 2 {
			if warm := e.loadWarmNodes(cfg); len(warm) > 0 {
				n := 8
				if len(warm) < n {
					n = len(warm)
				}
				p.RaceWarmCandidates(warm[:n], 6, e.warmCriticalPaths)
			}
			if healthyCnt == 0 {
				e.TriggerScan()
			}
		} else {
			e.maybeHealDegradedPool("wakeup")
		}
	}()
}

// ForceYouTubeHunt resets YouTube hunt cooldown and immediately starts a fresh verification search
// for an empirically ad-free or high-speed Shadow YouTube relay.
func (e *Engine) ForceYouTubeHunt() {
	e.ytLastHunt.Store(0)
	e.addLog("INFO", "youtube", "Запущен ручной поиск теневого YouTube-пула без рекламы")
	e.NotifyYouTubeActive("user-refresh")
}

// NotifyYouTubeActive detects YouTube app launch/traffic, immediately binds YouTube onto the best
// currently healthy pool slot, and in the background hunts for a verified full-access YouTube relay
// kept strictly isolated in the Shadow YouTube slot.
func (e *Engine) NotifyYouTubeActive(host string) {
	e.mu.RLock()
	running := e.running
	p := e.pool
	cfg := e.cfg
	rootCtx := e.ctx
	curDPI := e.dpiStrategy
	effProf := e.deviceProfile
	bl := e.blacklist
	gw := e.gateway
	e.mu.RUnlock()
	if !running || p == nil || rootCtx == nil {
		return
	}

	isForce := host == "user-refresh"
	isPrewarm := host == "shadow-prewarm"
	isProactiveRefresh := host == "shadow-proactive-refresh"
	isSlowRehunt := host == "shadow-slow-rehunt"
	if isForce {
		e.ytHuntFailStreak.Store(0)
	}
	if !isForce && (!e.deviceOnline.Load() || p.InLocalNetBackoff()) {
		return
	}
	if !isPrewarm && !isProactiveRefresh && !isSlowRehunt {
		e.ytTriggeredByUser.Store(true)
		// Step 1: Instant zero-wait fallback onto the fastest/cleanest already healthy slot.
		if _, _, _, _, _, _, _, hasYT := p.YouTubeSlotInfo(); !hasYT {
			if idx, ok := p.PinBestExistingYouTubeSlot(cfg.Routing.YouTubeNoAds); ok {
				e.addLog("INFO", "youtube", fmt.Sprintf("Запущен YouTube (%s) — мгновенный старт через слот #%d, в фоне ищем теневой пул без рекламы", host, idx+1))
			}
		}
	}

	// Step 2: Background hunt when we lack a healthy, sufficiently fast / ad-free Shadow YouTube slot.
	minSpd := minHealthyShadowKbps(effProf)
	_, curExitIP, _, spd, _, noAds, isShadow, ok := p.YouTubeSlotInfo()
	isShadowFastEnough := spd == 0 || spd >= minSpd
	if !isForce && !isProactiveRefresh && !isSlowRehunt && ok && isShadow && isShadowFastEnough && (noAds || !cfg.Routing.YouTubeNoAds) {
		return
	}
	needBetter := isForce || isProactiveRefresh || isSlowRehunt || !ok || !isShadow || (cfg.Routing.YouTubeNoAds && !noAds) || (spd > 0 && spd < minSpd)
	if !needBetter {
		return
	}
	minInterval := int64(45)
	if isShadow && noAds && spd > 0 && spd < minSpd && !isProactiveRefresh {
		// Healthy ad-free shadow slowed down: throttle background re-hunts to every 5 minutes to prevent thrashing.
		minInterval = 300
	} else if isShadow && !noAds && spd >= 1000 {
		// Already running fast Turbo shadow: retry every 3 minutes so active viewing never stutters.
		minInterval = 180
	}
	now := time.Now().Unix()
	if !isForce && now-e.ytLastHunt.Load() < minInterval {
		return
	}
	if !e.ytHunting.CompareAndSwap(false, true) {
		return
	}
	e.ytLastHunt.Store(now)

	excludeExitIP := ""
	prevShadowSpd := 0
	if isSlowRehunt && ok && isShadow {
		excludeExitIP = curExitIP
		prevShadowSpd = spd
	}

	huntCtx, cancel := context.WithCancel(rootCtx)
	e.mu.Lock()
	if e.ytHuntCancel != nil {
		e.ytHuntCancel()
	}
	e.ytHuntCancel = cancel
	e.mu.Unlock()

	go func() {
		defer e.ytHunting.Store(false)
		defer cancel()

		ka := 3500 * time.Millisecond
		if effProf == "tv" && !cfg.LowRAMMode {
			ka = 3 * time.Second
		} else if effProf == "cellular" {
			ka = 4500 * time.Millisecond
		}
		dnsAddrs := parseDNSAddrs(cfg.DNSServers)

		// Fast path (Pass 1): try verified ad-free Shadow YouTube cache (<2h old) with live burst check first.
		if !isForce && e.tryActivateShadowCache(huntCtx, cfg, p, gw, bl, curDPI, effProf, ka, dnsAddrs, excludeExitIP, false) {
			e.ytHuntFailStreak.Store(0)
			return
		}

		e.addLog("INFO", "youtube", fmt.Sprintf("Старт фоновой проверки YouTube-пула (порог >=%d кбит/с, проверка adPlacements + CDN)", minSpd))
		huntWorkers := 0
		if cfg.LowRAMMode {
			huntWorkers = 3
		}
		scanCfg := scanner.Config{
			Filter:               cfg.Filter,
			DPIStrategy:          curDPI,
			ProbeWorkers:         huntWorkers,
			KeepaliveInterval:    ka,
			PreferNoAdsYouTube:   cfg.Routing.YouTubeNoAds,
			MinAdFreeYouTubeKbps: minSpd,
			ExcludeExitIP:        excludeExitIP,
			DNSServers:           dnsAddrs,
		}
		ytNode, ytTun, isAdFree, err := scanner.RunYouTubeHunt(huntCtx, scanCfg, bl)
		if err != nil || ytNode == nil || ytTun == nil {
			if ytTun != nil {
				_ = ytTun.Close()
			}
			streak := e.ytHuntFailStreak.Add(1)
			if err != nil && huntCtx.Err() == nil {
				e.addLog("WARN", "youtube", fmt.Sprintf("Теневой поиск YouTube не нашёл новый узел (попытка #%d): %v", streak, err))
			}
			// Pass 2 fallback: when fresh hunt timed out and main pool is too slow for smooth playback,
			// promote a verified fast Turbo relay from cache so YouTube doesn't stall on slow BRONZE slots.
			if !isSlowRehunt && cfg.Routing.YouTubeNoAds && huntCtx.Err() == nil {
				bestMain := 0
				states, _, _, _, _, _ := p.Snapshot()
				for _, st := range states {
					if st.Healthy && st.SpeedKbps > bestMain {
						bestMain = st.SpeedKbps
					}
				}
				if bestMain < minSpd {
					_ = e.tryActivateShadowCache(huntCtx, cfg, p, gw, bl, curDPI, effProf, ka, dnsAddrs, excludeExitIP, true)
				}
			}
			return
		}
		bestMain := 0
		states, _, _, _, _, _ := p.Snapshot()
		for _, st := range states {
			if st.Healthy && st.SpeedKbps > bestMain {
				bestMain = st.SpeedKbps
			}
		}
		// Never adopt a monetized Turbo shadow tunnel unless it clearly beats the active main pool
		// with reasonable latency (prevents high-RTT relays from hijacking YouTube away from fast slots).
		if !isAdFree {
			tooSlow := bestMain > 0 && ytNode.SpeedKbps < bestMain+500
			tooHighPing := bestMain >= 1500 && ytNode.TargetPingMs > 2200
			if tooSlow || tooHighPing {
				_ = ytTun.Close()
				streak := e.ytHuntFailStreak.Add(1)
				e.addLog("INFO", "youtube", fmt.Sprintf("Теневой поиск (Турбо) отклонён (#%d): %s (%s, %d кбит/с, %d мс) не превосходит основной пул (%d кбит/с)",
					streak, ytNode.ExitIP, ytNode.ExitCountryCC, ytNode.SpeedKbps, ytNode.TargetPingMs, bestMain))
				return
			}
		} else {
			// Do not waste ~4.5 MiB RAM & 4 extra TCP sockets on a severely starved ad-free shadow
			// that would be immediately bypassed onto a >=2x faster main pool slot anyway.
			hardFloor := shadowCacheHardFloorKbps(effProf)
			if ytNode.SpeedKbps > 0 && ytNode.SpeedKbps < hardFloor && bestMain >= 2200 && bestMain >= ytNode.SpeedKbps*2 {
				_ = ytTun.Close()
				streak := e.ytHuntFailStreak.Add(1)
				e.addLog("INFO", "youtube", fmt.Sprintf("Теневой поиск отклонён (#%d, экономия RAM): %s (%s, %d кбит/с < %d) — основной пул %d кбит/с быстрее ≥2×",
					streak, ytNode.ExitIP, ytNode.ExitCountryCC, ytNode.SpeedKbps, hardFloor, bestMain))
				return
			}
		}
		// On degraded-shadow re-hunt, do not replace an active healthy shadow with an even slower candidate.
		if isSlowRehunt && prevShadowSpd > 0 {
			if _, _, _, curLiveSpd, _, _, curIsSh, curOK := p.YouTubeSlotInfo(); curOK && curIsSh {
				floor := curLiveSpd + 500
				if ytNode.SpeedKbps < minSpd && ytNode.SpeedKbps < floor {
					_ = ytTun.Close()
					e.ytHuntFailStreak.Add(1)
					e.addLog("INFO", "youtube", fmt.Sprintf("Теневой поиск: лучший кандидат %s (%s, %d кбит/с) не быстрее текущего (%d кбит/с) — сохраняем текущий слот",
						ytNode.ExitIP, ytNode.ExitCountryCC, ytNode.SpeedKbps, curLiveSpd))
					return
				}
			}
		}
		e.ytHuntFailStreak.Store(0)
		// Never pollute general user/probed node list with Russia shadow-only nodes.
		if !strings.EqualFold(ytNode.ExitCountryCC, "RU") {
			e.recordLiveProbedNode(cfg, *ytNode)
		}
		e.saveShadowYouTubeCache(cfg, *ytNode)
		var slotYT transport.TransportSlot
		if ytTun != nil {
			slotYT = ytTun
		}
		if !p.AdoptYouTubeTunnel(*ytNode, slotYT) {
			_ = ytTun.Close()
			return
		}
		if gw != nil && isAdFree && ytNode.SpeedKbps >= minSpd {
			// Drop sticky HTTP/2 Cronet sockets on monetized slots only when the ad-free shadow is genuinely fast.
			gw.CloseYouTubeNonShadowConns()
		}
		mode := "Тень Турбо (баннеры фильтруются DNS)"
		if isAdFree {
			mode = "Тень без рекламы (проверено)"
		}
		e.addLog("INFO", "youtube", fmt.Sprintf("YouTube пул (%s): %s (%s) • %d кбит/с • %d мс",
			mode, ytNode.ExitIP, ytNode.ExitCountryCC, ytNode.SpeedKbps, ytNode.TargetPingMs))
	}()
}

// warmShadowYouTubeDelayed quietly prepares the isolated Shadow YouTube tunnel after the main
// pool stabilizes so opening YouTube works instantaneously without ever competing with main connect!
func (e *Engine) warmShadowYouTubeDelayed(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(4 * time.Second):
	}
	for i := 0; i < 12; i++ {
		if ctx.Err() != nil {
			return
		}
		e.mu.RLock()
		p := e.pool
		e.mu.RUnlock()
		if p != nil {
			if _, _, healthy, _, _, _ := p.Snapshot(); healthy >= 1 {
				e.NotifyYouTubeActive("shadow-prewarm")
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(1500 * time.Millisecond):
		}
	}
}

func (e *Engine) tryActivateShadowCache(
	ctx context.Context,
	cfg Config,
	p *pool.Pool,
	gw *gateway.Gateway,
	bl *catalog.Blacklist,
	dpiStrategy string,
	deviceProfile string,
	ka time.Duration,
	dnsAddrs []netip.Addr,
	excludeExitIP string,
	allowTurboFallback bool,
) bool {
	cached := e.loadShadowYouTubeCache(cfg, bl)
	if len(cached) == 0 {
		return false
	}
	// Prefer ad-free entries first, and within each group prefer lower RTT & higher speed.
	ordered := append([]scanner.ProbedNode(nil), cached...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].AdFreeYT != ordered[j].AdFreeYT {
			return ordered[i].AdFreeYT
		}
		if allowTurboFallback && ordered[i].TargetPingMs > 0 && ordered[j].TargetPingMs > 0 && ordered[i].TargetPingMs != ordered[j].TargetPingMs {
			return ordered[i].TargetPingMs < ordered[j].TargetPingMs
		}
		return ordered[i].SpeedKbps > ordered[j].SpeedKbps
	})
	minKbps := minHealthyShadowKbps(deviceProfile)
	for _, n := range ordered {
		if ctx.Err() != nil {
			return false
		}
		if excludeExitIP != "" && n.ExitIP == excludeExitIP {
			continue
		}
		if cfg.Routing.YouTubeNoAds && !n.AdFreeYT && !allowTurboFallback {
			continue
		}
		if allowTurboFallback && n.AdFreeYT {
			// Pass 1 already tested ad-free entries right before Pass 2.
			continue
		}
		nodeDPI := n.DPIStrategy
		if nodeDPI == "" {
			nodeDPI = dpiStrategy
		}
		tCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		tun, err := ovpn.Start(tCtx, ovpn.DialOptions{
			OVPNRaw:           n.Candidate.OVPNRaw,
			DNSServers:        dnsAddrs,
			DialTimeout:       4200 * time.Millisecond,
			KeepaliveInterval: ka,
			SkipCertVerify:    true,
			DPIStrategy:       nodeDPI,
		})
		cancel()
		if err != nil {
			continue
		}
		// Verify YouTube playback, current ad-free status, AND live burst throughput before promoting cached shadow slot.
		tr := &http.Transport{
			DialContext:           tun.DialContext,
			DisableKeepAlives:     false,
			TLSHandshakeTimeout:   4 * time.Second,
			ResponseHeaderTimeout: 4500 * time.Millisecond,
		}
		hc := &http.Client{
			Timeout:   5500 * time.Millisecond,
			Transport: tr,
		}
		pCtx, pCancel := context.WithTimeout(ctx, 6*time.Second)
		reachable, verifiedAF := scanner.VerifyWatchNoAdsQuick(pCtx, hc)
		pCancel()
		if !reachable || (cfg.Routing.YouTubeNoAds && !verifiedAF && !allowTurboFallback) {
			tr.CloseIdleConnections()
			_ = tun.Close()
			n.AdFreeYT = false
			continue
		}
		bCtx, bCancel := context.WithTimeout(ctx, 3800*time.Millisecond)
		liveKbps := scanner.MeasureBurstThroughputKbps(bCtx, hc, 262144, 3400*time.Millisecond)
		bCancel()
		tr.CloseIdleConnections()
		rttCtx, rttCancel := context.WithTimeout(ctx, 1800*time.Millisecond)
		if liveRTT, rerr := tun.ProbeHealth(rttCtx, dnsAddrs); rerr == nil && liveRTT > 0 {
			n.TargetPingMs = liveRTT
		}
		rttCancel()
		bestMainSpd := 0
		if p != nil {
			states, _, _, _, _, _ := p.Snapshot()
			for _, st := range states {
				if st.Healthy && st.SpeedKbps > bestMainSpd {
					bestMainSpd = st.SpeedKbps
				}
			}
		}
		accepted := false
		if verifiedAF || !cfg.Routing.YouTubeNoAds {
			accepted = shouldAcceptCachedShadowKbps(deviceProfile, liveKbps, bestMainSpd)
		} else {
			// Turbo fallback must clearly meet the full profile bandwidth target and beat the main pool.
			accepted = liveKbps >= minKbps && liveKbps > bestMainSpd+300
		}
		if !accepted {
			_ = tun.Close()
			e.addLog("INFO", "youtube", fmt.Sprintf("Теневой YouTube-кэш отклонён (%s, %s): live=%d кбит/с < порога %d кбит/с (main=%d, кэш был %d, adFree=%v)",
				n.ExitIP, n.ExitCountryCC, liveKbps, minKbps, bestMainSpd, n.SpeedKbps, verifiedAF))
			continue
		}
		n.AdFreeYT = verifiedAF
		n.SpeedKbps = liveKbps
		n.ProbedAt = time.Now()
		if !p.AdoptYouTubeTunnel(n, tun) {
			_ = tun.Close()
			continue
		}
		e.saveShadowYouTubeCache(cfg, n)
		if gw != nil && n.AdFreeYT && n.SpeedKbps >= minKbps {
			gw.CloseYouTubeNonShadowConns()
		}
		tag := "резерв Турбо"
		if n.AdFreeYT {
			tag = "без рекламы"
		}
		e.addLog("INFO", "youtube", fmt.Sprintf("Теневой YouTube-кэш поднят (%s): %s (%s) • %d кбит/с live",
			tag, n.ExitIP, n.ExitCountryCC, n.SpeedKbps))
		return true
	}
	return false
}

func (e *Engine) saveShadowYouTubeCache(cfg Config, node scanner.ProbedNode) {
	if cfg.DataDir == "" || node.ExitIP == "" {
		return
	}
	if node.Candidate.OVPNBase64 == "" && len(node.Candidate.OVPNRaw) > 0 {
		node.Candidate.OVPNBase64 = base64.StdEncoding.EncodeToString(node.Candidate.OVPNRaw)
	}
	if node.Candidate.OVPNBase64 == "" {
		return
	}
	if node.ProbedAt.IsZero() {
		node.ProbedAt = time.Now()
	}
	path := filepath.Join(cfg.DataDir, "youtube_shadow_cache.json")
	existing := e.loadShadowYouTubeCache(cfg, nil)
	merged := []scanner.ProbedNode{node}
	for _, ex := range existing {
		if ex.ExitIP != "" && ex.ExitIP != node.ExitIP {
			merged = append(merged, ex)
		}
		if len(merged) >= 4 {
			break
		}
	}
	if raw, err := json.Marshal(merged); err == nil {
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		_ = os.WriteFile(path, raw, 0o600)
	}
}

func (e *Engine) loadShadowYouTubeCache(cfg Config, bl *catalog.Blacklist) []scanner.ProbedNode {
	if cfg.DataDir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(cfg.DataDir, "youtube_shadow_cache.json"))
	if err != nil || len(raw) == 0 {
		return nil
	}
	var list []scanner.ProbedNode
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil
	}
	out := make([]scanner.ProbedNode, 0, len(list))
	for _, n := range list {
		if n.Candidate.OVPNBase64 == "" {
			continue
		}
		if !n.ProbedAt.IsZero() && time.Since(n.ProbedAt) > 2*time.Hour {
			continue
		}
		ovpnRaw, err := base64.StdEncoding.DecodeString(n.Candidate.OVPNBase64)
		if err != nil || len(ovpnRaw) < 32 {
			continue
		}
		n.Candidate.OVPNRaw = ovpnRaw
		if bl != nil && (bl.Contains(n.ExitIP) || bl.Contains(n.Candidate.EntryIP)) {
			continue
		}
		out = append(out, n)
	}
	return out
}

func (e *Engine) warmCriticalPaths() {
	e.mu.RLock()
	tb := e.tun
	e.mu.RUnlock()
	if tb != nil {
		tb.PrewarmDomains([]string{
			"api.telegram.org",
			"web.telegram.org",
			"connectivitycheck.gstatic.com",
			"youtubei.googleapis.com",
			"www.youtube.com",
		})
	}
}

// NotifyNetworkChanged reacts immediately to Wi-Fi <-> Cellular transitions (Make-Before-Break):
// flushes stale DNS cache, races carrier-cached nodes simultaneously while probing/evicting old sockets.
func (e *Engine) NotifyNetworkChanged(networkType string) {
	networkType = strings.ToLower(strings.TrimSpace(networkType))
	if networkType == "" {
		networkType = "other"
	}
	e.mu.Lock()
	prevNet := e.networkType
	e.networkType = networkType
	eff := e.deviceProfile
	if e.cfg.DeviceProfile == "tv" || eff == "tv" {
		eff = "tv"
	} else if networkType == "cellular" {
		eff = "cellular"
	} else {
		eff = "wifi"
	}
	prevProf := e.deviceProfile
	e.deviceProfile = eff
	if e.errorCategory == "no_internet" {
		e.errorCategory = ""
		e.lastError = ""
	}
	screenOn := e.screenOn
	running := e.running
	startedAt := e.startedAt
	p := e.pool
	gw := e.gateway
	tb := e.tun
	cfg := e.cfg
	engCtx := e.ctx
	prevScanCancel := e.scanCancel
	e.mu.Unlock()
	if prevNet != networkType {
		ovpn.GlobalSoftEtherCircular().ResetAll()
		ovpn.GlobalDPIDirectCircular().ResetAll()
		ovpn.ResetSE16KBCache()
		transport.ResetWarpSkipCooldown()
		e.warpRegenStreak.Store(0)
		e.warpLastRegenUnix.Store(0)
		e.warpRegenMu.Lock()
		e.warpFailedEndpoints = nil
		e.warpRegenMu.Unlock()
		if e.ladder != nil {
			e.ladder.ResetNormal()
			e.SetWhitelistStage("normal")
		}
		if e.blockCache != nil {
			e.blockCache.Clear()
		}
	}

	if !running {
		return
	}
	e.deviceOnline.Store(true)
	e.ytHuntFailStreak.Store(0)
	e.scanFailStreak.Store(0)
	applyRuntimeNetworkProfile(eff, tb)
	if prevProf != eff {
		if eff == "cellular" {
			e.addLog("INFO", "engine", "Профиль мобильной сети (LTE/4G): UDP≤1340 B, MSS≤1232, TCP-таймаут 3.0 с/8.0 с, DNS-hedge 260 мс, keepalive 4.5 с")
		} else if prevProf == "cellular" {
			e.addLog("INFO", "engine", "Профиль Wi-Fi восстановлен: UDP≤1460 B, MSS≤1340, TCP-таймаут 1.8 с/5.5 с, DNS-hedge 160 мс, keepalive 3.5 с")
		}
	}
	if p != nil {
		p.SetDeviceOnline(true)
		p.SetPowerProfile(eff, screenOn)
	}
	if gw != nil {
		gw.SetNetworkProfile(eff)
	}
	// Suppress duplicate warm-race/probe right after cold Engine.Start() when networkType did not change.
	if prevNet == networkType && !startedAt.IsZero() && time.Since(startedAt) < 4*time.Second {
		return
	}
	e.addLog("INFO", "engine", fmt.Sprintf("Бесшовный переход сети (%s → %s) — параллельный прогрев и проверка слотов", prevNet, networkType))
	if tb != nil {
		tb.ClearDNSCache()
	}
	if prevNet != networkType && prevScanCancel != nil {
		prevScanCancel()
	}
	if p != nil {
		// Launch Make-Before-Break warm race on new network carrier IMMEDIATELY in parallel
		// with probing/evicting stale sockets from the old network!
		warm := e.loadWarmNodes(cfg)
		e.launchNetProbeAsync(engCtx, cfg, networkType, warm, prevNet != networkType)
		if len(warm) > 0 {
			n := 8
			conc := 6
			if eff == "cellular" && cfg.NewTspuBypass {
				n = 6
				conc = 4
			}
			if len(warm) < n {
				n = len(warm)
			}
			p.RaceWarmCandidates(warm[:n], conc, e.warmCriticalPaths)
		}
		go func() {
			p.ProbeActiveSlots(true)
			_, _, h, _, _, _ := p.Snapshot()
			e.warmCriticalPaths()
			if h == 0 || prevNet != networkType {
				time.Sleep(100 * time.Millisecond)
				e.TriggerScan()
			}
		}()
	} else {
		e.launchNetProbeAsync(engCtx, cfg, networkType, nil, prevNet != networkType)
		go e.TriggerScan()
	}
}

func isPrivacyNetProbeBlocked(cfg Config) bool {
	return cfg.MultiHop || cfg.StrictMultiHop || cfg.Routing.Mode == split.ModeGlobal
}

func (e *Engine) currentNetProbeCopy(cfg Config) *scanner.NetProbeReport {
	if isPrivacyNetProbeBlocked(cfg) {
		return nil
	}
	e.netProbeMu.RLock()
	np := e.lastNetProbe
	e.netProbeMu.RUnlock()
	if np.ProbedAtUnix == 0 || np.SkippedPrivacy {
		return nil
	}
	if len(np.OpenPorts) > 0 {
		np.OpenPorts = append([]int(nil), np.OpenPorts...)
	}
	return &np
}

func (e *Engine) launchNetProbeAsync(ctx context.Context, cfg Config, networkType string, cachedNodes []scanner.ProbedNode, force bool) {
	if isPrivacyNetProbeBlocked(cfg) {
		ovpn.SetUDPPathHealthy(true)
		e.netProbeMu.Lock()
		e.lastNetProbe = scanner.NetProbeReport{
			NetworkType:    strings.ToLower(strings.TrimSpace(networkType)),
			SkippedPrivacy: true,
			Summary:        "отключён в приватном режиме",
		}
		e.netProbeMu.Unlock()
		return
	}
	if ctx == nil || ctx.Err() != nil || !e.deviceOnline.Load() {
		return
	}
	nowUnix := time.Now().Unix()
	prevUnix := e.lastNetProbeUnix.Load()
	if !force && prevUnix > 0 && nowUnix-prevUnix < 20 {
		return
	}
	if !e.netProbeRunning.CompareAndSwap(false, true) {
		return
	}
	e.lastNetProbeUnix.Store(nowUnix)
	dnsCopy := append([]string(nil), cfg.DNSServers...)
	nodesCopy := append([]scanner.ProbedNode(nil), cachedNodes...)
	go func() {
		defer e.netProbeRunning.Store(false)
		rep := scanner.RunNetProbe(ctx, networkType, dnsCopy, nodesCopy)
		if ctx.Err() != nil {
			return
		}
		e.mu.RLock()
		stillPrivate := isPrivacyNetProbeBlocked(e.cfg)
		e.mu.RUnlock()
		if stillPrivate {
			ovpn.SetUDPPathHealthy(true)
			return
		}
		ovpn.SetUDPPathHealthy(rep.UDPHealthy)
		e.netProbeMu.Lock()
		e.lastNetProbe = rep
		e.netProbeMu.Unlock()
		e.addLog("INFO", "netprobe", rep.Summary)
	}()
}

// ConnectProbedNode pins and connects a specific verified node (chosen by user in Nodes tab)
// into the active pool and switches primary exit to it.
func (e *Engine) ConnectProbedNode(nodeID string) error {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return errors.New("пустой идентификатор узла")
	}
	e.mu.RLock()
	p := e.pool
	probed := append([]scanner.ProbedNode(nil), e.probedNodes...)
	e.mu.RUnlock()
	if p == nil {
		return errors.New("пул не запущен")
	}
	for _, n := range probed {
		if n.Candidate.ID == nodeID || n.ExitIP == nodeID {
			if strings.TrimSpace(n.Candidate.ProxyURI) != "" {
				e.mu.RLock()
				engCtx := e.ctx
				e.mu.RUnlock()
				if engCtx == nil {
					engCtx = context.Background()
				}
				return e.connectModularProbedNode(engCtx, p, n)
			}
			srcLow := strings.ToLower(strings.TrimSpace(n.Candidate.Source))
			if srcLow == "warp_awg" || srcLow == "warp_masque" || srcLow == "custom_wg" {
				if p.SelectSlotByExitOrEndpoint(n.ExitIP) || p.SelectSlotByExitOrEndpoint(n.Candidate.Endpoint()) {
					e.addLog("INFO", "engine", fmt.Sprintf("Выбран активный слот %s (%s)", n.Candidate.Proto, n.ExitIP))
					return nil
				}
				if srcLow == "warp_awg" || srcLow == "warp_masque" {
					e.mu.RLock()
					engCtx := e.ctx
					cfgCopy := e.cfg
					e.mu.RUnlock()
					if engCtx == nil {
						engCtx = context.Background()
					}
					go e.bootstrapWarpLayerWithOptions(engCtx, cfgCopy, p, false)
					e.addLog("INFO", "warp", "Запущено подключение быстрого WARP-слота...")
					return nil
				}
				return errors.New("WireGuard/AWG профиль временно отключён — переимпортируйте или переподключите пул")
			}
			if len(n.Candidate.OVPNRaw) == 0 && n.Candidate.OVPNBase64 != "" {
				if raw, err := base64.StdEncoding.DecodeString(n.Candidate.OVPNBase64); err == nil {
					n.Candidate.OVPNRaw = raw
				}
			}
			if len(n.Candidate.OVPNRaw) == 0 {
				return errors.New("нет OpenVPN конфигурации для выбранного узла")
			}
			p.ConnectNode(n)
			e.addLog("INFO", "engine", fmt.Sprintf("Подключаем выбранный узел %s (%s)", n.ExitIP, n.ExitCountryCC))
			return nil
		}
	}
	return errors.New("узел не найден в списке проверенных")
}

func (e *Engine) RotateSlot() (int, error) {
	e.mu.RLock()
	p := e.pool
	e.mu.RUnlock()
	if p == nil {
		return -1, errors.New("пул не запущен")
	}
	return p.RotatePrimary()
}

func (e *Engine) SelectSlot(slotIdx int) error {
	e.mu.RLock()
	p := e.pool
	e.mu.RUnlock()
	if p == nil {
		return errors.New("пул не запущен")
	}
	return p.SelectSlot(slotIdx)
}

func (e *Engine) BlacklistCurrentNode(reason string, ttl time.Duration) (string, error) {
	e.mu.RLock()
	p := e.pool
	e.mu.RUnlock()
	if p == nil {
		return "", errors.New("пул не запущен")
	}
	if strings.TrimSpace(reason) == "" {
		reason = "Заблокирован пользователем"
	}
	return p.BlacklistCurrentAndRotate(reason, ttl)
}

func (e *Engine) RemoveBlacklist(ip string) {
	e.mu.RLock()
	bl := e.blacklist
	e.mu.RUnlock()
	if bl != nil {
		bl.Remove(ip)
		e.addLog("INFO", "blacklist", "Удалён из ЧС: "+ip)
	}
}

// RunLeakTest performs a live end-to-end anonymity, DNS-over-TLS, Multi-Hop & 5-oracle reputation verification
// through the active primary residential tunnel slot or Multi-Hop circuit.
func (e *Engine) RunLeakTest(ctx context.Context) LeakTestResult {
	res := LeakTestResult{TestedAtUnix: time.Now().Unix()}
	e.mu.RLock()
	p := e.pool
	cfg := e.cfg
	e.mu.RUnlock()
	if p == nil {
		res.Error = "VPN не запущен"
		return res
	}
	slots := p.OrderedHealthySlots()
	if len(slots) == 0 {
		if cfg.MultiHop && cfg.StrictMultiHop {
			res.Error = "Multi-Hop каскад ещё строится (Kill-Switch активен)"
		} else {
			res.Error = "Нет активных резидентных слотов"
		}
		return res
	}

	var targetSlot int
	var inTunnelClient *http.Client
	var info *scanner.IPAPIInfo
	var err error
	start := time.Now()
	maxTry := len(slots)
	if maxTry > 3 {
		maxTry = 3
	}
	for i := 0; i < maxTry; i++ {
		candSlot := slots[i]
		start = time.Now()
		cli := &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
					return p.DialSlot(dctx, candSlot, network, addr)
				},
				DisableKeepAlives: true,
			},
		}
		info, err = scanner.FetchInTunnelExitInfo(ctx, cli)
		if err == nil {
			targetSlot = candSlot
			inTunnelClient = cli
			break
		}
	}
	if err != nil || inTunnelClient == nil {
		res.Error = "Ошибка запроса внутри туннеля: " + err.Error()
		return res
	}

	res.LatencyMs = int(time.Since(start).Milliseconds())
	res.ExitIP = info.Query
	res.Country = info.Country
	res.CountryCode = info.CountryCode
	res.City = info.City
	res.ISP = info.ISP
	res.ASN = info.AS
	res.ExitTimezone = info.Timezone
	res.ExitUTCOffsetSec = info.Offset
	_, localOff := time.Now().Zone()
	res.LocalUTCOffsetSec = localOff
	if info.Timezone != "" {
		res.TimezoneMismatch = localOff != info.Offset
	}
	res.TunnelMTU = p.SlotTunnelMTU(targetSlot)

	// Run 5 oracles inside the active exit tunnel + live Geo-Matched DoT (:853) + PTR rDNS + open VPN ports probe in parallel.
	var dotSNI string
	var dotLat int
	var dotErr error
	var exitPTR string
	var openPorts []int
	var auxWG sync.WaitGroup
	auxWG.Add(3)
	go func() {
		defer auxWG.Done()
		dotSNI, dotLat, dotErr = tunbridge.VerifyDoTThroughPool(ctx, p, targetSlot, cfg.DNSServers, cfg.GeoMatchedDNS)
	}()
	go func() {
		defer auxWG.Done()
		if ptr, perr := tunbridge.LookupPTRViaDoT(ctx, p, targetSlot, info.Query, cfg.DNSServers); perr == nil {
			exitPTR = ptr
		}
	}()
	go func() {
		defer auxWG.Done()
		openPorts = tunbridge.CheckOpenVPNPorts(ctx, p, targetSlot, info.Query)
	}()

	rep := scanner.EvaluateFiveOracles(ctx, inTunnelClient, info.Query, info)
	hasUnchecked := false
	for i := 1; i < len(rep.Oracles); i++ {
		if !rep.Oracles[i].Checked {
			hasUnchecked = true
			break
		}
	}
	if hasUnchecked && ctx.Err() == nil {
		rep = scanner.RetryUncheckedOracles(ctx, inTunnelClient, rep, info)
	}
	auxWG.Wait()

	res.Reputation = rep
	res.ExitPTR = exitPTR
	_, res.PTRSuspicious = ClassifyRDNS(exitPTR)
	res.OpenVPNPorts = openPorts
	if dotErr == nil && dotSNI != "" {
		res.EncryptedDNSVerified = true
		res.VerifiedDoTSNI = dotSNI
		res.DoTLatencyMs = dotLat
	}

	mhActive := false
	mhDiffCC := false
	if mh, ok := p.PrimaryMultiHopState(); ok && targetSlot >= pool.MultiHopSlotBase {
		mhActive = true
		mhDiffCC = mh.DifferentCountry
		res.MultiHopActive = true
		res.EntryIP = mh.EntryIP
		res.EntryCountryCode = mh.EntryCountryCode
		res.HopChain = fmt.Sprintf("%s -> %s", mh.EntryCountryCode, info.CountryCode)
	}

	res.IPv6Blocked = true
	res.WebRTCStunBlocked = cfg.BlockWebRTCStun
	res.KillSwitchArmed = cfg.KillSwitch
	res.ZeroDirectBypass = cfg.Routing.Mode == split.ModeGlobal &&
		!cfg.Routing.BypassRUDomains && !cfg.DPIDirectFastLane && !cfg.DNSUseDHCPForDirect && !cfg.Routing.YouTubeNoAds
	res.DomainIsolationActive = cfg.Routing.LoadBalanceMode == split.LoadBalanceIsolated || cfg.Routing.LoadBalanceMode == split.LoadBalanceBalanced
	res.TransportMaskingActive = cfg.TransportMasking
	res.StealthTCPActive = cfg.StealthTCPFingerprint
	res.GeoMatchedDNSActive = cfg.GeoMatchedDNS

	summary := ComputePrivacyScore(PrivacyEvalInput{
		Cfg:                  cfg,
		HealthySlots:         len(slots),
		MultiHopActive:       mhActive,
		MultiHopDiffCountry:  mhDiffCC,
		HopChain:             res.HopChain,
		ExitTier:             rep.Tier,
		EncryptedDNSVerified: res.EncryptedDNSVerified,
		VerifiedDoTSNI:       res.VerifiedDoTSNI,
		ExitPTR:              res.ExitPTR,
		PTRSuspicious:        res.PTRSuspicious,
		OpenVPNPortsChecked:  true,
		OpenVPNPorts:         res.OpenVPNPorts,
		TunnelMTU:            res.TunnelMTU,
	})
	res.PrivacyScore = summary.Score
	res.PrivacyGrade = summary.Grade
	res.Checks = summary.Checks
	res.Success = true
	return res
}

// BuildProxyPAC returns the unified PAC script using the live gateway (honoring KillSwitch,
// Direct mode, RU bypass, and custom direct rules), falling back to current Engine config.
func (e *Engine) BuildProxyPAC(proxyHostPort string) string {
	e.mu.RLock()
	gw := e.gateway
	cfg := e.cfg
	e.mu.RUnlock()
	if gw != nil {
		return gw.BuildProxyPAC(proxyHostPort)
	}
	rtr := split.NewRouter(cfg.Routing)
	tmp := gateway.New(gateway.Config{
		Router:     rtr,
		KillSwitch: cfg.KillSwitch,
	})
	return tmp.BuildProxyPAC(proxyHostPort)
}

func (e *Engine) GetConfig() Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg
}

func (e *Engine) Snapshot() Snapshot {
	e.mu.RLock()
	running := e.running
	scanning := e.scanning
	stage := e.connectionStage
	statusText := e.statusText
	lastErr := e.lastError
	errCat := e.errorCategory
	userHint := e.userHint
	cfg := e.cfg
	usedMirror := e.usedMirror
	tvURL := e.tvRemoteURL
	dpiStr := e.dpiStrategy
	netTyp := e.networkType
	devProf := e.deviceProfile
	// Reuse pre-stripped immutable UI slice so 500ms Android polls allocate zero O(N) ProbedNode copies.
	var probed []scanner.ProbedNode
	if len(e.probedNodes) > 0 {
		if len(e.probedNodesUI) == len(e.probedNodes) && e.probedNodesUIHead == &e.probedNodes[0] {
			probed = e.probedNodesUI
		} else {
			probed = make([]scanner.ProbedNode, len(e.probedNodes))
			copy(probed, e.probedNodes)
			for i := range probed {
				probed[i].Candidate.OVPNBase64 = ""
				probed[i].Candidate.OVPNRaw = nil
				probed[i].Candidate.ProxyURI = ""
			}
		}
	}
	scanProg := e.scanProgress
	startedAt := e.startedAt
	lastScan := e.lastScanAt
	tunAttached := e.tun != nil
	p := e.pool
	gw := e.gateway
	bl := e.blacklist
	txSec := e.txPerSec
	rxSec := e.rxPerSec
	catCnt := e.catalogCount
	reachCnt := e.reachableCount
	probCnt := e.probedCount
	goldCnt := e.goldCount
	silvCnt := e.silverCount
	fastCnt := e.fastCount
	e.mu.RUnlock()

	snap := Snapshot{
		Running:         running,
		TunAttached:     tunAttached,
		Scanning:        scanning,
		ConnectionStage: stage,
		StatusText:      statusText,
		LastError:       lastErr,
		ErrorCategory:   errCat,
		UserHint:        userHint,
		CatalogCount:    catCnt,
		ReachableCount:  reachCnt,
		ProbedCount:     probCnt,
		GoldCount:       goldCnt,
		SilverCount:     silvCnt,
		FastCount:       fastCnt,
		UsedMirror:      usedMirror,
		TVRemoteURL:     tvURL,
		DPIStrategy:     dpiStr,
		NetworkType:     netTyp,
		DeviceProfile:   devProf,
		YouTubeSlot:     -1,
		MaxSlots:        cfg.MaxSlots,
		Slots:           make([]pool.SlotState, 0),
		ProbedNodes:     make([]scanner.ProbedNode, 0, len(probed)),
		Blacklist:       make([]catalog.BlacklistEntry, 0),
		Logs:            make([]LogLine, 0),
		ScanProgress:    scanProg,
		TxBytesPerSec:   txSec,
		RxBytesPerSec:   rxSec,
	}
	snap.CommunityAliveCount = int(e.communityAlive.Load())
	if cfg.Routing.BlockAds {
		snap.AdblockRulesCount = split.DynamicAdblockRuleCount()
	}
	e.communityMu.RLock()
	if len(e.subStatuses) > 0 {
		snap.SubscriptionStatuses = append([]catalog.SubscriptionStatus(nil), e.subStatuses...)
	}
	e.communityMu.RUnlock()
	if len(probed) > 0 {
		snap.ProbedNodes = probed
	}
	if running && !startedAt.IsZero() {
		snap.UptimeSeconds = int64(time.Since(startedAt).Seconds())
	}
	if !lastScan.IsZero() {
		snap.LastScanUnix = lastScan.Unix()
	}
	if p != nil {
		snap.Slots, snap.PrimarySlot, snap.HealthySlots, snap.TotalTxBytes, snap.TotalRxBytes, snap.TotalFailovers = p.Snapshot()
		snap.StallHeals = p.StallHealCount()
		snap.ActiveAdaptation = p.ActiveAdaptationSummary()
		snap.WhitelistStage = e.WhitelistStage()
		if ds := e.DownloadState(); ds.Status != "" && ds.Status != "idle" {
			dsCopy := ds
			snap.DownloadState = &dsCopy
		}
		snap.MultiHopEnabled = p.MultiHopEnabled()
		snap.MultiHopCircuits = p.MultiHopStates()
		snap.IdentityEpoch = p.IdentityEpoch()
		snap.DpiDesyncStrategy = ovpn.GlobalSoftEtherCircular().NetworkWinner()
		e.netProbeMu.RLock()
		snap.NetProbeSummary = e.lastNetProbe.Summary
		e.netProbeMu.RUnlock()
		mhActive := false
		mhDiffCC := false
		hopChain := ""
		exitTier := ""
		if mh, ok := p.PrimaryMultiHopState(); ok {
			mhActive = true
			mhDiffCC = mh.DifferentCountry
			hopChain = fmt.Sprintf("%s -> %s", mh.EntryCountryCode, mh.ExitCountryCode)
			exitTier = mh.ExitTier
		} else if snap.PrimarySlot >= 0 && snap.PrimarySlot < len(snap.Slots) && snap.Slots[snap.PrimarySlot].Healthy {
			exitTier = snap.Slots[snap.PrimarySlot].Tier
		}
		snap.MultiHopActive = mhActive
		ps := ComputePrivacyScore(PrivacyEvalInput{
			Cfg:                  cfg,
			HealthySlots:         snap.HealthySlots,
			MultiHopActive:       mhActive,
			MultiHopDiffCountry:  mhDiffCC,
			HopChain:             hopChain,
			ExitTier:             exitTier,
			EncryptedDNSVerified: cfg.StrictEncryptedDNS,
		})
		snap.PrivacyScore = ps.Score
		snap.PrivacyGrade = ps.Grade
		if ytIdx, ytExit, ytCC, ytSpd, ytLat, ytAF, ytShadow, ytOK := p.YouTubeSlotInfo(); ytOK {
			snap.YouTubeSlot = ytIdx
			snap.YouTubeShadow = ytShadow
			snap.YouTubeExitIP = ytExit
			snap.YouTubeCountry = ytCC
			snap.YouTubeSpeed = ytSpd
			snap.YouTubeLatency = ytLat
			if e.ytHunting.Load() && (!ytAF || !ytShadow) && cfg.Routing.YouTubeNoAds {
				snap.YouTubeStatus = "hunting"
			} else if ytAF {
				snap.YouTubeStatus = "ad_free"
			} else if ytSpd >= 2000 {
				snap.YouTubeStatus = "turbo"
			} else {
				snap.YouTubeStatus = "fast_pool"
			}
		} else if e.ytHunting.Load() && e.ytTriggeredByUser.Load() {
			snap.YouTubeStatus = "hunting"
		}
		if running && snap.HealthySlots > 0 {
			snap.ErrorCategory = ""
			snap.ConnectionStage = "connected"
			if scanning {
				snap.StatusText = fmt.Sprintf("Подключено (%d/%d слотов) • добираем резерв...", snap.HealthySlots, cfg.MaxSlots)
			} else {
				snap.StatusText = fmt.Sprintf("Защищено • активных слотов: %d из %d", snap.HealthySlots, cfg.MaxSlots)
			}
		}
	}
	if gw != nil {
		snap.GatewayAddr = gw.ListenAddr()
		snap.ActiveConns, snap.ProxiedConns, snap.DirectConns, snap.BlockedConns = gw.Stats()
		snap.HedgedWins = gw.HedgedWins()
		if cfg.AllowLANShare {
			if lanIP := DetectLocalIPv4(); lanIP != "" {
				snap.LANShareAddr = fmt.Sprintf("%s:%d", lanIP, cfg.GatewayPort)
			}
		}
	}
	if bl != nil {
		if list := bl.List(); len(list) > 0 {
			snap.Blacklist = list
		}
	}

	e.logMu.Lock()
	if len(e.logs) > 0 {
		start := 0
		if len(e.logs) > 100 {
			start = len(e.logs) - 100
		}
		snap.Logs = append([]LogLine(nil), e.logs[start:]...)
	}
	e.logMu.Unlock()

	return snap
}

// NotificationSummary returns a compact (~250-byte) notification status payload without copying
// probed nodes, logs, oracles, or blacklist slices.
func (e *Engine) NotificationSummary() NotificationSummary {
	e.mu.RLock()
	running := e.running
	scanning := e.scanning
	statusText := e.statusText
	maxSlots := e.cfg.MaxSlots
	rxSec := e.rxPerSec
	txSec := e.txPerSec
	reachCnt := e.reachableCount
	catCnt := e.catalogCount
	goldCnt := e.goldCount
	p := e.pool
	e.mu.RUnlock()

	sum := NotificationSummary{
		Running:        running,
		Scanning:       scanning,
		MaxSlots:       maxSlots,
		StatusText:     statusText,
		RxBytesPerSec:  rxSec,
		TxBytesPerSec:  txSec,
		ReachableCount: reachCnt,
		CatalogCount:   catCnt,
		GoldCount:      goldCnt,
	}
	if p != nil {
		sum.HealthySlots, sum.ActiveExitIP, sum.ActiveCountryCode, sum.ActiveTier, sum.ActiveCleanOracles = p.ActiveSummary()
		if running && sum.HealthySlots > 0 {
			if scanning {
				sum.StatusText = fmt.Sprintf("Подключено (%d/%d слотов) • добираем резерв...", sum.HealthySlots, maxSlots)
			} else {
				sum.StatusText = fmt.Sprintf("Защищено • активных слотов: %d из %d", sum.HealthySlots, maxSlots)
			}
		}
	}
	return sum
}

// Stop shuts down TUN, gateway, pool, and background goroutines cleanly without ever hanging.
func (e *Engine) Stop() {
	e.mu.Lock()
	if !e.running {
		e.connectionStage = "disconnected"
		e.statusText = "Отключено"
		e.mu.Unlock()
		return
	}
	e.running = false
	e.scanning = false
	e.ytTriggeredByUser.Store(false)
	e.connectionStage = "stopping"
	e.statusText = "Отключение..."
	cancel := e.cancel
	scanCancel := e.scanCancel
	explorerCancel := e.explorerCancel
	ytCancel := e.ytHuntCancel
	tb := e.tun
	gw := e.gateway
	p := e.pool
	rel := e.reliability
	e.tun = nil
	e.gateway = nil
	e.pool = nil
	e.scanCancel = nil
	e.explorerCancel = nil
	e.ytHuntCancel = nil
	e.txPerSec = 0
	e.rxPerSec = 0
	e.mu.Unlock()

	e.modularOnceMu.Lock()
	e.bootstrappedURIs = ""
	e.bootstrappedWGConfs = ""
	e.modularOnceMu.Unlock()
	e.warpRegenStreak.Store(0)
	e.warpLastRegenUnix.Store(0)
	e.warpRegenMu.Lock()
	e.warpFailedEndpoints = nil
	e.warpRegenMu.Unlock()

	if e.dlMgr != nil {
		e.dlMgr.Cancel()
	}
	e.communityMu.Lock()
	commCancel := e.communityCancel
	e.communityCancel = nil
	e.communityMu.Unlock()
	if commCancel != nil {
		commCancel()
	}
	if ytCancel != nil {
		ytCancel()
	}
	if explorerCancel != nil {
		explorerCancel()
	}
	if scanCancel != nil {
		scanCancel()
	}
	if cancel != nil {
		cancel()
	}
	// Close TUN, gateway, and pool concurrently with bounded cleanup so Stop() returns fast!
	var wg sync.WaitGroup
	if tb != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = tb.Close()
		}()
	}
	if gw != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = gw.Close()
		}()
	}
	if p != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = p.Close()
		}()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1100 * time.Millisecond):
	}

	e.mu.Lock()
	e.connectionStage = "disconnected"
	e.statusText = "Отключено"
	e.setProbedNodesLocked(nil)
	e.mu.Unlock()
	if rel != nil {
		rel.Save()
	}
	e.addLog("INFO", "engine", "Ядро ResiGate остановлено")
	runtime.GC()
	debug.FreeOSMemory()
}

func applyRuntimeNetworkProfile(effProf string, tb *tunbridge.Bridge) {
	ovpn.SetSoftEtherUDPNetworkProfile(effProf)
	ovpn.SetDNSNetworkProfile(effProf)
	if tb != nil {
		tb.SetNetworkProfile(effProf)
	}
}

func (e *Engine) scheduleScanRetry(ctx context.Context, streak int32) {
	if ctx == nil || ctx.Err() != nil || streak <= 0 || streak > 2 {
		return
	}
	if !e.scanRetryPending.CompareAndSwap(false, true) {
		return
	}
	delay := 8 * time.Second
	if streak >= 2 {
		delay = 22 * time.Second
	}
	e.addLog("INFO", "scanner", fmt.Sprintf("Повторное сканирование через %d с после стабилизации сети (попытка #%d)", int(delay.Seconds()), streak))
	go func() {
		defer e.scanRetryPending.Store(false)
		t := time.NewTimer(delay)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if !e.deviceOnline.Load() || ctx.Err() != nil {
			return
		}
		e.mu.RLock()
		shouldRun := e.running && !e.scanning
		e.mu.RUnlock()
		if shouldRun {
			e.TriggerScan()
		}
	}()
}

func (e *Engine) recoverFromZeroHealthySlots() {
	e.mu.RLock()
	running := e.running
	p := e.pool
	cfg := e.cfg
	scanning := e.scanning
	startedAt := e.startedAt
	lastScan := e.lastScanAt
	rawProbed := append([]scanner.ProbedNode(nil), e.probedNodes...)
	e.mu.RUnlock()
	if !running || p == nil {
		return
	}
	// Honor a 10s startup grace period so initial warm-cache race never triggers a duplicate emergency recovery.
	if !startedAt.IsZero() && time.Since(startedAt) < 10*time.Second {
		return
	}
	if _, _, healthyCnt, _, _, _ := p.Snapshot(); healthyCnt > 0 {
		return
	}
	now := time.Now().Unix()
	onlineNow := e.deviceOnline.Load()
	minWait := int64(8)
	if !onlineNow || p.InLocalNetBackoff() {
		// Allow infrequent recovery probe even if OS missed online transition (no Kill Switch deadlock),
		// without burning CPU/battery in an 8-second offline dial storm.
		minWait = 45
	}
	prev := e.lastZeroRecover.Load()
	if now-prev < minWait || !e.lastZeroRecover.CompareAndSwap(prev, now) {
		return
	}

	p.ClearCooldowns()
	cached := make([]scanner.ProbedNode, 0, len(rawProbed))
	for _, n := range rawProbed {
		if strings.EqualFold(n.Reputation.Tier, "REJECTED") && !n.Candidate.IsCustom {
			continue
		}
		if strings.EqualFold(n.Reputation.Tier, "FAST") && !cfg.Routing.SmartTierRouting && !n.Candidate.IsCustom {
			continue
		}
		if len(n.Candidate.OVPNRaw) == 0 {
			if strings.TrimSpace(n.Candidate.OVPNBase64) == "" {
				continue
			}
			raw, err := base64.StdEncoding.DecodeString(n.Candidate.OVPNBase64)
			if err != nil || len(raw) < 32 {
				continue
			}
			n.Candidate.OVPNRaw = raw
		}
		cached = append(cached, n)
	}
	if len(cached) == 0 {
		cached = e.loadWarmNodesWithTTL(cfg, true)
	}
	if len(cached) == 0 {
		cached = e.loadWarmNodesWithTTL(cfg, false)
	}
	if onlineNow {
		e.addLog("WARN", "engine", "0 здоровых слотов — экстренное восстановление пула (очистка cooldown и гонка кэша)")
	} else {
		e.addLog("INFO", "engine", "Офлайн-проверка связи (0 слотов) — лёгкая проба топ-узлов кэша")
	}
	if len(cached) > 0 {
		p.SeedCandidates(cached)
		n := 10
		conc := 6
		if !onlineNow {
			n = 4
			conc = 2
		}
		if len(cached) < n {
			n = len(cached)
		}
		p.RaceWarmCandidates(cached[:n], conc, e.warmCriticalPaths)
	}
	// Give warm race 2.5s to bring slots up; skip 480-node catalog scan when OS reports offline / ENETUNREACH.
	time.Sleep(2500 * time.Millisecond)
	_, _, healthyAfterRace, _, _, _ := p.Snapshot()
	if healthyAfterRace > 0 {
		e.deviceOnline.Store(true)
		p.SetDeviceOnline(true)
	} else if onlineNow && cfg.WhitelistLadderEnabled && e.ladder != nil {
		if stage, changed := e.ladder.RecordBlockedAttempt(); changed {
			e.SetWhitelistStage(stage.String())
			e.addLog("WARN", "ladder", "Лестница белых списков: "+stage.Title())
			if stage == transport.StageWarp && !cfg.MultiHop && !cfg.StrictMultiHop && !cfg.StrictGoldExitOnly {
				e.mu.RLock()
				engCtx := e.ctx
				e.mu.RUnlock()
				go e.bootstrapWarpLayer(engCtx, cfg, p)
			}
		}
	}
	if p.InLocalNetBackoff() && healthyAfterRace == 0 {
		return
	}
	if !onlineNow && healthyAfterRace == 0 {
		return
	}
	if !scanning && (healthyAfterRace == 0 || time.Since(lastScan) >= 12*time.Minute || p.CandidateCount() == 0) {
		go e.TriggerScan()
	}
}

func (e *Engine) bandwidthLoop(ctx context.Context) {
	tm := time.NewTimer(1 * time.Second)
	defer tm.Stop()
	deficitTicks := 0
	zeroTicks := 0
	offlineZeroTicks := 0
	var lastAutoRefill time.Time
	var lastShadowHealUnix int64
	var lastShadowSlowRehuntUnix int64
	shadowSlowTicks := 0
	degradedPoolTicks := 0
	prevSlotRx := make(map[int]uint64, 9)
	prevSlotTx := make(map[int]uint64, 9)
	slotZeroRxTicks := make(map[int]int, 9)
	prevWallUnix := time.Now().Unix()
	var lastWakeProbeUnix int64
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.powerWakeCh:
			if !tm.Stop() {
				select {
				case <-tm.C:
				default:
				}
			}
			tm.Reset(100 * time.Millisecond)
		case <-tm.C:
			wallNow := time.Now().Unix()
			wallJump := wallNow - prevWallUnix
			prevWallUnix = wallNow

			e.mu.RLock()
			p := e.pool
			scanning := e.scanning
			scanStarted := e.scanStartedAt
			cfgCopy := e.cfg
			maxSlots := e.cfg.MaxSlots
			shadowAutoHeal := e.cfg.ShadowYTAutoHeal
			ytNoAds := e.cfg.Routing.YouTubeNoAds
			proxyStreaming := e.cfg.Routing.ProxyStreaming
			lowRam := e.cfg.LowRAMMode
			screenOn := e.screenOn
			effProf := e.deviceProfile
			startedAt := e.startedAt
			e.mu.RUnlock()
			if p == nil {
				tm.Reset(1 * time.Second)
				continue
			}

			// Watchdog: if TriggerScan ever outlives its 95s context timeout + 25s grace,
			// force-release the scanning flag so periodic refresh and auto-refill never stay wedged.
			if scanning && !scanStarted.IsZero() && time.Since(scanStarted) > 120*time.Second {
				var staleCancel context.CancelFunc
				e.mu.Lock()
				if e.scanning && !e.scanStartedAt.IsZero() && time.Since(e.scanStartedAt) > 120*time.Second {
					staleCancel = e.scanCancel
					e.scanCancel = nil
					e.scanGen++
					e.scanning = false
					e.scanStartedAt = time.Time{}
					scanning = false
				}
				e.mu.Unlock()
				if staleCancel != nil {
					staleCancel()
				}
				e.addLog("WARN", "engine", "Watchdog: зависшее сканирование (>120с) принудительно сброшено для разблокировки автообновления")
			}

			states, _, healthyCnt, tx, rx, _ := p.Snapshot()
			if wallJump >= 45 && wallNow-lastWakeProbeUnix >= 60 {
				lastWakeProbeUnix = wallNow
				e.addLog("INFO", "engine", fmt.Sprintf("Обнаружен выход из глубокого сна (%dс) — проверка и быстрое восстановление пула", wallJump))
				go e.NotifyWakeup()
			}
			onlineNow := e.deviceOnline.Load() && !p.InLocalNetBackoff()
			candCnt := p.CandidateCount()
			anyConnecting := false
			bestMainSpeed := 0
			for _, st := range states {
				if st.Connecting {
					anyConnecting = true
				}
				if st.Healthy {
					if st.SpeedKbps > bestMainSpeed {
						bestMainSpeed = st.SpeedKbps
					}
					var rxDelta, txDelta uint64
					if prev, has := prevSlotRx[st.Index]; has && st.RxBytes > prev {
						rxDelta = st.RxBytes - prev
						p.UpdateLiveThroughputSample(st.Index, rxDelta)
					}
					if prevT, hasT := prevSlotTx[st.Index]; hasT && st.TxBytes > prevT {
						txDelta = st.TxBytes - prevT
					}
					prevSlotRx[st.Index] = st.RxBytes
					prevSlotTx[st.Index] = st.TxBytes
					if onlineNow && st.ActiveStreams > 0 && txDelta >= 512 && rxDelta == 0 {
						slotZeroRxTicks[st.Index]++
						if slotZeroRxTicks[st.Index] >= 7 {
							slotZeroRxTicks[st.Index] = 0
							go p.RecordSlotStall(st.Index, "tx_without_rx_7s")
						}
					} else if rxDelta > 0 || !onlineNow {
						slotZeroRxTicks[st.Index] = 0
					}
				} else {
					delete(prevSlotRx, st.Index)
					delete(prevSlotTx, st.Index)
					delete(slotZeroRxTicks, st.Index)
				}
			}
			// Track live RX throughput EWMA and TX-without-RX stall detection for isolated Shadow YouTube slot (#99).
			if shTx, shRx, shHealthy := p.ShadowTrafficStats(); shHealthy {
				var shRxDelta, shTxDelta uint64
				if prev, has := prevSlotRx[pool.ShadowSlotIndex]; has && shRx > prev {
					shRxDelta = shRx - prev
					p.UpdateLiveThroughputSample(pool.ShadowSlotIndex, shRxDelta)
				}
				if prevT, hasT := prevSlotTx[pool.ShadowSlotIndex]; hasT && shTx > prevT {
					shTxDelta = shTx - prevT
				}
				prevSlotRx[pool.ShadowSlotIndex] = shRx
				prevSlotTx[pool.ShadowSlotIndex] = shTx
				if onlineNow && shTxDelta >= 512 && shRxDelta == 0 {
					slotZeroRxTicks[pool.ShadowSlotIndex]++
					if slotZeroRxTicks[pool.ShadowSlotIndex] >= 7 {
						slotZeroRxTicks[pool.ShadowSlotIndex] = 0
						go p.RecordSlotStall(pool.ShadowSlotIndex, "tx_without_rx_7s")
					}
				} else if shRxDelta > 0 || !onlineNow {
					slotZeroRxTicks[pool.ShadowSlotIndex] = 0
				}
			} else {
				delete(prevSlotRx, pool.ShadowSlotIndex)
				delete(prevSlotTx, pool.ShadowSlotIndex)
				delete(slotZeroRxTicks, pool.ShadowSlotIndex)
			}

			// Stage 1: Autonomous Shadow YouTube auto-heal with exponential backoff (90->240->420->600s),
			// paused while screen is off or device is offline to save battery and prevent hunt storms.
			if shadowAutoHeal && proxyStreaming && ytNoAds && healthyCnt > 0 && screenOn && onlineNow && !e.ytHunting.Load() &&
				!startedAt.IsZero() && time.Since(startedAt) >= 20*time.Second {
				_, shExit, shCC, shSpd, _, _, isShadow, shOK := p.YouTubeSlotInfo()
				minShKbps := minHealthyShadowKbps(effProf)
				if shOK && isShadow && shSpd > 0 && shSpd < minShKbps && bestMainSpeed >= minShKbps && bestMainSpeed >= shSpd*2 {
					shadowSlowTicks++
				} else {
					shadowSlowTicks = 0
				}
				healCooldownSec := shadowHealCooldownSec(lowRam, e.ytHuntFailStreak.Load())
				if wallNow-lastShadowHealUnix >= healCooldownSec && p.ShadowNeedsProactiveRefresh(48*time.Minute) {
					lastShadowHealUnix = wallNow
					shadowSlowTicks = 0
					e.addLog("INFO", "youtube", "Проактивное обновление теневого YouTube-слота (Make-Before-Break, 48 мин / rekey)")
					go e.NotifyYouTubeActive("shadow-proactive-refresh")
				} else if wallNow-lastShadowHealUnix >= healCooldownSec && (!shOK || !isShadow) {
					lastShadowHealUnix = wallNow
					shadowSlowTicks = 0
					go e.NotifyYouTubeActive("shadow-prewarm")
				} else if shadowSlowTicks >= 15 && wallNow-lastShadowSlowRehuntUnix >= 300 {
					lastShadowSlowRehuntUnix = wallNow
					shadowSlowTicks = 0
					e.addLog("INFO", "youtube", fmt.Sprintf("Теневой YouTube-слот %s (%s) просел до %d кбит/с (лучший основной: %d кбит/с) — фоновый поиск быстрее",
						shExit, shCC, shSpd, bestMainSpeed))
					go e.NotifyYouTubeActive("shadow-slow-rehunt")
				}
			} else {
				shadowSlowTicks = 0
			}

			// Continuous quality floor watchdog: if all healthy slots are stuck on BRONZE / <1.5 Mbps / >900 ms
			// for 60s while screen is on and online, upgrade via Make-Before-Break (300s/600s cooldown).
			if screenOn && onlineNow && !scanning && healthyCnt > 0 && !startedAt.IsZero() && time.Since(startedAt) >= 45*time.Second {
				if degraded, _ := isPoolQualityDegraded(states); degraded {
					degradedPoolTicks++
					if degradedPoolTicks >= 60 {
						degradedPoolTicks = 0
						go e.maybeHealDegradedPool("watchdog")
					}
				} else {
					degradedPoolTicks = 0
				}
			} else {
				degradedPoolTicks = 0
			}

			e.mu.Lock()
			if tx >= e.prevTx {
				e.txPerSec = tx - e.prevTx
			}
			if rx >= e.prevRx {
				e.rxPerSec = rx - e.prevRx
			}
			e.prevTx = tx
			e.prevRx = rx
			e.mu.Unlock()

			if healthyCnt == 0 && !anyConnecting {
				if e.deviceOnline.Load() && !p.InLocalNetBackoff() {
					offlineZeroTicks = 0
					zeroTicks++
					if zeroTicks >= 2 && !scanning {
						zeroTicks = 0
						go e.recoverFromZeroHealthySlots()
					}
				} else {
					zeroTicks = 0
					offlineZeroTicks++
					if offlineZeroTicks >= 45 && !scanning {
						offlineZeroTicks = 0
						go e.recoverFromZeroHealthySlots()
					}
				}
			} else {
				zeroTicks = 0
				offlineZeroTicks = 0
			}

			if onlineNow && !scanning && !anyConnecting && candCnt == 0 && healthyCnt < maxSlots && (screenOn || effProf == "tv") {
				deficitTicks++
				if deficitTicks >= 6 && (lastAutoRefill.IsZero() || time.Since(lastAutoRefill) >= 20*time.Second) {
					deficitTicks = 0
					lastAutoRefill = time.Now()
					e.addLog("INFO", "engine", fmt.Sprintf("Активных слотов %d/%d, резерв пуст — запускаем автодобор узлов", healthyCnt, maxSlots))
					go e.TriggerScan()
				}
			} else {
				deficitTicks = 0
			}

			// Autonomous WARP self-heal: if WARP is enabled, absent from the pool, and backoff elapsed,
			// regenerate a clean Cloudflare WARP slot in background.
			if cfgCopy.EnableWarpFastLayer && !cfgCopy.MultiHop && !cfgCopy.StrictMultiHop && !cfgCopy.StrictGoldExitOnly &&
				healthyCnt > 0 && !scanning && (screenOn || effProf == "tv") && onlineNow &&
				!p.HasAnyWarpSlot() && !e.warpBootstrapping.Load() && !transport.IsWarpSkipped(time.Now()) &&
				!startedAt.IsZero() && time.Since(startedAt) >= 40*time.Second {
				prevRegen := e.warpLastRegenUnix.Load()
				waitSec := warpRegenBackoffSec(e.warpRegenStreak.Load())
				if wallNow-prevRegen >= waitSec && e.warpLastRegenUnix.CompareAndSwap(prevRegen, wallNow) {
					go e.bootstrapWarpLayerWithOptions(ctx, cfgCopy, p, false)
				}
			}

			nextDelay := 1 * time.Second
			if !screenOn && effProf != "tv" && !scanning && healthyCnt > 0 && p.IdleSeconds() > 45 {
				nextDelay = 15 * time.Second
			}
			tm.Reset(nextDelay)
		}
	}
}

func (e *Engine) periodicRefreshLoop(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.mu.RLock()
			screenOn := e.screenOn
			effProf := e.deviceProfile
			e.mu.RUnlock()
	if !screenOn && effProf != "tv" || !e.deviceOnline.Load() || (e.IsVideoActive()) {
				e.pendingRefresh.Store(true)
				continue
			}
			e.addLog("INFO", "engine", "Плановое обновление каталога резидентных узлов")
			go e.TriggerScan()
		}
	}
}

func countTiers(nodes []scanner.ProbedNode) (gold, silver, fast int) {
	for _, n := range nodes {
		switch n.Reputation.Tier {
		case "GOLD":
			gold++
		case "SILVER":
			silver++
		case "FAST":
			fast++
		}
	}
	return
}

func normalizeConfig(cfg Config) Config {
	def := DefaultConfig()
	if cfg.GatewayPort <= 0 || cfg.GatewayPort > 65535 {
		cfg.GatewayPort = def.GatewayPort
	}
	if cfg.SlotBasePort <= 0 || cfg.SlotBasePort > 65520 {
		cfg.SlotBasePort = def.SlotBasePort
	}
	if cfg.TVRemotePort <= 0 || cfg.TVRemotePort > 65535 {
		cfg.TVRemotePort = def.TVRemotePort
	}
	if cfg.MaxSlots <= 0 {
		cfg.MaxSlots = def.MaxSlots
	}
	if cfg.MaxSlots > 8 {
		cfg.MaxSlots = 8
	}
	if cfg.SoftEtherMultiTCP <= 0 {
		cfg.SoftEtherMultiTCP = def.SoftEtherMultiTCP
	}
	if cfg.SoftEtherMultiTCP > 8 {
		cfg.SoftEtherMultiTCP = 8
	}
	if cfg.LowRAMMode {
		// Honor user-selected MaxSlots & SoftEtherMultiTCP (e.g. 8-slot TV max mode);
		// keep LowRAMMode strictly on non-destructive background scanner/refresh hygiene.
		if cfg.AutoRefreshMinutes > 0 && cfg.AutoRefreshMinutes < 90 {
			cfg.AutoRefreshMinutes = 90
		}
	}
	if len(cfg.DNSServers) == 0 {
		cfg.DNSServers = def.DNSServers
	}
	if cfg.TargetProbeURL == "" {
		cfg.TargetProbeURL = def.TargetProbeURL
	}
	if cfg.Routing.Mode == "" {
		cfg.Routing.Mode = split.ModeSmartSplit
	}
	if len(cfg.Filter.AllowedCountries) == 0 && len(cfg.Filter.ExcludedCountries) == 0 {
		cfg.Filter.ExcludedCountries = []string{"RU", "CN", "IR", "KP"}
	}
	return cfg
}

func parseDNSAddrs(list []string) []netip.Addr {
	out := make([]netip.Addr, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		}
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		out = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	}
	return out
}

var (
	localIPCacheMu sync.Mutex
	localIPCache   string
	localIPCacheAt time.Time
)

// DetectLocalIPv4 returns the best non-loopback LAN IPv4 address for LAN proxy / TV Companion QR.
// Uses a non-blocking UDP connect route lookup first so Android SELinux never logs netlink_route_socket denials every second.
func DetectLocalIPv4() string {
	localIPCacheMu.Lock()
	defer localIPCacheMu.Unlock()
	if time.Since(localIPCacheAt) < 20*time.Second {
		return localIPCache
	}

	probeTargets := []string{"8.8.8.8:53", "192.168.1.254:53", "10.0.0.1:53"}
	for _, target := range probeTargets {
		conn, err := net.DialTimeout("udp4", target, 150*time.Millisecond)
		if err != nil {
			continue
		}
		ua, ok := conn.LocalAddr().(*net.UDPAddr)
		_ = conn.Close()
		if !ok || ua.IP == nil {
			continue
		}
		v4 := ua.IP.To4()
		if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
			continue
		}
		// Skip internal gVisor TUN subnet if called inside a host route
		if v4[0] == 10 && v4[1] == 88 && v4[2] == 0 {
			continue
		}
		localIPCache = v4.String()
		localIPCacheAt = time.Now()
		return localIPCache
	}

	// Android blocks net.Interfaces() via SELinux netlink_route_socket restrictions; skip on Android.
	if runtime.GOOS == "android" {
		localIPCache = ""
		localIPCacheAt = time.Now()
		return ""
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		// Cache failure briefly to avoid repeating denied netlink calls every 1s snapshot tick.
		localIPCache = ""
		localIPCacheAt = time.Now()
		return ""
	}
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		nameLow := strings.ToLower(iface.Name)
		if strings.HasPrefix(nameLow, "tun") || strings.HasPrefix(nameLow, "ppp") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 != nil && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() {
				localIPCache = v4.String()
				localIPCacheAt = time.Now()
				return localIPCache
			}
		}
	}
	localIPCache = ""
	localIPCacheAt = time.Now()
	return ""
}

// bootstrapModularTransports installs custom proxy URIs (vless://, hy2://, webtunnel://)
// and optionally probes/attaches Cloudflare WARP/MASQUE as a secondary FAST lane.
func (e *Engine) bootstrapModularTransports(ctx context.Context, cfg Config) {
	if ctx == nil || ctx.Err() != nil {
		return
	}
	e.mu.RLock()
	p := e.pool
	running := e.running
	e.mu.RUnlock()
	if !running || p == nil {
		return
	}

	uriKey := strings.Join(cfg.Filter.CustomProxyURIs, "|")
	e.modularOnceMu.Lock()
	alreadyDone := e.bootstrappedURIs == uriKey
	if !alreadyDone {
		e.bootstrappedURIs = uriKey
	}
	e.modularOnceMu.Unlock()

	if !alreadyDone {
		keepCustomEPs := make(map[string]bool, len(cfg.Filter.CustomProxyURIs))
		for _, raw := range cfg.Filter.CustomProxyURIs {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			low := strings.ToLower(raw)
			switch {
			case strings.HasPrefix(low, "vless://"):
				if vc, err := transport.ParseVlessURI(raw); err == nil {
					keepCustomEPs[net.JoinHostPort(vc.Host, fmt.Sprintf("%d", vc.Port))] = true
				}
			case strings.HasPrefix(low, "hy2://"), strings.HasPrefix(low, "hysteria2://"):
				if hc, err := transport.ParseHysteria2URI(raw); err == nil {
					keepCustomEPs[net.JoinHostPort(hc.Host, fmt.Sprintf("%d", hc.Port))] = true
				}
			case strings.HasPrefix(low, "webtunnel://"):
				if wc, err := transport.ParseWebTunnelURI(raw); err == nil {
					keepCustomEPs[net.JoinHostPort(wc.Host, fmt.Sprintf("%d", wc.Port))] = true
				}
			}
		}
		p.CloseCustomSlotsNotIn("custom", keepCustomEPs)
		e.removeProbedNodesByPredicate(func(n scanner.ProbedNode) bool {
			return strings.EqualFold(n.Candidate.Source, "custom") && !keepCustomEPs[n.Candidate.Endpoint()]
		})

		for _, raw := range cfg.Filter.CustomProxyURIs {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			low := strings.ToLower(raw)
			var slot transport.TransportSlot
			var host, remark string
			switch {
			case strings.HasPrefix(low, "vless://"):
				vc, err := transport.ParseVlessURI(raw)
				if err != nil {
					e.addLog("WARN", "plugin", "Некорректная ссылка VLESS: "+err.Error())
					continue
				}
				if p.HasEndpoint(net.JoinHostPort(vc.Host, fmt.Sprintf("%d", vc.Port))) {
					continue
				}
				s, err := transport.NewVlessXHTTPSlot(vc)
				if err != nil {
					continue
				}
				slot, host, remark = s, vc.Host, vc.Remark
			case strings.HasPrefix(low, "hy2://"), strings.HasPrefix(low, "hysteria2://"):
				hc, err := transport.ParseHysteria2URI(raw)
				if err != nil {
					e.addLog("WARN", "plugin", "Некорректная ссылка Hysteria2: "+err.Error())
					continue
				}
				if p.HasEndpoint(net.JoinHostPort(hc.Host, fmt.Sprintf("%d", hc.Port))) {
					continue
				}
				cCtx, cCancel := context.WithTimeout(ctx, 8*time.Second)
				s, err := transport.ConnectHysteria2Slot(cCtx, hc)
				cCancel()
				if err != nil {
					e.addLog("WARN", "plugin", "Ошибка подключения Hysteria2: "+err.Error())
					continue
				}
				slot, host, remark = s, hc.Host, hc.Remark
			case strings.HasPrefix(low, "webtunnel://"):
				wc, err := transport.ParseWebTunnelURI(raw)
				if err != nil {
					e.addLog("WARN", "plugin", "Некорректная ссылка WebTunnel: "+err.Error())
					continue
				}
				if p.HasEndpoint(net.JoinHostPort(wc.Host, fmt.Sprintf("%d", wc.Port))) {
					continue
				}
				s, err := transport.NewWebTunnelSlot(wc)
				if err != nil {
					continue
				}
				slot, host, remark = s, wc.Host, wc.Remark
			default:
				continue
			}
			if remark == "" {
				remark = slot.ProtocolBadge()
			}
			node := scanner.ProbedNode{
				Candidate: catalog.Candidate{
					ID:           slot.Endpoint(),
					HostName:     host,
					EntryIP:      host,
					Port:         443,
					Proto:        slot.ProtocolBadge(),
					Source:       "custom",
					CountryShort: "XX",
					CountryLong:  remark,
					IsCustom:     true,
					Score:        9000,
				},
				ExitIP:        host,
				ExitCountryCC: "XX",
				ExitCountry:   remark,
				ProbedAt:      time.Now(),
				Reputation: scanner.ReputationReport{
					ExitIP:       host,
					Tier:         "GOLD",
					CleanCount:   5,
					TotalCount:   5,
					FunctionalOK: true,
				},
			}
			if !p.AttachExternalSlot(node, slot, true) {
				_ = slot.Close()
			} else {
				e.recordLiveProbedNode(cfg, node)
				e.addLog("INFO", "plugin", fmt.Sprintf("Подключён пользовательский слот %s (%s)", slot.ProtocolBadge(), slot.Endpoint()))
			}
		}
	}

	wgKey := strings.Join(cfg.Filter.CustomWireGuardConfs, "|")
	e.modularOnceMu.Lock()
	alreadyWGDone := e.bootstrappedWGConfs == wgKey
	if !alreadyWGDone {
		e.bootstrappedWGConfs = wgKey
	}
	e.modularOnceMu.Unlock()

	if !alreadyWGDone {
		keepWGEPs := make(map[string]bool, len(cfg.Filter.CustomWireGuardConfs))
		parsedWGs := make([]*transport.WireGuardConfig, 0, len(cfg.Filter.CustomWireGuardConfs))
		for _, rawConf := range cfg.Filter.CustomWireGuardConfs {
			rawConf = strings.TrimSpace(rawConf)
			if rawConf == "" {
				continue
			}
			wgCfg, err := transport.ParseWireGuardConf(rawConf)
			if err != nil {
				e.addLog("WARN", "plugin", "Некорректный .conf WireGuard/AWG: "+err.Error())
				continue
			}
			keepWGEPs[wgCfg.Endpoint] = true
			parsedWGs = append(parsedWGs, wgCfg)
		}
		p.CloseCustomSlotsNotIn("custom_wg", keepWGEPs)
		e.removeProbedNodesByPredicate(func(n scanner.ProbedNode) bool {
			return strings.EqualFold(n.Candidate.Source, "custom_wg") && !keepWGEPs[n.Candidate.Endpoint()]
		})

		for _, wgCfg := range parsedWGs {
			if p.HasEndpoint(wgCfg.Endpoint) {
				continue
			}
			cCtx, cCancel := context.WithTimeout(ctx, 8*time.Second)
			slot, err := transport.ConnectWireGuardSlot(cCtx, wgCfg)
			cCancel()
			if err != nil {
				e.addLog("WARN", "plugin", fmt.Sprintf("Ошибка подключения %s (%s): %v", wgCfg.Endpoint, wgErrBadge(wgCfg), err))
				continue
			}
			hostPart, portStr := splitEndpointHostPort(slot.Endpoint())
			portNum := 51820
			if portStr != "" {
				_, _ = fmt.Sscanf(portStr, "%d", &portNum)
			}
			remark := wgCfg.Name
			if remark == "" {
				remark = slot.ProtocolBadge() + " " + slot.Endpoint()
			}
			node := scanner.ProbedNode{
				Candidate: catalog.Candidate{
					ID:           "wg:" + slot.Endpoint(),
					HostName:     hostPart,
					EntryIP:      hostPart,
					Port:         portNum,
					Proto:        slot.ProtocolBadge(),
					Source:       "custom_wg",
					CountryShort: "XX",
					CountryLong:  remark,
					IsCustom:     true,
					Score:        9200,
				},
				ExitIP:        hostPart,
				ExitCountryCC: "XX",
				ExitCountry:   remark,
				ProbedAt:      time.Now(),
				Reputation: scanner.ReputationReport{
					ExitIP:       hostPart,
					Tier:         "GOLD",
					CleanCount:   5,
					TotalCount:   5,
					FunctionalOK: true,
				},
			}
			if !p.AttachExternalSlot(node, slot, true) {
				_ = slot.Close()
			} else {
				e.recordLiveProbedNode(cfg, node)
				e.addLog("INFO", "plugin", fmt.Sprintf("Подключён пользовательский слот %s (%s)", slot.ProtocolBadge(), slot.Endpoint()))
			}
		}
	}

	if cfg.EnableWarpFastLayer && !cfg.MultiHop && !cfg.StrictMultiHop && !cfg.StrictGoldExitOnly {
		e.bootstrapWarpLayer(ctx, cfg, p)
	}
}

func wgErrBadge(c *transport.WireGuardConfig) string {
	if c != nil && c.HasAmneziaObfs() {
		return "AWG"
	}
	return "WG"
}

func sortWarmNodesForSpeedPriority(nodes []scanner.ProbedNode) {
	if len(nodes) <= 1 {
		return
	}
	fitness := func(n scanner.ProbedNode) int {
		score := n.SpeedKbps
		if n.TargetPingMs > 0 {
			if n.TargetPingMs <= 160 {
				score += 1500
			} else if n.TargetPingMs > 260 {
				score -= (n.TargetPingMs - 260) * 35
			}
		}
		switch strings.ToUpper(strings.TrimSpace(n.Reputation.Tier)) {
		case "GOLD":
			score += 800
		case "SILVER":
			score += 400
		case "FAST":
			score += 300
		}
		return score
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		fi, fj := fitness(nodes[i]), fitness(nodes[j])
		if fi != fj {
			return fi > fj
		}
		return nodes[i].TargetPingMs < nodes[j].TargetPingMs
	})
	topClean := make([]int, 0, 2)
	for idx, n := range nodes {
		t := strings.ToUpper(strings.TrimSpace(n.Reputation.Tier))
		if t == "GOLD" || (t == "SILVER" && n.Reputation.CleanCount >= 4) {
			topClean = append(topClean, idx)
			if len(topClean) >= 2 {
				break
			}
		}
	}
	if len(topClean) > 0 {
		usedClean := make(map[int]bool, len(topClean))
		reordered := make([]scanner.ProbedNode, 0, len(nodes))
		for _, idx := range topClean {
			usedClean[idx] = true
			reordered = append(reordered, nodes[idx])
		}
		for idx, n := range nodes {
			if !usedClean[idx] {
				reordered = append(reordered, n)
			}
		}
		copy(nodes, reordered)
	}
}

func warpRegenBackoffSec(streak int32) int64 {
	switch {
	case streak <= 0:
		return 15
	case streak == 1:
		return 45
	case streak == 2:
		return 120
	default:
		return 600
	}
}

func (e *Engine) removeProbedNodesByPredicate(pred func(scanner.ProbedNode) bool) {
	if pred == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.probedNodes) == 0 {
		return
	}
	kept := make([]scanner.ProbedNode, 0, len(e.probedNodes))
	changed := false
	for _, n := range e.probedNodes {
		if pred(n) {
			changed = true
			continue
		}
		kept = append(kept, n)
	}
	if changed {
		e.setProbedNodesLocked(kept)
	}
}

func (e *Engine) recordFailedWarpEndpoint(ep string) {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return
	}
	e.warpRegenMu.Lock()
	defer e.warpRegenMu.Unlock()
	next := make([]string, 0, len(e.warpFailedEndpoints)+1)
	for _, existing := range e.warpFailedEndpoints {
		if existing != ep {
			next = append(next, existing)
		}
	}
	next = append(next, ep)
	if len(next) > 8 {
		next = next[len(next)-8:]
	}
	e.warpFailedEndpoints = next
}

func (e *Engine) failedWarpEndpointsCopy() []string {
	e.warpRegenMu.Lock()
	defer e.warpRegenMu.Unlock()
	return append([]string(nil), e.warpFailedEndpoints...)
}

func (e *Engine) isPhase2Scanning() bool {
	e.mu.RLock()
	active := e.scanning && e.scanProgress.Phase <= 2
	e.mu.RUnlock()
	return active
}

func (e *Engine) handleWarpSlotDied(endpoint, kind, reason string) {
	// Always remove the dead WARP node from UI/probedNodes, delete stale credentials,
	// and demote the failed endpoint so any future WARP bootstrap generates a clean profile.
	e.removeProbedNodesByPredicate(func(n scanner.ProbedNode) bool {
		src := strings.ToLower(strings.TrimSpace(n.Candidate.Source))
		if src != "warp_awg" && src != "warp_masque" {
			return false
		}
		return endpoint == "" || n.ExitIP == endpoint || n.Candidate.Endpoint() == endpoint
	})
	e.recordFailedWarpEndpoint(endpoint)

	e.mu.RLock()
	running := e.running
	p := e.pool
	cfg := e.cfg
	engCtx := e.ctx
	e.mu.RUnlock()

	transport.DeleteWarpCachedAccounts(cfg.DataDir)
	transport.ResetWarpSkipCooldown()

	if !running || p == nil || !cfg.EnableWarpFastLayer || cfg.MultiHop || cfg.StrictMultiHop || cfg.StrictGoldExitOnly {
		return
	}
	if !e.deviceOnline.Load() || p.InLocalNetBackoff() || p.HasAnyWarpSlot() {
		return
	}
	nowUnix := time.Now().Unix()
	prevRegen := e.warpLastRegenUnix.Load()
	waitSec := warpRegenBackoffSec(e.warpRegenStreak.Load())
	if prevRegen > 0 && nowUnix-prevRegen < waitSec {
		rem := waitSec - (nowUnix - prevRegen)
		e.addLog("INFO", "warp", fmt.Sprintf("WARP слот %s (%s) отключён (%s) — профиль удалён, повторная генерация через %d с", endpoint, kind, reason, rem))
		return
	}
	if !e.warpLastRegenUnix.CompareAndSwap(prevRegen, nowUnix) {
		return
	}
	e.addLog("WARN", "warp", fmt.Sprintf("WARP слот %s (%s) упал (%s) — удаляем старый профиль и генерируем новый WARP", endpoint, kind, reason))
	e.bootstrapWarpLayerWithOptions(engCtx, cfg, p, true)
}

func (e *Engine) bootstrapWarpLayer(ctx context.Context, cfg Config, p *pool.Pool) {
	e.bootstrapWarpLayerWithOptions(ctx, cfg, p, false)
}

func (e *Engine) bootstrapWarpLayerWithOptions(ctx context.Context, cfg Config, p *pool.Pool, forceFresh bool) {
	if ctx == nil || ctx.Err() != nil || p == nil {
		return
	}
	if !forceFresh && transport.IsWarpSkipped(time.Now()) {
		e.addLog("INFO", "warp", "Проверка WARP: SKIP — активна пауза 15 мин после блокировки Cloudflare")
		return
	}
	if !e.warpBootstrapping.CompareAndSwap(false, true) {
		return
	}
	defer e.warpBootstrapping.Store(false)
	if p.HasAnyWarpSlot() {
		return
	}
	// Wait up to 12s for primary slot #1 to come online so WARP registration can route through the pool
	// when api.cloudflareclient.com is filtered directly (exits immediately once slot #1 is healthy).
	for i := 0; i < 24; i++ {
		if _, _, hlth, _, _, _ := p.Snapshot(); hlth > 0 {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
	// Stagger WARP UDP handshake race AFTER Phase 2 666-IP SYN sweep to prevent NAT/Wi-Fi contention.
	if !forceFresh {
		for i := 0; i < 30; i++ {
			if !e.isPhase2Scanning() {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
	if p.HasAnyWarpSlot() || ctx.Err() != nil {
		return
	}
	if forceFresh {
		transport.DeleteWarpCachedAccounts(cfg.DataDir)
	}

	dnsAddrs := parseDNSAddrs(cfg.DNSServers)
	dialViaPool := poolDialHost(p, "api.cloudflareclient.com")
	demoted := e.failedWarpEndpointsCopy()
	awgEndpoints := transport.PrioritizeWarpEndpoints(transport.DefaultWarpAWGEndpoints, demoted)
	masqueEndpoints := transport.PrioritizeWarpEndpoints(transport.DefaultWarpEndpoints, demoted)

	// Tier 1: WARP-AWG across expanded clean CF IPs/ports (162.159.192-195.*, 188.114.*, 8.6.112.*).
	wgCachePath := ""
	if cfg.DataDir != "" {
		wgCachePath = filepath.Join(cfg.DataDir, "warp_wg_account.json")
	}
	regCtx, cancel := context.WithTimeout(ctx, 9*time.Second)
	wgAcc, wgErr := transport.LoadOrRegisterWarpWGAccount(regCtx, wgCachePath, dialViaPool)
	cancel()
	if wgErr == nil && wgAcc != nil {
		awgCtx, awgCancel := context.WithTimeout(ctx, 8*time.Second)
		awgSlot, awgProbe := transport.ProbeWarpAWG(awgCtx, wgAcc, awgEndpoints, dnsAddrs)
		awgCancel()
		if awgSlot != nil && awgProbe.Mode == transport.WarpPathAWG {
			hCtx, hCancel := context.WithTimeout(ctx, 3*time.Second)
			healthRTT, hErr := awgSlot.ProbeHealth(hCtx, dnsAddrs)
			hCancel()
			if hErr == nil {
				if healthRTT > 0 {
					awgProbe.RTTMs = healthRTT
				}
				if e.attachWarmWarpNode(cfg, p, awgSlot, awgProbe) {
					e.warpRegenStreak.Store(0)
				} else {
					e.warpRegenStreak.Add(1)
					e.warpLastRegenUnix.Store(time.Now().Unix())
				}
				return
			}
			_ = awgSlot.Close()
			e.addLog("INFO", "warp", fmt.Sprintf("WARP-AWG рукопожатие прошло (%s), но 1.1.1.1 недоступен (%v) — пробуем MASQUE", awgProbe.Endpoint, hErr))
		} else {
			e.addLog("INFO", "warp", "WARP-AWG: "+awgProbe.Reason+" — пробуем MASQUE H3/H2")
		}
	} else if wgErr != nil {
		e.addLog("INFO", "warp", "WARP-AWG регистрация недоступна ("+wgErr.Error()+") — пробуем MASQUE H3/H2")
	}

	// Tier 2/3: Expanded WARP MASQUE (HTTP/3 -> HTTP/2 over TLS with SNI masking).
	probeCtx, probeCancel := context.WithTimeout(ctx, 10*time.Second)
	probe := transport.ProbeWarpMASQUESmart(probeCtx, masqueEndpoints, transport.DefaultWarpMASQUESNIs)
	probeCancel()
	e.addLog("INFO", "warp", fmt.Sprintf("Проверка MASQUE (%d эндпоинтов): %s — %s", len(masqueEndpoints), probe.Mode.String(), probe.Reason))
	if probe.Mode == transport.WarpPathSkip {
		e.warpRegenStreak.Add(1)
		e.warpLastRegenUnix.Store(time.Now().Unix())
		return
	}

	cachePath := ""
	if cfg.DataDir != "" {
		cachePath = filepath.Join(cfg.DataDir, "warp_account.json")
	}
	mRegCtx, mCancel := context.WithTimeout(ctx, 10*time.Second)
	acc, err := transport.LoadOrRegisterWarpAccount(mRegCtx, cachePath, dialViaPool)
	mCancel()
	if err != nil {
		e.warpRegenStreak.Add(1)
		e.warpLastRegenUnix.Store(time.Now().Unix())
		e.addLog("WARN", "warp", "Регистрация MASQUE пропущена: "+err.Error())
		return
	}
	cCtx, cCancel := context.WithTimeout(ctx, 7*time.Second)
	ws, err := transport.ConnectWarpSlot(cCtx, acc, probe, dnsAddrs)
	cCancel()
	if err != nil {
		e.warpRegenStreak.Add(1)
		e.warpLastRegenUnix.Store(time.Now().Unix())
		e.addLog("WARN", "warp", "Не удалось поднять WARP/MASQUE слот: "+err.Error())
		return
	}
	hCtx, hCancel := context.WithTimeout(ctx, 3*time.Second)
	hRTT, hErr := ws.ProbeHealth(hCtx, dnsAddrs)
	hCancel()
	if hErr != nil {
		_ = ws.Close()
		e.warpRegenStreak.Add(1)
		e.warpLastRegenUnix.Store(time.Now().Unix())
		e.addLog("WARN", "warp", "WARP/MASQUE слот поднялся, но проверка трафика 1.1.1.1 не прошла: "+hErr.Error())
		return
	}
	if hRTT > 0 {
		probe.RTTMs = hRTT
	}
	if e.attachWarmWarpNode(cfg, p, ws, probe) {
		e.warpRegenStreak.Store(0)
	} else {
		e.warpRegenStreak.Add(1)
		e.warpLastRegenUnix.Store(time.Now().Unix())
	}
}

func (e *Engine) attachWarmWarpNode(cfg Config, p *pool.Pool, slot transport.TransportSlot, probe transport.WarpProbeResult) bool {
	hostPart, portStr := splitEndpointHostPort(probe.Endpoint)
	portNum := 443
	if portStr == "" {
		portStr = "443"
	}
	_, _ = fmt.Sscanf(portStr, "%d", &portNum)
	sourceKind := slot.TransportKind()
	idPrefix := "warp:"
	if sourceKind == "warp_awg" {
		idPrefix = "warp_awg:"
	}
	node := scanner.ProbedNode{
		Candidate: catalog.Candidate{
			ID:           idPrefix + probe.Endpoint,
			HostName:     hostPart,
			EntryIP:      hostPart,
			Port:         portNum,
			Proto:        probe.Mode.String(),
			Source:       sourceKind,
			CountryShort: "CF",
			CountryLong:  "Cloudflare WARP",
			SpeedBps:     25000 * 1000,
			Score:        0,
		},
		ExitIP:        probe.Endpoint,
		ExitCountryCC: "CF",
		ExitCountry:   "Cloudflare WARP",
		TargetPingMs:  probe.RTTMs,
		SpeedKbps:     25000,
		ProbedAt:      time.Now(),
		Reputation: scanner.ReputationReport{
			ExitIP:       probe.Endpoint,
			Tier:         "FAST",
			CleanCount:   0,
			TotalCount:   5,
			FunctionalOK: true,
		},
	}
	e.recordLiveProbedNode(cfg, node)
	if !p.AttachExternalSlot(node, slot, true) {
		_ = slot.Close()
		e.addLog("INFO", "warp", fmt.Sprintf("%s (%s, %d мс) готов в списке узлов, все слоты уже быстрее", probe.Mode.String(), probe.Endpoint, probe.RTTMs))
		return false
	}
	e.addLog("INFO", "warp", fmt.Sprintf("Поднят быстрый резервный слот %s (%s, %d мс)", probe.Mode.String(), probe.Endpoint, probe.RTTMs))
	return true
}

func splitEndpointHostPort(ep string) (string, string) {
	if h, p, err := net.SplitHostPort(ep); err == nil {
		return h, p
	}
	return ep, ""
}

// IsVideoActive reports whether the pool is currently serving an active high-bitrate video stream.
func (e *Engine) IsVideoActive() bool {
	e.mu.RLock()
	p := e.pool
	e.mu.RUnlock()
	return p != nil && p.IsVideoStreamActive()
}

// WhitelistStage returns the active escalation tier ("normal" | "warp" | "webtunnel" | "turn" | "dnstt").
func (e *Engine) WhitelistStage() string {
	if v := e.whitelistStage.Load(); v != nil {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return "normal"
}

// SetWhitelistStage updates the current whitelist escalation stage telemetry label.
func (e *Engine) SetWhitelistStage(stage string) {
	s := strings.ToLower(strings.TrimSpace(stage))
	if s == "" {
		s = "normal"
	}
	e.whitelistStage.Store(s)
}

// StartTurboDownload initiates a multi-slot parallel Range download across active healthy pool slots.
func (e *Engine) StartTurboDownload(rawURL, destDir string) error {
	e.mu.RLock()
	p := e.pool
	ctx := e.ctx
	running := e.running
	e.mu.RUnlock()
	if !running || p == nil || ctx == nil {
		return errors.New("сначала подключите VPN")
	}
	if e.dlMgr == nil {
		return errors.New("менеджер загрузок не инициализирован")
	}
	return e.dlMgr.Start(ctx, rawURL, destDir, p)
}

// CancelTurboDownload cancels any active multi-slot Range download.
func (e *Engine) CancelTurboDownload() {
	if e.dlMgr != nil {
		e.dlMgr.Cancel()
	}
	e.communityMu.Lock()
	commCancel := e.communityCancel
	e.communityCancel = nil
	e.communityMu.Unlock()
	if commCancel != nil {
		commCancel()
	}
}

// DownloadState returns the current multi-slot Range download progress snapshot.
func (e *Engine) DownloadState() downloader.State {
	if e.dlMgr == nil {
		return downloader.State{Status: "idle"}
	}
	return e.dlMgr.State()
}

// sanitizeDiagnosticText removes private keys, proxy URIs, PEM blocks, and credentials from strings.
func sanitizeDiagnosticText(s string) string {
	if s == "" {
		return ""
	}
	for _, prefix := range []string{"vless://", "hy2://", "hysteria2://", "webtunnel://", "vmess://", "trojan://", "ss://"} {
		pos := 0
		for pos < len(s) {
			off := strings.Index(strings.ToLower(s[pos:]), prefix)
			if off < 0 {
				break
			}
			idx := pos + off
			end := idx + len(prefix)
			for end < len(s) && s[end] != ' ' && s[end] != '\n' && s[end] != '\r' && s[end] != '\t' && s[end] != '"' && s[end] != '\'' {
				end++
			}
			rep := prefix + "[REDACTED]"
			s = s[:idx] + rep + s[end:]
			pos = idx + len(rep)
		}
	}
	for _, pem := range []string{"BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "BEGIN EC PRIVATE KEY"} {
		pos := 0
		for pos < len(s) {
			off := strings.Index(s[pos:], pem)
			if off < 0 {
				break
			}
			idx := pos + off
			rep := pem + " [REDACTED]"
			s = s[:idx] + rep
			pos = len(s)
		}
	}
	for _, kv := range []string{"obfs-password=", "password=", "pbk=", "token=", "secret="} {
		pos := 0
		for pos < len(s) {
			off := strings.Index(strings.ToLower(s[pos:]), kv)
			if off < 0 {
				break
			}
			idx := pos + off
			end := idx + len(kv)
			for end < len(s) && s[end] != '&' && s[end] != ' ' && s[end] != '\n' && s[end] != '\r' && s[end] != '\t' && s[end] != '"' && s[end] != '\'' {
				end++
			}
			rep := kv + "[REDACTED]"
			s = s[:idx] + rep + s[end:]
			pos = idx + len(rep)
		}
	}
	return s
}

// ExportSanitizedDiagnostics returns a privacy-safe diagnostic report without keys, certs, passwords, or URIs.
func (e *Engine) ExportSanitizedDiagnostics() map[string]any {
	e.mu.RLock()
	cfg := e.cfg
	running := e.running
	stage := e.connectionStage
	netType := e.networkType
	devProf := e.deviceProfile
	p := e.pool
	e.mu.RUnlock()

	e.netProbeMu.RLock()
	netProbe := e.lastNetProbe
	e.netProbeMu.RUnlock()

	chStats := ovpn.ChameleonBypassStats()

	type diagSlot struct {
		Index         int    `json:"index"`
		Healthy       bool   `json:"healthy"`
		CountryCode   string `json:"countryCode,omitempty"`
		Tier          string `json:"tier,omitempty"`
		Proto         string `json:"proto,omitempty"`
		TransportKind string `json:"transportKind,omitempty"`
		Role          string `json:"role,omitempty"`
		LatencyMs     int    `json:"latencyMs"`
		JitterMs      int    `json:"jitterMs,omitempty"`
		SpeedKbps     int    `json:"speedKbps"`
		MultiTCPConns int    `json:"multiTcpConns,omitempty"`
		ActiveStreams int64  `json:"activeStreams,omitempty"`
	}
	var slotsOut []diagSlot
	var adaptSummary string
	var primarySlot, healthySlots int
	if p != nil {
		st, prim, hlth, _, _, _ := p.Snapshot()
		primarySlot = prim
		healthySlots = hlth
		adaptSummary = p.ActiveAdaptationSummary()
		slotsOut = make([]diagSlot, 0, len(st))
		for _, s := range st {
			slotsOut = append(slotsOut, diagSlot{
				Index:         s.Index,
				Healthy:       s.Healthy,
				CountryCode:   s.CountryCode,
				Tier:          s.Tier,
				Proto:         s.Proto,
				TransportKind: s.TransportKind,
				Role:          s.SlotRole,
				LatencyMs:     s.LatencyMs,
				JitterMs:      s.JitterMs,
				SpeedKbps:     s.SpeedKbps,
				MultiTCPConns: s.MultiTCPConns,
				ActiveStreams: s.ActiveStreams,
			})
		}
	}

	e.logMu.Lock()
	logsSlice := make([]LogLine, 0, 120)
	start := 0
	if len(e.logs) > 120 {
		start = len(e.logs) - 120
	}
	for _, l := range e.logs[start:] {
		l.Message = sanitizeDiagnosticText(l.Message)
		logsSlice = append(logsSlice, l)
	}
	for _, sub := range cfg.Filter.UserSubscriptions {
		if u := strings.TrimSpace(sub.URL); u != "" {
			for i := range logsSlice {
				logsSlice[i].Message = strings.ReplaceAll(logsSlice[i].Message, u, "[SUBSCRIPTION_URL_REDACTED]")
			}
		}
	}
	e.logMu.Unlock()

	return map[string]any{
		"generatedAtUnix":  time.Now().Unix(),
		"running":          running,
		"connectionStage":  stage,
		"deviceProfile":    devProf,
		"networkType":      netType,
		"maxSlots":         cfg.MaxSlots,
		"routingMode":      cfg.Routing.Mode,
		"multiHop":         cfg.MultiHop,
		"newTspuBypass":    cfg.NewTspuBypass,
		"autoDetectBlocks": effectiveAutoDetectBlocks(cfg),
		"warpFastLayer":    cfg.EnableWarpFastLayer,
		"whitelistLadder":  cfg.WhitelistLadderEnabled,
		"whitelistStage":   e.WhitelistStage(),
		"antiAiPadding":    cfg.AntiAIPadding,
		"antiAiActive":     e.antiAI != nil && e.antiAI.Active(),
		"primarySlot":      primarySlot,
		"healthySlots":     healthySlots,
		"activeAdaptation": adaptSummary,
		"dpiStrategy":      ovpn.GlobalSoftEtherCircular().NetworkWinner(),
		"netProbe":         netProbe,
		"chameleonStats":   chStats,
		"slots":            slotsOut,
		"logs":             logsSlice,
	}
}
