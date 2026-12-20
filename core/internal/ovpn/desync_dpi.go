package ovpn

import (
	"crypto/rand"
	"encoding/binary"
	"math"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ResiDPI userspace DPI desynchronization strategies (no root or raw sockets required).
const (
	DesyncStratTCPSplitMidSLD    = "tcp_split_midsld"    // 1 intact TLS record split across 2 TCP segments at midsld (100% server compat)
	DesyncStratWssizeSplitMidSLD = "wssize_split_midsld" // SO_RCVBUF=4096 + TCP split at midsld (defeats stateful ~16 KiB buffers)
	DesyncStratTLSRecMidSLD      = "tls_rec_midsld"      // 2 RFC TLS records split at midsld (secondary circular fallback)
	DesyncStratMultiRec3Seg      = "multi_rec_3seg"      // 3 RFC TLS records (pos=1, midsld, rest)
	DesyncStratWssizeRecMidSLD   = "wssize_rec_midsld"   // SO_RCVBUF=4096 + 2 RFC TLS records
	DesyncStratOOBMidSLD         = "oob_midsld"          // 1-byte TCP MSG_OOB right at midsld
	DesyncStratTTLDisorderMidSLD = "ttl_disorder_midsld" // Low IP_TTL first segment -> kernel TCP retransmit out-of-order (non-root)
	DesyncStratSplit3            = "split3_2ms"          // 3-byte initial TCP split
	DesyncStratPlain             = "plain"               // unmodified TLS ClientHello
)

// Extended UDP priming strategies (all keep byte[9] >= 0x80 so SoftEther drops them cleanly).
const (
	UDPDPIStunPad   = "udp_stun_pad"   // RFC 5389 STUN Binding Request + variable udplen padding
	UDPDPIDtlsPad   = "udp_dtls_pad"   // RFC 6347 DTLS 1.2 ClientHello + variable udplen padding
	UDPDPIQuicBurst = "udp_quic_burst" // 4x QUIC v1 Initial with randomized udplen (1200..1260B)
)

var (
	flagDesyncTLSRecSplit     atomic.Bool
	flagDesyncCircular        atomic.Bool
	flagDesyncWssize          atomic.Bool
	flagDesyncUDPBlobs        atomic.Bool
	flagTransportMasking      atomic.Bool
	flagStealthTCPFingerprint atomic.Bool
	flagChameleonBypass       atomic.Bool
	flagChameleonDisorderTTL  atomic.Int32

	chameleonDecorrFrames     atomic.Uint64
	chameleonCoalescedBatches atomic.Uint64
	chameleonCarouselRotOk    atomic.Uint64
	chameleonCarouselStalls   atomic.Uint64
	chameleonUDPPrimeBursts   atomic.Uint64
	chameleonTTLDisorderHits  atomic.Uint64
	chameleonOOBHits          atomic.Uint64
	chameleonControlMSSHits   atomic.Uint64
)

func init() {
	flagDesyncTLSRecSplit.Store(true)
	flagDesyncCircular.Store(true)
	flagDesyncWssize.Store(true)
	flagDesyncUDPBlobs.Store(true)
	flagTransportMasking.Store(true)
	flagStealthTCPFingerprint.Store(true)
	flagChameleonBypass.Store(true)
	flagChameleonDisorderTTL.Store(2)
}

// SetChameleonBypassEnabled toggles the unified Track A ("Новый обход ТСПУ") pipeline:
//   - A1: Cross-channel SoftEther handshake decorrelation + short-frame micro-batching
//   - A2: Reactive Sub-16KB ephemeral TCP channel carousel via additional_connect
//   - A3: CPS-Prime (I1-I3 STUN/DTLS) + ramped zero-padding on SoftEther UDP Acceleration
//   - A4: Non-root IP_TTL auto-disorder fallback, control-only TCP_MAXSEG, and DesyncTLSConn MSG_OOB
//   - A5: Cellular LTE token-bucket SYN pacer, /16 subnet interleaving, and warm-cache head-start
func SetChameleonBypassEnabled(enabled bool) {
	flagChameleonBypass.Store(enabled)
}

// IsChameleonBypassEnabled reports whether the Track A ("Новый обход ТСПУ") master switch is ON.
func IsChameleonBypassEnabled() bool {
	return flagChameleonBypass.Load()
}

// SetChameleonDisorderTTL clamps and stores the probe IP_TTL used for non-root ttl_disorder_midsld (1..6, default 2).
func SetChameleonDisorderTTL(ttl int) {
	if ttl < 1 {
		ttl = 1
	}
	if ttl > 6 {
		ttl = 6
	}
	flagChameleonDisorderTTL.Store(int32(ttl))
}

func chameleonDisorderTTL() int {
	v := int(flagChameleonDisorderTTL.Load())
	if v < 1 || v > 6 {
		return 2
	}
	return v
}

// ChameleonStats summarizes live counters across Track A1-A4 modules for diagnostics/leaktest.
type ChameleonStats struct {
	Enabled          bool
	DecorrFrames     uint64
	CoalescedBatches uint64
	CarouselRotOk    uint64
	CarouselStalls   uint64
	UDPPrimeBursts   uint64
	TTLDisorderHits  uint64
	OOBHits          uint64
	ControlMSSHits   uint64
}

// ChameleonBypassStats returns a point-in-time snapshot of Track A1-A4 counters.
func ChameleonBypassStats() ChameleonStats {
	return ChameleonStats{
		Enabled:          flagChameleonBypass.Load(),
		DecorrFrames:     chameleonDecorrFrames.Load(),
		CoalescedBatches: chameleonCoalescedBatches.Load(),
		CarouselRotOk:    chameleonCarouselRotOk.Load(),
		CarouselStalls:   chameleonCarouselStalls.Load(),
		UDPPrimeBursts:   chameleonUDPPrimeBursts.Load(),
		TTLDisorderHits:  chameleonTTLDisorderHits.Load(),
		OOBHits:          chameleonOOBHits.Load(),
		ControlMSSHits:   chameleonControlMSSHits.Load(),
	}
}

// SetDesyncRuntimeFlags atomically updates userspace DPI desync, transport masking, and TCP/IP stealth flags.
func SetDesyncRuntimeFlags(tlsRecSplit, circular, wssize, udpBlobs, transportMasking, stealthTCPFingerprint bool) {
	flagDesyncTLSRecSplit.Store(tlsRecSplit)
	flagDesyncCircular.Store(circular)
	flagDesyncWssize.Store(wssize)
	flagDesyncUDPBlobs.Store(udpBlobs)
	flagTransportMasking.Store(transportMasking)
	flagStealthTCPFingerprint.Store(stealthTCPFingerprint)
}

func IsDesyncTLSRecordSplitEnabled() bool  { return flagDesyncTLSRecSplit.Load() }
func IsDesyncCircularEnabled() bool        { return flagDesyncCircular.Load() }
func IsDesyncWssizeEnabled() bool          { return flagDesyncWssize.Load() }
func IsDesyncUDPBlobsEnabled() bool        { return flagDesyncUDPBlobs.Load() }
func IsTransportMaskingEnabled() bool      { return flagTransportMasking.Load() }
func IsStealthTCPFingerprintEnabled() bool { return flagStealthTCPFingerprint.Load() }

// FindTLSSNIMidSLD parses a raw TLS ClientHello record and returns the byte offset INSIDE the
// handshake payload (i.e. relative to byte 5) right at the middle of the Second-Level Domain (midsld)
// in the SNI extension (0x0000). Returns (0, false) if the buffer is not a valid TLS ClientHello with SNI.
func FindTLSSNIMidSLD(clientHello []byte) (int, bool) {
	wireOff, ok := FindTLSSNIMidSLDWireOffset(clientHello)
	if !ok || wireOff <= 5 {
		return 0, false
	}
	return wireOff - 5, true
}

// FindTLSSNIMidSLDWireOffset returns the wire byte index inside clientHello right at midsld of the SNI host.
func FindTLSSNIMidSLDWireOffset(clientHello []byte) (int, bool) {
	if len(clientHello) < 48 || clientHello[0] != 0x16 {
		return 0, false
	}
	recLen := int(binary.BigEndian.Uint16(clientHello[3:5]))
	if recLen <= 40 || 5+recLen > len(clientHello) {
		return 0, false
	}
	end := 5 + recLen
	if clientHello[5] != 0x01 { // HandshakeType ClientHello
		return 0, false
	}
	pos := 5 + 4 + 2 + 32 // recHdr(5) + hsHdr(4) + clientVer(2) + random(32) = 43
	if pos >= end {
		return 0, false
	}
	// Session ID
	sidLen := int(clientHello[pos])
	pos += 1 + sidLen
	if pos+2 > end {
		return 0, false
	}
	// Cipher Suites
	csLen := int(binary.BigEndian.Uint16(clientHello[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > end {
		return 0, false
	}
	// Compression Methods
	compLen := int(clientHello[pos])
	pos += 1 + compLen
	if pos+2 > end {
		return 0, false
	}
	// Extensions
	extTotal := int(binary.BigEndian.Uint16(clientHello[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > end {
		extEnd = end
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(clientHello[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(clientHello[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 5 { // server_name (SNI)
			listLen := int(binary.BigEndian.Uint16(clientHello[pos : pos+2]))
			sPos := pos + 2
			sEnd := sPos + listLen
			if sEnd > pos+extLen {
				sEnd = pos + extLen
			}
			for sPos+3 <= sEnd {
				nameType := clientHello[sPos]
				nameLen := int(binary.BigEndian.Uint16(clientHello[sPos+1 : sPos+3]))
				sPos += 3
				if sPos+nameLen > sEnd {
					break
				}
				if nameType == 0x00 && nameLen >= 3 {
					hostBytes := clientHello[sPos : sPos+nameLen]
					rel := midSLDOffsetInHost(string(hostBytes))
					wireCut := sPos + rel
					if wireCut > 5 && wireCut < end {
						return wireCut, true
					}
				}
				sPos += nameLen
			}
		}
		pos += extLen
	}
	return 0, false
}

// midSLDOffsetInHost computes the byte offset right at the middle of the Second-Level Domain label
// (`midsld` marker), e.g., "www.microsoft.com" -> middle of "microsoft".
func midSLDOffsetInHost(host string) int {
	h := strings.TrimSuffix(host, ".")
	if len(h) < 2 {
		return 1
	}
	parts := strings.Split(h, ".")
	if len(parts) < 2 {
		return len(h) / 2
	}
	// SLD is the second-to-last label (or third-to-last for short ccSLDs like .co.uk).
	sldIdx := len(parts) - 2
	if len(parts) >= 3 && len(parts[len(parts)-1]) == 2 && len(parts[len(parts)-2]) <= 3 {
		sldIdx = len(parts) - 3
	}
	start := 0
	for i := 0; i < sldIdx; i++ {
		start += len(parts[i]) + 1
	}
	sldLen := len(parts[sldIdx])
	if sldLen <= 1 {
		if start+1 < len(h) {
			return start + 1
		}
		return len(h) / 2
	}
	return start + sldLen/2
}

// SplitTLSClientHelloRecord splits a single RFC 5246/8446 TLS Handshake record into multiple valid
// TLS Handshake records at the given payload offsets (relative to byte 5). Because the TLS 1.2/1.3
// transcript hash covers only the reassembled Handshake message bytes (never TLS record headers),
// the resulting multi-record wire stream is 100% RFC-valid for every TLS server while defeating
// stateful DPI SNI parsers that inspect only the first TLS record.
func SplitTLSClientHelloRecord(clientHello []byte, splitPayloadPositions ...int) ([][]byte, bool) {
	if len(clientHello) < 10 || clientHello[0] != 0x16 {
		return nil, false
	}
	recLen := int(binary.BigEndian.Uint16(clientHello[3:5]))
	if recLen <= 4 || 5+recLen != len(clientHello) {
		return nil, false
	}
	verMajor, verMinor := clientHello[1], clientHello[2]
	payload := clientHello[5:]

	cuts := make([]int, 0, len(splitPayloadPositions))
	for _, p := range splitPayloadPositions {
		if p > 0 && p < recLen {
			cuts = append(cuts, p)
		}
	}
	if len(cuts) == 0 {
		return nil, false
	}
	sort.Ints(cuts)
	dedup := cuts[:0]
	for _, c := range cuts {
		if len(dedup) == 0 || dedup[len(dedup)-1] != c {
			dedup = append(dedup, c)
		}
	}

	records := make([][]byte, 0, len(dedup)+1)
	prev := 0
	for _, c := range dedup {
		chunk := payload[prev:c]
		rec := make([]byte, 5+len(chunk))
		rec[0] = 0x16
		rec[1] = verMajor
		rec[2] = verMinor
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(chunk)))
		copy(rec[5:], chunk)
		records = append(records, rec)
		prev = c
	}
	tail := payload[prev:]
	if len(tail) > 0 {
		rec := make([]byte, 5+len(tail))
		rec[0] = 0x16
		rec[1] = verMajor
		rec[2] = verMinor
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(tail)))
		copy(rec[5:], tail)
		records = append(records, rec)
	}
	return records, len(records) >= 2
}

type banditArm struct {
	wins          float64
	trials        float64
	consecFails   int
	cooldownUntil time.Time
	lastUpdated   time.Time
}

// WilsonLowerBound returns the lower bound of the 95% (z=1.96) Wilson score confidence interval.
func WilsonLowerBound(wins, trials float64) float64 {
	if trials <= 0 || wins <= 0 {
		return 0
	}
	if wins > trials {
		wins = trials
	}
	const z = 1.96
	const z2 = z * z
	p := wins / trials
	denom := 1.0 + z2/trials
	center := p + z2/(2.0*trials)
	rad := z * math.Sqrt((p*(1.0-p)+z2/(4.0*trials))/trials)
	val := (center - rad) / denom
	if val < 0 {
		return 0
	}
	return val
}

// CircularOrchestrator tracks per-target (host or VPN endpoint) failures, early RSTs, and 16 KiB stalls,
// combining fast circular rotation on faults with Wilson Score Lower Bound ranking and per-network caching.
type CircularOrchestrator struct {
	mu             sync.Mutex
	strategies     []string
	entries        map[string]*circularEntry
	networkWinner  string
	networkProfile string
	profileWinners map[string]string
	globalArms     map[string][]banditArm
}

type circularEntry struct {
	stratIdx    int
	consecFails int
	lastUpdated time.Time
	arms        []banditArm
}

func NewCircularOrchestrator(strategies []string) *CircularOrchestrator {
	cp := append([]string(nil), strategies...)
	if len(cp) == 0 {
		cp = []string{DesyncStratPlain}
	}
	return &CircularOrchestrator{
		strategies:     cp,
		entries:        make(map[string]*circularEntry, 128),
		networkProfile: "default",
		profileWinners: make(map[string]string, 8),
		globalArms:     make(map[string][]banditArm, 8),
	}
}

var (
	globalSoftEtherCircular = NewCircularOrchestrator([]string{
		DesyncStratTCPSplitMidSLD,
		DesyncStratWssizeSplitMidSLD,
		DesyncStratSplit3,
		DesyncStratTLSRecMidSLD,
		DesyncStratTTLDisorderMidSLD,
		DesyncStratOOBMidSLD,
		DesyncStratPlain,
	})
	globalDPIDirectCircular = NewCircularOrchestrator([]string{
		DesyncStratTCPSplitMidSLD,
		DesyncStratOOBMidSLD,
		DesyncStratWssizeSplitMidSLD,
		DesyncStratTLSRecMidSLD,
		DesyncStratSplit3,
	})
	globalUDPCircular = NewCircularOrchestrator([]string{
		UDPDPIQuicPlain,
		UDPDPIStunPad,
		UDPDPIDtlsPad,
		UDPDPIQuicBurst,
		UDPDPIRandPlain,
		UDPDPIQuicKeyID,
	})
)

func GlobalSoftEtherCircular() *CircularOrchestrator { return globalSoftEtherCircular }
func GlobalDPIDirectCircular() *CircularOrchestrator { return globalDPIDirectCircular }
func GlobalUDPCircular() *CircularOrchestrator       { return globalUDPCircular }

func (o *CircularOrchestrator) Strategies() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.strategies...)
}

func (o *CircularOrchestrator) ensureGlobalArmsLocked(prof string) []banditArm {
	if prof == "" {
		prof = o.networkProfile
		if prof == "" {
			prof = "default"
		}
	}
	arms := o.globalArms[prof]
	if len(arms) != len(o.strategies) {
		arms = make([]banditArm, len(o.strategies))
		o.globalArms[prof] = arms
	}
	return arms
}

func decayArmsLocked(arms []banditArm, now time.Time) {
	for i := range arms {
		if arms[i].trials > 0 && !arms[i].lastUpdated.IsZero() && now.Sub(arms[i].lastUpdated) > 30*time.Minute {
			arms[i].wins *= 0.5
			arms[i].trials *= 0.5
			arms[i].cooldownUntil = time.Time{}
			arms[i].lastUpdated = now
		} else if arms[i].trials > 80 {
			arms[i].wins *= 0.5
			arms[i].trials *= 0.5
		}
	}
}

func selectBestArmLocked(arms []banditArm, currentIdx int, now time.Time) int {
	n := len(arms)
	if n == 0 {
		return 0
	}
	if currentIdx < 0 || currentIdx >= n {
		currentIdx = 0
	}
	bestIdx := -1
	bestScore := -1.0
	for off := 1; off <= n; off++ {
		idx := (currentIdx + off) % n
		a := &arms[idx]
		if !a.cooldownUntil.IsZero() && now.Before(a.cooldownUntil) {
			continue
		}
		score := WilsonLowerBound(a.wins, a.trials)
		if score > bestScore {
			bestScore = score
			bestIdx = idx
		}
	}
	if bestIdx >= 0 && bestScore > 0 {
		return bestIdx
	}
	for off := 1; off <= n; off++ {
		idx := (currentIdx + off) % n
		a := &arms[idx]
		if (!a.cooldownUntil.IsZero() && now.Before(a.cooldownUntil)) || a.trials > 0 {
			continue
		}
		return idx
	}
	if bestIdx >= 0 {
		return bestIdx
	}
	soonestIdx := (currentIdx + 1) % n
	soonestAt := arms[soonestIdx].cooldownUntil
	for off := 1; off <= n; off++ {
		idx := (currentIdx + off) % n
		if arms[idx].cooldownUntil.Before(soonestAt) {
			soonestAt = arms[idx].cooldownUntil
			soonestIdx = idx
		}
	}
	return soonestIdx
}

// SetNetworkProfile binds per-network Wilson statistics and restores cached winner for this network fingerprint.
func (o *CircularOrchestrator) SetNetworkProfile(profileKey string) {
	prof := strings.TrimSpace(profileKey)
	if prof == "" {
		prof = "default"
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.networkProfile == prof {
		return
	}
	o.networkProfile = prof
	clear(o.entries)
	o.networkWinner = o.profileWinners[prof]
}

// ExportWinners returns a copy of learned winners keyed by network fingerprint.
func (o *CircularOrchestrator) ExportWinners() map[string]string {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make(map[string]string, len(o.profileWinners))
	for k, v := range o.profileWinners {
		out[k] = v
	}
	return out
}

// ImportWinners restores cached per-network winners loaded from disk.
func (o *CircularOrchestrator) ImportWinners(winners map[string]string) {
	if len(winners) == 0 {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for k, v := range winners {
		if k == "" || o.indexOfLocked(v) < 0 {
			continue
		}
		o.profileWinners[k] = v
		if k == o.networkProfile && o.networkWinner == "" {
			o.networkWinner = v
		}
	}
}

func (o *CircularOrchestrator) RawNetworkWinner() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.networkWinner
}

func (o *CircularOrchestrator) NetworkWinner() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.networkWinner != "" {
		return o.networkWinner
	}
	return o.strategies[0]
}

func (o *CircularOrchestrator) SetNetworkWinner(strat string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, s := range o.strategies {
		if s == strat {
			o.networkWinner = strat
			if o.networkProfile != "" {
				o.profileWinners[o.networkProfile] = strat
			}
			return
		}
	}
}

func (o *CircularOrchestrator) Pick(key string) string {
	if !IsDesyncCircularEnabled() {
		o.mu.Lock()
		w := o.networkWinner
		first := o.strategies[0]
		o.mu.Unlock()
		if w != "" {
			return w
		}
		return first
	}
	k := strings.ToLower(strings.TrimSpace(key))
	now := time.Now()
	o.mu.Lock()
	defer o.mu.Unlock()
	if k != "" {
		if e, ok := o.entries[k]; ok && now.Sub(e.lastUpdated) < 45*time.Minute {
			if len(e.arms) == len(o.strategies) {
				decayArmsLocked(e.arms, now)
				cur := &e.arms[e.stratIdx%len(o.strategies)]
				if !cur.cooldownUntil.IsZero() && now.Before(cur.cooldownUntil) {
					e.stratIdx = selectBestArmLocked(e.arms, e.stratIdx, now)
				}
			}
			return o.strategies[e.stratIdx%len(o.strategies)]
		}
	}
	if o.networkWinner != "" {
		return o.networkWinner
	}
	arms := o.ensureGlobalArmsLocked(o.networkProfile)
	decayArmsLocked(arms, now)
	bestScore := 0.0
	bestIdx := -1
	for i := range arms {
		if s := WilsonLowerBound(arms[i].wins, arms[i].trials); s > bestScore {
			bestScore = s
			bestIdx = i
		}
	}
	if bestIdx >= 0 {
		return o.strategies[bestIdx]
	}
	return o.strategies[0]
}

func (o *CircularOrchestrator) RecordSuccess(key, strat string) {
	k := strings.ToLower(strings.TrimSpace(key))
	now := time.Now()
	o.mu.Lock()
	defer o.mu.Unlock()
	idx := o.indexOfLocked(strat)
	if idx < 0 {
		return
	}
	gArms := o.ensureGlobalArmsLocked(o.networkProfile)
	gArms[idx].wins += 1.0
	gArms[idx].trials += 1.0
	gArms[idx].consecFails = 0
	gArms[idx].cooldownUntil = time.Time{}
	gArms[idx].lastUpdated = now

	if o.networkWinner == "" {
		o.networkWinner = strat
		if o.networkProfile != "" {
			o.profileWinners[o.networkProfile] = strat
		}
	} else {
		wIdx := o.indexOfLocked(o.networkWinner)
		curW := 0.0
		if wIdx >= 0 {
			curW = WilsonLowerBound(gArms[wIdx].wins, gArms[wIdx].trials)
		}
		candW := WilsonLowerBound(gArms[idx].wins, gArms[idx].trials)
		if candW > curW+0.08 && gArms[idx].trials >= 2 {
			o.networkWinner = strat
			if o.networkProfile != "" {
				o.profileWinners[o.networkProfile] = strat
			}
		}
	}
	if k == "" {
		return
	}
	if len(o.entries) > 512 {
		clear(o.entries)
	}
	e, ok := o.entries[k]
	if !ok || len(e.arms) != len(o.strategies) {
		e = &circularEntry{arms: make([]banditArm, len(o.strategies))}
		o.entries[k] = e
	}
	e.stratIdx = idx
	e.consecFails = 0
	e.lastUpdated = now
	e.arms[idx].wins += 1.0
	e.arms[idx].trials += 1.0
	e.arms[idx].consecFails = 0
	e.arms[idx].cooldownUntil = time.Time{}
	e.arms[idx].lastUpdated = now
}

// RecordFailure records a failure for (key, strat). Instant rotation occurs on 16 KiB stalls or early RSTs;
// generic timeouts rotate after 2 consecutive failures, placing failing arms in short cooldown.
func (o *CircularOrchestrator) RecordFailure(key, strat, reason string) string {
	k := strings.ToLower(strings.TrimSpace(key))
	now := time.Now()
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.entries) > 512 {
		clear(o.entries)
	}
	e, ok := o.entries[k]
	if !ok {
		idx := o.indexOfLocked(strat)
		if idx < 0 {
			idx = 0
		}
		e = &circularEntry{
			stratIdx: idx,
			arms:     make([]banditArm, len(o.strategies)),
		}
		if k != "" {
			o.entries[k] = e
		}
	}
	if len(e.arms) != len(o.strategies) {
		e.arms = make([]banditArm, len(o.strategies))
	}
	idx := o.indexOfLocked(strat)
	if idx < 0 {
		idx = e.stratIdx % len(o.strategies)
	}
	e.consecFails++
	e.lastUpdated = now
	e.arms[idx].consecFails++
	e.arms[idx].lastUpdated = now

	instantRotate := reason == "16kb_stall" || reason == "early_rst" || reason == "tls_reset"
	if instantRotate || e.consecFails >= 2 {
		cool := 2 * time.Minute
		if instantRotate {
			cool = 3 * time.Minute
		}
		e.arms[idx].trials += 1.0
		e.arms[idx].consecFails = 0
		e.arms[idx].cooldownUntil = now.Add(cool)
		gArms := o.ensureGlobalArmsLocked(o.networkProfile)
		gArms[idx].trials += 1.0
		gArms[idx].lastUpdated = now

		e.stratIdx = selectBestArmLocked(e.arms, idx, now)
		e.consecFails = 0
	} else {
		e.arms[idx].trials += 0.5
	}
	return o.strategies[e.stratIdx]
}

func (o *CircularOrchestrator) ResetAll() {
	o.mu.Lock()
	clear(o.entries)
	o.networkWinner = ""
	if o.networkProfile != "" {
		delete(o.profileWinners, o.networkProfile)
		delete(o.globalArms, o.networkProfile)
	}
	o.mu.Unlock()
}

func (o *CircularOrchestrator) indexOfLocked(strat string) int {
	for i, s := range o.strategies {
		if s == strat {
			return i
		}
	}
	return -1
}

// DesyncTLSConn wraps a raw TCP connection before tls.Client to apply userspace TLS segment/record
// splitting (`midsld`), multi-record fragmentation, non-root IP_TTL disorder, TCP MSG_OOB injection,
// and handshake-only TCP receive-window shaping (`wssize` via SO_RCVBUF shrunk during handshake and
// restored to 1 MiB immediately after).
type DesyncTLSConn struct {
	net.Conn
	strategy     string
	wssizeActive bool
	firstWritten atomic.Bool
	writeMu      sync.Mutex
}

func NewDesyncTLSConn(raw net.Conn, strategy string, enableWssize bool) *DesyncTLSConn {
	dc := &DesyncTLSConn{
		Conn:     raw,
		strategy: strategy,
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		// Only override SO_RCVBUF when a wssize_* strategy is explicitly selected: on Linux/Android,
		// setsockopt(SO_RCVBUF) sets SOCK_RCVBUF_LOCK and permanently disables tcp_moderate_rcvbuf auto-tuning.
		isWssizeStrat := strategy == DesyncStratWssizeSplitMidSLD || strategy == DesyncStratWssizeRecMidSLD
		if enableWssize && isWssizeStrat {
			_ = tc.SetReadBuffer(4096)
			dc.wssizeActive = true
		}
	}
	return dc
}

// RestoreFullWindow raises the steady-state TCP receive buffer to 1 MiB immediately after TLS
// handshake finishes on wssize_* sockets (non-wssize sockets stay on Linux kernel auto-tuning).
func (c *DesyncTLSConn) RestoreFullWindow() {
	if !c.wssizeActive {
		return
	}
	if tc, ok := c.Conn.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(1024 * 1024)
	}
	c.wssizeActive = false
}

func (c *DesyncTLSConn) Write(b []byte) (int, error) {
	if !c.firstWritten.Load() && len(b) >= 48 && b[0] == 0x16 && b[5] == 0x01 && c.strategy != DesyncStratPlain {
		c.writeMu.Lock()
		if !c.firstWritten.Swap(true) {
			n, err := c.writeDesyncClientHello(b)
			c.writeMu.Unlock()
			return n, err
		}
		c.writeMu.Unlock()
	}
	return c.Conn.Write(b)
}

func (c *DesyncTLSConn) writeDesyncClientHello(b []byte) (int, error) {
	if tc, ok := c.Conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	switch c.strategy {
	case DesyncStratTCPSplitMidSLD, DesyncStratWssizeSplitMidSLD:
		wireCut, ok := FindTLSSNIMidSLDWireOffset(b)
		if !ok || wireCut <= 3 || wireCut >= len(b) {
			wireCut = 3
		}
		n1, err := c.Conn.Write(b[:wireCut])
		if err != nil || n1 < wireCut {
			return n1, err
		}
		time.Sleep(1500 * time.Microsecond)
		n2, err := c.Conn.Write(b[wireCut:])
		return n1 + n2, err
	case DesyncStratTLSRecMidSLD, DesyncStratWssizeRecMidSLD:
		cut, ok := FindTLSSNIMidSLD(b)
		if !ok {
			cut = 2
		}
		if recs, ok := SplitTLSClientHelloRecord(b, cut); ok {
			for i, rec := range recs {
				if _, err := c.Conn.Write(rec); err != nil {
					return 0, err
				}
				if i+1 < len(recs) {
					time.Sleep(1500 * time.Microsecond)
				}
			}
			return len(b), nil
		}
	case DesyncStratMultiRec3Seg:
		cut, ok := FindTLSSNIMidSLD(b)
		if !ok {
			cut = len(b) / 3
		}
		if recs, ok := SplitTLSClientHelloRecord(b, 1, cut); ok {
			for i, rec := range recs {
				if _, err := c.Conn.Write(rec); err != nil {
					return 0, err
				}
				if i+1 < len(recs) {
					time.Sleep(1200 * time.Microsecond)
				}
			}
			return len(b), nil
		}
	case DesyncStratTTLDisorderMidSLD:
		wireCut, ok := FindTLSSNIMidSLDWireOffset(b)
		if !ok || wireCut <= 3 || wireCut >= len(b) {
			wireCut = 3
		}
		if tc, isTCP := c.Conn.(*net.TCPConn); isTCP && IsChameleonBypassEnabled() {
			if prevTTL, serr := setTCPTTL(tc, chameleonDisorderTTL()); serr == nil {
				n1, err := c.Conn.Write(b[:wireCut])
				// Always restore OS default TTL immediately so subsequent segments and retransmits reach the server.
				_, _ = setTCPTTL(tc, prevTTL)
				if err != nil || n1 < wireCut {
					return n1, err
				}
				chameleonTTLDisorderHits.Add(1)
				// Brief gap prevents kernel TCP coalescing seg1 into seg2 under the restored TTL.
				time.Sleep(3 * time.Millisecond)
				n2, err := c.Conn.Write(b[wireCut:])
				return n1 + n2, err
			}
		}
		// Graceful fallback to standard midsld TCP split when Chameleon is OFF or platform lacks IP_TTL.
		n1, err := c.Conn.Write(b[:wireCut])
		if err != nil || n1 < wireCut {
			return n1, err
		}
		time.Sleep(1500 * time.Microsecond)
		n2, err := c.Conn.Write(b[wireCut:])
		return n1 + n2, err
	case DesyncStratOOBMidSLD:
		wireCut, ok := FindTLSSNIMidSLDWireOffset(b)
		if !ok || wireCut <= 3 || wireCut >= len(b) {
			wireCut = 3
		}
		n1, err := c.Conn.Write(b[:wireCut])
		if err != nil || n1 < wireCut {
			return n1, err
		}
		if tc, isTCP := c.Conn.(*net.TCPConn); isTCP && IsChameleonBypassEnabled() {
			if oerr := sendTCPFakeOOBByte(tc, 'a'); oerr == nil {
				chameleonOOBHits.Add(1)
			}
		}
		time.Sleep(2 * time.Millisecond)
		n2, err := c.Conn.Write(b[wireCut:])
		return n1 + n2, err
	case DesyncStratSplit3:
		if len(b) >= 6 {
			n1, err := c.Conn.Write(b[:3])
			if err != nil || n1 < 3 {
				return n1, err
			}
			time.Sleep(1500 * time.Microsecond)
			n2, err := c.Conn.Write(b[3:])
			return n1 + n2, err
		}
	}
	return c.Conn.Write(b)
}

// BuildFakeSTUNBinding builds an RFC 5389 STUN Binding Request with Magic Cookie 0x2112A442,
// randomized udplen padding (48..192B), and byte[9] |= 0x80 so SoftEther OvsParsePacket silently drops it.
func BuildFakeSTUNBinding() []byte {
	var r [1]byte
	_, _ = rand.Read(r[:])
	// STUN attribute body length must be a multiple of 4; total length 48..192B.
	padValLen := 24 + int(r[0]%37)*4 // 24..168 bytes
	totalLen := 20 + 4 + padValLen
	b := make([]byte, totalLen)
	binary.BigEndian.PutUint16(b[0:2], 0x0001)              // Binding Request (OpenVPN opcode 0 != valid)
	binary.BigEndian.PutUint16(b[2:4], uint16(4+padValLen)) // Message Length
	binary.BigEndian.PutUint32(b[4:8], 0x2112A442)          // RFC 5389 STUN Magic Cookie
	_, _ = rand.Read(b[8:20])                               // 96-bit Transaction ID
	b[9] |= 0x80                                            // NumAck >= 128 > 4 -> SoftEther drops silently
	binary.BigEndian.PutUint16(b[20:22], 0x0026)            // PADDING attribute
	binary.BigEndian.PutUint16(b[22:24], uint16(padValLen)) // Padding len
	_, _ = rand.Read(b[24:])                                // High-entropy random padding
	return b
}

// BuildFakeDTLSClientHello builds an RFC 6347 DTLS 1.2 ClientHello-like datagram with randomized
// udplen (160..320B) and byte[9] |= 0x80 so SoftEther OvsParsePacket drops it silently.
func BuildFakeDTLSClientHello() []byte {
	var r [1]byte
	_, _ = rand.Read(r[:])
	bodyLen := 147 + int(r[0]%160) // total 160..319B
	b := make([]byte, 13+bodyLen)
	_, _ = rand.Read(b)
	b[0] = 0x16 // DTLS Handshake (OpenVPN opcode 2 -> invalid)
	b[1] = 0xFE // DTLS 1.2 version
	b[2] = 0xFD
	b[3], b[4] = 0x00, 0x00 // Epoch 0
	b[9] |= 0x80            // Sequence byte[9] >= 0x80 -> SoftEther NumAck > 4 drop
	binary.BigEndian.PutUint16(b[11:13], uint16(bodyLen))
	b[13] = 0x01 // ClientHello
	return b
}

// BuildFakeQUICBurst builds a QUIC v1 Initial-like datagram with wider randomized udplen (1200..1260B).
func BuildFakeQUICBurst() []byte {
	var sz [1]byte
	_, _ = rand.Read(sz[:])
	n := 1200 + int(sz[0]%61) // 1200..1260 B (< 1280 IPv4 MTU)
	b := make([]byte, n)
	_, _ = rand.Read(b)
	b[0] = 0xC3 // QUIC Long Header Initial
	b[1], b[2], b[3], b[4] = 0x00, 0x00, 0x00, 0x01
	b[5] = 0x08
	b[9] |= 0x80
	return b
}
