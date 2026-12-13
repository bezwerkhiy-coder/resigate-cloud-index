package pool

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"resigate/core/internal/ovpn"
	"resigate/core/internal/scanner"
	"resigate/core/internal/transport"
)

const (
	// MultiHopSlotBase reserves virtual slot indices 100..101 for cascaded Double-VPN circuits (Entry -> Exit).
	MultiHopSlotBase    = 100
	MaxMultiHopCircuits = 2
)

// MultiHopCircuitState describes one live Entry -> Exit double-encrypted tunnel circuit.
type MultiHopCircuitState struct {
	Index            int    `json:"index"`
	SlotIndex        int    `json:"slotIndex"`
	Healthy          bool   `json:"healthy"`
	Connecting       bool   `json:"connecting"`
	EntrySlotIdx     int    `json:"entrySlotIdx"`
	EntryIP          string `json:"entryIp"`
	EntryCountryCode string `json:"entryCountryCode"`
	EntryProto       string `json:"entryProto"`
	ExitIP           string `json:"exitIp"`
	ExitCountry      string `json:"exitCountry"`
	ExitCountryCode  string `json:"exitCountryCode"`
	ExitCity         string `json:"exitCity"`
	ExitISP          string `json:"exitIsp"`
	ExitASN          string `json:"exitAsn"`
	ExitTier         string `json:"exitTier"`
	ExitProto        string `json:"exitProto"`
	DifferentCountry bool   `json:"differentCountry"`
	LatencyMs        int    `json:"latencyMs"`
	LastError        string `json:"lastError,omitempty"`
}

type multiHopCircuit struct {
	mu            sync.RWMutex
	index         int
	slotIndex     int
	entrySlotIdx  int
	entryNode     *scanner.ProbedNode
	exitNode      *scanner.ProbedNode
	tun           transport.TransportSlot
	healthy       bool
	connecting    bool
	connectedAt   time.Time
	lastError     string
	liveLatencyMs atomic.Int32
	activeStreams atomic.Int64
	connectGen    uint64
}

type entrySlotDialer struct {
	pool      *Pool
	entrySlot int
}

func (d *entrySlotDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.pool.DialSingleHopSlot(ctx, d.entrySlot, network, addr)
}

func domainIsolationHash(hostKey string, epoch uint64) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(hostKey))
	var b [8]byte
	for i := 0; i < 8; i++ {
		b[i] = byte(epoch >> (8 * i))
	}
	_, _ = h.Write(b[:])
	return h.Sum64()
}

func isPrivacyExcludedExitCC(cc string) bool {
	switch strings.ToUpper(strings.TrimSpace(cc)) {
	case "RU", "BY", "CN", "IR", "KP":
		return true
	default:
		return false
	}
}

func isSuspiciousHostingText(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	if low == "" {
		return false
	}
	for _, kw := range []string{
		"vps", "hosting", "cloud", "datacenter", "data center",
		"proxy", "tor", "vultr", "hetzner", "digitalocean",
		"ovh", "linode", "contabo", "leaseweb", "m247", "dedicated",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// SlotExitCountry returns the 2-letter Exit country code for any live slot (0..7, 99, or 100..101).
func (p *Pool) SlotExitCountry(slotIdx int) string {
	if slotIdx >= MultiHopSlotBase {
		idx := slotIdx - MultiHopSlotBase
		if idx >= 0 && idx < len(p.multiHopCircuits) {
			c := p.multiHopCircuits[idx]
			c.mu.RLock()
			cc := ""
			if c.exitNode != nil {
				cc = c.exitNode.ExitCountryCC
			}
			c.mu.RUnlock()
			return strings.ToUpper(strings.TrimSpace(cc))
		}
		return ""
	}
	if slotIdx == ShadowSlotIndex {
		if p.shadowYTSlot == nil {
			return ""
		}
		p.shadowYTSlot.mu.RLock()
		cc := ""
		if p.shadowYTSlot.node != nil {
			cc = p.shadowYTSlot.node.ExitCountryCC
		}
		p.shadowYTSlot.mu.RUnlock()
		return strings.ToUpper(strings.TrimSpace(cc))
	}
	p.mu.RLock()
	var s *slot
	if slotIdx >= 0 && slotIdx < len(p.slots) {
		s = p.slots[slotIdx]
	}
	p.mu.RUnlock()
	if s == nil {
		return ""
	}
	s.mu.RLock()
	cc := ""
	if s.node != nil {
		cc = s.node.ExitCountryCC
	}
	s.mu.RUnlock()
	return strings.ToUpper(strings.TrimSpace(cc))
}

// SlotTunnelMTU returns the active inner tunnel MTU for any live slot (regular, shadow, or Multi-Hop).
func (p *Pool) SlotTunnelMTU(slotIdx int) int {
	if slotIdx >= MultiHopSlotBase {
		idx := slotIdx - MultiHopSlotBase
		if idx >= 0 && idx < len(p.multiHopCircuits) {
			c := p.multiHopCircuits[idx]
			c.mu.RLock()
			mtu := 0
			if c.tun != nil {
				mtu = c.tun.MTU()
			}
			c.mu.RUnlock()
			return mtu
		}
		return 0
	}
	if tun := p.GetTunnel(slotIdx); tun != nil {
		return tun.MTU()
	}
	return 0
}

// SetPrivacyFlags atomically configures Multi-Hop, Strict fail-closed Multi-Hop, and GOLD-only exit filtering.
func (p *Pool) SetPrivacyFlags(multiHop, strictMultiHop, strictGoldExit bool) {
	prevMH := p.multiHop.Swap(multiHop)
	p.strictMultiHop.Store(strictMultiHop)
	p.strictGoldExitOnly.Store(strictGoldExit)

	if !multiHop {
		if prevMH {
			p.closeAllMultiHopCircuits()
			p.logf("INFO", "Multi-Hop отключён — возврат в Single-Hop пул")
		}
		return
	}
	if !prevMH {
		p.logf("INFO", "Multi-Hop включён (strict=%v goldOnly=%v) — строю каскад Entry -> Exit", strictMultiHop, strictGoldExit)
	}
	go p.EnsureMultiHop()
}

func (p *Pool) MultiHopEnabled() bool       { return p.multiHop.Load() }
func (p *Pool) StrictMultiHopEnabled() bool { return p.strictMultiHop.Load() }
func (p *Pool) IdentityEpoch() uint64       { return p.identityEpoch.Load() }

// MultiHopStates returns a snapshot of all configured Double-VPN circuits for UI & LeakTest telemetry.
func (p *Pool) MultiHopStates() []MultiHopCircuitState {
	if len(p.multiHopCircuits) == 0 {
		return nil
	}
	out := make([]MultiHopCircuitState, 0, len(p.multiHopCircuits))
	for _, c := range p.multiHopCircuits {
		c.mu.RLock()
		st := MultiHopCircuitState{
			Index:        c.index,
			SlotIndex:    c.slotIndex,
			Healthy:      c.healthy && c.tun != nil && c.tun.Alive(),
			Connecting:   c.connecting,
			EntrySlotIdx: c.entrySlotIdx,
			LatencyMs:    int(c.liveLatencyMs.Load()),
			LastError:    c.lastError,
		}
		if c.entryNode != nil {
			st.EntryIP = c.entryNode.ExitIP
			st.EntryCountryCode = c.entryNode.ExitCountryCC
			st.EntryProto = c.entryNode.Candidate.Proto
		}
		if c.exitNode != nil {
			st.ExitIP = c.exitNode.ExitIP
			st.ExitCountry = c.exitNode.ExitCountry
			st.ExitCountryCode = c.exitNode.ExitCountryCC
			st.ExitCity = c.exitNode.ExitCity
			st.ExitISP = c.exitNode.ExitISP
			st.ExitASN = c.exitNode.ExitASN
			st.ExitTier = c.exitNode.Reputation.Tier
			st.ExitProto = c.exitNode.Candidate.Proto
		}
		if c.tun != nil {
			if tag := c.tun.ProtocolBadge(); tag != "" {
				st.ExitProto = tag
			}
		}
		if st.EntryCountryCode != "" && st.ExitCountryCode != "" {
			st.DifferentCountry = !strings.EqualFold(st.EntryCountryCode, st.ExitCountryCode)
		}
		c.mu.RUnlock()
		if st.Healthy || st.Connecting || st.ExitIP != "" || st.LastError != "" {
			out = append(out, st)
		}
	}
	return out
}

// HealthyMultiHopSlots returns live virtual slot indices (100, 101) whose Entry and Exit hops are both alive.
func (p *Pool) HealthyMultiHopSlots() []int {
	if !p.multiHop.Load() || len(p.multiHopCircuits) == 0 {
		return nil
	}
	type mhItem struct {
		slotIdx int
		pingMs  int
	}
	items := make([]mhItem, 0, len(p.multiHopCircuits))
	for _, c := range p.multiHopCircuits {
		c.mu.RLock()
		ok := c.healthy && c.tun != nil && c.tun.Alive()
		entryIdx := c.entrySlotIdx
		ping := int(c.liveLatencyMs.Load())
		c.mu.RUnlock()
		if !ok {
			continue
		}
		if !p.IsSingleHopSlotAlive(entryIdx) {
			c.mu.Lock()
			c.healthy = false
			if c.tun != nil {
				_ = c.tun.Close()
				c.tun = nil
			}
			c.lastError = "entry hop lost"
			c.mu.Unlock()
			continue
		}
		if ping <= 0 {
			ping = 400
		}
		items = append(items, mhItem{slotIdx: c.slotIndex, pingMs: ping})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].pingMs != items[j].pingMs {
			return items[i].pingMs < items[j].pingMs
		}
		return items[i].slotIdx < items[j].slotIdx
	})
	out := make([]int, len(items))
	for i, it := range items {
		out[i] = it.slotIdx
	}
	return out
}

func (p *Pool) IsSingleHopSlotAlive(slotIdx int) bool {
	p.mu.RLock()
	var s *slot
	if slotIdx >= 0 && slotIdx < len(p.slots) {
		s = p.slots[slotIdx]
	}
	p.mu.RUnlock()
	if s == nil {
		return false
	}
	s.mu.RLock()
	ok := s.healthy && s.tun != nil && s.tun.Alive()
	s.mu.RUnlock()
	return ok
}

func (p *Pool) closeAllMultiHopCircuits() {
	for _, c := range p.multiHopCircuits {
		c.mu.Lock()
		c.connectGen++
		c.healthy = false
		c.connecting = false
		old := c.tun
		c.tun = nil
		c.lastError = ""
		c.mu.Unlock()
		if old != nil {
			_ = old.Close()
		}
	}
}

// RotateIdentity ("Новая личность") increments the domain-isolation epoch, clears sticky domain bindings,
// and rotates the active Exit IP to a fresh node (preferring a different country).
func (p *Pool) RotateIdentity() (string, error) {
	epoch := p.identityEpoch.Add(1)
	p.stickyMu.Lock()
	clear(p.stickyMap)
	p.stickyMu.Unlock()

	if p.multiHop.Load() {
		p.logf("INFO", "Новая личность #%d: перестраиваю Multi-Hop Exit-цепочки", epoch)
		// Remember old exit IPs so the rebuild avoids immediately picking the same exits.
		avoid := make(map[string]bool, len(p.multiHopCircuits))
		for _, c := range p.multiHopCircuits {
			c.mu.RLock()
			if c.exitNode != nil && c.exitNode.ExitIP != "" {
				avoid[c.exitNode.ExitIP] = true
			}
			c.mu.RUnlock()
		}
		go p.rebuildMultiHopCircuits(true, avoid)
		return fmt.Sprintf("multi-hop epoch #%d", epoch), nil
	}

	// Single-Hop: pick next healthy slot from a DIFFERENT country if available.
	curSlots := p.OrderedSingleHopHealthySlots()
	if len(curSlots) == 0 {
		return "", errors.New("нет здоровых слотов для смены личности")
	}
	curPrimary := curSlots[0]
	curCC := ""
	p.mu.RLock()
	if curPrimary >= 0 && curPrimary < len(p.slots) {
		p.slots[curPrimary].mu.RLock()
		if p.slots[curPrimary].node != nil {
			curCC = p.slots[curPrimary].node.ExitCountryCC
		}
		p.slots[curPrimary].mu.RUnlock()
	}
	p.mu.RUnlock()

	chosen := curSlots[0]
	if len(curSlots) > 1 {
		chosen = curSlots[1]
		for _, idx := range curSlots[1:] {
			p.mu.RLock()
			s := p.slots[idx]
			p.mu.RUnlock()
			s.mu.RLock()
			cc := ""
			if s.node != nil {
				cc = s.node.ExitCountryCC
			}
			s.mu.RUnlock()
			if curCC == "" || !strings.EqualFold(cc, curCC) {
				chosen = idx
				break
			}
		}
	}
	if err := p.SelectSlot(chosen); err != nil {
		return "", err
	}
	p.logf("INFO", "Новая личность #%d: переключён первичный выход на слот #%d", epoch, chosen+1)
	return fmt.Sprintf("slot #%d (epoch #%d)", chosen+1, epoch), nil
}

// EnsureMultiHop builds or heals up to MaxMultiHopCircuits Double-VPN circuits (Entry A -> Exit B)
// whenever Multi-Hop mode is enabled and at least one Entry slot is alive.
func (p *Pool) EnsureMultiHop() {
	if !p.multiHop.Load() || p.ctx.Err() != nil {
		return
	}
	p.rebuildMultiHopCircuits(false, nil)
}

func (p *Pool) rebuildMultiHopCircuits(forceRotate bool, avoidExitIPs map[string]bool) {
	if !p.multiHop.Load() || p.ctx.Err() != nil {
		return
	}
	if !p.multiHopMu.TryLock() {
		return
	}
	defer p.multiHopMu.Unlock()

	for idx, c := range p.multiHopCircuits {
		if !p.multiHop.Load() || p.ctx.Err() != nil {
			return
		}
		if !forceRotate {
			c.mu.RLock()
			alive := c.healthy && c.tun != nil && c.tun.Alive() && p.IsSingleHopSlotAlive(c.entrySlotIdx)
			c.mu.RUnlock()
			if alive {
				continue
			}
		}
		// Only build 2nd redundant circuit if we have at least 2 healthy entry slots (or enough candidates)
		// AND circuit 0 is already healthy (so circuit 0 always gets top priority & fastest startup!).
		if idx > 0 {
			c0 := p.multiHopCircuits[0]
			c0.mu.RLock()
			c0OK := c0.healthy && c0.tun != nil && c0.tun.Alive()
			c0.mu.RUnlock()
			if !c0OK {
				continue
			}
		}
		p.buildSingleMultiHopCircuit(c, avoidExitIPs)
	}
}

func (p *Pool) buildSingleMultiHopCircuit(c *multiHopCircuit, avoidExitIPs map[string]bool) {
	entrySlots := p.OrderedSingleHopLowestLatencySlots()
	if len(entrySlots) == 0 {
		c.mu.Lock()
		c.connecting = false
		c.lastError = "ожидание Entry-слота"
		c.mu.Unlock()
		return
	}

	// Collect sibling circuit's entry & exit so Circuit #1 uses distinct entry/exit when possible.
	siblingEntry := -1
	siblingExitIP := ""
	siblingExitCC := ""
	for _, other := range p.multiHopCircuits {
		if other.index == c.index {
			continue
		}
		other.mu.RLock()
		if other.healthy && other.tun != nil && other.tun.Alive() {
			siblingEntry = other.entrySlotIdx
			if other.exitNode != nil {
				siblingExitIP = other.exitNode.ExitIP
				siblingExitCC = other.exitNode.ExitCountryCC
			}
		}
		other.mu.RUnlock()
	}

	// Order up to 3 Entry slots: put sibling's entry last so Circuit #1 diversifies Entry too.
	orderedEntries := make([]int, 0, len(entrySlots))
	for _, idx := range entrySlots {
		if idx != siblingEntry {
			orderedEntries = append(orderedEntries, idx)
		}
	}
	if siblingEntry >= 0 {
		for _, idx := range entrySlots {
			if idx == siblingEntry {
				orderedEntries = append(orderedEntries, idx)
				break
			}
		}
	}
	if len(orderedEntries) > 3 {
		orderedEntries = orderedEntries[:3]
	}

	for _, entryIdx := range orderedEntries {
		if !p.multiHop.Load() || p.ctx.Err() != nil {
			return
		}
		if p.tryBuildMultiHopViaEntry(c, entryIdx, siblingExitIP, siblingExitCC, avoidExitIPs) {
			return
		}
	}
}

func (p *Pool) tryBuildMultiHopViaEntry(c *multiHopCircuit, entryIdx int, siblingExitIP, siblingExitCC string, avoidExitIPs map[string]bool) bool {
	p.mu.RLock()
	es := p.slots[entryIdx]
	candsSnap := append([]scanner.ProbedNode(nil), p.candidates...)
	allSlotsSnap := append([]*slot(nil), p.slots...)
	dnsSnap := append([]netip.Addr(nil), p.dnsServers...)
	p.mu.RUnlock()

	es.mu.RLock()
	if !es.healthy || es.tun == nil || !es.tun.Alive() || es.node == nil {
		es.mu.RUnlock()
		return false
	}
	entryNodeCopy := *es.node
	entryTag := es.tun.ProtocolBadge()
	es.mu.RUnlock()

	entryIsUDP := strings.EqualFold(entryTag, "udp") || (!strings.HasPrefix(entryTag, "se") && strings.EqualFold(entryNodeCopy.Candidate.Proto, "udp"))

	// Gather Exit candidates from BOTH probed catalog candidates AND other healthy pool slots.
	seenEP := make(map[string]bool, len(candsSnap)+len(allSlotsSnap))
	exitPool := make([]scanner.ProbedNode, 0, len(candsSnap)+len(allSlotsSnap))
	addCand := func(n scanner.ProbedNode) {
		ep := n.Candidate.Endpoint()
		if ep == "" || seenEP[ep] || len(n.Candidate.OVPNRaw) == 0 {
			return
		}
		if n.ExitIP == entryNodeCopy.ExitIP || ep == entryNodeCopy.Candidate.Endpoint() {
			return
		}
		if siblingExitIP != "" && n.ExitIP == siblingExitIP {
			return
		}
		if avoidExitIPs != nil && avoidExitIPs[n.ExitIP] {
			return
		}
		if isPrivacyExcludedExitCC(n.ExitCountryCC) || strings.EqualFold(n.Reputation.Tier, "REJECTED") {
			return
		}
		if p.blacklist != nil && (p.blacklist.Contains(n.ExitIP) || p.blacklist.Contains(n.Candidate.EntryIP)) {
			return
		}
		seenEP[ep] = true
		exitPool = append(exitPool, n)
	}
	for _, s := range allSlotsSnap {
		if s.index == entryIdx {
			continue
		}
		s.mu.RLock()
		if s.node != nil && s.healthy {
			addCand(*s.node)
		}
		s.mu.RUnlock()
	}
	for _, n := range candsSnap {
		addCand(n)
	}

	if len(exitPool) == 0 {
		c.mu.Lock()
		c.connecting = false
		c.lastError = "нет кандидатов для Exit-узла"
		c.mu.Unlock()
		return false
	}

	strictGold := p.strictGoldExitOnly.Load()
	goldDiffCC := make([]scanner.ProbedNode, 0, len(exitPool))
	goldAny := make([]scanner.ProbedNode, 0, len(exitPool))
	for _, n := range exitPool {
		if n.Reputation.Tier == "GOLD" {
			goldAny = append(goldAny, n)
			if n.ExitCountryCC != "" && !strings.EqualFold(n.ExitCountryCC, entryNodeCopy.ExitCountryCC) {
				goldDiffCC = append(goldDiffCC, n)
			}
		}
	}
	if strictGold && len(goldDiffCC) > 0 {
		exitPool = goldDiffCC
	} else if strictGold && len(goldAny) > 0 {
		exitPool = goldAny
	}

	// Score Exit candidates:
	// +1200 different country from Entry (mandatory for real jurisdictional separation)
	// +600 GOLD (0/5), +350 SILVER, +200 BRONZE (4/5), -250 FAST (prioritize clean residential exits!)
	// +500 different ASN/ISP from Entry
	// +350 hybrid transport (UDP outer -> TCP inner OR TCP outer -> UDP inner to avoid TCP-over-TCP meltdown)
	// +220 NAT-behind Exit (ExitIP != EntryIP -> zero open VPN ports 1194/5555 visible to port-scanners!)
	// +200 different country from sibling circuit (for Domain Isolation diversity)
	// -350 penalty for VPS/cloud/hosting/proxy keywords in ISP or hostname
	scoreExit := func(n scanner.ProbedNode) int {
		sc := 0
		if n.ExitCountryCC != "" && !strings.EqualFold(n.ExitCountryCC, entryNodeCopy.ExitCountryCC) {
			sc += 1200
		}
		if n.ExitASN != "" && !strings.EqualFold(n.ExitASN, entryNodeCopy.ExitASN) {
			sc += 500
		}
		switch strings.ToUpper(strings.TrimSpace(n.Reputation.Tier)) {
		case "GOLD":
			sc += 600
		case "SILVER":
			sc += 350
		case "BRONZE":
			sc += 200
		case "FAST":
			sc -= 250
		}
		if n.ExitIP != "" && n.Candidate.EntryIP != "" && n.ExitIP != n.Candidate.EntryIP {
			sc += 220
		}
		if isSuspiciousHostingText(n.ExitISP) || isSuspiciousHostingText(n.Candidate.HostName) {
			sc -= 350
		}
		if siblingExitCC != "" && !strings.EqualFold(n.ExitCountryCC, siblingExitCC) {
			sc += 200
		}
		candIsUDP := strings.EqualFold(strings.TrimSpace(n.Candidate.Proto), "udp")
		if entryIsUDP && !candIsUDP {
			sc += 350 // UDP outer -> SoftEther TCP inner
		} else if !entryIsUDP && candIsUDP {
			sc += 350 // SoftEther TCP outer -> OpenVPN UDP inner
		}
		if n.TargetPingMs > 0 {
			sc -= n.TargetPingMs / 2
		}
		return sc
	}
	sort.SliceStable(exitPool, func(i, j int) bool {
		si, sj := scoreExit(exitPool[i]), scoreExit(exitPool[j])
		if si != sj {
			return si > sj
		}
		return exitPool[i].TargetPingMs < exitPool[j].TargetPingMs
	})

	c.mu.Lock()
	c.connectGen++
	gen := c.connectGen
	c.connecting = true
	c.lastError = ""
	c.mu.Unlock()

	// Parallel race top 3 Exit candidates through Entry slot so Multi-Hop establishes in ~1.5-3s!
	raceCount := len(exitPool)
	if raceCount > 3 {
		raceCount = 3
	}
	type mhAttempt struct {
		node   scanner.ProbedNode
		tun    transport.TransportSlot
		pingMs int
		err    error
	}
	raceCtx, raceCancel := context.WithTimeout(p.ctx, 9*time.Second)
	defer raceCancel()
	resCh := make(chan mhAttempt, raceCount)
	prof, _ := p.deviceProfile.Load().(string)
	dialer := &entrySlotDialer{pool: p, entrySlot: entryIdx}

	for i := 0; i < raceCount; i++ {
		cand := exitPool[i]
		go func(n scanner.ProbedNode) {
			t0 := time.Now()
			hop2MTU := 1220
			if ovpn.IsStealthTCPFingerprintEnabled() && !strings.EqualFold(strings.TrimSpace(n.Candidate.Proto), "udp") {
				// SoftEther Hop 2 runs over a TCP TLS stream inside Hop 1 (TCP handles segmentation cleanly),
				// so outbound packets leaving Hop 2 carry native Ethernet/Wi-Fi MTU 1500 (MSS 1460) to pass p0f!
				hop2MTU = 1500
			}
			tun, err := ovpn.Start(raceCtx, ovpn.DialOptions{
				OVPNRaw:           n.Candidate.OVPNRaw,
				DNSServers:        dnsSnap,
				DialTimeout:       7 * time.Second,
				KeepaliveInterval: keepaliveForProfile(prof),
				SkipCertVerify:    true,
				DisableDPISplit:   true,    // Hop 2 is already inside encrypted Entry TLS tunnel!
				CustomMTU:         hop2MTU, // 1500 for Stealth TCP SoftEther, 1220 for UDP Hop 2
				MaxSoftEtherTCP:   1,       // Single inner TCP channel prevents congestion amplification
				UnderlyingDialer:  dialer,
			})
			if err != nil {
				resCh <- mhAttempt{node: n, err: err}
				return
			}
			// Quick end-to-end health probe through BOTH hops before publishing!
			pingCtx, pingCancel := context.WithTimeout(raceCtx, 2800*time.Millisecond)
			rtt, pingErr := tun.PingDNS(pingCtx, "1.1.1.1:53")
			pingCancel()
			if pingErr != nil {
				_ = tun.Close()
				resCh <- mhAttempt{node: n, err: fmt.Errorf("exit ping failed: %w", pingErr)}
				return
			}
			ms := rtt
			if ms <= 0 {
				ms = int(time.Since(t0).Milliseconds())
			}
			resCh <- mhAttempt{node: n, tun: tun, pingMs: ms}
		}(cand)
	}

	var winner *mhAttempt
	var lastErr error
	received := 0
	for received < raceCount {
		select {
		case <-p.ctx.Done():
			raceCancel()
			return false
		case r := <-resCh:
			received++
			if r.err == nil && r.tun != nil {
				cp := r
				winner = &cp
				raceCancel()
				goto doneRace
			}
			lastErr = r.err
		}
	}

doneRace:
	// Drain and close any slower winning runner-ups cleanly so zero inner tunnels leak.
	if rem := raceCount - received; rem > 0 {
		go func(left int) {
			for i := 0; i < left; i++ {
				r := <-resCh
				if r.tun != nil {
					_ = r.tun.Close()
				}
			}
		}(rem)
	}

	if winner == nil {
		c.mu.Lock()
		if c.connectGen == gen {
			c.connecting = false
			if lastErr != nil {
				c.lastError = lastErr.Error()
			} else {
				c.lastError = "не удалось построить Multi-Hop"
			}
		}
		c.mu.Unlock()
		p.logf("WARN", "Multi-Hop #%d через слот %d (%s) не собрался: %v", c.index+1, entryIdx+1, entryNodeCopy.ExitCountryCC, lastErr)
		return false
	}

	var oldTun transport.TransportSlot
	c.mu.Lock()
	if c.connectGen != gen || !p.multiHop.Load() {
		c.mu.Unlock()
		_ = winner.tun.Close()
		return false
	}
	oldTun = c.tun
	exitCopy := winner.node
	c.entrySlotIdx = entryIdx
	c.entryNode = &entryNodeCopy
	c.exitNode = &exitCopy
	c.tun = winner.tun
	c.healthy = true
	c.connecting = false
	c.connectedAt = time.Now()
	c.lastError = ""
	c.liveLatencyMs.Store(int32(winner.pingMs))
	c.mu.Unlock()

	if oldTun != nil {
		go func(old transport.TransportSlot) {
			time.Sleep(1500 * time.Millisecond)
			_ = old.Close()
		}(oldTun)
	}

	p.logf("INFO", "Multi-Hop #%d готов: %s (%s, %s) -> %s (%s, %s, %s), %dms",
		c.index+1,
		entryNodeCopy.ExitCountryCC, entryNodeCopy.ExitIP, entryTag,
		exitCopy.ExitCountryCC, exitCopy.ExitIP, exitCopy.Reputation.Tier, winner.tun.ProtocolBadge(),
		winner.pingMs,
	)

	// Watch exit tunnel closure to trigger automatic self-healing.
	go func(t transport.TransportSlot, myGen uint64) {
		<-t.Done()
		c.mu.Lock()
		stillMine := c.connectGen == myGen && c.tun == t
		if stillMine {
			c.healthy = false
			c.tun = nil
			c.lastError = "exit hop closed"
		}
		c.mu.Unlock()
		if stillMine && p.multiHop.Load() && p.ctx.Err() == nil {
			p.logf("WARN", "Multi-Hop #%d: Exit-узел закрыт — переподключаю каскад", c.index+1)
			go p.EnsureMultiHop()
		}
	}(winner.tun, gen)
	return true
}

// MaybeUpgradeMultiHopToGold gracefully upgrades any non-GOLD Multi-Hop Exit circuit once the
// background scanner discovers a clean GOLD candidate in a different country (climbing to 100% Privacy).
func (p *Pool) MaybeUpgradeMultiHopToGold() {
	if !p.multiHop.Load() || p.ctx.Err() != nil {
		return
	}
	hasGold := false
	p.mu.RLock()
	for _, n := range p.candidates {
		if n.Reputation.Tier == "GOLD" && !isPrivacyExcludedExitCC(n.ExitCountryCC) {
			hasGold = true
			break
		}
	}
	p.mu.RUnlock()
	if !hasGold {
		return
	}
	needsUpgrade := false
	for _, c := range p.multiHopCircuits {
		c.mu.RLock()
		if c.healthy && c.exitNode != nil && c.exitNode.Reputation.Tier != "GOLD" {
			needsUpgrade = true
		}
		c.mu.RUnlock()
	}
	if needsUpgrade {
		go p.rebuildMultiHopCircuits(true, nil)
	}
}

// PrimaryMultiHopEndpoint returns the active primary Multi-Hop circuit state if healthy.
func (p *Pool) PrimaryMultiHopState() (MultiHopCircuitState, bool) {
	states := p.MultiHopStates()
	for _, st := range states {
		if st.Healthy {
			return st, true
		}
	}
	return MultiHopCircuitState{}, false
}

// DialMultiHopSlot dials network/addr through a live Multi-Hop circuit slot (100 or 101).
func (p *Pool) DialMultiHopSlot(ctx context.Context, slotIdx int, network, addr string) (net.Conn, error) {
	idx := slotIdx - MultiHopSlotBase
	if idx < 0 || idx >= len(p.multiHopCircuits) {
		return nil, fmt.Errorf("pool: invalid multi-hop slot %d", slotIdx)
	}
	c := p.multiHopCircuits[idx]
	c.mu.RLock()
	tun := c.tun
	ok := c.healthy && tun != nil && tun.Alive()
	c.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("pool: multi-hop circuit %d not ready", idx+1)
	}
	return tun.DialContext(ctx, network, addr)
}
