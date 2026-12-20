package tunbridge

import (
	"encoding/binary"
	"sync"
	"time"
)

// Disjoint from gVisor ephemeral source ports (49152..65535) so Fast-Path L3 NAT
// and gVisor netstack can never collide on the same `(tunLocalIP, natPort, realDstIP, dstPort)` tuple.
const (
	l3NatPortMin    uint16 = 20000
	l3NatPortMax    uint16 = 39999
	l3NatMaxEntries        = 512
	l3NatIdleTTL           = 120 * time.Second
	l3NatClosingTTL        = 6 * time.Second
)

func onesComplementChecksum(parts ...[]byte) uint16 {
	var sum uint32
	hasCarry := false
	var carry byte
	for _, part := range parts {
		i := 0
		if hasCarry {
			if len(part) == 0 {
				continue
			}
			sum += uint32(carry)<<8 | uint32(part[0])
			hasCarry = false
			i = 1
		}
		for i+1 < len(part) {
			sum += uint32(part[i])<<8 | uint32(part[i+1])
			i += 2
		}
		if i < len(part) {
			carry = part[i]
			hasCarry = true
		}
	}
	if hasCarry {
		sum += uint32(carry) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func ipv4Checksum(hdr []byte) uint16 {
	if len(hdr) < 20 {
		return 0
	}
	return onesComplementChecksum(hdr[:10], []byte{0, 0}, hdr[12:])
}

func transportChecksumV4(src, dst [4]byte, proto byte, l4Zeroed []byte) uint16 {
	var pseudo [12]byte
	copy(pseudo[0:4], src[:])
	copy(pseudo[4:8], dst[:])
	pseudo[9] = proto
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(l4Zeroed)))
	c := onesComplementChecksum(pseudo[:], l4Zeroed)
	if proto == 17 && c == 0 {
		return 0xFFFF
	}
	return c
}

// ClampTCPSynMSS lowers the TCP MSS option (`kind=2, len=4`) inside SYN/SYN-ACK packets
// so inner segments fit cleanly inside the OpenVPN/SoftEther MTU without fragmentation.
func ClampTCPSynMSS(tcpSeg []byte, maxMSS uint16) bool {
	if len(tcpSeg) < 20 || maxMSS == 0 || tcpSeg[13]&0x02 == 0 {
		return false
	}
	doff := int(tcpSeg[12]>>4) * 4
	if doff <= 20 || doff > len(tcpSeg) {
		return false
	}
	for pos := 20; pos < doff; {
		switch tcpSeg[pos] {
		case 0:
			return false
		case 1:
			pos++
		case 2:
			if pos+4 <= doff && tcpSeg[pos+1] == 4 {
				cur := binary.BigEndian.Uint16(tcpSeg[pos+2 : pos+4])
				if cur > maxMSS {
					binary.BigEndian.PutUint16(tcpSeg[pos+2:pos+4], maxMSS)
					return true
				}
			}
			return false
		default:
			if pos+1 >= doff {
				return false
			}
			olen := int(tcpSeg[pos+1])
			if olen < 2 || pos+olen > doff {
				return false
			}
			pos += olen
		}
	}
	return false
}

// RewriteIPv4L4InPlace rewrites IPv4 TCP/UDP endpoints, optionally clamps TCP SYN MSS (`clampMSS > 0`),
// and recalculates RFC 1071 IPv4 + L4 checksums in place.
func RewriteIPv4L4InPlace(pkt []byte, newSrc [4]byte, newSport uint16, newDst [4]byte, newDport uint16, clampMSS uint16) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return false
	}
	ihl := int(pkt[0]&0x0F) * 4
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if ihl < 20 || totalLen < ihl || totalLen > len(pkt) {
		return false
	}
	proto := pkt[9]
	l4Len := totalLen - ihl
	if (proto != 6 && proto != 17) || (proto == 6 && l4Len < 20) || (proto == 17 && l4Len < 8) {
		return false
	}
	copy(pkt[12:16], newSrc[:])
	copy(pkt[16:20], newDst[:])
	pkt[10], pkt[11] = 0, 0
	binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:ihl]))

	l4 := pkt[ihl:totalLen]
	binary.BigEndian.PutUint16(l4[0:2], newSport)
	binary.BigEndian.PutUint16(l4[2:4], newDport)
	if proto == 6 {
		if clampMSS > 0 {
			ClampTCPSynMSS(l4, clampMSS)
		}
		l4[16], l4[17] = 0, 0
		binary.BigEndian.PutUint16(l4[16:18], transportChecksumV4(newSrc, newDst, 6, l4))
	} else {
		l4[6], l4[7] = 0, 0
		binary.BigEndian.PutUint16(l4[6:8], transportChecksumV4(newSrc, newDst, 17, l4))
	}
	return true
}

// BuildIPv4TCPRST constructs a valid 40-byte IPv4+TCP RST (or RST|ACK) packet for immediate
// kernel socket unblocking when an upstream L3 NAT flow enters a silent blackhole.
func BuildIPv4TCPRST(srcIP [4]byte, srcPort uint16, dstIP [4]byte, dstPort uint16, seq, ack uint32, ackFlag bool) []byte {
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[8] = 64 // TTL
	pkt[9] = 6  // TCP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))

	l4 := pkt[20:40]
	binary.BigEndian.PutUint16(l4[0:2], srcPort)
	binary.BigEndian.PutUint16(l4[2:4], dstPort)
	binary.BigEndian.PutUint32(l4[4:8], seq)
	if ackFlag {
		binary.BigEndian.PutUint32(l4[8:12], ack)
		l4[13] = 0x14 // RST | ACK
	} else {
		l4[13] = 0x04 // RST
	}
	l4[12] = 5 << 4 // 20-byte TCP header
	binary.BigEndian.PutUint16(l4[16:18], transportChecksumV4(srcIP, dstIP, 6, l4))
	return pkt
}

// ResetPacket returns a synthetic server->client IPv4 TCP RST (or RST|ACK for half-open SYNs)
// matching RFC 5961 window expectations for terminating this NAT flow cleanly inside Android's kernel.
func (e *L3NatEntry) ResetPacket() []byte {
	if e.synOnly {
		return BuildIPv4TCPRST(e.OrigDstIP, e.OrigDstPort, e.OrigSrcIP, e.OrigSrcPort, 0, e.origClientSeq+1, true)
	}
	seq := e.lastClientAck
	if seq == 0 {
		seq = e.lastServerSeq
	}
	return BuildIPv4TCPRST(e.OrigDstIP, e.OrigDstPort, e.OrigSrcIP, e.OrigSrcPort, seq, 0, false)
}

type l3OutKey struct {
	srcIP   [4]byte
	srcPort uint16
	dstIP   [4]byte
	dstPort uint16
}

type l3InKey struct {
	tunnelID  uint64
	natPort   uint16
	realDstIP [4]byte
	dstPort   uint16
}

// L3NatEntry describes an active direct kernel-TCP <-> VPN raw-IPv4 flow bypassing both gVisor stacks.
type L3NatEntry struct {
	OrigSrcIP     [4]byte
	OrigSrcPort   uint16
	OrigDstIP     [4]byte
	OrigDstPort   uint16
	RealDstIP     [4]byte
	TunLocalIP    [4]byte
	NatPort       uint16
	MaxMSS        uint16
	SlotIdx       int
	TunnelID      uint64
	TrafficClass  int // split.TrafficClass stored as int to avoid circular/heavy deps
	Host          string
	TxBytes       uint64
	RxBytes       uint64
	CreatedAt     time.Time
	midPromoted   bool
	lastActive    time.Time
	lastTxAt      time.Time
	lastRxAt      time.Time
	txPktsSinceRx uint32
	origClientSeq uint32
	lastClientAck uint32
	lastServerSeq uint32
	synOnly       bool
	closing       bool
}

// IsSynOnly reports whether the flow has not yet received any inbound packet from the server.
func (e *L3NatEntry) IsSynOnly() bool {
	return e.synOnly
}

// L3NatTable maintains bounded bidirectional IPv4 TCP NAT mappings.
type L3NatTable struct {
	mu       sync.Mutex
	outbound map[l3OutKey]*L3NatEntry
	inbound  map[l3InKey]l3OutKey
	nextPort uint16
	onRemove func(L3NatEntry)
}

func NewL3NatTable() *L3NatTable {
	return &L3NatTable{
		outbound: make(map[l3OutKey]*L3NatEntry, 128),
		inbound:  make(map[l3InKey]l3OutKey, 128),
		nextPort: l3NatPortMin,
	}
}

// SetOnRemove registers a lifecycle callback fired (outside lock) whenever a NAT entry is evicted or pruned.
func (t *L3NatTable) SetOnRemove(fn func(L3NatEntry)) {
	t.mu.Lock()
	t.onRemove = fn
	t.mu.Unlock()
}

func (t *L3NatTable) LookupOutbound(key l3OutKey, isFinOrRst bool) (L3NatEntry, bool) {
	return t.LookupOutboundPkt(key, isFinOrRst, false, false, 0)
}

// LookupOutboundPkt updates flow activity and silent-blackhole TX counters for an outbound TCP packet.
func (t *L3NatTable) LookupOutboundPkt(key l3OutKey, isFinOrRst, isSynOnly, hasPayload bool, clientAck uint32) (L3NatEntry, bool) {
	return t.LookupOutboundPktBytes(key, isFinOrRst, isSynOnly, hasPayload, 0, clientAck)
}

// LookupOutboundPktBytes updates flow activity, TX byte volume, and silent-blackhole counters.
func (t *L3NatTable) LookupOutboundPktBytes(key l3OutKey, isFinOrRst, isSynOnly, hasPayload bool, payloadBytes int, clientAck uint32) (L3NatEntry, bool) {
	t.mu.Lock()
	e, ok := t.outbound[key]
	if !ok {
		t.mu.Unlock()
		return L3NatEntry{}, false
	}
	now := time.Now()
	e.lastActive = now
	e.lastTxAt = now
	if clientAck != 0 {
		e.lastClientAck = clientAck
	}
	if payloadBytes > 0 {
		e.TxBytes += uint64(payloadBytes)
	}
	if hasPayload || isSynOnly {
		e.txPktsSinceRx++
	}
	if isFinOrRst {
		e.closing = true
	}
	cp := *e
	t.mu.Unlock()
	return cp, true
}

func (t *L3NatTable) Insert(origSrc [4]byte, origSport uint16, origDst [4]byte, origDport uint16, realDst [4]byte, tunLocal [4]byte, maxMSS uint16, slotIdx int, tunnelID uint64) (L3NatEntry, bool) {
	return t.InsertWithClass(origSrc, origSport, origDst, origDport, realDst, tunLocal, maxMSS, slotIdx, tunnelID, 0)
}

func (t *L3NatTable) InsertWithClass(origSrc [4]byte, origSport uint16, origDst [4]byte, origDport uint16, realDst [4]byte, tunLocal [4]byte, maxMSS uint16, slotIdx int, tunnelID uint64, trafficClass int) (L3NatEntry, bool) {
	return t.InsertWithClassSeq(origSrc, origSport, origDst, origDport, realDst, tunLocal, maxMSS, slotIdx, tunnelID, trafficClass, 0)
}

// InsertWithClassSeq inserts a new NAT mapping while recording the initial client SYN sequence number.
func (t *L3NatTable) InsertWithClassSeq(origSrc [4]byte, origSport uint16, origDst [4]byte, origDport uint16, realDst [4]byte, tunLocal [4]byte, maxMSS uint16, slotIdx int, tunnelID uint64, trafficClass int, clientSeq uint32) (L3NatEntry, bool) {
	return t.InsertWithHostClassSeq(origSrc, origSport, origDst, origDport, realDst, tunLocal, maxMSS, slotIdx, tunnelID, "", trafficClass, clientSeq)
}

// InsertWithHostClassSeq inserts a new NAT mapping while recording hostname, traffic class, and initial SYN seq.
func (t *L3NatTable) InsertWithHostClassSeq(origSrc [4]byte, origSport uint16, origDst [4]byte, origDport uint16, realDst [4]byte, tunLocal [4]byte, maxMSS uint16, slotIdx int, tunnelID uint64, host string, trafficClass int, clientSeq uint32) (L3NatEntry, bool) {
	var evicted []L3NatEntry
	var cb func(L3NatEntry)

	t.mu.Lock()
	cb = t.onRemove
	now := time.Now()
	if len(t.outbound) >= l3NatMaxEntries {
		evicted = t.pruneLocked(now, evicted)
	}
	if len(t.outbound) >= l3NatMaxEntries {
		t.mu.Unlock()
		notifyRemovedNAT(cb, evicted)
		return L3NatEntry{}, false
	}
	okKey := l3OutKey{origSrc, origSport, origDst, origDport}
	if old, exists := t.outbound[okKey]; exists {
		evicted = append(evicted, *old)
		delete(t.inbound, l3InKey{old.TunnelID, old.NatPort, old.RealDstIP, old.OrigDstPort})
		delete(t.outbound, okKey)
	}
	span := int(l3NatPortMax-l3NatPortMin) + 1
	var natPort uint16
	var ik l3InKey
	found := false
	for i := 0; i < span; i++ {
		p := t.nextPort
		if p >= l3NatPortMax {
			t.nextPort = l3NatPortMin
		} else {
			t.nextPort = p + 1
		}
		cand := l3InKey{tunnelID, p, realDst, origDport}
		if _, busy := t.inbound[cand]; !busy {
			natPort = p
			ik = cand
			found = true
			break
		}
	}
	if !found {
		t.mu.Unlock()
		notifyRemovedNAT(cb, evicted)
		return L3NatEntry{}, false
	}
	if maxMSS < 536 {
		maxMSS = 1240
	} else if maxMSS > 1340 {
		maxMSS = 1340
	}
	entry := &L3NatEntry{
		OrigSrcIP:     origSrc,
		OrigSrcPort:   origSport,
		OrigDstIP:     origDst,
		OrigDstPort:   origDport,
		RealDstIP:     realDst,
		TunLocalIP:    tunLocal,
		NatPort:       natPort,
		MaxMSS:        maxMSS,
		SlotIdx:       slotIdx,
		TunnelID:      tunnelID,
		TrafficClass:  trafficClass,
		Host:          host,
		CreatedAt:     now,
		lastActive:    now,
		lastTxAt:      now,
		lastRxAt:      now,
		txPktsSinceRx: 1,
		origClientSeq: clientSeq,
		synOnly:       true,
	}
	t.outbound[okKey] = entry
	t.inbound[ik] = okKey
	cp := *entry
	t.mu.Unlock()

	notifyRemovedNAT(cb, evicted)
	return cp, true
}

// TryRewriteInboundTCP matches a decrypted IPv4 TCP packet arriving from `tunnelID`,
// rewrites it back to the original client / FakeIP 4-tuple in place, and returns true if claimed.
func (t *L3NatTable) TryRewriteInboundTCP(tunnelID uint64, pkt []byte) bool {
	if len(pkt) < 40 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return false
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+20 {
		return false
	}
	var remIP [4]byte
	copy(remIP[:], pkt[12:16])
	remPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	locPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	isFinRst := pkt[ihl+13]&0x05 != 0

	t.mu.Lock()
	ik := l3InKey{tunnelID, locPort, remIP, remPort}
	okKey, exists := t.inbound[ik]
	if !exists {
		t.mu.Unlock()
		return false
	}
	e, ok := t.outbound[okKey]
	if !ok {
		delete(t.inbound, ik)
		t.mu.Unlock()
		return false
	}
	now := time.Now()
	e.lastActive = now
	e.lastRxAt = now
	e.txPktsSinceRx = 0
	e.synOnly = false
	doff := int(pkt[ihl+12]>>4) * 4
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if doff >= 20 && totalLen >= ihl+doff {
		srvSeq := binary.BigEndian.Uint32(pkt[ihl+4 : ihl+8])
		payloadLen := totalLen - (ihl + doff)
		if payloadLen > 0 {
			e.RxBytes += uint64(payloadLen)
		}
		advance := uint32(payloadLen)
		if pkt[ihl+13]&0x03 != 0 { // SYN or FIN consumes 1 sequence byte
			advance++
		}
		e.lastServerSeq = srvSeq + advance
	}
	if isFinRst {
		e.closing = true
	}
	origDst, origDport, origSrc, origSport, maxMSS := e.OrigDstIP, e.OrigDstPort, e.OrigSrcIP, e.OrigSrcPort, e.MaxMSS
	t.mu.Unlock()

	return RewriteIPv4L4InPlace(pkt, origDst, origDport, origSrc, origSport, maxMSS)
}

func (t *L3NatTable) RemoveOutbound(key l3OutKey) {
	var removed []L3NatEntry
	t.mu.Lock()
	cb := t.onRemove
	if e, exists := t.outbound[key]; exists {
		removed = append(removed, *e)
		delete(t.inbound, l3InKey{e.TunnelID, e.NatPort, e.RealDstIP, e.OrigDstPort})
		delete(t.outbound, key)
	}
	t.mu.Unlock()
	notifyRemovedNAT(cb, removed)
}

func (t *L3NatTable) RemoveTunnel(tunnelID uint64) {
	_ = t.RemoveTunnelReturning(tunnelID)
}

// RemoveTunnelReturning removes all NAT bindings for tunnelID and returns the removed entries
// so callers can send TCP RSTs after a graceful tunnel drain finishes.
func (t *L3NatTable) RemoveTunnelReturning(tunnelID uint64) []L3NatEntry {
	var removed []L3NatEntry
	t.mu.Lock()
	cb := t.onRemove
	for k, e := range t.outbound {
		if e.TunnelID == tunnelID {
			removed = append(removed, *e)
			delete(t.inbound, l3InKey{e.TunnelID, e.NatPort, e.RealDstIP, e.OrigDstPort})
			delete(t.outbound, k)
		}
	}
	t.mu.Unlock()
	notifyRemovedNAT(cb, removed)
	return removed
}

func (t *L3NatTable) PruneExpired() {
	t.mu.Lock()
	cb := t.onRemove
	removed := t.pruneLocked(time.Now(), nil)
	t.mu.Unlock()
	notifyRemovedNAT(cb, removed)
}

// PopStalledFlows atomically extracts and removes flows suffering either a SYN blackhole or
// repeated outbound data segments without any inbound response within the configured timeouts.
func (t *L3NatTable) PopStalledFlows(now time.Time, synTimeout, dataTimeout time.Duration) []L3NatEntry {
	var stalled []L3NatEntry
	t.mu.Lock()
	cb := t.onRemove
	for k, e := range t.outbound {
		if e.closing {
			continue
		}
		if now.Sub(e.lastTxAt) > 15*time.Second {
			continue
		}
		idleRx := now.Sub(e.lastRxAt)
		isSynStall := e.synOnly && e.txPktsSinceRx >= 2 && idleRx >= synTimeout
		isDataStall := !e.synOnly && e.txPktsSinceRx >= 4 && idleRx >= dataTimeout
		if isSynStall || isDataStall {
			stalled = append(stalled, *e)
			delete(t.inbound, l3InKey{e.TunnelID, e.NatPort, e.RealDstIP, e.OrigDstPort})
			delete(t.outbound, k)
		}
	}
	t.mu.Unlock()
	notifyRemovedNAT(cb, stalled)
	return stalled
}

// FlushSlotFlows removes and returns all active NAT flows bound to slotIdx so callers can inject TCP RSTs.
func (t *L3NatTable) FlushSlotFlows(slotIdx int) []L3NatEntry {
	var removed []L3NatEntry
	t.mu.Lock()
	cb := t.onRemove
	for k, e := range t.outbound {
		if e.SlotIdx == slotIdx {
			removed = append(removed, *e)
			delete(t.inbound, l3InKey{e.TunnelID, e.NatPort, e.RealDstIP, e.OrigDstPort})
			delete(t.outbound, k)
		}
	}
	t.mu.Unlock()
	notifyRemovedNAT(cb, removed)
	return removed
}

// FlushHostFlowsExceptSlot removes active NAT flows matching match() that are NOT routed
// through exceptSlotIdx (e.g. cut over existing YouTube sockets immediately to Shadow #99).
func (t *L3NatTable) FlushHostFlowsExceptSlot(exceptSlotIdx int, match func(host string) bool) []L3NatEntry {
	if match == nil {
		return nil
	}
	var removed []L3NatEntry
	t.mu.Lock()
	cb := t.onRemove
	for k, e := range t.outbound {
		if e.SlotIdx != exceptSlotIdx && match(e.Host) {
			removed = append(removed, *e)
			delete(t.inbound, l3InKey{e.TunnelID, e.NatPort, e.RealDstIP, e.OrigDstPort})
			delete(t.outbound, k)
		}
	}
	t.mu.Unlock()
	notifyRemovedNAT(cb, removed)
	return removed
}

// FlushAllFlows removes and returns every active NAT flow so callers can send TCP RSTs after deep sleep.
func (t *L3NatTable) FlushAllFlows() []L3NatEntry {
	t.mu.Lock()
	cb := t.onRemove
	removed := make([]L3NatEntry, 0, len(t.outbound))
	for _, e := range t.outbound {
		removed = append(removed, *e)
	}
	clear(t.outbound)
	clear(t.inbound)
	t.mu.Unlock()
	notifyRemovedNAT(cb, removed)
	return removed
}

func (t *L3NatTable) Clear() {
	var removed []L3NatEntry
	t.mu.Lock()
	cb := t.onRemove
	if cb != nil && len(t.outbound) > 0 {
		removed = make([]L3NatEntry, 0, len(t.outbound))
		for _, e := range t.outbound {
			removed = append(removed, *e)
		}
	}
	clear(t.outbound)
	clear(t.inbound)
	t.mu.Unlock()
	notifyRemovedNAT(cb, removed)
}

func (t *L3NatTable) pruneLocked(now time.Time, dst []L3NatEntry) []L3NatEntry {
	for k, e := range t.outbound {
		ttl := l3NatIdleTTL
		if e.closing {
			ttl = l3NatClosingTTL
		}
		if now.Sub(e.lastActive) > ttl {
			dst = append(dst, *e)
			delete(t.inbound, l3InKey{e.TunnelID, e.NatPort, e.RealDstIP, e.OrigDstPort})
			delete(t.outbound, k)
		}
	}
	return dst
}

// SnapshotPromotableFlows returns copies of active flows eligible for mid-stream classification.
func (t *L3NatTable) SnapshotPromotableFlows(now time.Time, minAge time.Duration, minRxBytes uint64) []L3NatEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.outbound) == 0 {
		return nil
	}
	var out []L3NatEntry
	for _, e := range t.outbound {
		if e.closing || e.synOnly || e.midPromoted || e.Host == "" || e.CreatedAt.IsZero() {
			continue
		}
		if e.RxBytes < minRxBytes || now.Sub(e.CreatedAt) < minAge {
			continue
		}
		out = append(out, *e)
	}
	return out
}

// ApplyMidStreamPromotion atomically updates TrafficClass on a live flow if unchanged/unpromoted.
func (t *L3NatTable) ApplyMidStreamPromotion(origSrc [4]byte, origSport uint16, origDst [4]byte, origDport uint16, tunnelID uint64, newClass int) (oldClass, slotIdx int, changed bool) {
	key := l3OutKey{srcIP: origSrc, srcPort: origSport, dstIP: origDst, dstPort: origDport}
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.outbound[key]
	if !ok || e.closing || e.midPromoted || e.TunnelID != tunnelID || e.TrafficClass == newClass {
		return 0, -1, false
	}
	oldClass = e.TrafficClass
	slotIdx = e.SlotIdx
	e.TrafficClass = newClass
	e.midPromoted = true
	return oldClass, slotIdx, true
}

func notifyRemovedNAT(cb func(L3NatEntry), entries []L3NatEntry) {
	if cb == nil || len(entries) == 0 {
		return
	}
	for _, e := range entries {
		cb(e)
	}
}
