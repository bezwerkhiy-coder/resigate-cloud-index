package tunbridge

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"resigate/core/internal/gateway"
	"resigate/core/internal/netbridge"
	"resigate/core/internal/pool"
	"resigate/core/internal/split"
	"resigate/core/internal/transport"
)

type dnsCacheEntry struct {
	wire      []byte
	expiresAt time.Time
	staleAt   time.Time
}

type dnsCache struct {
	mu      sync.Mutex
	entries map[string]dnsCacheEntry
}

func newDNSCache() *dnsCache {
	return &dnsCache{entries: make(map[string]dnsCacheEntry, 512)}
}

func (c *dnsCache) Clear() {
	c.mu.Lock()
	c.entries = make(map[string]dnsCacheEntry, 512)
	c.mu.Unlock()
}

func (c *dnsCache) Get(key string, txID uint16, now time.Time) (reply []byte, fresh bool, ok bool) {
	c.mu.Lock()
	e, exists := c.entries[key]
	c.mu.Unlock()
	if !exists || len(e.wire) < 12 || now.After(e.staleAt) {
		return nil, false, false
	}
	out := make([]byte, len(e.wire))
	copy(out, e.wire)
	binary.BigEndian.PutUint16(out[:2], txID)
	return out, now.Before(e.expiresAt), true
}

func (c *dnsCache) Put(key string, rawResp []byte, now time.Time) {
	if len(rawResp) < 12 {
		return
	}
	ttl := extractMinDNSTTL(rawResp)
	wireCopy := make([]byte, len(rawResp))
	copy(wireCopy, rawResp)

	c.mu.Lock()
	if len(c.entries) >= 2048 {
		c.entries = make(map[string]dnsCacheEntry, 512)
	}
	c.entries[key] = dnsCacheEntry{
		wire:      wireCopy,
		expiresAt: now.Add(ttl),
		staleAt:   now.Add(10 * time.Minute),
	}
	c.mu.Unlock()
}

func extractMinDNSTTL(resp []byte) time.Duration {
	var p dnsmessage.Parser
	if _, err := p.Start(resp); err != nil {
		return 60 * time.Second
	}
	if err := p.SkipAllQuestions(); err != nil {
		return 60 * time.Second
	}
	minTTL := uint32(300)
	found := false
	for {
		hdr, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if hdr.TTL < minTTL || !found {
			minTTL = hdr.TTL
			found = true
		}
		if err := p.SkipAnswer(); err != nil {
			break
		}
	}
	if !found || minTTL < 30 {
		minTTL = 30
	}
	if minTTL > 300 {
		minTTL = 300
	}
	return time.Duration(minTTL) * time.Second
}

// Bridge attaches an Android VpnService TUN file descriptor to a high-throughput embedded
// gVisor TCP/IP stack. Sets O_NONBLOCK before os.NewFile so Go's epoll netpoller owns the fd
// and Close() unblocks Read() instantaneously without hanging Android UI/shutdown!
type Bridge struct {
	tunFile    *os.File
	tunWriteMu sync.Mutex
	ep         *channel.Endpoint
	stk        *stack.Stack
	gateway    *gateway.Gateway
	pool       *pool.Pool
	router     *split.Router
	dnsCache   *dnsCache
	fakeIP     *FakeIPPool
	l3nat      *L3NatTable
	natMu          sync.Mutex
	regNatTuns     map[uint64]int
	pendingNatSYNs map[l3OutKey]struct{}
	natBypassFlows map[l3OutKey]time.Time
	tlsCache   tls.ClientSessionCache
	dnsMu      sync.RWMutex
	dnsServer  string
	dnsServers []string
	dotMu         sync.Mutex
	dotConns      map[string][]net.Conn
	dotCooldown   map[int]time.Time
	staleMu       sync.Mutex
	staleInflight map[string]struct{}
	udpSem        chan struct{}
	lastYTNotify        atomic.Int64
	privateDnsBlocked   atomic.Uint64
	blockQUIC           atomic.Bool
	killSwitch          atomic.Bool
	dnsStripHTTPSECH    atomic.Bool
	dnsHedgedRace       atomic.Bool
	dnsUseDHCPForDirect atomic.Bool
	useFakeIP           atomic.Bool
	tunFastPathNAT      atomic.Bool
	strictEncryptedDNS  atomic.Bool
	geoMatchedDNS       atomic.Bool
	blockWebRTCStun     atomic.Bool
	blockLocalProbes    atomic.Bool
	cellularProfile     atomic.Bool
	directDNS           atomic.Value // string
	onLog         func(level, component, msg string)
	onYouTubeHost func(host string)

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// Config configures the Android VpnService TUN bridge.
type Config struct {
	TunFD         int
	MTU           int
	DNSServer     string   // Primary upstream DNS queried inside the residential tunnel
	DNSServers    []string // Ordered upstream DNS list (with TLS DoT + fallback)
	BlockQUIC     bool     // Drop UDP/443 so browsers/YouTube use TCP+SNI with first-packet failover
	KillSwitch    bool
	LowRAMMode    bool
	Gateway       *gateway.Gateway
	Pool          *pool.Pool
	Router        *split.Router
	OnLog         func(level, component, msg string)
	OnYouTubeHost func(host string)
}

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 4096)
		return &b
	},
}

// Start creates the gVisor TUN stack and begins pumping packets from the Android TUN fd.
func Start(cfg Config) (*Bridge, error) {
	if cfg.TunFD < 0 {
		return nil, errors.New("tunbridge: некорректный TUN дескриптор")
	}
	if cfg.Gateway == nil || cfg.Pool == nil {
		CloseFD(cfg.TunFD)
		return nil, errors.New("tunbridge: не инициализированы шлюз или пул")
	}
	// Safe MTU 1400 cuts TUN read/write syscalls & overhead while inner OpenVPN keeps 1280px frames safely.
	mtu := cfg.MTU
	if mtu < 1200 || mtu > 1500 {
		mtu = 1400
	}
	dnsList := normalizeDNSList(cfg.DNSServers, cfg.DNSServer)
	dnsServer := dnsList[0]

	// Register non-blocking mode BEFORE os.NewFile so Go's runtime epoll netpoller manages
	// the Android TUN fd and Close() immediately wakes any blocked Read() syscall.
	_ = setNonBlock(cfg.TunFD)

	tunFile := os.NewFile(uintptr(cfg.TunFD), "android-tun")
	if tunFile == nil {
		CloseFD(cfg.TunFD)
		return nil, errors.New("tunbridge: os.NewFile вернул nil")
	}

	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolCUBIC, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
	}
	stk := stack.New(opts)

	// High-throughput TCP stack tuning + expanded BDP windows + RACK loss recovery for 4K video & fast mobile links.
	sackOpt := tcpip.TCPSACKEnabled(true)
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)
	modRcv := tcpip.TCPModerateReceiveBufferOption(true)
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &modRcv)
	noDelay := tcpip.TCPDelayEnabled(false)
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &noDelay)
	sndDefault, sndMax := 256*1024, 2*1024*1024
	rcvDefault, rcvMax := 256*1024, 2*1024*1024
	chanSize := 2048
	tcpFwdInflight := 4096
	if cfg.LowRAMMode {
		sndDefault, sndMax = 128*1024, 512*1024
		rcvDefault, rcvMax = 128*1024, 512*1024
		chanSize = 1024
		tcpFwdInflight = 1024
	}
	sndRange := tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: sndDefault, Max: sndMax}
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &sndRange)
	rcvRange := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: rcvDefault, Max: rcvMax}
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvRange)
	rackOpt := tcpip.TCPRACKLossDetection
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &rackOpt)

	ep := channel.New(chanSize, uint32(mtu), "")
	const nicID = tcpip.NICID(1)
	if err := stk.CreateNIC(nicID, ep); err != nil {
		ep.Close()
		stk.Close()
		_ = tunFile.Close()
		return nil, fmt.Errorf("tunbridge: CreateNIC: %v", err)
	}
	if err := stk.SetPromiscuousMode(nicID, true); err != nil {
		ep.Close()
		stk.Close()
		_ = tunFile.Close()
		return nil, fmt.Errorf("tunbridge: SetPromiscuousMode: %v", err)
	}
	if err := stk.SetSpoofing(nicID, true); err != nil {
		ep.Close()
		stk.Close()
		_ = tunFile.Close()
		return nil, fmt.Errorf("tunbridge: SetSpoofing: %v", err)
	}
	stk.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	ctx, cancel := context.WithCancel(context.Background())
	b := &Bridge{
		tunFile:       tunFile,
		ep:            ep,
		stk:           stk,
		gateway:       cfg.Gateway,
		pool:          cfg.Pool,
		router:        cfg.Router,
		dnsCache:       newDNSCache(),
		fakeIP:         NewFakeIPPool(16384),
		l3nat:          NewL3NatTable(),
		regNatTuns:     make(map[uint64]int, 16),
		pendingNatSYNs: make(map[l3OutKey]struct{}, 32),
		natBypassFlows: make(map[l3OutKey]time.Time, 32),
		tlsCache:       tls.NewLRUClientSessionCache(64),
		dnsServer:     dnsServer,
		dnsServers:    dnsList,
		dotConns:      make(map[string][]net.Conn),
		dotCooldown:   make(map[int]time.Time),
		staleInflight: make(map[string]struct{}, 32),
		udpSem:        make(chan struct{}, 128),
		onLog:         cfg.OnLog,
		onYouTubeHost: cfg.OnYouTubeHost,
		ctx:           ctx,
		cancel:        cancel,
	}
	b.blockQUIC.Store(cfg.BlockQUIC)
	b.killSwitch.Store(cfg.KillSwitch)
	b.dnsStripHTTPSECH.Store(true)
	b.dnsHedgedRace.Store(true)
	b.dnsUseDHCPForDirect.Store(true)
	b.useFakeIP.Store(true)
	b.tunFastPathNAT.Store(true)
	b.geoMatchedDNS.Store(true)
	b.directDNS.Store("")
	b.l3nat.SetOnRemove(func(e L3NatEntry) {
		if b.gateway != nil && e.Host != "" && !e.CreatedAt.IsZero() && (e.RxBytes > 0 || e.TxBytes > 0) {
			if cls := b.gateway.Classifier(); cls != nil {
				cls.RecordTransferCompleted(e.Host, e.RxBytes, e.TxBytes, time.Since(e.CreatedAt))
			}
		}
		if b.pool == nil {
			return
		}
		switch split.TrafficClass(e.TrafficClass) {
		case split.ClassVideoStream:
			b.pool.EndVideoStream(e.SlotIdx)
		case split.ClassBulkDownload:
			b.pool.MarkSlotBulk(e.SlotIdx, false)
		}
	})

	// Balanced initial window (auto-tunes up to 2MB on normal / 512KB on LowRAM via ModerateReceiveBuffer).
	tcpFwd := tcp.NewForwarder(stk, rcvDefault, tcpFwdInflight, b.handleTCPForward)
	stk.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(stk, b.handleUDPForward)
	stk.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	b.wg.Add(3)
	go b.pumpTunToStack()
	go b.pumpStackToTun()
	go b.pruneNATLoop()

	b.logf("INFO", "Android TUN-мост запущен (fd=%d mtu=%d dns=%s blockQUIC=%v)", cfg.TunFD, mtu, dnsServer, cfg.BlockQUIC)
	return b, nil
}

func (b *Bridge) logf(level, format string, args ...any) {
	if b.onLog != nil {
		b.onLog(level, "tunbridge", fmt.Sprintf(format, args...))
	}
}

func (b *Bridge) SetBlockQUIC(enabled bool) {
	b.blockQUIC.Store(enabled)
}

func (b *Bridge) SetKillSwitch(enabled bool) {
	b.killSwitch.Store(enabled)
}

// PrivateDNSBlockedCount returns the count of intercepted client DoH-IP (:443) or DoT (:853) bypass attempts.
func (b *Bridge) PrivateDNSBlockedCount() uint64 {
	if b == nil {
		return 0
	}
	return b.privateDnsBlocked.Load()
}

// SetNetworkProfile adjusts L3NAT MSS clamping (1232 on LTE MTU 1400/1380 vs 1340 on Wi-Fi/TV)
// and cold DNS wait timeout (1400ms vs 900ms) without touching persisted user settings.
func (b *Bridge) SetNetworkProfile(profile string) {
	if b == nil {
		return
	}
	b.cellularProfile.Store(strings.EqualFold(strings.TrimSpace(profile), "cellular"))
}

// SetFeatureFlags atomically updates Stage 2–4 DNS, FakeIP, and L3 NAT Fast-Path switches live.
func (b *Bridge) SetFeatureFlags(stripHTTPSECH, hedgedRace, useDHCPForDirect, useFakeIP, fastPathNAT bool, directDNS string) {
	if b == nil {
		return
	}
	prevFake := b.useFakeIP.Swap(useFakeIP)
	b.dnsStripHTTPSECH.Store(stripHTTPSECH)
	b.dnsHedgedRace.Store(hedgedRace)
	b.dnsUseDHCPForDirect.Store(useDHCPForDirect)
	b.tunFastPathNAT.Store(fastPathNAT)
	b.SetDirectDNS(directDNS)
	if prevFake != useFakeIP && b.dnsCache != nil {
		b.dnsCache.Clear()
	}
}

// SetPrivacyFlags atomically configures Zero-Leak privacy shields on the TUN bridge.
func (b *Bridge) SetPrivacyFlags(strictEncryptedDNS, blockWebRTCStun, blockLocalProbes, geoMatchedDNS bool) {
	if b == nil {
		return
	}
	prevStrict := b.strictEncryptedDNS.Swap(strictEncryptedDNS)
	prevGeo := b.geoMatchedDNS.Swap(geoMatchedDNS)
	b.blockWebRTCStun.Store(blockWebRTCStun)
	b.blockLocalProbes.Store(blockLocalProbes)
	if (prevStrict != strictEncryptedDNS || prevGeo != geoMatchedDNS) && b.dnsCache != nil {
		b.dnsCache.Clear()
	}
}

// StripEDNSClientSubnet removes RFC 7871 EDNS0 Client Subnet (option code 0x0008) from a raw DNS
// query packet so upstream resolvers never receive client subnet prefixes that leak real location.
// Fast-paths untouched queries with zero repacking when no ECS option is present.
func StripEDNSClientSubnet(query []byte) []byte {
	if len(query) < 12 {
		return query
	}
	// Quick check: Additional RR count (ARCOUNT at bytes 10..11) == 0 means no OPT record exists.
	if binary.BigEndian.Uint16(query[10:12]) == 0 {
		return query
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		return query
	}
	modified := false
	for i := range msg.Additionals {
		if msg.Additionals[i].Header.Type != dnsmessage.TypeOPT {
			continue
		}
		opt, ok := msg.Additionals[i].Body.(*dnsmessage.OPTResource)
		if !ok || len(opt.Options) == 0 {
			continue
		}
		kept := make([]dnsmessage.Option, 0, len(opt.Options))
		for _, o := range opt.Options {
			if o.Code == 8 { // RFC 7871 EDNS0 Client Subnet
				modified = true
				continue
			}
			kept = append(kept, o)
		}
		if modified {
			opt.Options = kept
		}
	}
	if !modified {
		return query
	}
	repacked, err := msg.Pack()
	if err != nil || len(repacked) < 12 {
		return query
	}
	return repacked
}

func isEuropeanCountryCode(cc string) bool {
	switch strings.ToUpper(strings.TrimSpace(cc)) {
	case "AL", "AD", "AT", "BA", "BE", "BG", "CH", "CY", "CZ", "DE", "DK", "EE",
		"ES", "FI", "FR", "GB", "GR", "HR", "HU", "IE", "IS", "IT", "LI", "LT",
		"LU", "LV", "MC", "MD", "ME", "MK", "MT", "NL", "NO", "PL", "PT", "RO",
		"RS", "SE", "SI", "SK", "SM", "UA", "UK":
		return true
	default:
		return false
	}
}

// GeoMatchedDoTServers orders verified No-ECS DNS-over-TLS resolvers to match the active Exit country
// (eliminating whoer.net/ipleak.net "DNS different country" penalties without sacrificing No-ECS privacy):
//   - Europe: Mullvad (SE/DE No-ECS) -> Quad9 (CH Anycast No-ECS) -> Cloudflare (Anycast No-ECS)
//   - Asia / Americas / World: Cloudflare (310+ city Anycast No-ECS) -> Quad9 (Anycast No-ECS) -> AdGuard
func GeoMatchedDoTServers(exitCC string, configured []string) []string {
	var preferred []string
	if isEuropeanCountryCode(exitCC) {
		preferred = []string{"194.242.2.2:53", "9.9.9.9:53", "1.1.1.1:53", "94.140.14.14:53"}
	} else {
		preferred = []string{"1.1.1.1:53", "9.9.9.9:53", "94.140.14.14:53", "194.242.2.2:53"}
	}
	out := make([]string, 0, len(preferred)+len(configured))
	seen := make(map[string]bool, len(preferred)+len(configured))
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if !strings.Contains(s, ":") {
			s += ":53"
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, p := range preferred {
		add(p)
	}
	for _, c := range configured {
		add(c)
	}
	return out
}

// FlushPrivacyState purges DNS cache, FakeIP bindings, and pooled DoT sockets (called on RotateIdentity).
func (b *Bridge) FlushPrivacyState() {
	if b == nil {
		return
	}
	if b.dnsCache != nil {
		b.dnsCache.Clear()
	}
	if b.fakeIP != nil {
		b.fakeIP.Clear()
	}
	b.dotMu.Lock()
	for k, list := range b.dotConns {
		for _, c := range list {
			_ = c.Close()
		}
		delete(b.dotConns, k)
	}
	clear(b.dotCooldown)
	b.dotMu.Unlock()
}

func isWebRTCStunPort(port uint16) bool {
	switch port {
	case 3478, 3479, 5349:
		return true
	}
	return port >= 19302 && port <= 19309
}

func isLocalProbePort(port uint16) bool {
	switch port {
	case 137, 138, 139, 445, 1900, 5353, 5355:
		return true
	}
	return false
}

// IsSTUNPayload detects RFC 5389 STUN / WebRTC ICE packets by Magic Cookie 0x2112A442 at bytes 4..8 on ANY UDP port.
func IsSTUNPayload(pkt []byte) bool {
	return len(pkt) >= 20 && (pkt[0]&0xC0) == 0 && binary.BigEndian.Uint32(pkt[4:8]) == 0x2112A442
}

// SetDirectDNS records the underlying Wi-Fi/LTE IPv4 DNS server (from Android LinkProperties)
// used for low-latency local resolution of direct `.ru`/bypass domains.
func (b *Bridge) SetDirectDNS(dns string) {
	if b == nil {
		return
	}
	s := strings.TrimSpace(dns)
	if s != "" {
		host := s
		if h, _, err := net.SplitHostPort(s); err == nil {
			host = h
		}
		if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && ip.Unmap().Is4() {
			u := ip.Unmap()
			b4 := u.As4()
			if !u.IsLoopback() && !u.IsUnspecified() && !IsFakeIP(u) && !(b4[0] == 10 && b4[1] == 88 && b4[2] == 0) {
				if !strings.Contains(s, ":") {
					s = u.String() + ":53"
				}
				b.directDNS.Store(s)
				return
			}
		}
		b.directDNS.Store("")
		return
	}
	b.directDNS.Store("")
}

func (b *Bridge) writeRawTun(pkt []byte) error {
	b.tunWriteMu.Lock()
	_, err := b.tunFile.Write(pkt)
	b.tunWriteMu.Unlock()
	return err
}

func (b *Bridge) injectIPv4ToStack(raw []byte) {
	pktCopy := make([]byte, len(raw))
	copy(pktCopy, raw)
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pktCopy),
	})
	b.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
	pkb.DecRef()
}

func (b *Bridge) pruneNATLoop() {
	defer b.wg.Done()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-t.C:
			now := time.Now()
			if b.l3nat != nil {
				b.l3nat.PruneExpired()
				stalled := b.l3nat.PopStalledFlows(now, 5*time.Second, 10*time.Second)
				if len(stalled) > 0 {
					type slotHostKey struct {
						slotIdx int
						host    string
					}
					notified := make(map[slotHostKey]struct{}, len(stalled))
					for i := range stalled {
						e := &stalled[i]
						if rst := e.ResetPacket(); len(rst) > 0 {
							_ = b.writeRawTun(rst)
						}
						b.natMu.Lock()
						k := l3OutKey{srcIP: e.OrigSrcIP, srcPort: e.OrigSrcPort, dstIP: e.OrigDstIP, dstPort: e.OrigDstPort}
						b.natBypassFlows[k] = now.Add(15 * time.Second)
						b.natMu.Unlock()
						notified[slotHostKey{slotIdx: e.SlotIdx, host: e.Host}] = struct{}{}
					}
					if b.pool != nil {
						for sh := range notified {
							go b.pool.RecordSlotStallForHost(sh.slotIdx, "l3nat_blackhole", sh.host)
						}
					}
				}
				if b.gateway != nil {
					if cls := b.gateway.Classifier(); cls != nil {
						cands := b.l3nat.SnapshotPromotableFlows(now, 1200*time.Millisecond, 512*1024)
						for i := range cands {
							c := &cands[i]
							if split.TrafficClass(c.TrafficClass) != split.ClassDefault {
								continue
							}
							newCls := cls.ClassifyMidStream(c.Host, c.RxBytes, c.TxBytes, now.Sub(c.CreatedAt))
							if newCls == split.ClassVideoStream || newCls == split.ClassBulkDownload {
								if _, slotIdx, changed := b.l3nat.ApplyMidStreamPromotion(c.OrigSrcIP, c.OrigSrcPort, c.OrigDstIP, c.OrigDstPort, c.TunnelID, int(newCls)); changed && b.pool != nil {
									if newCls == split.ClassVideoStream {
										b.pool.BeginVideoStream(slotIdx)
									} else {
										b.pool.MarkSlotBulk(slotIdx, true)
									}
									b.pool.RecordAdaptation(newCls, slotIdx)
								}
							}
						}
					}
				}
			}
			b.natMu.Lock()
			for k, exp := range b.natBypassFlows {
				if now.After(exp) {
					delete(b.natBypassFlows, k)
				}
			}
			b.natMu.Unlock()
		}
	}
}

// RemoveDrainedTunnel cleans up L3 NAT bindings and demux registration for a tunnel
// that finished graceful draining (sending RSTs only to still-open flows on that tunnelID).
func (b *Bridge) RemoveDrainedTunnel(tunID uint64) {
	if b == nil || tunID == 0 {
		return
	}
	if b.l3nat != nil {
		removed := b.l3nat.RemoveTunnelReturning(tunID)
		for i := range removed {
			if rst := removed[i].ResetPacket(); len(rst) > 0 {
				_ = b.writeRawTun(rst)
			}
		}
	}
	b.natMu.Lock()
	delete(b.regNatTuns, tunID)
	b.natMu.Unlock()
}

// FlushSlotNAT immediately terminates all L3 NAT Fast-Path flows bound to slotIdx
// and injects TCP RSTs into the TUN so YouTube/media sockets reconnect cleanly on another slot.
func (b *Bridge) FlushSlotNAT(slotIdx int) {
	if b == nil || b.l3nat == nil {
		return
	}
	removed := b.l3nat.FlushSlotFlows(slotIdx)
	for i := range removed {
		if rst := removed[i].ResetPacket(); len(rst) > 0 {
			_ = b.writeRawTun(rst)
		}
	}
}

// FlushYouTubeNonShadowNAT resets all active YouTube L3 NAT flows outside Shadow #99
// so the YouTube app immediately opens fresh sockets via the verified ad-free region.
func (b *Bridge) FlushYouTubeNonShadowNAT() {
	if b == nil || b.l3nat == nil {
		return
	}
	removed := b.l3nat.FlushHostFlowsExceptSlot(pool.ShadowSlotIndex, split.IsYouTubeHost)
	for i := range removed {
		if rst := removed[i].ResetPacket(); len(rst) > 0 {
			_ = b.writeRawTun(rst)
		}
	}
}

// FlushWakeupState clears stale L3 NAT flows (with TCP RSTs), DoT connections, and DNS cache
// after long Doze sleep while preserving the FakeIP mapping table for active apps.
func (b *Bridge) FlushWakeupState() {
	if b == nil {
		return
	}
	if b.l3nat != nil {
		removed := b.l3nat.FlushAllFlows()
		for i := range removed {
			if rst := removed[i].ResetPacket(); len(rst) > 0 {
				_ = b.writeRawTun(rst)
			}
		}
	}
	b.clearDoTPool()
	b.ClearDNSCache()
}

func (b *Bridge) ensureNatDemux(tun transport.RawL3Transport, slotIdx int) {
	if tun == nil {
		return
	}
	tid := tun.ID()
	b.natMu.Lock()
	_, exists := b.regNatTuns[tid]
	if !exists {
		if len(b.regNatTuns) > 64 {
			clear(b.regNatTuns)
		}
		b.regNatTuns[tid] = slotIdx
	}
	b.natMu.Unlock()
	if exists {
		return
	}
	tun.SetNATDemux(func(pkt []byte) bool {
		if b.ctx.Err() != nil || b.l3nat == nil {
			return false
		}
		if !b.l3nat.TryRewriteInboundTCP(tid, pkt) {
			return false
		}
		_ = b.writeRawTun(pkt)
		return true
	})
}

func isFastPathNATEligible(host string, dstPort uint16, rtr *split.Router, gw *gateway.Gateway) bool {
	if host == "" || dstPort == 853 || dstPort == 53 {
		return false
	}
	if rtr != nil && rtr.Decide(host, "") != split.ActionProxy {
		return false
	}
	if split.IsStrictCleanHost(host) || split.IsYouTubeControlHost(host) {
		return false
	}
	if gw != nil && gw.IsDPIDirectEnabled() && gateway.IsDPIDirectEligibleHost(host) {
		return false
	}
	// Strictly keep SOCIAL_MEDIA_BURST (Telegram/Instagram/social feeds) on Smart-Path with
	// Early-Byte Failover & 350ms Hedged Dial; use L3 NAT strictly for VIDEO_STREAM & BULK_DOWNLOAD.
	if cls := gw.Classifier(); cls != nil {
		tc := cls.Classify(host, dstPort, false)
		if tc == split.ClassSocialBurst || tc == split.ClassStrictClean {
			return false
		}
		if tc == split.ClassVideoStream || tc == split.ClassBulkDownload {
			return true
		}
	}
	return split.IsYouTubeMediaHost(host) || split.IsStreamingOrCDNHost(host)
}

func normalizeDNSList(list []string, primary string) []string {
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if !strings.Contains(s, ":") {
			s += ":53"
		}
		for _, ex := range out {
			if ex == s {
				return
			}
		}
		out = append(out, s)
	}
	for _, s := range list {
		add(s)
	}
	add(primary)
	if len(out) == 0 {
		out = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	return out
}

// SetDNSServers updates the ordered upstream DNS servers (preferring encrypted DoT for supported resolvers).
func (b *Bridge) SetDNSServers(addrs []string) {
	norm := normalizeDNSList(addrs, "")
	b.dnsMu.Lock()
	b.dnsServer = norm[0]
	b.dnsServers = norm
	b.dnsMu.Unlock()
	if b.dnsCache != nil {
		b.dnsCache.Clear()
	}
	b.clearDoTPool()
}

func (b *Bridge) clearDoTPool() {
	b.dotMu.Lock()
	for _, list := range b.dotConns {
		for _, c := range list {
			_ = c.Close()
		}
	}
	b.dotConns = make(map[string][]net.Conn)
	b.dotCooldown = make(map[int]time.Time)
	b.dotMu.Unlock()
}

// InvalidateSlot closes cached DoT connections and resets DoT cooldown for a reconnected/rotated slot.
func (b *Bridge) InvalidateSlot(slotIdx int) {
	if b == nil {
		return
	}
	prefix := strconv.Itoa(slotIdx) + ":"
	b.dotMu.Lock()
	for k, list := range b.dotConns {
		if strings.HasPrefix(k, prefix) {
			for _, c := range list {
				_ = c.Close()
			}
			delete(b.dotConns, k)
		}
	}
	delete(b.dotCooldown, slotIdx)
	b.dotMu.Unlock()

	if b.l3nat != nil {
		b.FlushSlotNAT(slotIdx)
		var remTuns []uint64
		b.natMu.Lock()
		for tid, sidx := range b.regNatTuns {
			if sidx == slotIdx {
				delete(b.regNatTuns, tid)
				remTuns = append(remTuns, tid)
			}
		}
		b.natMu.Unlock()
		for _, tid := range remTuns {
			b.l3nat.RemoveTunnel(tid)
		}
	}
}

// ClearDNSCache invalidates cached DNS replies when routing rules or network state change.
func (b *Bridge) ClearDNSCache() {
	if b.dnsCache != nil {
		b.dnsCache.Clear()
	}
	b.clearDoTPool()
}

func (b *Bridge) getDNSServer() string {
	b.dnsMu.RLock()
	defer b.dnsMu.RUnlock()
	return b.dnsServer
}

func (b *Bridge) getDNSServers() []string {
	b.dnsMu.RLock()
	list := append([]string(nil), b.dnsServers...)
	if len(list) == 0 && b.dnsServer != "" {
		list = []string{b.dnsServer}
	}
	b.dnsMu.RUnlock()
	if len(list) == 0 {
		return []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	return list
}

func (b *Bridge) pumpTunToStack() {
	defer b.wg.Done()
	buf := make([]byte, 65535)
	for {
		select {
		case <-b.ctx.Done():
			return
		default:
		}
		n, err := b.tunFile.Read(buf)
		if err != nil {
			return
		}
		if n <= 0 {
			continue
		}
		ver := buf[0] >> 4
		// Block raw IPv4 ICMP Echo/Timestamp fingerprinting probes in strict privacy mode.
		if ver == 4 && n >= 20 && buf[9] == 1 && b.blockLocalProbes.Load() {
			if b.gateway != nil {
				b.gateway.RecordBlocked()
			}
			continue
		}
		// Actively reject blocked UDP (QUIC/443, DoT/853, WebRTC STUN) with ICMP Port Unreachable
		// so Cronet/YouTube/Chrome pivot to TCP/HTTP2 in 0ms instead of stalling on silent-drop timeouts.
		if b.tryRejectBlockedUDP(buf[:n]) {
			continue
		}
		if ver == 4 && !b.pool.MultiHopEnabled() && b.tryHandleFastPathNAT(buf[:n]) {
			continue
		}
		pktCopy := make([]byte, n)
		copy(pktCopy, buf[:n])
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(pktCopy),
		})
		switch ver {
		case 4:
			b.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
		case 6:
			b.ep.InjectInbound(header.IPv6ProtocolNumber, pkb)
		}
		pkb.DecRef()
	}
}

// BuildICMPv4PortUnreachable builds an RFC 792 ICMPv4 Type 3 Code 3 (Port Unreachable) packet
// for a blocked IPv4 UDP datagram so Cronet/YouTube/Chrome pivot to TCP/HTTP2 in 0ms.
// Returns nil for malformed, fragmented, non-UDP, broadcast, multicast, or unspecified packets.
func BuildICMPv4PortUnreachable(orig []byte) []byte {
	if len(orig) < 28 || orig[0]>>4 != 4 || orig[9] != 17 {
		return nil
	}
	ihl := int(orig[0]&0x0F) * 4
	totalLen := int(binary.BigEndian.Uint16(orig[2:4]))
	if ihl < 20 || len(orig) < ihl+8 || totalLen < ihl+8 {
		return nil
	}
	// Never send ICMP errors for non-initial IPv4 fragments (RFC 792).
	if binary.BigEndian.Uint16(orig[6:8])&0x1FFF != 0 {
		return nil
	}
	src := orig[12:16]
	dst := orig[16:20]
	if src[0] == 0 || src[0] >= 224 || dst[0] == 0 || dst[0] >= 224 ||
		(dst[0] == 255 && dst[1] == 255 && dst[2] == 255 && dst[3] == 255) {
		return nil
	}
	origKeep := ihl + 8
	pktLen := 20 + 8 + origKeep
	out := make([]byte, pktLen)
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:4], uint16(pktLen))
	out[8] = 64 // TTL
	out[9] = 1  // ICMPv4
	copy(out[12:16], dst)
	copy(out[16:20], src)
	binary.BigEndian.PutUint16(out[10:12], ipv4Checksum(out[:20]))

	out[20] = 3 // Destination Unreachable
	out[21] = 3 // Port Unreachable
	copy(out[28:], orig[:origKeep])
	binary.BigEndian.PutUint16(out[22:24], onesComplementChecksum(out[20:]))
	return out
}

// BuildICMPv6PortUnreachable builds an RFC 4443 ICMPv6 Type 1 Code 4 (Port Unreachable) packet
// for a blocked IPv6 UDP datagram so dual-stack QUIC clients fall back immediately.
func BuildICMPv6PortUnreachable(orig []byte) []byte {
	if len(orig) < 48 || orig[0]>>4 != 6 || orig[6] != 17 {
		return nil
	}
	src := orig[8:24]
	dst := orig[24:40]
	if src[0] == 0xFF || dst[0] == 0xFF {
		return nil
	}
	const origKeep = 48 // 40-byte IPv6 header + 8-byte UDP header
	const icmpLen = 8 + origKeep
	out := make([]byte, 40+icmpLen)
	out[0] = 0x60
	binary.BigEndian.PutUint16(out[4:6], icmpLen)
	out[6] = 58 // ICMPv6
	out[7] = 64 // Hop Limit
	copy(out[8:24], dst)
	copy(out[24:40], src)

	out[40] = 1 // Destination Unreachable
	out[41] = 4 // Port Unreachable
	copy(out[48:], orig[:origKeep])

	var pseudo [40]byte
	copy(pseudo[0:16], out[8:24])
	copy(pseudo[16:32], out[24:40])
	binary.BigEndian.PutUint32(pseudo[32:36], icmpLen)
	pseudo[39] = 58
	binary.BigEndian.PutUint16(out[42:44], onesComplementChecksum(pseudo[:], out[40:]))
	return out
}

func (b *Bridge) tryRejectBlockedUDP(pkt []byte) bool {
	if len(pkt) < 28 {
		return false
	}
	ver := pkt[0] >> 4
	var dstPort uint16
	switch ver {
	case 4:
		if pkt[9] != 17 {
			return false
		}
		ihl := int(pkt[0]&0x0F) * 4
		if ihl < 20 || len(pkt) < ihl+8 {
			return false
		}
		if binary.BigEndian.Uint16(pkt[6:8])&0x1FFF != 0 {
			return false
		}
		dstPort = binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	case 6:
		if len(pkt) < 48 || pkt[6] != 17 {
			return false
		}
		dstPort = binary.BigEndian.Uint16(pkt[42:44])
	default:
		return false
	}
	shouldReject := (dstPort == 443 && b.blockQUIC.Load()) ||
		(dstPort == 853 && (b.strictEncryptedDNS.Load() || (b.router != nil && b.router.BlockAdsEnabled()))) ||
		(b.blockWebRTCStun.Load() && isWebRTCStunPort(dstPort))
	if !shouldReject {
		return false
	}
	if b.gateway != nil {
		b.gateway.RecordBlocked()
	}
	var reply []byte
	if ver == 4 {
		reply = BuildICMPv4PortUnreachable(pkt)
	} else {
		reply = BuildICMPv6PortUnreachable(pkt)
	}
	if len(reply) > 0 {
		_ = b.writeRawTun(reply)
	}
	return true
}

func (b *Bridge) tryHandleFastPathNAT(pkt []byte) bool {
	if b.l3nat == nil || len(pkt) < 40 || pkt[9] != 6 {
		return false
	}
	ihl := int(pkt[0]&0x0F) * 4
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if ihl < 20 || totalLen < ihl+20 || totalLen > len(pkt) {
		return false
	}
	var srcIP, dstIP [4]byte
	copy(srcIP[:], pkt[12:16])
	copy(dstIP[:], pkt[16:20])
	srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	flags := pkt[ihl+13]
	isSYN := flags&0x02 != 0 && flags&0x10 == 0
	isFinRst := flags&0x05 != 0
	doff := int(pkt[ihl+12]>>4) * 4
	hasPayload := doff >= 20 && totalLen > ihl+doff
	payloadBytes := 0
	if hasPayload {
		payloadBytes = totalLen - (ihl + doff)
	}
	clientSeq := binary.BigEndian.Uint32(pkt[ihl+4 : ihl+8])
	var clientAck uint32
	if flags&0x10 != 0 { // ACK bit
		clientAck = binary.BigEndian.Uint32(pkt[ihl+8 : ihl+12])
	}
	key := l3OutKey{srcIP: srcIP, srcPort: srcPort, dstIP: dstIP, dstPort: dstPort}

	if entry, found := b.l3nat.LookupOutboundPktBytes(key, isFinRst, isSYN, hasPayload, payloadBytes, clientAck); found {
		rawTun, hasRaw := b.pool.GetRawL3ByID(entry.SlotIdx, entry.TunnelID)
		if hasRaw && rawTun.ID() == entry.TunnelID {
			out := make([]byte, totalLen)
			copy(out, pkt[:totalLen])
			if RewriteIPv4L4InPlace(out, entry.TunLocalIP, entry.NatPort, entry.RealDstIP, entry.OrigDstPort, entry.MaxMSS) && rawTun.SendRawIP(out) {
				return true
			}
		}
		b.l3nat.RemoveTunnel(entry.TunnelID)
		return false
	}

	if !isSYN || !b.tunFastPathNAT.Load() || b.fakeIP == nil {
		return false
	}
	dstAddr := netip.AddrFrom4(dstIP)
	dom, ok := b.fakeIP.LookupDomain(dstAddr)
	if !ok || !isFastPathNATEligible(dom, dstPort, b.router, b.gateway) {
		return false
	}

	b.natMu.Lock()
	if exp, bypassed := b.natBypassFlows[key]; bypassed {
		if time.Now().Before(exp) {
			b.natMu.Unlock()
			return false
		}
		delete(b.natBypassFlows, key)
	}
	if _, pending := b.pendingNatSYNs[key]; pending {
		b.natMu.Unlock()
		return true
	}
	b.natMu.Unlock()

	lbMode := split.LoadBalanceBalanced
	if b.router != nil {
		lbMode = b.router.LoadBalanceMode()
	}
	flowClass := split.ClassifyStaticHost(dom)
	if b.gateway != nil {
		if cls := b.gateway.Classifier(); cls != nil {
			flowClass = cls.Classify(dom, dstPort, false)
		}
	}
	if flowClass == split.ClassDefault {
		if pkg := netbridge.LookupRecentIPPackage(dstAddr.String()); pkg != "" {
			if ac := split.ClassifyApp(pkg, false); ac != split.ClassDefault {
				flowClass = ac
			}
		}
	}
	slots := b.pool.OrderedSlotsForClass(dom, flowClass, lbMode)
	if len(slots) == 0 {
		return false
	}
	slotIdx := slots[0]
	rawTun, hasRaw := b.pool.GetRawL3(slotIdx)
	if !hasRaw {
		return false
	}
	maxMSS := uint16(1240)
	if m := rawTun.MTU(); m > 576 {
		maxMSS = uint16(m - 40)
	}
	if b.cellularProfile.Load() && maxMSS > 1232 {
		// 1232 + 40 IP/TCP + 14 Eth = 1286 B (+51 B SoftEther UDP v2 = 1337 B <= 1340 B LTE ceiling).
		maxMSS = 1232
	}

	markNatActive := func(sIdx int, cls split.TrafficClass) {
		if b.pool == nil {
			return
		}
		if cls == split.ClassVideoStream {
			b.pool.BeginVideoStream(sIdx)
		} else if cls == split.ClassBulkDownload {
			b.pool.MarkSlotBulk(sIdx, true)
		}
		b.pool.RecordAdaptation(cls, sIdx)
	}

	// Fast 0ms path: IPv4 already cached inside the chosen tunnel's netstack.
	if realIP, hit := rawTun.LookupIPv4Cached(dom); hit {
		b.ensureNatDemux(rawTun, slotIdx)
		if entry, inserted := b.l3nat.InsertWithHostClassSeq(srcIP, srcPort, dstIP, dstPort, realIP, rawTun.LocalIPv4(), maxMSS, slotIdx, rawTun.ID(), dom, int(flowClass), clientSeq); inserted {
			markNatActive(slotIdx, flowClass)
			out := make([]byte, totalLen)
			copy(out, pkt[:totalLen])
			if RewriteIPv4L4InPlace(out, entry.TunLocalIP, entry.NatPort, entry.RealDstIP, entry.OrigDstPort, entry.MaxMSS) && rawTun.SendRawIP(out) {
				return true
			}
			b.l3nat.RemoveOutbound(key)
		}
		return false
	}

	// Async non-blocking DNS lookup inside chosen tunnel; falls back to gVisor Smart-Path on any error.
	synCopy := make([]byte, totalLen)
	copy(synCopy, pkt[:totalLen])
	b.natMu.Lock()
	if len(b.pendingNatSYNs) >= 64 {
		b.natMu.Unlock()
		return false
	}
	b.pendingNatSYNs[key] = struct{}{}
	b.natMu.Unlock()

	go func() {
		defer func() {
			b.natMu.Lock()
			delete(b.pendingNatSYNs, key)
			b.natMu.Unlock()
		}()
		fallback := func() {
			if b.ctx.Err() != nil {
				return
			}
			b.natMu.Lock()
			b.natBypassFlows[key] = time.Now().Add(15 * time.Second)
			b.natMu.Unlock()
			b.injectIPv4ToStack(synCopy)
		}
		dnsWait := 900 * time.Millisecond
		if b.cellularProfile.Load() {
			dnsWait = 1400 * time.Millisecond
		}
		rCtx, cancel := context.WithTimeout(b.ctx, dnsWait)
		addrs, err := rawTun.LookupHost(rCtx, dom)
		cancel()
		if err != nil || !rawTun.Alive() || b.ctx.Err() != nil {
			fallback()
			return
		}
		var realIP [4]byte
		foundV4 := false
		for _, s := range addrs {
			if a, perr := netip.ParseAddr(s); perr == nil && a.Unmap().Is4() {
				realIP = a.Unmap().As4()
				foundV4 = true
				break
			}
		}
		if !foundV4 {
			fallback()
			return
		}
		b.ensureNatDemux(rawTun, slotIdx)
		entry, inserted := b.l3nat.InsertWithHostClassSeq(srcIP, srcPort, dstIP, dstPort, realIP, rawTun.LocalIPv4(), maxMSS, slotIdx, rawTun.ID(), dom, int(flowClass), clientSeq)
		if !inserted {
			fallback()
			return
		}
		markNatActive(slotIdx, flowClass)
		out := make([]byte, len(synCopy))
		copy(out, synCopy)
		if !RewriteIPv4L4InPlace(out, entry.TunLocalIP, entry.NatPort, entry.RealDstIP, entry.OrigDstPort, entry.MaxMSS) || !rawTun.SendRawIP(out) {
			b.l3nat.RemoveOutbound(key)
			fallback()
		}
	}()
	return true
}

func (b *Bridge) pumpStackToTun() {
	defer b.wg.Done()
	for {
		pkt := b.ep.ReadContext(b.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		pkt.DecRef()
		raw := view.AsSlice()
		if len(raw) > 0 {
			if err := b.writeRawTun(raw); err != nil {
				view.Release()
				return
			}
		}
		view.Release()
	}
}

func (b *Bridge) handleTCPForward(r *tcp.ForwarderRequest) {
	id := r.ID()
	dstIP, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		r.Complete(true)
		return
	}
	dstIP = dstIP.Unmap()

	// Reject IPv6 TCP flows cleanly with RST (our VPNGate OpenVPN tunnels are IPv4-only;
	// rejecting IPv6 immediately triggers instant Happy-Eyeballs IPv4 fallback in apps!).
	if dstIP.Is6() {
		r.Complete(true)
		return
	}
	// Block DoH-IP (:443), client DoT (:853), WebRTC/TURN TCP, and local SMB/NetBIOS probes when armed.
	if b.router != nil && b.router.BlockAdsEnabled() {
		if id.LocalPort == 853 {
			b.privateDnsBlocked.Add(1)
			if b.gateway != nil {
				b.gateway.RecordBlocked()
			}
			r.Complete(true)
			return
		}
		if id.LocalPort == 443 && split.IsKnownDoHResolverIP(dstIP.String()) {
			b.privateDnsBlocked.Add(1)
			if b.gateway != nil {
				b.gateway.RecordBlocked()
			}
			r.Complete(true)
			return
		}
		if dom, isFake := b.fakeIP.LookupDomain(dstIP); isFake && dom != "" {
			if b.router.Decide(dom, "") == split.ActionBlock {
				if b.gateway != nil {
					b.gateway.RecordBlocked()
				}
				r.Complete(true)
				return
			}
		} else if !IsFakeIP(dstIP) {
			if ch := b.router.LookupCachedDomain(dstIP.String()); ch != "" && b.router.Decide(ch, dstIP.String()) == split.ActionBlock {
				if b.gateway != nil {
					b.gateway.RecordBlocked()
				}
				r.Complete(true)
				return
			}
		}
	}
	if (id.LocalPort == 853 && (b.strictEncryptedDNS.Load() || (b.router != nil && b.router.BlockAdsEnabled()))) ||
		(b.blockWebRTCStun.Load() && isWebRTCStunPort(id.LocalPort)) ||
		(b.blockLocalProbes.Load() && isLocalProbePort(id.LocalPort)) {
		if b.gateway != nil {
			b.gateway.RecordBlocked()
		}
		r.Complete(true)
		return
	}

	targetAddr := net.JoinHostPort(dstIP.String(), strconv.Itoa(int(id.LocalPort)))

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)

	ep.SocketOptions().SetKeepAlive(true)
	ep.SocketOptions().SetDelayOption(false)
	clientConn := gonet.NewTCPConn(&wq, ep)

	go func() {
		if fakeDom, isFake := b.fakeIP.LookupDomain(dstIP); isFake {
			if ok := b.gateway.RelayStreamWithFailoverAuthoritative(b.ctx, clientConn, clientConn, fakeDom, dstIP.String(), targetAddr, -1, nil); !ok {
				ep.SocketOptions().SetLinger(tcpip.LingerOption{Enabled: true, Timeout: 0})
			}
			_ = clientConn.Close()
			return
		}
		cachedHost := ""
		if b.router != nil && !IsFakeIP(dstIP) {
			cachedHost = b.router.LookupCachedDomain(dstIP.String())
		}
		if cachedHost == "" {
			if cliAddr, cliOK := netip.AddrFromSlice(id.RemoteAddress.AsSlice()); cliOK {
				// Populate IP->package cache asynchronously so uncached TCP connections never stall on Binder IPC.
				if netbridge.LookupRecentIPPackage(dstIP.String()) == "" {
					srcStr := cliAddr.Unmap().String()
					srcPort := int(id.RemotePort)
					dstStr := dstIP.String()
					dstPort := int(id.LocalPort)
					go func() {
						_ = netbridge.ResolveConnectionOwnerPackage(6, srcStr, srcPort, dstStr, dstPort)
					}()
				}
			}
		}
		if ok := b.gateway.RelayStreamWithFailover(b.ctx, clientConn, clientConn, cachedHost, dstIP.String(), targetAddr, -1, nil); !ok {
			// Force immediate TCP RST on failed/blocked dial so messengers (Telegram) & browsers
			// reconnect instantaneously through fresh sockets instead of stalling on FIN/TIME_WAIT!
			ep.SocketOptions().SetLinger(tcpip.LingerOption{Enabled: true, Timeout: 0})
		}
		_ = clientConn.Close()
	}()
}

func (b *Bridge) handleUDPForward(r *udp.ForwarderRequest) {
	id := r.ID()
	dstIP, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		return
	}
	dstIP = dstIP.Unmap()
	dstPort := id.LocalPort

	if (dstPort == 443 && (b.blockQUIC.Load() || (b.router != nil && b.router.BlockAdsEnabled() && split.IsKnownDoHResolverIP(dstIP.String())))) ||
		(dstPort == 853 && (b.strictEncryptedDNS.Load() || (b.router != nil && b.router.BlockAdsEnabled()))) ||
		(b.blockWebRTCStun.Load() && isWebRTCStunPort(dstPort)) ||
		(b.blockLocalProbes.Load() && isLocalProbePort(dstPort)) {
		if dstPort == 853 || (dstPort == 443 && split.IsKnownDoHResolverIP(dstIP.String())) {
			b.privateDnsBlocked.Add(1)
		}
		if b.gateway != nil {
			b.gateway.RecordBlocked()
		}
		return
	}

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return
	}
	clientConn := gonet.NewUDPConn(&wq, ep)

	if dstPort == 53 {
		go b.handleDNS(clientConn)
		return
	}

	if dstIP.Is6() {
		_ = clientConn.Close()
		return
	}
	select {
	case b.udpSem <- struct{}{}:
		go b.handleGenericUDP(clientConn, dstIP.String(), int(dstPort))
	default:
		_ = clientConn.Close()
	}
}

// handleDNS intercepts Android DNS queries (UDP/53):
//  1. For AAAA (IPv6) queries: immediately returns an empty NODATA response so YouTube & browsers
//     use IPv4 cleanly through our IPv4 OpenVPN tunnel with zero IPv6 leaks or 15s stalls!
//  2. For A/other queries: forwards over reliable TCP-DNS inside a healthy residential tunnel
//     (or directly for split-tunnel Direct domains) and caches A records for SNI/IP routing.
func (b *Bridge) handleDNS(clientConn *gonet.UDPConn) {
	defer clientConn.Close()
	bp := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bp)
	buf := *bp
	_ = clientConn.SetReadDeadline(time.Now().Add(4 * time.Second))
	n, err := clientConn.Read(buf)
	if err != nil || n < 12 {
		return
	}
	query := buf[:n]

	var domain string
	var qtype dnsmessage.Type
	var hdr dnsmessage.Header
	var q dnsmessage.Question
	var p dnsmessage.Parser
	if parsedHdr, perr := p.Start(query); perr == nil {
		hdr = parsedHdr
		if parsedQ, qerr := p.Question(); qerr == nil {
			q = parsedQ
			qtype = parsedQ.Type
			domain = strings.TrimSuffix(parsedQ.Name.String(), ".")
		}
	}

	// Instant IPv6 AAAA -> empty NODATA so apps immediately pick IPv4 inside the OpenVPN tunnel!
	if domain != "" && qtype == dnsmessage.TypeAAAA {
		if nodata := buildEmptyDNSReply(hdr.ID, q, dnsmessage.RCodeSuccess); len(nodata) > 0 {
			_, _ = clientConn.Write(nodata)
			return
		}
	}

	if b.onYouTubeHost != nil && domain != "" && split.IsYouTubeHost(domain) {
		now := time.Now().Unix()
		prev := b.lastYTNotify.Load()
		if now-prev >= 10 && b.lastYTNotify.CompareAndSwap(prev, now) {
			go b.onYouTubeHost(domain)
		}
	}

	useDirect := false
	if b.router != nil && domain != "" {
		dec := b.router.Decide(domain, "")
		if dec != split.ActionBlock && b.router.BlockAdsEnabled() {
			if split.ObserveAdWaterfall(domain, "", time.Now()) {
				dec = split.ActionBlock
			}
		}
		if dec == split.ActionBlock {
			if blocked := buildEmptyDNSReply(hdr.ID, q, dnsmessage.RCodeNameError); len(blocked) > 0 {
				_, _ = clientConn.Write(blocked)
			}
			if b.gateway != nil {
				b.gateway.RecordBlocked()
			}
			return
		}
		if dec == split.ActionDirect {
			useDirect = true
		}
	}

	// Granular Type 65 HTTPS / Type 64 SVCB filtering: resolve normally and strip only ECH / HTTP3 ALPN / IPv6 hints
	// while keeping IPv4 hints & HTTP/2 ALPN intact instead of returning blank NODATA.
	if domain != "" && (qtype == dnsmessage.Type(65) || qtype == dnsmessage.Type(64)) && (b.dnsStripHTTPSECH.Load() || b.blockQUIC.Load()) {
		resp, rerr := b.resolveAndCacheDNS(query, strings.ToLower(domain)+":"+strconv.Itoa(int(qtype)), domain, useDirect)
		if rerr == nil && len(resp) >= 12 {
			if cleaned, ok := FilterHTTPSRecordWire(resp, b.blockQUIC.Load(), b.dnsStripHTTPSECH.Load(), true); ok && len(cleaned) >= 12 {
				_, _ = clientConn.Write(cleaned)
				return
			}
		}
		if nodata := buildEmptyDNSReply(hdr.ID, q, dnsmessage.RCodeSuccess); len(nodata) > 0 {
			_, _ = clientConn.Write(nodata)
			return
		}
	}

	// Stage 3 FakeIP: return a 0ms short-TTL synthetic IPv4 (`198.18.0.0/15`) for proxied A queries,
	// eliminating remote DNS RTT, shared-CDN rDNS collisions, and DNS-vs-slot geo mismatches.
	if !useDirect && b.useFakeIP.Load() && b.fakeIP != nil && domain != "" && qtype == dnsmessage.TypeA && !isLocalOnlyDomain(domain) {
		if fakeReply := BuildDNSAReply(query, b.fakeIP.Allocate(domain), 2); len(fakeReply) > 0 {
			_, _ = clientConn.Write(fakeReply)
			return
		}
	}

	var cacheKey string
	if domain != "" && b.dnsCache != nil {
		cacheKey = strings.ToLower(domain) + ":" + strconv.Itoa(int(qtype))
		if cached, fresh, ok := b.dnsCache.Get(cacheKey, hdr.ID, time.Now()); ok {
			_, _ = clientConn.Write(cached)
			if fresh {
				return
			}
			// Serve-stale hit: deduplicated async refresh so caller gets 0ms latency without goroutine storms!
			if b.tryAcquireStaleRefresh(cacheKey) {
				qCopy := append([]byte(nil), query...)
				go func() {
					defer b.releaseStaleRefresh(cacheKey)
					_, _ = b.resolveAndCacheDNS(qCopy, cacheKey, domain, useDirect)
				}()
			}
			return
		}
	}

	resp, err := b.resolveAndCacheDNS(query, cacheKey, domain, useDirect)
	if err != nil || len(resp) < 12 {
		if domain != "" {
			if fail := buildEmptyDNSReply(hdr.ID, q, dnsmessage.RCodeServerFailure); len(fail) > 0 {
				_, _ = clientConn.Write(fail)
			}
		}
		return
	}
	_, _ = clientConn.Write(resp)
}

func (b *Bridge) resolveAndCacheDNS(query []byte, cacheKey, domain string, useDirect bool) ([]byte, error) {
	dnsSrv := b.getDNSServer()
	var resp []byte
	var err error
	if useDirect {
		if b.dnsUseDHCPForDirect.Load() {
			if ddns, _ := b.directDNS.Load().(string); ddns != "" && ddns != dnsSrv {
				resp, err = queryDNSDirect(b.ctx, ddns, query)
			}
		}
		if len(resp) < 12 {
			resp, err = queryDNSDirect(b.ctx, dnsSrv, query)
		}
	} else {
		resp, err = b.queryDNSViaPool(query, domain)
		if err != nil && !b.killSwitch.Load() {
			resp, err = queryDNSDirect(b.ctx, dnsSrv, query)
		}
	}
	if err != nil || len(resp) < 12 {
		return nil, err
	}
	// Layer 3 CNAME Uncloaking Shield: if a 1st-party subdomain CNAME-aliases into a known ad/tracker
	// domain (e.g. metrics.site.ru -> CNAME -> tracker.adfox.ru / eulerian.net / omtrdc.net), block it!
	if b.router != nil && b.router.BlockAdsEnabled() {
		if cloakedTarget := findBlockedCNAMETarget(b.router, resp); cloakedTarget != "" {
			var p dnsmessage.Parser
			if h, perr := p.Start(query); perr == nil {
				if q, qerr := p.Question(); qerr == nil {
					if blocked := buildEmptyDNSReply(h.ID, q, dnsmessage.RCodeNameError); len(blocked) > 0 {
						if b.gateway != nil {
							b.gateway.RecordBlocked()
						}
						if cacheKey != "" && b.dnsCache != nil {
							b.dnsCache.Put(cacheKey, blocked, time.Now())
						}
						return blocked, nil
					}
				}
			}
		}
	}
	if b.router != nil && domain != "" {
		cacheDNSAnswers(b.router, domain, resp)
	}
	if cacheKey != "" && b.dnsCache != nil {
		b.dnsCache.Put(cacheKey, resp, time.Now())
	}
	return resp, nil
}

func buildEmptyDNSReply(id uint16, q dnsmessage.Question, rcode dnsmessage.RCode) []byte {
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 id,
			Response:           true,
			RecursionDesired:   true,
			RecursionAvailable: true,
			RCode:              rcode,
		},
		Questions: []dnsmessage.Question{q},
	}
	out, err := msg.Pack()
	if err != nil {
		return nil
	}
	return out
}

func dotServerNameForIP(ip string) string {
	switch strings.TrimSpace(ip) {
	case "194.242.2.2":
		return "dns.mullvad.net"
	case "194.242.2.3":
		return "adblock.dns.mullvad.net"
	case "94.140.14.14", "94.140.15.15":
		return "dns.adguard-dns.com"
	case "94.140.14.140", "94.140.14.141":
		return "unfiltered.adguard-dns.com"
	case "1.1.1.1", "1.0.0.1":
		return "cloudflare-dns.com"
	case "1.1.1.2", "1.0.0.2":
		return "security.cloudflare-dns.com"
	case "8.8.8.8", "8.8.4.4":
		return "dns.google"
	case "9.9.9.9", "149.112.112.112":
		return "dns.quad9.net"
	default:
		return ""
	}
}

// VerifyDoTThroughPool performs a real TLS-verified DNS-over-TLS (:853) query inside the active
// tunnel/Multi-Hop slot (using Geo-Matched No-ECS resolvers when enabled) to verify encrypted DNS works end-to-end.
func VerifyDoTThroughPool(ctx context.Context, p *pool.Pool, slotIdx int, dnsServers []string, geoMatched bool) (string, int, error) {
	if p == nil {
		return "", 0, errors.New("pool unavailable")
	}
	ordered := dnsServers
	if geoMatched {
		ordered = GeoMatchedDoTServers(p.SlotExitCountry(slotIdx), dnsServers)
	}
	candidates := make([]string, 0, len(ordered)+3)
	seen := make(map[string]bool)
	addIP := func(s string) {
		h, _, err := net.SplitHostPort(strings.TrimSpace(s))
		if err != nil {
			h = strings.TrimSpace(s)
		}
		if h == "" || seen[h] || dotServerNameForIP(h) == "" {
			return
		}
		seen[h] = true
		candidates = append(candidates, h)
	}
	for _, s := range ordered {
		addIP(s)
	}
	addIP("1.1.1.1")
	addIP("9.9.9.9")
	addIP("94.140.14.14")

	q := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x5247, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName("example.com."),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	rawQ, err := q.Pack()
	if err != nil {
		return "", 0, err
	}
	tcpFrame := make([]byte, 2+len(rawQ))
	binary.BigEndian.PutUint16(tcpFrame[:2], uint16(len(rawQ)))
	copy(tcpFrame[2:], rawQ)

	var lastErr error
	for _, ip := range candidates {
		sni := dotServerNameForIP(ip)
		t0 := time.Now()
		qCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		rawConn, dialErr := p.DialSlot(qCtx, slotIdx, "tcp", net.JoinHostPort(ip, "853"))
		cancel()
		if dialErr != nil {
			lastErr = dialErr
			continue
		}
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName: sni,
			MinVersion: tls.VersionTLS12,
		})
		resp, qerr := sendFramedDNS(tlsConn, tcpFrame, 3500*time.Millisecond)
		_ = tlsConn.Close()
		if qerr == nil && len(resp) >= 12 {
			return sni, int(time.Since(t0).Milliseconds()), nil
		}
		lastErr = qerr
	}
	if lastErr == nil {
		lastErr = errors.New("no DoT server reachable")
	}
	return "", 0, lastErr
}

// LookupPTRViaDoT resolves the IPv4 reverse-DNS (PTR) record for exitIP through encrypted DoT (:853)
// inside the active tunnel slot so anonymity checks can detect ISP residential vs VPN/hosting PTR names.
func LookupPTRViaDoT(ctx context.Context, p *pool.Pool, slotIdx int, exitIP string, dnsServers []string) (string, error) {
	if p == nil {
		return "", errors.New("pool unavailable")
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(exitIP))
	if err != nil || !addr.Unmap().Is4() {
		return "", errors.New("invalid ipv4 address")
	}
	b := addr.Unmap().As4()
	revName := fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0])
	qName, err := dnsmessage.NewName(revName)
	if err != nil {
		return "", err
	}
	q := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x5250, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  qName,
			Type:  dnsmessage.TypePTR,
			Class: dnsmessage.ClassINET,
		}},
	}
	rawQ, err := q.Pack()
	if err != nil {
		return "", err
	}
	tcpFrame := make([]byte, 2+len(rawQ))
	binary.BigEndian.PutUint16(tcpFrame[:2], uint16(len(rawQ)))
	copy(tcpFrame[2:], rawQ)

	ordered := GeoMatchedDoTServers(p.SlotExitCountry(slotIdx), dnsServers)
	for _, srv := range ordered {
		host, _, se := net.SplitHostPort(strings.TrimSpace(srv))
		if se != nil {
			host = strings.TrimSpace(srv)
		}
		sni := dotServerNameForIP(host)
		if sni == "" {
			continue
		}
		qCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		rawConn, dialErr := p.DialSlot(qCtx, slotIdx, "tcp", net.JoinHostPort(host, "853"))
		cancel()
		if dialErr != nil {
			continue
		}
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName: sni,
			MinVersion: tls.VersionTLS12,
		})
		resp, qerr := sendFramedDNS(tlsConn, tcpFrame, 2500*time.Millisecond)
		_ = tlsConn.Close()
		if qerr != nil || len(resp) < 12 {
			continue
		}
		var parser dnsmessage.Parser
		if _, perr := parser.Start(resp); perr != nil {
			continue
		}
		if err := parser.SkipAllQuestions(); err != nil {
			continue
		}
		for {
			hdr, aerr := parser.AnswerHeader()
			if aerr != nil {
				break
			}
			if hdr.Type == dnsmessage.TypePTR {
				if ptr, rerr := parser.PTRResource(); rerr == nil {
					return strings.TrimSuffix(ptr.PTR.String(), "."), nil
				}
			} else {
				_ = parser.SkipAnswer()
			}
		}
		return "", nil
	}
	return "", errors.New("ptr lookup unavailable")
}

// CheckOpenVPNPorts concurrently probes common VPN/Proxy ports (1194, 5555, 1080, 3128) on exitIP
// (matching active port-scan detectors such as whatleaks/whoer) with a strict 700ms per-port budget.
func CheckOpenVPNPorts(ctx context.Context, p *pool.Pool, slotIdx int, exitIP string) []int {
	if p == nil || strings.TrimSpace(exitIP) == "" {
		return nil
	}
	ports := []int{1194, 5555, 1080, 3128}
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		open []int
	)
	for _, port := range ports {
		wg.Add(1)
		go func(pt int) {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(ctx, 700*time.Millisecond)
			defer cancel()
			c, err := p.DialSlot(pCtx, slotIdx, "tcp", net.JoinHostPort(exitIP, strconv.Itoa(pt)))
			if err == nil && c != nil {
				_ = c.Close()
				mu.Lock()
				open = append(open, pt)
				mu.Unlock()
			}
		}(port)
	}
	wg.Wait()
	sort.Ints(open)
	return open
}

func sendFramedDNS(conn net.Conn, tcpFrame []byte, deadline time.Duration) ([]byte, error) {
	_ = conn.SetDeadline(time.Now().Add(deadline))
	if _, err := conn.Write(tcpFrame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := readFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen <= 0 || respLen > 8192 {
		return nil, errors.New("bad dns frame length")
	}
	resp := make([]byte, respLen)
	if _, err := readFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (b *Bridge) popDoTConn(key string) net.Conn {
	b.dotMu.Lock()
	defer b.dotMu.Unlock()
	list := b.dotConns[key]
	if len(list) == 0 {
		return nil
	}
	c := list[len(list)-1]
	b.dotConns[key] = list[:len(list)-1]
	return c
}

func (b *Bridge) putDoTConn(key string, c net.Conn) {
	if b.ctx.Err() != nil {
		_ = c.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	b.dotMu.Lock()
	list := b.dotConns[key]
	if len(list) >= 4 {
		b.dotMu.Unlock()
		_ = c.Close()
		return
	}
	b.dotConns[key] = append(list, c)
	b.dotMu.Unlock()
}

func (b *Bridge) isDoTBlocked(slotIdx int, now time.Time) bool {
	b.dotMu.Lock()
	until, ok := b.dotCooldown[slotIdx]
	b.dotMu.Unlock()
	return ok && now.Before(until)
}

func (b *Bridge) markDoTBlocked(slotIdx int) {
	b.dotMu.Lock()
	b.dotCooldown[slotIdx] = time.Now().Add(90 * time.Second)
	b.dotMu.Unlock()
}

func (b *Bridge) queryDNSViaPool(query []byte, domain string) ([]byte, error) {
	var slots []int
	if domain != "" {
		slots = b.pool.OrderedSlotsForHost(domain, split.LoadBalanceBalanced)
	} else {
		slots = b.pool.OrderedLowestLatencySlots()
	}
	if len(slots) == 0 {
		return nil, errors.New("нет здоровых слотов для DNS")
	}
	// Strip EDNS0 Client Subnet (RFC 7871 option 0x0008) so upstream resolvers never receive client IP prefixes.
	query = StripEDNSClientSubnet(query)
	tcpFrame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(tcpFrame[:2], uint16(len(query)))
	copy(tcpFrame[2:], query)

	servers := b.getDNSServers()
	strictDoT := b.strictEncryptedDNS.Load()
	geoMatch := b.geoMatchedDNS.Load()
	if strictDoT {
		// Guarantee verified encrypted DoT fallbacks even if user entered a custom plain-53 IP.
		hasDoT := false
		for _, s := range servers {
			h, _, se := net.SplitHostPort(s)
			if se != nil {
				h = s
			}
			if dotServerNameForIP(h) != "" {
				hasDoT = true
				break
			}
		}
		if !hasDoT {
			servers = append(append([]string(nil), servers...), "1.1.1.1:53", "9.9.9.9:53", "194.242.2.2:53")
		}
	}
	queryOne := func(ctx context.Context, slotIdx int) ([]byte, error) {
		var lastErr error
		now := time.Now()
		dotSkipped := !strictDoT && b.isDoTBlocked(slotIdx, now)
		slotServers := servers
		if geoMatch {
			slotServers = GeoMatchedDoTServers(b.pool.SlotExitCountry(slotIdx), servers)
		}

		for _, dnsSrv := range slotServers {
			host, _, splitErr := net.SplitHostPort(dnsSrv)
			if splitErr != nil {
				host = dnsSrv
			}
			// Prefer pooled encrypted DNS-over-TLS (port 853, TLS session resumption + persistent socket)
			// so YouTube CDN shards resolve in 1 RTT without port-53 hijacking.
			if !dotSkipped {
				if sni := dotServerNameForIP(host); sni != "" {
					poolKey := strconv.Itoa(slotIdx) + ":" + host
					if cachedConn := b.popDoTConn(poolKey); cachedConn != nil {
						resp, err := sendFramedDNS(cachedConn, tcpFrame, 1200*time.Millisecond)
						if err == nil {
							b.putDoTConn(poolKey, cachedConn)
							return resp, nil
						}
						_ = cachedConn.Close()
					}
					qCtx, cancel := context.WithTimeout(ctx, 1300*time.Millisecond)
					rawConn, dialErr := b.pool.DialSlot(qCtx, slotIdx, "tcp", net.JoinHostPort(host, "853"))
					cancel()
					if dialErr == nil {
						tlsConn := tls.Client(rawConn, &tls.Config{
							ServerName:         sni,
							ClientSessionCache: b.tlsCache,
							MinVersion:         tls.VersionTLS12,
						})
						resp, err := sendFramedDNS(tlsConn, tcpFrame, 1500*time.Millisecond)
						if err == nil {
							b.putDoTConn(poolKey, tlsConn)
							return resp, nil
						}
						_ = tlsConn.Close()
						lastErr = err
					} else {
						lastErr = dialErr
						if !strictDoT {
							// Fast-skip :853 on this slot for 90s if blocked/timed out so next lookups don't stall!
							b.markDoTBlocked(slotIdx)
							dotSkipped = true
						}
					}
				}
			}

			// In Strict Encrypted DNS mode ("Приват"), NEVER fall back to plaintext TCP port 53!
			if strictDoT {
				continue
			}

			// Fallback to plain TCP DNS port 53 if port 853 is filtered on that relay.
			qCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			conn, err := b.pool.DialSlot(qCtx, slotIdx, "tcp", dnsSrv)
			cancel()
			if err != nil {
				lastErr = err
				continue
			}
			resp, err := sendFramedDNS(conn, tcpFrame, 1500*time.Millisecond)
			_ = conn.Close()
			if err == nil {
				return resp, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = errors.New("no dns server reachable")
		}
		return nil, lastErr
	}

	// Keep YouTube DNS strictly region-coherent with Shadow Slot #99: never 180ms-hedge
	// googlevideo.com / youtubei DNS onto a different-country main slot (prevents YT.onesie HTTP 307
	// and unreachable ISP-local GGC IPs across countries). Fall back to slots[1] only if Shadow errors.
	if domain != "" && split.IsYouTubeHost(domain) && slots[0] == pool.ShadowSlotIndex {
		if resp, err := queryOne(b.ctx, slots[0]); err == nil && len(resp) >= 12 {
			return resp, nil
		}
		if len(slots) >= 2 {
			if resp, err := queryOne(b.ctx, slots[1]); err == nil && len(resp) >= 12 {
				return resp, nil
			}
		}
		if len(slots) >= 3 {
			if resp, err := queryOne(b.ctx, slots[2]); err == nil && len(resp) >= 12 {
				return resp, nil
			}
		}
		return nil, errors.New("все слоты DNS недоступны")
	}

	if len(slots) >= 2 && b.dnsHedgedRace.Load() {
		type dnsRes struct {
			resp []byte
			err  error
		}
		raceCtx, cancel := context.WithCancel(b.ctx)
		ch := make(chan dnsRes, 2)
		launched := 1
		go func() {
			r, e := queryOne(raceCtx, slots[0])
			ch <- dnsRes{r, e}
		}()
		hedge := time.NewTimer(180 * time.Millisecond)
		defer hedge.Stop()

		for rec := 0; rec < launched; {
			select {
			case <-b.ctx.Done():
				cancel()
				return nil, b.ctx.Err()
			case <-hedge.C:
				if launched == 1 {
					launched = 2
					go func() {
						r, e := queryOne(raceCtx, slots[1])
						ch <- dnsRes{r, e}
					}()
				}
			case out := <-ch:
				rec++
				if out.err == nil && len(out.resp) >= 12 {
					cancel()
					return out.resp, nil
				}
				if launched == 1 {
					launched = 2
					go func() {
						r, e := queryOne(raceCtx, slots[1])
						ch <- dnsRes{r, e}
					}()
				}
			}
		}
		cancel()
	} else {
		for i := 0; i < len(slots) && i < 2; i++ {
			if resp, err := queryOne(b.ctx, slots[i]); err == nil && len(resp) >= 12 {
				return resp, nil
			}
		}
	}

	if len(slots) >= 3 {
		if resp, err := queryOne(b.ctx, slots[2]); err == nil {
			return resp, nil
		}
	}
	return nil, errors.New("все слоты DNS недоступны")
}

func queryDNSDirect(ctx context.Context, server string, query []byte) ([]byte, error) {
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// findBlockedCNAMETarget inspects all TypeCNAME records in an upstream DNS response and returns
// the first CNAME target blocked by our multi-layer ad/tracker engine (defeats CNAME cloaking!).
func findBlockedCNAMETarget(router *split.Router, resp []byte) string {
	if router == nil || len(resp) < 12 {
		return ""
	}
	var p dnsmessage.Parser
	if _, err := p.Start(resp); err != nil {
		return ""
	}
	if err := p.SkipAllQuestions(); err != nil {
		return ""
	}
	for {
		hdr, err := p.AnswerHeader()
		if err != nil {
			return ""
		}
		if hdr.Type == dnsmessage.TypeCNAME {
			if cn, cerr := p.CNAMEResource(); cerr == nil {
				target := strings.TrimSuffix(cn.CNAME.String(), ".")
				if target != "" && router.Decide(target, "") == split.ActionBlock {
					return target
				}
			}
		} else {
			_ = p.SkipAnswer()
		}
	}
}

func cacheDNSAnswers(router *split.Router, domain string, resp []byte) {
	var p dnsmessage.Parser
	if _, err := p.Start(resp); err != nil {
		return
	}
	if err := p.SkipAllQuestions(); err != nil {
		return
	}
	for {
		hdr, err := p.AnswerHeader()
		if err != nil {
			return
		}
		switch hdr.Type {
		case dnsmessage.TypeA:
			if a, err := p.AResource(); err == nil {
				ip := netip.AddrFrom4(a.A).String()
				router.RememberDNS(ip, domain)
			}
		case dnsmessage.TypeAAAA:
			if aaaa, err := p.AAAAResource(); err == nil {
				ip := netip.AddrFrom16(aaaa.AAAA).String()
				router.RememberDNS(ip, domain)
			}
		default:
			_ = p.SkipAnswer()
		}
	}
}

func (b *Bridge) tryAcquireStaleRefresh(key string) bool {
	if key == "" {
		return false
	}
	b.staleMu.Lock()
	defer b.staleMu.Unlock()
	if b.staleInflight == nil {
		b.staleInflight = make(map[string]struct{}, 32)
	}
	if _, busy := b.staleInflight[key]; busy {
		return false
	}
	b.staleInflight[key] = struct{}{}
	return true
}

func (b *Bridge) releaseStaleRefresh(key string) {
	if key == "" {
		return
	}
	b.staleMu.Lock()
	delete(b.staleInflight, key)
	b.staleMu.Unlock()
}

func (b *Bridge) handleGenericUDP(clientConn *gonet.UDPConn, dstIP string, dstPort int) {
	defer func() {
		if b.udpSem != nil {
			<-b.udpSem
		}
	}()
	defer clientConn.Close()
	if b.ctx.Err() != nil {
		return
	}
	fakeDom := ""
	if addr, perr := netip.ParseAddr(dstIP); perr == nil {
		u := addr.Unmap()
		if IsFakeIP(u) {
			d, ok := b.fakeIP.LookupDomain(u)
			if !ok || d == "" {
				return
			}
			fakeDom = d
		}
	}
	target := net.JoinHostPort(dstIP, strconv.Itoa(dstPort))
	if fakeDom != "" {
		target = net.JoinHostPort(fakeDom, strconv.Itoa(dstPort))
	}

	action := split.ActionProxy
	if b.router != nil {
		action = b.router.Decide(fakeDom, dstIP)
	}
	if action == split.ActionBlock {
		return
	}

	// Read the very first UDP datagram before dialing upstream so WebRTC/STUN Magic Cookie (0x2112A442)
	// packets on arbitrary ephemeral UDP ports are blocked before leaking a single byte.
	firstBP := udpBufPool.Get().(*[]byte)
	firstBuf := *firstBP
	_ = clientConn.SetReadDeadline(time.Now().Add(4 * time.Second))
	firstN, firstErr := clientConn.Read(firstBuf)
	if firstErr != nil || firstN <= 0 {
		udpBufPool.Put(firstBP)
		return
	}
	if b.blockWebRTCStun.Load() && IsSTUNPayload(firstBuf[:firstN]) {
		udpBufPool.Put(firstBP)
		if b.gateway != nil {
			b.gateway.RecordBlocked()
		}
		return
	}
	firstPayload := append([]byte(nil), firstBuf[:firstN]...)
	udpBufPool.Put(firstBP)

	// Asynchronous API 29+ UID->Package attribution + early class detection on generic UDP flows.
	udpClass := split.ClassDefault
	if cliHost, cliPortStr, perr := net.SplitHostPort(clientConn.RemoteAddr().String()); perr == nil {
		if cliPort, cerr := strconv.Atoi(cliPortStr); cerr == nil && cliPort > 0 {
			if pkg := netbridge.ResolveConnectionOwnerPackage(17, cliHost, cliPort, dstIP, dstPort); pkg != "" {
				if ac := split.ClassifyApp(pkg, true); ac != split.ClassDefault {
					udpClass = ac
				}
			}
		}
	}

	var up net.Conn
	var err error
	usedSlot := -1
	directDialer := net.Dialer{Timeout: 4 * time.Second}
	if action == split.ActionDirect {
		up, err = directDialer.DialContext(b.ctx, "udp", target)
	} else {
		var slots []int
		if udpClass == split.ClassVoiceGame {
			slots = b.pool.OrderedUDPVoiceSlots()
		} else {
			hostOrIP := fakeDom
			if hostOrIP == "" {
				hostOrIP = dstIP
			}
			slots = b.pool.OrderedSlotsForClass(hostOrIP, udpClass, split.LoadBalanceBalanced)
		}
		if len(slots) == 0 {
			slots = b.pool.OrderedUDPVoiceSlots()
		}
		if len(slots) == 0 {
			slots = b.pool.OrderedHealthySlots()
		}
		if len(slots) > 0 {
			// Sticky UDP pinning: dial slots[0] directly and keep active match/VoIP session pinned to one Exit IP.
			usedSlot = slots[0]
			up, err = b.pool.DialSlot(b.ctx, usedSlot, "udp", target)
			if err == nil && udpClass != split.ClassDefault {
				b.pool.RecordAdaptation(udpClass, usedSlot)
			}
		} else if !b.killSwitch.Load() {
			up, err = directDialer.DialContext(b.ctx, "udp", target)
		} else {
			return
		}
	}
	if err != nil || up == nil {
		return
	}
	defer up.Close()
	if _, err := up.Write(firstPayload); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		bp := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bp)
		buf := *bp
		pktLens := [4]int{len(firstPayload)}
		var intervalsMs [3]int64
		pktCount := 1
		lastPktAt := time.Now()
		for {
			_ = clientConn.SetReadDeadline(time.Now().Add(25 * time.Second))
			n, err := clientConn.Read(buf)
			if err != nil {
				break
			}
			if b.blockWebRTCStun.Load() && IsSTUNPayload(buf[:n]) {
				if b.gateway != nil {
					b.gateway.RecordBlocked()
				}
				continue
			}
			if pktCount < 4 {
				now := time.Now()
				intervalsMs[pktCount-1] = now.Sub(lastPktAt).Milliseconds()
				pktLens[pktCount] = n
				lastPktAt = now
				pktCount++
				if pktCount == 4 && udpClass == split.ClassDefault && usedSlot >= 0 {
					if earlyCls := split.ClassifyEarlyUDP(pktLens[:], intervalsMs[:]); earlyCls != split.ClassDefault {
						udpClass = earlyCls
						b.pool.RecordAdaptation(earlyCls, usedSlot)
					}
				}
			}
			if _, err := up.Write(buf[:n]); err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	go func() {
		bp := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bp)
		buf := *bp
		for {
			_ = up.SetReadDeadline(time.Now().Add(25 * time.Second))
			n, err := up.Read(buf)
			if err != nil {
				break
			}
			if _, err := clientConn.Write(buf[:n]); err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	remaining := 2
	select {
	case <-done:
		remaining--
	case <-b.ctx.Done():
	}
	_ = clientConn.SetDeadline(time.Now())
	_ = up.SetDeadline(time.Now())
	for remaining > 0 {
		<-done
		remaining--
	}
}

func readFull(c net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := c.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// PrewarmDomains warms DoT upstream TLS connections and L1 DNS cache entries for
// high-priority latency-sensitive apps (Telegram, YouTube, Android captive checks)
// right after the first tunnel or network handover comes online.
func (b *Bridge) PrewarmDomains(domains []string) {
	if b == nil || len(domains) == 0 {
		return
	}
	go func() {
		for _, dom := range domains {
			if b.ctx.Err() != nil {
				return
			}
			dom = strings.TrimSpace(strings.TrimSuffix(dom, "."))
			if dom == "" {
				continue
			}
			cacheKey := strings.ToLower(dom) + ":1" // dnsmessage.TypeA
			if _, fresh, ok := b.dnsCache.Get(cacheKey, 1, time.Now()); ok && fresh {
				continue
			}
			qName, err := dnsmessage.NewName(dom + ".")
			if err != nil {
				continue
			}
			msg := dnsmessage.Message{
				Header: dnsmessage.Header{ID: 1, RecursionDesired: true},
				Questions: []dnsmessage.Question{{
					Name:  qName,
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
				}},
			}
			raw, err := msg.Pack()
			if err != nil {
				continue
			}
			useDirect := b.router != nil && b.router.Decide(dom, "") == split.ActionDirect
			_, _ = b.resolveAndCacheDNS(raw, cacheKey, dom, useDirect)
		}
	}()
}

// Close tears down the gVisor stack and immediately closes Android's TUN fd (<5ms)
// so strict RU bank switches and VPN stop never stall waiting on slow upstream sockets.
func (b *Bridge) Close() error {
	b.closeOnce.Do(func() {
		b.cancel()
		b.clearDoTPool()
		if b.l3nat != nil {
			b.l3nat.Clear()
		}
		if b.fakeIP != nil {
			b.fakeIP.Clear()
		}
		// Close TUN fd first so Android kernel destroys tun0 and removes TRANSPORT_VPN immediately.
		_ = b.tunFile.SetDeadline(time.Now())
		_ = b.tunFile.Close()
		b.ep.Close()
		b.stk.Close()

		done := make(chan struct{})
		go func() {
			b.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(60 * time.Millisecond):
		}
	})
	return nil
}
