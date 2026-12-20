package ovpn

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apex/log"
	"github.com/apex/log/handlers/discard"
	"resigate/core/internal/netbridge"
	"resigate/core/third_party/minivpn/pkg/config"
	"resigate/core/third_party/minivpn/pkg/tunnel"
)

const dpdSilenceTimeout = 28 * time.Second

var (
	nextTunnelID     atomic.Uint64
	flagDPD          atomic.Bool
	flagInSessRekey  atomic.Bool
	flagSoftEther    atomic.Bool
	flagSEMultiTCP   atomic.Int32
)

func init() {
	flagDPD.Store(true)
	flagInSessRekey.Store(true)
	flagSoftEther.Store(true)
	flagSEMultiTCP.Store(4)
}

// SetRuntimeTunnelFlags atomically updates global tunnel transport toggles from Engine config.
func SetRuntimeTunnelFlags(dpd, inSessionRekey, softEtherEnabled bool, softEtherMultiTCP int) {
	flagDPD.Store(dpd)
	flagInSessRekey.Store(inSessionRekey)
	flagSoftEther.Store(softEtherEnabled)
	if softEtherMultiTCP < 1 {
		softEtherMultiTCP = 1
	}
	if softEtherMultiTCP > 8 {
		softEtherMultiTCP = 8
	}
	flagSEMultiTCP.Store(int32(softEtherMultiTCP))
}

// IsDeadPeerDetectionEnabled reports whether the 28s RX-silence watchdog is active.
func IsDeadPeerDetectionEnabled() bool { return flagDPD.Load() }

// IsInSessionRekeyEnabled reports whether in-session OpenVPN P_CONTROL_SOFT_RESET_V1 handling is enabled.
func IsInSessionRekeyEnabled() bool { return flagInSessRekey.Load() }

// SoftEtherConfig returns whether native SoftEther SSL-VPN is enabled and its parallel TCP socket count (1..8).
func SoftEtherConfig() (bool, int) {
	n := int(flagSEMultiTCP.Load())
	if n < 1 {
		n = 1
	} else if n > 8 {
		n = 8
	}
	return flagSoftEther.Load(), n
}

type packetTransport interface {
	ReadPacket() ([]byte, error)
	Write([]byte) (int, error)
	Close() error
}

// Tunnel encapsulates a single completely user-space OpenVPN or SoftEther SSL-VPN session paired with
// a tuned in-memory gVisor TCP/IP stack (SACK, RACK, 256KB-2MB BDP windows, TCP_NODELAY) and optional
// Fast-Path L3 NAT raw-IPv4 demux hook.
type Tunnel struct {
	id           uint64
	transport    packetTransport
	writeMu      sync.Mutex
	netStk       *ovpnNetStack
	localIP      netip.Addr
	mtu          int
	endpoint     string
	transportTag string
	usedDPI      string
	lastRxNano   *atomic.Int64
	activeConns  *atomic.Int32
	rekeyReq     *atomic.Bool
	natDemux     atomic.Pointer[func([]byte) bool]

	ctx       context.Context
	cancel    context.CancelFunc
	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
	alive     atomic.Bool
	closeOnce sync.Once
	closedCh  chan struct{}
}

// DPI bypass strategies applied to OpenVPN-over-TCP initial framing.
const (
	DPIStrategyAuto        = ""
	DPIStrategySplit3Delay = "split3_2ms"
	DPIStrategySplit2Multi = "split2_multi"
	DPIStrategySplit1Tri   = "split1_3seg"
)

// DPI bypass strategies applied to OpenVPN-over-UDP initial 5-tuple priming & framing.
// Note: default OS TTL (64) is kept intentionally because low TTL values can expire before ISP DPI hops;
// priming payloads set byte[9] >= 0x7F (NumAck > 4) so SoftEther OvsParsePacket silently drops them.
const (
	UDPDPIAuto      = ""
	UDPDPIQuicPlain = "udp_quic_plain" // 3x QUIC v1 Initial (~1200B) + stock KeyID=0 (SoftEther, vanilla OpenVPN 2.x, AEAD & tls-auth safe)
	UDPDPIQuicKeyID = "udp_quic_keyid" // 3x QUIC v1 Initial (~1200B) + random KeyID 1..7 + padded HARD_RESET (SoftEther fast HS)
	UDPDPIRandPlain = "udp_rand_plain" // 4x compact random UDP (64..160B) + stock KeyID=0 (fallback when carrier drops 1200B QUIC)
	UDPDPIRandKeyID = "udp_rand_keyid" // 4x compact random UDP (64..160B) + random KeyID 1..7 + padded HARD_RESET
	UDPDPIPlain     = "udp_plain"      // Bare OpenVPN UDP without priming
)

// IsUDPDPIStrategy reports whether s names an explicit UDP DPI bypass strategy.
func IsUDPDPIStrategy(s string) bool {
	switch s {
	case UDPDPIQuicPlain, UDPDPIQuicKeyID, UDPDPIRandPlain, UDPDPIRandKeyID, UDPDPIPlain,
		UDPDPIStunPad, UDPDPIDtlsPad, UDPDPIQuicBurst:
		return true
	default:
		return false
	}
}

// NormalizeUDPDPIStrategy maps empty or TCP-only strategy strings to the safe universal UDP default.
func NormalizeUDPDPIStrategy(s string) string {
	if IsUDPDPIStrategy(s) {
		return s
	}
	return UDPDPIQuicPlain
}

// DialOptions configures user-space OpenVPN connection establishment.
type DialOptions struct {
	OVPNRaw           []byte
	DNSServers        []netip.Addr
	DialTimeout       time.Duration
	KeepaliveInterval time.Duration
	SkipCertVerify    bool
	DisableDPISplit   bool
	DPIStrategy       string
	UDPDPIStrategy    string // Optional explicit UDP strategy; falls back to DPIStrategy if it is a udp_* value
	CustomMTU         int    // Optional MTU cap (e.g. 1220..1280 for Multi-Hop inner Hop 2 to prevent fragmentation)
	MaxSoftEtherTCP   int    // Optional cap on SoftEther Multi-TCP sockets (e.g. 1 for inner Multi-Hop tunnel)
	UnderlyingDialer  tunnel.SimpleDialer
}

// Start establishes a user-space OpenVPN tunnel and wires its IP packets to gVisor netstack.
func Start(ctx context.Context, opts DialOptions) (*Tunnel, error) {
	if len(opts.OVPNRaw) == 0 {
		return nil, errors.New("ovpn: empty config")
	}
	ovpnOpts, err := config.ReadConfigBytes(opts.OVPNRaw)
	if err != nil {
		return nil, fmt.Errorf("ovpn: parse config: %w", err)
	}
	if ovpnOpts.Proto != config.ProtoTCP && ovpnOpts.Proto != config.ProtoUDP {
		return nil, fmt.Errorf("ovpn: unsupported proto %q", ovpnOpts.Proto)
	}
	ovpnOpts.SkipServerCertVerify = opts.SkipCertVerify
	if opts.KeepaliveInterval > 0 {
		ovpnOpts.KeepaliveInterval = opts.KeepaliveInterval
	} else {
		ovpnOpts.KeepaliveInterval = 4 * time.Second
	}

	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	dialer := opts.UnderlyingDialer
	if dialer == nil {
		nd := &net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 15 * time.Second,
			Control:   socketControl,
		}
		dialer = netbridge.DialWithNetBinding(ctx, nd, socketControl)
	}
	rawDialer := dialer

	dnsServers := opts.DNSServers
	if len(dnsServers) == 0 {
		dnsServers = []netip.Addr{
			netip.MustParseAddr("8.8.8.8"),
			netip.MustParseAddr("1.1.1.1"),
		}
	}

	// Stage 4: On anonymous IPv4 TCP VPNGate relays, prefer native SoftEther SSL-VPN
	// (TLS 1.2/1.3 + benign fake SNI + parallel Multi-TCP channels on one Exit-IP) and
	// fall back cleanly to OpenVPN TCP via minivpn if the host is not a SoftEther SSL server.
	seEnabled, seMultiTCP := SoftEtherConfig()
	userLow := strings.ToLower(strings.TrimSpace(ovpnOpts.Username))
	if seEnabled && ovpnOpts.Proto == config.ProtoTCP && opts.DPIStrategy != "se_skip" &&
		(userLow == "" || userLow == "vpn") && !hasTLSAuthOrCrypt(opts.OVPNRaw) {
		if ipAddr, ipErr := netip.ParseAddr(strings.TrimSpace(ovpnOpts.Remote)); ipErr == nil && ipAddr.Unmap().Is4() {
			if portNum, pErr := strconv.Atoi(strings.TrimSpace(ovpnOpts.Port)); pErr == nil && portNum > 0 && portNum <= 65535 {
				seTimeout := 4200 * time.Millisecond
				if strings.HasPrefix(opts.DPIStrategy, "se_") {
					seTimeout = 6 * time.Second
				}
				if dialTimeout < seTimeout {
					seTimeout = dialTimeout
				}
				seConns := seMultiTCP
				if opts.MaxSoftEtherTCP > 0 && opts.MaxSoftEtherTCP < seConns {
					seConns = opts.MaxSoftEtherTCP
				}
				seCtx, seCancel := context.WithTimeout(ctx, seTimeout)
				// Strictly disable direct WAN UDP acceleration on Multi-Hop inner hops (UnderlyingDialer != nil)
				// so inner Exit tunnels can never leak raw UDP datagrams around the Entry hop.
				allowUDPAccel := opts.UnderlyingDialer == nil
				seTun, _, seErr := connectSoftEtherTunnel(seCtx, rawDialer, ipAddr.Unmap(), portNum, dnsServers, seConns, opts.CustomMTU, opts.DisableDPISplit, allowUDPAccel)
				seCancel()
				if seErr == nil && seTun != nil {
					return seTun, nil
				}
				if ctx.Err() != nil {
					return nil, fmt.Errorf("ovpn: canceled during softether probe (%s): %w", ovpnOpts.Remote, ctx.Err())
				}
			}
		}
	}

	lastRxNano := &atomic.Int64{}
	lastRxNano.Store(time.Now().UnixNano())
	rekeyReq := &atomic.Bool{}
	dialer = &rxTrackDialer{
		inner:      dialer,
		lastRxNano: lastRxNano,
		rekeyReq:   rekeyReq,
	}

	usedDPI := ""
	// Apply transport-specific DPI evasion.
	// - TCP: fragment initial OpenVPN framing across multiple TCP segments.
	// - UDP: prime the 5-tuple with benign non-OpenVPN packets (default OS TTL) before HARD_RESET,
	//   and optionally start on a random non-zero KeyID (1..7) directly inside minivpn session.Manager
	//   so AES-GCM AEAD authentication stays exact.
	if !opts.DisableDPISplit && ovpnOpts.Proto == config.ProtoTCP {
		strategy := opts.DPIStrategy
		if strategy == DPIStrategyAuto || IsUDPDPIStrategy(strategy) || strings.HasPrefix(strategy, "se_") {
			strategy = DPIStrategySplit3Delay
		}
		usedDPI = strategy
		dialer = &dpiSplitDialer{
			inner:      dialer,
			strategy:   strategy,
			splitDelay: time.Millisecond,
		}
	} else if !opts.DisableDPISplit && ovpnOpts.Proto == config.ProtoUDP {
		udpStrat := opts.UDPDPIStrategy
		if !IsUDPDPIStrategy(udpStrat) {
			udpStrat = NormalizeUDPDPIStrategy(opts.DPIStrategy)
		}
		// Never mutate opcode/KeyID or HARD_RESET layout when tls-auth/tls-crypt is present in profile.
		if hasTLSAuthOrCrypt(opts.OVPNRaw) {
			if udpStrat == UDPDPIQuicKeyID {
				udpStrat = UDPDPIQuicPlain
			} else if udpStrat == UDPDPIRandKeyID {
				udpStrat = UDPDPIRandPlain
			}
		}
		usedDPI = udpStrat
		if udpStrat == UDPDPIQuicKeyID || udpStrat == UDPDPIRandKeyID {
			ovpnOpts.InitialKeyID = randomNonZeroKeyID()
		}
		if udpStrat != UDPDPIPlain {
			dialer = &udpDPIDialer{
				inner:      dialer,
				strategy:   udpStrat,
				primeGap:   3 * time.Millisecond,
				afterPrime: 35 * time.Millisecond,
			}
		}
	}

	silentLogger := &log.Logger{
		Handler: discard.New(),
		Level:   log.ErrorLevel,
	}

	cfg := config.NewConfig(
		config.WithOpenVPNOptions(ovpnOpts),
		config.WithLogger(silentLogger),
	)

	hsCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	vpnTun, err := tunnel.Start(hsCtx, dialer, cfg)
	if err != nil {
		return nil, fmt.Errorf("ovpn: handshake failed (%s): %w", cfg.Remote().Endpoint, err)
	}

	ipStr := vpnTun.TunnelIP()
	localIP, err := netip.ParseAddr(ipStr)
	if err != nil || !localIP.Is4() {
		_ = vpnTun.Close()
		return nil, fmt.Errorf("ovpn: invalid pushed tunnel IP %q", ipStr)
	}

	// Cap inner tunnel MTU at 1280 so full-size TCP video segments (e.g. YouTube googlevideo)
	// never exceed SoftEther/OpenVPN outer framing and never hit PMTU fragmentation blackholes.
	mtu := vpnTun.MTU()
	if mtu < 576 || mtu > 1280 {
		mtu = 1280
	}
	if opts.CustomMTU >= 576 && opts.CustomMTU < mtu {
		mtu = opts.CustomMTU
	}

	netStk, err := newOVPNNetStack(localIP, dnsServers, mtu)
	if err != nil {
		_ = vpnTun.Close()
		return nil, fmt.Errorf("ovpn: netstack init: %w", err)
	}

	tag := strings.ToLower(string(ovpnOpts.Proto))
	t := newTunnelFromTransport(vpnTun, netStk, localIP, mtu, cfg.Remote().Endpoint, tag, usedDPI, lastRxNano, nil)
	t.rekeyReq = rekeyReq
	return t, nil
}

func newTunnelFromTransport(
	tr packetTransport,
	netStk *ovpnNetStack,
	localIP netip.Addr,
	mtu int,
	endpoint string,
	transportTag string,
	usedDPI string,
	lastRxNano *atomic.Int64,
	activeConns *atomic.Int32,
) *Tunnel {
	if lastRxNano == nil {
		lastRxNano = &atomic.Int64{}
	}
	if lastRxNano.Load() == 0 {
		lastRxNano.Store(time.Now().UnixNano())
	}
	tunCtx, tunCancel := context.WithCancel(context.Background())
	t := &Tunnel{
		id:           nextTunnelID.Add(1),
		transport:    tr,
		netStk:       netStk,
		localIP:      localIP,
		mtu:          mtu,
		endpoint:     endpoint,
		transportTag: transportTag,
		usedDPI:      usedDPI,
		lastRxNano:   lastRxNano,
		activeConns:  activeConns,
		rekeyReq:     &atomic.Bool{},
		ctx:          tunCtx,
		cancel:       tunCancel,
		closedCh:     make(chan struct{}),
	}
	t.alive.Store(true)

	go t.pumpNetstackToVPN()
	go t.pumpVPNToNetstack()
	go t.dpdWatchdog()
	return t
}

func (t *Tunnel) dpdWatchdog() {
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-ticker.C:
			if !IsDeadPeerDetectionEnabled() {
				continue
			}
			last := t.lastRxNano.Load()
			if last > 0 && time.Since(time.Unix(0, last)) >= dpdSilenceTimeout {
				_ = t.Close()
				return
			}
		}
	}
}

func (t *Tunnel) writeTransport(pkt []byte) error {
	t.writeMu.Lock()
	_, err := t.transport.Write(pkt)
	t.writeMu.Unlock()
	if err == nil {
		t.txBytes.Add(uint64(len(pkt)))
	}
	return err
}

func (t *Tunnel) pumpNetstackToVPN() {
	defer t.Close()
	for {
		pktBuf, ok := t.netStk.readOutbound(t.ctx)
		if !ok {
			return
		}
		buf := pktBuf.ToBuffer()
		pkt := buf.Flatten()
		buf.Release()
		pktBuf.DecRef()
		if len(pkt) == 0 {
			continue
		}
		if err := t.writeTransport(pkt); err != nil {
			return
		}
	}
}

func (t *Tunnel) pumpVPNToNetstack() {
	defer t.Close()
	for {
		pkt, err := t.transport.ReadPacket()
		if err != nil {
			return
		}
		if len(pkt) == 0 {
			continue
		}
		t.lastRxNano.Store(time.Now().UnixNano())
		ver := pkt[0] >> 4
		if ver != 4 && ver != 6 {
			continue
		}
		t.rxBytes.Add(uint64(len(pkt)))
		if ver == 4 {
			if fnPtr := t.natDemux.Load(); fnPtr != nil && (*fnPtr)(pkt) {
				continue
			}
		}
		t.netStk.injectInbound(pkt)
	}
}

// DialContext opens a TCP or UDP connection from inside this isolated user-space tunnel.
func (t *Tunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !t.alive.Load() {
		return nil, net.ErrClosed
	}
	return t.netStk.dialContext(ctx, network, address)
}

// PingDNS sends a lightweight root NS DNS query inside the tunnel to measure true live RTT
// and detect silent upstream stalls before user connections feel them.
func (t *Tunnel) PingDNS(ctx context.Context, dnsAddr string) (int, error) {
	if !t.alive.Load() {
		return 0, net.ErrClosed
	}
	if dnsAddr == "" {
		dnsAddr = "8.8.8.8:53"
	}
	start := time.Now()
	conn, err := t.netStk.dialContext(ctx, "udp4", dnsAddr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	}
	// Minimal 17-byte DNS query for "." type NS IN with randomized TxID per ping.
	var txID [2]byte
	if _, rerr := rand.Read(txID[:]); rerr != nil {
		binary.BigEndian.PutUint16(txID[:], uint16(time.Now().UnixNano()))
	}
	query := []byte{
		txID[0], txID[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01,
	}
	if _, err := conn.Write(query); err != nil {
		return 0, err
	}
	var resp [512]byte
	n, err := conn.Read(resp[:])
	if err != nil || n < 12 || resp[0] != txID[0] || resp[1] != txID[1] {
		if err == nil {
			err = errors.New("invalid dns pong")
		}
		return 0, err
	}
	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}

// ProbeHealth verifies tunnel liveness via UDP DNS ping and a staggered in-tunnel TCP
// SYN-ACK fallback (853/53). Fast healthy tunnels reply over UDP in <450ms without opening
// any TCP connection, while relays whose upstream ISP drops UDP/53 always receive a full
// TCP verification window inside the caller's deadline.
func (t *Tunnel) ProbeHealth(ctx context.Context, dnsAddrs []netip.Addr) (int, error) {
	if !t.alive.Load() {
		return 0, net.ErrClosed
	}
	udpCandidates := make([]string, 0, 2)
	seen := make(map[string]struct{}, 4)
	addUDP := func(ip netip.Addr) {
		if !ip.Is4() || len(udpCandidates) >= 2 {
			return
		}
		ep := net.JoinHostPort(ip.String(), "53")
		if _, ok := seen[ep]; !ok {
			seen[ep] = struct{}{}
			udpCandidates = append(udpCandidates, ep)
		}
	}
	for _, a := range dnsAddrs {
		addUDP(a)
	}
	addUDP(netip.MustParseAddr("1.1.1.1"))
	addUDP(netip.MustParseAddr("8.8.8.8"))

	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type probeRes struct {
		rtt int
		err error
	}
	resCh := make(chan probeRes, 2)
	udpDoneEarly := make(chan struct{})

	// Goroutine 1: primary UDP DNS ping (2 targets max, 1400ms per attempt).
	go func() {
		var lastErr error
		for _, ep := range udpCandidates {
			if probeCtx.Err() != nil {
				break
			}
			subTimeout := 1400 * time.Millisecond
			if dl, ok := probeCtx.Deadline(); ok {
				if rem := time.Until(dl); rem < subTimeout {
					subTimeout = rem
				}
			}
			if subTimeout < 300*time.Millisecond {
				break
			}
			pCtx, pCancel := context.WithTimeout(probeCtx, subTimeout)
			rtt, err := t.PingDNS(pCtx, ep)
			pCancel()
			if err == nil {
				resCh <- probeRes{rtt: rtt}
				return
			}
			lastErr = err
		}
		close(udpDoneEarly)
		if lastErr == nil {
			lastErr = context.DeadlineExceeded
		}
		resCh <- probeRes{err: lastErr}
	}()

	// Goroutine 2: staggered TCP SYN-ACK fallback (starts after 450ms or immediately if UDP fails).
	go func() {
		timer := time.NewTimer(450 * time.Millisecond)
		select {
		case <-probeCtx.Done():
			timer.Stop()
			resCh <- probeRes{err: probeCtx.Err()}
			return
		case <-udpDoneEarly:
			timer.Stop()
		case <-timer.C:
		}

		var lastErr error
		for _, tcpEp := range []string{"1.1.1.1:853", "8.8.8.8:53", "1.1.1.1:53"} {
			if probeCtx.Err() != nil {
				break
			}
			subTimeout := 1800 * time.Millisecond
			if dl, ok := probeCtx.Deadline(); ok {
				if rem := time.Until(dl); rem < subTimeout {
					subTimeout = rem
				}
			}
			if subTimeout < 350*time.Millisecond {
				break
			}
			tCtx, tCancel := context.WithTimeout(probeCtx, subTimeout)
			t0 := time.Now()
			c, derr := t.netStk.dialContext(tCtx, "tcp4", tcpEp)
			tCancel()
			if derr == nil && c != nil {
				_ = c.Close()
				ms := int(time.Since(t0).Milliseconds())
				if ms < 1 {
					ms = 1
				}
				resCh <- probeRes{rtt: ms}
				return
			}
			if derr != nil {
				lastErr = derr
			}
		}
		if lastErr == nil {
			lastErr = context.DeadlineExceeded
		}
		resCh <- probeRes{err: lastErr}
	}()

	var lastErr error
	for i := 0; i < 2; i++ {
		res := <-resCh
		if res.err == nil {
			cancel()
			return res.rtt, nil
		}
		lastErr = res.err
	}
	if lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	return 0, lastErr
}

// ProbeUDPOpenVPN verifies UDP OpenVPN server reachability and RTT using the universal DPI bypass.
func ProbeUDPOpenVPN(ctx context.Context, endpoint string, timeout time.Duration) (int, error) {
	ms, _, err := ProbeUDPOpenVPNAuto(ctx, endpoint, timeout, UDPDPIQuicPlain)
	return ms, err
}

// ProbeUDPOpenVPNAuto probes a UDP OpenVPN endpoint, returning RTT and the strategy that elicited a valid reply.
// It tries preferred first (defaulting to udp_quic_plain which works on SoftEther & vanilla OpenVPN 2.x),
// and if silent past ~55% of the timeout budget falls back to a distinct second strategy (udp_rand_keyid or
// udp_quic_plain) within the same total timeout budget so dead hosts never stall longer.
func ProbeUDPOpenVPNAuto(ctx context.Context, endpoint string, timeout time.Duration, preferred string) (int, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 1200 * time.Millisecond
	}
	first := NormalizeUDPDPIStrategy(preferred)
	second := UDPDPIRandKeyID
	if first == UDPDPIRandKeyID || first == UDPDPIQuicKeyID || first == UDPDPIStunPad || first == UDPDPIDtlsPad {
		second = UDPDPIQuicPlain
	} else if first == UDPDPIPlain {
		second = UDPDPIQuicPlain
	}

	totalDeadline := time.Now().Add(timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(totalDeadline) {
		totalDeadline = ctxDL
	}
	budget := time.Until(totalDeadline)
	if budget <= 0 {
		return 0, "", context.DeadlineExceeded
	}
	firstBudget := time.Duration(float64(budget) * 0.58)
	if firstBudget < 450*time.Millisecond {
		firstBudget = budget
	}
	ms, err := probeUDPSingleStrategy(ctx, endpoint, firstBudget, first)
	if err == nil {
		return ms, first, nil
	}
	if ctx.Err() != nil {
		return 0, "", ctx.Err()
	}
	rem := time.Until(totalDeadline)
	if rem < 350*time.Millisecond || second == first {
		return 0, "", err
	}
	ms2, err2 := probeUDPSingleStrategy(ctx, endpoint, rem, second)
	if err2 == nil {
		return ms2, second, nil
	}
	return 0, "", err2
}

func probeUDPSingleStrategy(ctx context.Context, endpoint string, timeout time.Duration, strategy string) (int, error) {
	d := net.Dialer{Timeout: timeout, Control: socketControl}
	conn, err := d.DialContext(ctx, "udp4", endpoint)
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	deadline := time.Now().Add(timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(deadline) {
		deadline = ctxDL
	}
	_ = conn.SetDeadline(deadline)

	if strategy != UDPDPIPlain {
		if err := sendUDPPrimingPackets(ctx, conn, strategy, 2*time.Millisecond, 25*time.Millisecond); err != nil {
			return 0, err
		}
	}

	var sid [8]byte
	_, _ = rand.Read(sid[:])
	var req []byte
	if strategy == UDPDPIQuicKeyID || strategy == UDPDPIRandKeyID {
		kid := randomNonZeroKeyID()
		req = buildPolymorphicHardReset(kid, sid[:], []byte{0, 0, 0, 0})
	} else {
		req = make([]byte, 14)
		req[0] = 7 << 3 // P_CONTROL_HARD_RESET_CLIENT_V2, key_id=0
		copy(req[1:9], sid[:])
	}

	start := time.Now()
	if _, err := conn.Write(req); err != nil {
		return 0, err
	}
	var resp [256]byte
	n, err := conn.Read(resp[:])
	if err != nil || n < 14 {
		if err == nil {
			err = errors.New("short udp openvpn reset reply")
		}
		return 0, err
	}
	opcode := resp[0] >> 3
	// Accept P_CONTROL_HARD_RESET_SERVER_V2 (8) or P_CONTROL_HARD_RESET_SERVER_V1 (2) or P_ACK_V1 (5).
	if opcode != 8 && opcode != 2 && opcode != 5 {
		return 0, fmt.Errorf("unexpected openvpn udp opcode %d", opcode)
	}
	ms := int(time.Since(start).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms, nil
}

// LookupHost resolves DNS inside the tunnel using its configured virtual DNS servers.
func (t *Tunnel) LookupHost(ctx context.Context, host string) ([]string, error) {
	if !t.alive.Load() {
		return nil, net.ErrClosed
	}
	return t.netStk.lookupHost(ctx, host)
}

// LookupIPv4Cached returns a non-expired cached IPv4 address resolved inside this tunnel (0ms).
func (t *Tunnel) LookupIPv4Cached(host string) ([4]byte, bool) {
	if t == nil || !t.alive.Load() || t.netStk == nil {
		return [4]byte{}, false
	}
	return t.netStk.lookupIPv4Cached(host)
}

// ID returns a unique monotonic identifier for this live tunnel instance (used by L3 NAT demux).
func (t *Tunnel) ID() uint64 { return t.id }

// LocalIP returns the tunnel IPv4 address assigned by the VPN server (typically 10.x.x.x).
func (t *Tunnel) LocalIP() string {
	return t.localIP.String()
}

// LocalIPv4 returns the tunnel IPv4 address as a 4-byte array.
func (t *Tunnel) LocalIPv4() [4]byte { return t.localIP.As4() }

// MTU returns the active inner tunnel MTU (1280 for OpenVPN, 1360 for SoftEther SSL-VPN).
func (t *Tunnel) MTU() int { return t.mtu }

// TransportTag returns `"udp"`, `"tcp"`, or `"se×N"` (for SoftEther SSL-VPN).
func (t *Tunnel) TransportTag() string { return t.transportTag }

// ProtocolBadge returns the short protocol badge for UI and telemetry (`"udp"`, `"tcp"`, `"se×N"`).
func (t *Tunnel) ProtocolBadge() string { return t.transportTag }

// TransportKind returns the canonical transport driver identifier (`"softether"` or `"openvpn"`).
func (t *Tunnel) TransportKind() string {
	if strings.HasPrefix(t.transportTag, "se") {
		return "softether"
	}
	return "openvpn"
}

// SetPowerIdle forwards screen-off/idle power hints to the underlying transport when supported.
func (t *Tunnel) SetPowerIdle(idle bool) {
	if t == nil || t.transport == nil {
		return
	}
	if pi, ok := t.transport.(interface{ SetPowerIdle(bool) }); ok {
		pi.SetPowerIdle(idle)
	}
}

// UDPAccelReady reports whether native SoftEther UDP Acceleration has passed bidirectional
// keepalive validation and is actively offloading frames right now (not merely negotiated).
func (t *Tunnel) UDPAccelReady() bool {
	if t == nil || t.transport == nil || !t.alive.Load() {
		return false
	}
	if ur, ok := t.transport.(interface{ UDPAccelReady() bool }); ok {
		return ur.UDPAccelReady()
	}
	return false
}

// UsedDPI returns the winning DPI/transport tag (e.g. `"se_multi4"`, `"udp_quic_plain"`, `"split3_2ms"`).
func (t *Tunnel) UsedDPI() string { return t.usedDPI }

// ActiveMultiTCP returns the current number of active parallel TCP channels (1..8 for SoftEther, 0 for OpenVPN).
func (t *Tunnel) ActiveMultiTCP() int {
	if t == nil || t.activeConns == nil {
		return 0
	}
	return int(t.activeConns.Load())
}

// RekeyRequested reports whether an inbound OpenVPN SOFT_RESET arrived while in-session rekey was disabled.
func (t *Tunnel) RekeyRequested() bool {
	return t != nil && t.rekeyReq != nil && t.rekeyReq.Load()
}

// SendRawIP injects an already-NATed raw IPv4 packet straight into the encrypted VPN transport,
// bypassing the tunnel's gVisor stack for L3 NAT Fast-Path streams.
func (t *Tunnel) SendRawIP(pkt []byte) bool {
	if t == nil || !t.alive.Load() || len(pkt) < 20 {
		return false
	}
	return t.writeTransport(pkt) == nil
}

// SetNATDemux registers a fast-path callback inspected for inbound IPv4 packets before gVisor.
func (t *Tunnel) SetNATDemux(fn func([]byte) bool) {
	if t == nil {
		return
	}
	if fn == nil {
		t.natDemux.Store(nil)
		return
	}
	t.natDemux.Store(&fn)
}

// Endpoint returns the volunteer server entry ip:port.
func (t *Tunnel) Endpoint() string {
	return t.endpoint
}

// Alive reports whether the tunnel packet pumps are still running.
func (t *Tunnel) Alive() bool {
	return t.alive.Load()
}

// Stats returns cumulative TX and RX bytes transferred through this tunnel.
func (t *Tunnel) Stats() (tx, rx uint64) {
	return t.txBytes.Load(), t.rxBytes.Load()
}

// Done is closed when the tunnel terminates.
func (t *Tunnel) Done() <-chan struct{} {
	return t.closedCh
}

// Close shuts down the VPN transport and gVisor netstack cleanly.
func (t *Tunnel) Close() error {
	t.closeOnce.Do(func() {
		t.alive.Store(false)
		t.natDemux.Store(nil)
		t.cancel()
		close(t.closedCh)
		t.netStk.close()
		if t.transport != nil {
			_ = t.transport.Close()
		}
	})
	return nil
}

type rxTrackDialer struct {
	inner      tunnel.SimpleDialer
	lastRxNano *atomic.Int64
	rekeyReq   *atomic.Bool
}

func (d *rxTrackDialer) DialContext(ctx context.Context, network, endpoint string) (net.Conn, error) {
	conn, err := d.inner.DialContext(ctx, network, endpoint)
	if err != nil {
		return nil, err
	}
	return &rxTrackConn{
		Conn:       conn,
		isTCP:      strings.HasPrefix(network, "tcp"),
		lastRxNano: d.lastRxNano,
		rekeyReq:   d.rekeyReq,
	}, nil
}

type rxTrackConn struct {
	net.Conn
	isTCP      bool
	lastRxNano *atomic.Int64
	rekeyReq   *atomic.Bool
	tcpHdr     [2]byte
	tcpHdrLen  int
	tcpRem     int
	tcpNeedOp  bool
}

func (c *rxTrackConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.lastRxNano.Store(time.Now().UnixNano())
		if c.isTCP {
			c.scanTCPOpcodes(b[:n])
		} else if !IsInSessionRekeyEnabled() && c.rekeyReq != nil && (b[0]>>3) == 3 {
			// P_CONTROL_SOFT_RESET_V1
			c.rekeyReq.Store(true)
		}
	}
	return n, err
}

func (c *rxTrackConn) scanTCPOpcodes(data []byte) {
	for i := 0; i < len(data); {
		if c.tcpRem == 0 {
			c.tcpHdr[c.tcpHdrLen] = data[i]
			c.tcpHdrLen++
			i++
			if c.tcpHdrLen == 2 {
				c.tcpRem = int(binary.BigEndian.Uint16(c.tcpHdr[:]))
				c.tcpHdrLen = 0
				c.tcpNeedOp = c.tcpRem > 0
			}
			continue
		}
		if c.tcpNeedOp {
			if !IsInSessionRekeyEnabled() && c.rekeyReq != nil && (data[i]>>3) == 3 {
				// P_CONTROL_SOFT_RESET_V1
				c.rekeyReq.Store(true)
			}
			c.tcpNeedOp = false
		}
		skip := c.tcpRem
		if rem := len(data) - i; rem < skip {
			skip = rem
		}
		c.tcpRem -= skip
		i += skip
	}
}

type dpiSplitDialer struct {
	inner      tunnel.SimpleDialer
	strategy   string
	splitDelay time.Duration
}

func (d *dpiSplitDialer) DialContext(ctx context.Context, network, endpoint string) (net.Conn, error) {
	conn, err := d.inner.DialContext(ctx, network, endpoint)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(network, "tcp") {
		return &dpiSplitConn{
			Conn:       conn,
			strategy:   d.strategy,
			splitDelay: d.splitDelay,
		}, nil
	}
	return conn, nil
}

type dpiSplitConn struct {
	net.Conn
	strategy   string
	splitDelay time.Duration
	writeMu    sync.Mutex
	writes     atomic.Uint32
}

func (c *dpiSplitConn) Write(b []byte) (int, error) {
	wNum := c.writes.Load()
	maxSplitWrites := uint32(1)
	if c.strategy == DPIStrategySplit2Multi {
		maxSplitWrites = 3
	}
	if wNum < maxSplitWrites {
		c.writeMu.Lock()
		cur := c.writes.Add(1)
		if cur <= maxSplitWrites && len(b) >= 4 {
			if tc, ok := c.Conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			delay := c.splitDelay
			if delay <= 0 {
				delay = time.Millisecond
			}
			switch c.strategy {
			case DPIStrategySplit2Multi:
				n1, err := c.Conn.Write(b[:2])
				if err != nil || n1 < 2 {
					c.writeMu.Unlock()
					return n1, err
				}
				time.Sleep(500 * time.Microsecond)
				n2, err := c.Conn.Write(b[2:])
				c.writeMu.Unlock()
				return n1 + n2, err
			case DPIStrategySplit1Tri:
				if len(b) >= 6 {
					n1, err := c.Conn.Write(b[:1])
					if err != nil || n1 < 1 {
						c.writeMu.Unlock()
						return n1, err
					}
					time.Sleep(delay)
					n2, err := c.Conn.Write(b[1:3])
					if err != nil || n2 < 2 {
						c.writeMu.Unlock()
						return n1 + n2, err
					}
					time.Sleep(delay)
					n3, err := c.Conn.Write(b[3:])
					c.writeMu.Unlock()
					return n1 + n2 + n3, err
				}
			}
			// Default DPIStrategySplit3Delay
			if len(b) >= 6 {
				n1, err := c.Conn.Write(b[:3])
				if err != nil || n1 < 3 {
					c.writeMu.Unlock()
					return n1, err
				}
				time.Sleep(delay)
				n2, err := c.Conn.Write(b[3:])
				c.writeMu.Unlock()
				return n1 + n2, err
			}
		}
		c.writeMu.Unlock()
	}
	return c.Conn.Write(b)
}

func hasTLSAuthOrCrypt(raw []byte) bool {
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		low := strings.ToLower(t)
		if strings.HasPrefix(low, "tls-auth") ||
			strings.HasPrefix(low, "tls-crypt") ||
			strings.HasPrefix(low, "<tls-auth>") ||
			strings.HasPrefix(low, "<tls-crypt>") ||
			strings.HasPrefix(low, "<tls-crypt-v2>") {
			return true
		}
	}
	return false
}

func randomNonZeroKeyID() uint8 {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return (b[0] % 7) + 1 // 1..7
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	if ctx == nil {
		time.Sleep(d)
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// buildFakeQUICInitial builds a QUIC v1 Initial-like UDP datagram (1200..1231B, RFC 9000 min >= 1200B,
// total IPv4+UDP 1228..1259B < 1280B to avoid fragmentation) with byte[9] >= 0x80 so SoftEther
// OvsParsePacket rejects it as NumAck > 4 and silently drops it without disturbing state.
func buildFakeQUICInitial() []byte {
	var sz [1]byte
	_, _ = rand.Read(sz[:])
	n := 1200 + int(sz[0]&0x1F)
	b := make([]byte, n)
	_, _ = rand.Read(b)
	b[0] = 0xC3 // Long header, Initial (OpenVPN opcode field 0x18 != P_DATA_V1)
	b[1], b[2], b[3], b[4] = 0x00, 0x00, 0x00, 0x01
	b[5] = 0x08 // DCID length = 8
	b[9] |= 0x80
	return b
}

// buildCompactRandomPriming builds a 64..159B high-entropy UDP datagram that cannot parse as OpenVPN
// P_DATA_V1 (opcode 6) or HARD_RESET (opcode 7) and sets byte[9] >= 0x80 (NumAck > 4).
func buildCompactRandomPriming() []byte {
	var sz [1]byte
	_, _ = rand.Read(sz[:])
	n := 64 + int(sz[0]%96)
	b := make([]byte, n)
	_, _ = rand.Read(b)
	op := b[0] >> 3
	if op == 6 || op == 7 || op == 4 || op == 5 || op == 3 || op == 9 {
		b[0] = 0x90 | (b[0] & 0x07) // opcode 18 (invalid in OpenVPN)
	}
	b[9] |= 0x80
	return b
}

// buildPolymorphicHardReset expands a 14B P_CONTROL_HARD_RESET_CLIENT_V2 with 2 random decoy ACKs
// (16 random bytes) and a random 64..143B trailing payload ignored by SoftEther OvsProcessRecvControlPacket.
// PacketID is preserved (0x00000000) to avoid SoftEther 4.x's 8-bit AckPacketId truncation bug.
func buildPolymorphicHardReset(keyID uint8, sid []byte, pid []byte) []byte {
	var sz [1]byte
	_, _ = rand.Read(sz[:])
	tailLen := 64 + int(sz[0]%80)
	// [1B op|kid][8B sid][1B numAck=2][8B fakeAckIDs][8B fakeRemoteSid][4B pid][tailLen random]
	out := make([]byte, 1+8+1+16+4+tailLen)
	out[0] = (7 << 3) | (keyID & 0x07)
	copy(out[1:9], sid)
	out[9] = 2
	_, _ = rand.Read(out[10:26])
	copy(out[26:30], pid)
	_, _ = rand.Read(out[30:])
	return out
}

func sendUDPPrimingPackets(ctx context.Context, conn net.Conn, strategy string, gap, after time.Duration) error {
	count := 3
	switch strategy {
	case UDPDPIRandPlain, UDPDPIRandKeyID, UDPDPIQuicBurst:
		count = 4
	case UDPDPIStunPad, UDPDPIDtlsPad:
		count = 3
	}
	for i := 0; i < count; i++ {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		var pkt []byte
		switch strategy {
		case UDPDPIRandPlain, UDPDPIRandKeyID:
			pkt = buildCompactRandomPriming()
		case UDPDPIStunPad:
			if IsDesyncUDPBlobsEnabled() {
				pkt = BuildFakeSTUNBinding()
			} else {
				pkt = buildFakeQUICInitial()
			}
		case UDPDPIDtlsPad:
			if IsDesyncUDPBlobsEnabled() {
				pkt = BuildFakeDTLSClientHello()
			} else {
				pkt = buildFakeQUICInitial()
			}
		case UDPDPIQuicBurst:
			if IsDesyncUDPBlobsEnabled() {
				pkt = BuildFakeQUICBurst()
			} else {
				pkt = buildFakeQUICInitial()
			}
		default:
			pkt = buildFakeQUICInitial()
		}
		if _, err := conn.Write(pkt); err != nil {
			return err
		}
		if i+1 < count {
			if err := sleepWithContext(ctx, gap); err != nil {
				return err
			}
		}
	}
	return sleepWithContext(ctx, after)
}

type udpDPIDialer struct {
	inner      tunnel.SimpleDialer
	strategy   string
	primeGap   time.Duration
	afterPrime time.Duration
}

func (d *udpDPIDialer) DialContext(ctx context.Context, network, endpoint string) (net.Conn, error) {
	conn, err := d.inner.DialContext(ctx, network, endpoint)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(network, "udp") && d.strategy != UDPDPIPlain {
		return &udpPrimingConn{
			Conn:       conn,
			dialCtx:    ctx,
			strategy:   d.strategy,
			primeGap:   d.primeGap,
			afterPrime: d.afterPrime,
		}, nil
	}
	return conn, nil
}

type udpPrimingConn struct {
	net.Conn
	dialCtx    context.Context
	strategy   string
	primeGap   time.Duration
	afterPrime time.Duration
	primed     atomic.Bool
	primeMu    sync.Mutex
}

func (c *udpPrimingConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if !c.primed.Load() {
		c.primeMu.Lock()
		if !c.primed.Load() {
			if err := sendUDPPrimingPackets(c.dialCtx, c.Conn, c.strategy, c.primeGap, c.afterPrime); err != nil {
				c.primeMu.Unlock()
				return 0, err
			}
			c.dialCtx = nil // release handshake context reference once priming completes
			c.primed.Store(true)
		}
		c.primeMu.Unlock()
	}
	if (c.strategy == UDPDPIQuicKeyID || c.strategy == UDPDPIRandKeyID) &&
		len(b) == 14 && (b[0]>>3) == 7 && b[9] == 0 {
		poly := buildPolymorphicHardReset(b[0]&0x07, b[1:9], b[10:14])
		if _, err := c.Conn.Write(poly); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	return c.Conn.Write(b)
}
