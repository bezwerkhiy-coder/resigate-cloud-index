package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"resigate/core/internal/netbridge"
	"resigate/core/internal/pool"
	"resigate/core/internal/split"
)

// Gateway serves the unified local proxy (default 127.0.0.1:17890, or 0.0.0.0:17890 for LAN share)
// supporting HTTP, HTTPS CONNECT, SOCKS5, and /proxy.pac auto-config, with Split-Tunnel routing,
// multipath load balancing, Kill Switch enforcement, and hedged first-packet failover.
type Gateway struct {
	pool                 *pool.Pool
	router               *split.Router
	classifier           *split.FlowProfileCache
	blockCache           atomic.Pointer[split.DomainBlockCache]
	killSwitch           atomic.Bool
	earlyByteFailover    atomic.Bool
	dpiDirectFastLane    atomic.Bool
	sanitizeProxyHeaders atomic.Bool
	directDNS            atomic.Value // string
	lbMode               atomic.Value // string
	netProfile           atomic.Value // "tv" | "wifi" | "cellular"
	onLog        func(level, component, msg string)
	onYT         func(host string)
	lastYTNotify atomic.Int64
	lastKSLogSec atomic.Int64
	ksSuppressed atomic.Uint64

	mu         sync.Mutex
	ln         net.Listener
	listenAddr string
	closed     bool
	ctx        context.Context
	cancel     context.CancelFunc

	activeConns  atomic.Int64
	directConns  atomic.Uint64
	proxyConns   atomic.Uint64
	blockedConns atomic.Uint64
	hedgedWins   atomic.Uint64

	streamMu     sync.Mutex
	activeStreams map[*trackedStream]struct{}
}

type trackedStream struct {
	slotIdx  int
	isYT     bool
	client   net.Conn
	upstream net.Conn
}

// Config configures the unified local gateway.
type Config struct {
	Pool            *pool.Pool
	Router          *split.Router
	KillSwitch      bool
	LoadBalanceMode string
	OnLog           func(level, component, msg string)
	OnYouTubeHost   func(host string)
}

// New constructs a Gateway instance.
func New(cfg Config) *Gateway {
	ctx, cancel := context.WithCancel(context.Background())
	g := &Gateway{
		pool:          cfg.Pool,
		router:        cfg.Router,
		classifier:    split.NewFlowProfileCache(),
		onLog:         cfg.OnLog,
		onYT:          cfg.OnYouTubeHost,
		activeStreams: make(map[*trackedStream]struct{}),
		ctx:           ctx,
		cancel:        cancel,
	}
	g.killSwitch.Store(cfg.KillSwitch)
	g.earlyByteFailover.Store(true)
	g.dpiDirectFastLane.Store(false)
	g.sanitizeProxyHeaders.Store(true)
	g.directDNS.Store("")
	mode := cfg.LoadBalanceMode
	if mode == "" {
		mode = split.LoadBalanceBalanced
	}
	g.lbMode.Store(mode)
	g.netProfile.Store("wifi")
	return g
}

func (g *Gateway) logf(level, format string, args ...any) {
	if g.onLog != nil {
		g.onLog(level, "gateway", fmt.Sprintf(format, args...))
	}
}

// SetKillSwitch toggles kill switch enforcement (block proxied traffic when 0 slots are healthy).
func (g *Gateway) SetKillSwitch(enabled bool) {
	g.killSwitch.Store(enabled)
}

// SetFeatureFlags atomically updates Early-Byte Failover, optional DPI-Direct (TCP MSG_OOB),
// and the underlying network's IPv4 DNS server used for direct resolution of FakeIPs.
func (g *Gateway) SetFeatureFlags(earlyByteFailover, dpiDirectFastLane bool, directDNS string) {
	g.earlyByteFailover.Store(earlyByteFailover)
	g.dpiDirectFastLane.Store(dpiDirectFastLane)
	g.directDNS.Store(strings.TrimSpace(directDNS))
}

// SetSanitizeProxyHeaders toggles stripping of proxy-revealing HTTP headers (Via, X-Forwarded-For, etc.).
func (g *Gateway) SetSanitizeProxyHeaders(enabled bool) {
	if g != nil {
		g.sanitizeProxyHeaders.Store(enabled)
	}
}

// SetBlockCache wires the optional 2-step DomainBlockCache (off by default) into gateway routing.
func (g *Gateway) SetBlockCache(bc *split.DomainBlockCache) {
	if g != nil {
		g.blockCache.Store(bc)
	}
}

// Classifier returns the gateway's shared FlowProfileCache for L3/TUN flow coordination.
func (g *Gateway) Classifier() *split.FlowProfileCache {
	if g == nil {
		return nil
	}
	return g.classifier
}

// SanitizeHTTPProxyHeaders removes HTTP headers that leak local proxy usage or client IP addresses.
func SanitizeHTTPProxyHeaders(h http.Header) {
	if h == nil {
		return
	}
	for _, k := range []string{
		"Proxy-Connection",
		"Proxy-Authorization",
		"Via",
		"X-Forwarded-For",
		"X-Forwarded-Host",
		"X-Forwarded-Proto",
		"Forwarded",
		"X-Real-IP",
		"Client-IP",
		"True-Client-IP",
	} {
		h.Del(k)
	}
}

// IsDPIDirectEnabled reports whether the optional direct TCP MSG_OOB fast lane is currently ON.
func (g *Gateway) IsDPIDirectEnabled() bool {
	return g != nil && g.dpiDirectFastLane.Load()
}

func isFakeIPTarget(hostOrAddr string) bool {
	h := strings.TrimSpace(hostOrAddr)
	if sh, _, err := net.SplitHostPort(h); err == nil {
		h = sh
	}
	a, err := netip.ParseAddr(strings.Trim(h, "[]"))
	if err != nil || !a.Unmap().Is4() {
		return false
	}
	b := a.Unmap().As4()
	return b[0] == 198 && (b[1] == 18 || b[1] == 19)
}

func (g *Gateway) resolveDirectTarget(ctx context.Context, host, targetAddr string) (string, bool) {
	if !isFakeIPTarget(targetAddr) {
		return targetAddr, true
	}
	cleanHost := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if cleanHost == "" || net.ParseIP(cleanHost) != nil {
		return "", false
	}
	_, port, err := net.SplitHostPort(targetAddr)
	if err != nil || port == "" {
		return "", false
	}
	dnsSrv, _ := g.directDNS.Load().(string)
	if ip, ok := resolveIPv4UDPDirect(ctx, cleanHost, dnsSrv, 1500*time.Millisecond); ok {
		return net.JoinHostPort(ip.String(), port), true
	}
	return net.JoinHostPort(cleanHost, port), true
}

// SetLoadBalanceMode updates multipath vs sticky balancing mode live without restarting active streams.
func (g *Gateway) SetLoadBalanceMode(mode string) {
	if mode == "" {
		mode = split.LoadBalanceBalanced
	}
	g.lbMode.Store(mode)
}

// SetNetworkProfile adapts hedged dial stagger timeout for TV (fast), Wi-Fi, or Cellular (RTT-tolerant).
func (g *Gateway) SetNetworkProfile(profile string) {
	if profile == "" {
		profile = "wifi"
	}
	g.netProfile.Store(profile)
}

func (g *Gateway) hedgeDelayForTarget(host, dstIP string, cls split.TrafficClass) time.Duration {
	prof, _ := g.netProfile.Load().(string)
	isTG := cls == split.ClassSocialBurst || split.IsTelegramIP(dstIP) || strings.Contains(strings.ToLower(host), "telegram")
	if isTG {
		switch prof {
		case "tv":
			return 260 * time.Millisecond
		case "cellular":
			return 420 * time.Millisecond
		default:
			return 350 * time.Millisecond
		}
	}
	if cls == split.ClassVideoStream || cls == split.ClassBulkDownload || split.IsMediaOrBulkHost(host) {
		switch prof {
		case "tv":
			return 360 * time.Millisecond
		case "cellular":
			return 620 * time.Millisecond
		default:
			return 420 * time.Millisecond
		}
	}
	switch prof {
	case "tv":
		return 520 * time.Millisecond
	case "cellular":
		return 900 * time.Millisecond
	default:
		return 650 * time.Millisecond
	}
}

// RecordBlocked increments blocked connection/DNS counters for telemetry.
func (g *Gateway) RecordBlocked() {
	g.blockedConns.Add(1)
}

// HedgedWins returns total slow/stalled streams rescued by staggered multi-slot hedged racing.
func (g *Gateway) HedgedWins() uint64 {
	return g.hedgedWins.Load()
}

// IsLANIP returns true for loopback, RFC1918 private, CGNAT (100.64/10), link-local,
// and IPv6 ULA addresses, rejecting public WAN peers when LAN share binds 0.0.0.0.
func IsLANIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 127 { // loopback
			return true
		}
		if v4[0] == 10 { // 10.0.0.0/8
			return true
		}
		if v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31 { // 172.16.0.0/12
			return true
		}
		if v4[0] == 192 && v4[1] == 168 { // 192.168.0.0/16
			return true
		}
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 { // 100.64.0.0/10 (hotspot/CGNAT/Tailscale)
			return true
		}
		if v4[0] == 169 && v4[1] == 254 { // link-local
			return true
		}
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate() {
		return true
	}
	return len(ip) == net.IPv6len && (ip[0]&0xfe) == 0xfc // fc00::/7 ULA
}

// IsLANAddr verifies that a net.Addr belongs to localhost or a local LAN subnet.
func IsLANAddr(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		return IsLANIP(a.IP)
	case *net.UDPAddr:
		return IsLANIP(a.IP)
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			host = addr.String()
		}
		return IsLANIP(net.ParseIP(host))
	}
}

// ListenAndServe binds the unified gateway listener (e.g. 127.0.0.1:17890 or 0.0.0.0:17890).
func (g *Gateway) ListenAndServe(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	g.mu.Lock()
	if g.ln != nil {
		_ = g.ln.Close()
	}
	g.ln = ln
	g.listenAddr = ln.Addr().String()
	g.closed = false
	g.mu.Unlock()

	g.logf("INFO", "unified HTTP/SOCKS5 gateway listening on %s", g.listenAddr)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if !IsLANAddr(conn.RemoteAddr()) {
				g.logf("WARN", "отклонён внешний WAN-клиент на прокси: %v", conn.RemoteAddr())
				_ = conn.Close()
				continue
			}
			go g.handleClient(conn, -1) // -1 = use split-tunnel + multi-slot failover pool
		}
	}()
	return nil
}

// ServeSingleSlot serves a dedicated per-slot HTTP/SOCKS5 proxy on 127.0.0.1:17891..17898.
func (g *Gateway) ServeSingleSlot(ln net.Listener, slotIdx int) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go g.handleClient(conn, slotIdx)
	}
}

// ListenAddr returns the active bound address.
func (g *Gateway) ListenAddr() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.listenAddr
}

// Stats returns live gateway connection counters.
func (g *Gateway) Stats() (active int64, proxied, direct, blocked uint64) {
	return g.activeConns.Load(), g.proxyConns.Load(), g.directConns.Load(), g.blockedConns.Load()
}

// Close closes the gateway listener.
func (g *Gateway) Close() error {
	if g.cancel != nil {
		g.cancel()
	}
	g.mu.Lock()
	g.closed = true
	ln := g.ln
	g.ln = nil
	g.mu.Unlock()
	g.CloseAllConns()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (g *Gateway) trackStream(slotIdx int, isYT bool, client, upstream net.Conn) *trackedStream {
	ts := &trackedStream{slotIdx: slotIdx, isYT: isYT, client: client, upstream: upstream}
	g.streamMu.Lock()
	if g.activeStreams != nil {
		g.activeStreams[ts] = struct{}{}
	}
	g.streamMu.Unlock()
	return ts
}

func (g *Gateway) untrackStream(ts *trackedStream) {
	if ts == nil {
		return
	}
	g.streamMu.Lock()
	delete(g.activeStreams, ts)
	g.streamMu.Unlock()
}

func closeTrackedPair(ts *trackedStream) {
	now := time.Now()
	if ts.client != nil {
		_ = ts.client.SetDeadline(now)
		_ = ts.client.Close()
	}
	if ts.upstream != nil {
		_ = ts.upstream.SetDeadline(now)
		_ = ts.upstream.Close()
	}
}

// CloseSlotConns aborts active proxied flows on slotIdx so apps reconnect immediately on slot eviction/switch.
func (g *Gateway) CloseSlotConns(slotIdx int) {
	g.streamMu.Lock()
	var victims []*trackedStream
	for ts := range g.activeStreams {
		if ts.slotIdx == slotIdx {
			victims = append(victims, ts)
			delete(g.activeStreams, ts)
		}
	}
	g.streamMu.Unlock()
	for _, ts := range victims {
		closeTrackedPair(ts)
	}
}

// CloseYouTubeNonShadowConns resets sticky Cronet HTTP/2 sockets opened on non-shadow slots
// so the YouTube app immediately reconnects through a newly verified ad-free Shadow YouTube tunnel.
func (g *Gateway) CloseYouTubeNonShadowConns() {
	g.streamMu.Lock()
	var victims []*trackedStream
	for ts := range g.activeStreams {
		if ts.isYT && ts.slotIdx != pool.ShadowSlotIndex {
			victims = append(victims, ts)
			delete(g.activeStreams, ts)
		}
	}
	g.streamMu.Unlock()
	for _, ts := range victims {
		closeTrackedPair(ts)
	}
	if len(victims) > 0 {
		g.logf("INFO", "сброшено %d старых YouTube-сокетов для мгновенного перехода на теневой пул", len(victims))
	}
}

// CloseAllConns closes all live proxied streams immediately during engine shutdown.
func (g *Gateway) CloseAllConns() {
	g.streamMu.Lock()
	var victims []*trackedStream
	for ts := range g.activeStreams {
		victims = append(victims, ts)
	}
	clear(g.activeStreams)
	g.streamMu.Unlock()
	for _, ts := range victims {
		closeTrackedPair(ts)
	}
}

func (g *Gateway) handleClient(conn net.Conn, pinnedSlot int) {
	g.activeConns.Add(1)
	defer g.activeConns.Add(-1)
	defer conn.Close()

	br := bufio.NewReaderSize(conn, 16*1024)
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	firstByte, err := br.Peek(1)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	if firstByte[0] == 0x05 {
		g.handleSOCKS5(conn, br, pinnedSlot)
		return
	}
	g.handleHTTP(conn, br, pinnedSlot)
}

func (g *Gateway) handleSOCKS5(conn net.Conn, br *bufio.Reader, pinnedSlot int) {
	// Greeting: VER(1) NMETHODS(1) METHODS(N)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Accept NO AUTH (0x00)
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER(1) CMD(1) RSV(1) ATYP(1)
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 0x05 {
		return
	}
	if req[1] != 0x01 { // Only CONNECT supported over TCP
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03: // Domain
		lb, err := br.ReadByte()
		if err != nil {
			return
		}
		dom := make([]byte, int(lb))
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf))
	target := net.JoinHostPort(host, strconv.Itoa(port))

	// Evaluate policy BEFORE sending SOCKS5 0x00 success so blocked/KillSwitch targets fail cleanly.
	if pinnedSlot < 0 {
		action := split.ActionProxy
		if g.router != nil {
			action = g.router.Decide(host, "")
		}
		if action == split.ActionBlock {
			g.blockedConns.Add(1)
			_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) // Connection not allowed by ruleset
			return
		}
		if action == split.ActionProxy && g.killSwitch.Load() && len(g.pool.OrderedHealthySlots()) == 0 {
			g.blockedConns.Add(1)
			_, _ = conn.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) // Network unreachable (Kill Switch)
			return
		}
	}

	// Reply success immediately so client sends its first packet (TLS ClientHello / HTTP)
	// enabling transparent first-packet buffering failover!
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	g.RelayStreamWithFailover(g.ctx, conn, br, host, "", target, pinnedSlot, nil)
}

func (g *Gateway) handleHTTP(conn net.Conn, br *bufio.Reader, pinnedSlot int) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if req.Method == http.MethodGet && !req.URL.IsAbs() && (req.URL.Path == "/proxy.pac" || req.URL.Path == "/wpad.dat") {
		g.serveProxyPAC(conn, req)
		return
	}

	if req.Method == http.MethodConnect {
		target := req.Host
		host, _, splitErr := net.SplitHostPort(target)
		if splitErr != nil {
			host = target
			target = net.JoinHostPort(host, "443")
		}
		// Reject blocked / KillSwitch-halted hosts BEFORE acknowledging 200 Connection Established.
		if pinnedSlot < 0 {
			action := split.ActionProxy
			if g.router != nil {
				action = g.router.Decide(host, "")
			}
			if action == split.ActionBlock {
				g.blockedConns.Add(1)
				_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
				return
			}
			if action == split.ActionProxy && g.killSwitch.Load() && len(g.pool.OrderedHealthySlots()) == 0 {
				g.blockedConns.Add(1)
				_, _ = conn.Write([]byte("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
				return
			}
		}
		// Respond 200 Connection Established so client immediately transmits TLS ClientHello,
		// which we buffer and replay transparently across failover slots if primary fails.
		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		g.RelayStreamWithFailover(g.ctx, conn, br, host, "", target, pinnedSlot, nil)
		return
	}

	// Plain HTTP proxy request: serialize request bytes as firstPacket so failover can replay it!
	target := req.Host
	if target == "" {
		target = req.URL.Host
	}
	host, _, splitErr := net.SplitHostPort(target)
	if splitErr != nil {
		host = target
		target = net.JoinHostPort(host, "80")
	}

	// Normalize absolute URI to origin-form for upstream server.
	req.RequestURI = ""
	if g.sanitizeProxyHeaders.Load() {
		SanitizeHTTPProxyHeaders(req.Header)
	} else {
		req.Header.Del("Proxy-Connection")
	}
	var reqBuf bytes.Buffer
	if err := req.Write(&reqBuf); err != nil {
		return
	}
	g.RelayStreamWithFailover(g.ctx, conn, br, host, "", target, pinnedSlot, reqBuf.Bytes())
}

// RelayStreamWithFailover routes a bidirectional TCP stream (from HTTP/SOCKS5 or Android TUN)
// according to split-tunnel rules. For proxied streams, it buffers the initial client payload
// (e.g., TLS ClientHello or HTTP request) and replays it transparently across backup slots
// if the primary residential volunteer drops or stalls before responding.
func (g *Gateway) RelayStreamWithFailover(
	ctx context.Context,
	client net.Conn,
	clientReader io.Reader,
	host string,
	dstIP string,
	targetAddr string,
	pinnedSlot int,
	preBuffered []byte,
) bool {
	return g.relayStream(ctx, client, clientReader, host, dstIP, targetAddr, pinnedSlot, preBuffered, false)
}

// RelayStreamWithFailoverAuthoritative behaves like RelayStreamWithFailover while marking `host`
// as authoritative (e.g. mapped 1:1 from TUN FakeIP `198.18.0.0/15`, never a shared-CDN rDNS guess).
func (g *Gateway) RelayStreamWithFailoverAuthoritative(
	ctx context.Context,
	client net.Conn,
	clientReader io.Reader,
	host string,
	dstIP string,
	targetAddr string,
	pinnedSlot int,
	preBuffered []byte,
) bool {
	return g.relayStream(ctx, client, clientReader, host, dstIP, targetAddr, pinnedSlot, preBuffered, true)
}

func (g *Gateway) relayStream(
	ctx context.Context,
	client net.Conn,
	clientReader io.Reader,
	host string,
	dstIP string,
	targetAddr string,
	pinnedSlot int,
	preBuffered []byte,
	hostFromFakeIP bool,
) bool {
	if clientReader == nil {
		clientReader = client
	}

	// Capture initial client payload (first packet) if not already provided.
	// 200ms window catches local TUN/loopback TLS ClientHello & MTProto init (arriving in 1-10ms)
	// without stalling pre-warmed Telegram media sockets or server-speaks-first protocols.
	// When a post-quantum TLS ClientHello (e.g. X25519MLKEM768 ~1.8KB) spans 2 TUN segments,
	// read the remaining bytes of that single TLS handshake record so SNI extraction and
	// upstream ServerHello verification never deadlock on a truncated half-ClientHello.
	firstPacket := preBuffered
	if len(firstPacket) == 0 {
		var ok bool
		firstPacket, ok = readInitialClientPayload(client, clientReader, 200*time.Millisecond, 150*time.Millisecond)
		if !ok {
			return false
		}
	}

	// Track whether `host` came directly from the protocol target / FakeIP / TLS SNI / HTTP Host
	// rather than only from reverse-DNS IP cache (shared Google/CDN anycast VIPs).
	cleanInitialHost := strings.TrimSuffix(strings.TrimSpace(host), ".")
	authoritativeHost := (hostFromFakeIP || !isIPTarget(targetAddr)) && cleanInitialHost != "" && net.ParseIP(cleanInitialHost) == nil

	// Enhance domain detection from first packet (TLS SNI / HTTP Host) for raw TUN connections.
	// Prefer authoritative TLS SNI over reverse-DNS IP cache when both are present.
	if len(firstPacket) > 0 {
		if sni := split.ExtractTLSSNI(firstPacket); sni != "" {
			host = sni
			authoritativeHost = true
		} else if host == "" {
			if h := split.ExtractHTTPHost(firstPacket); h != "" {
				host = h
				authoritativeHost = true
			}
		}
	}

	// Guard against stale unresolved FakeIP (198.18.0.0/15) without SNI/HTTP Host.
	if isFakeIPTarget(targetAddr) && (strings.TrimSpace(host) == "" || net.ParseIP(strings.TrimSuffix(strings.TrimSpace(host), ".")) != nil) {
		return false
	}

	// Decide routing policy (unless pinned directly to a single slot port 17891..17898).
	action := split.ActionProxy
	if pinnedSlot < 0 && g.router != nil {
		action = g.router.Decide(host, dstIP)
	}

	switch action {
	case split.ActionBlock:
		g.blockedConns.Add(1)
		return false
	case split.ActionDirect:
		dialAddr, ok := g.resolveDirectTarget(ctx, host, targetAddr)
		if !ok {
			return false
		}
		g.directConns.Add(1)
		d := net.Dialer{Timeout: 8 * time.Second, KeepAlive: 20 * time.Second}
		up, err := d.DialContext(ctx, "tcp", dialAddr)
		if err != nil {
			return false
		}
		defer up.Close()
		if len(firstPacket) > 0 {
			if _, err := up.Write(firstPacket); err != nil {
				return false
			}
		}
		pipeBidirectional(ctx, client, clientReader, up)
		return true
	}

	// Stage 3 (optional, default OFF): DPI-Direct fast lane via ResiDPI userspace desync
	// for empirically vetted non-Cloudflare HTTPS hosts. Strictly disabled for YouTube (handled only
	// by "ideal country" shadow/pool routing) and in Global / Multi-Hop privacy modes!
	if g.dpiDirectFastLane.Load() && pinnedSlot < 0 &&
		!split.IsYouTubeHost(host) &&
		!g.pool.MultiHopEnabled() &&
		(g.router == nil || g.router.Mode() != split.ModeGlobal) &&
		authoritativeHost && split.IsTLSClientHello(firstPacket) && !isIncompleteTLSRecord(firstPacket) {
		if _, pStr, perr := net.SplitHostPort(targetAddr); perr == nil {
			if portNum, aerr := strconv.Atoi(pStr); aerr == nil && portNum == 443 {
				directDNS, _ := g.directDNS.Load().(string)
				if up, firstResp, usedStrat := tryConnectDPIDirect(ctx, host, portNum, firstPacket, directDNS); up != nil {
					g.directConns.Add(1)
					defer up.Close()
					if len(firstResp) > 0 {
						if _, werr := client.Write(firstResp); werr != nil {
							return true
						}
					}
					pipeDPIDirectMonitored(ctx, client, clientReader, up, host, usedStrat, len(firstResp))
					return true
				}
			}
		}
	}

	// Stage 2.2 (opt-in beta, OFF by default): DomainBlockCache 2-step direct auto-bypass.
	// Strictly disabled in Global / Multi-Hop modes and skipped for sensitive/preset domains.
	bc := g.blockCache.Load()
	if bc != nil && pinnedSlot < 0 && authoritativeHost &&
		bc.IsProbeEligible(host, g.router, g.pool.MultiHopEnabled()) {
		verdict := bc.Lookup(host)
		if verdict == split.BlockUnknown {
			directDNS, _ := g.directDNS.Load().(string)
			stepARes := split.ProbeDirectFast(ctx, host, targetAddr, func(pCtx context.Context, h string) (string, error) {
				ip, ok := resolveIPv4UDPDirect(pCtx, h, directDNS, 800*time.Millisecond)
				if !ok {
					return "", errors.New("dns miss")
				}
				return ip.String(), nil
			}, nil)
			if stepARes == split.BlockNeedsVPN {
				bc.MarkNeedsVPN(host)
				verdict = split.BlockNeedsVPN
			}
		}
		if verdict != split.BlockNeedsVPN {
			if dialAddr, ok := g.resolveDirectTarget(ctx, host, targetAddr); ok {
				d := net.Dialer{Timeout: 3500 * time.Millisecond, KeepAlive: 20 * time.Second}
				if up, err := d.DialContext(ctx, "tcp", dialAddr); err == nil {
					g.directConns.Add(1)
					defer up.Close()
					if len(firstPacket) > 0 {
						if _, werr := up.Write(firstPacket); werr != nil {
							bc.MarkNeedsVPN(host)
							goto proxyFlow
						}
					}
					rxB, _, _ := pipeBidirectionalCounted(ctx, client, clientReader, up)
					stalled := rxB >= 10*1024 && rxB <= 48*1024
					bc.RecordDirectTransfer(host, uint64(rxB), stalled)
					return true
				}
				bc.MarkNeedsVPN(host)
			}
		}
	}

proxyFlow:
	g.proxyConns.Add(1)

	if g.onYT != nil && host != "" && split.IsYouTubeHost(host) {
		now := time.Now().Unix()
		prev := g.lastYTNotify.Load()
		if now-prev >= 10 && g.lastYTNotify.CompareAndSwap(prev, now) {
			go g.onYT(host)
		}
	}

	var dstPortNum uint16
	if _, pStr, perr := net.SplitHostPort(targetAddr); perr == nil {
		if pn, aerr := strconv.Atoi(pStr); aerr == nil && pn > 0 && pn <= 65535 {
			dstPortNum = uint16(pn)
		}
	}
	flowClass := split.ClassDefault
	if g.classifier != nil {
		targetForCls := host
		if targetForCls == "" {
			targetForCls = dstIP
		}
		flowClass = g.classifier.Classify(targetForCls, dstPortNum, false)
	}
	if flowClass == split.ClassDefault && dstIP != "" {
		if pkg := netbridge.LookupRecentIPPackage(dstIP); pkg != "" {
			if ac := split.ClassifyApp(pkg, false); ac != split.ClassDefault {
				flowClass = ac
			}
		}
	}

	lbMode, _ := g.lbMode.Load().(string)
	if lbMode == "" {
		lbMode = split.LoadBalanceBalanced
	}

	var slotOrder []int
	if pinnedSlot >= 0 {
		slotOrder = []int{pinnedSlot}
	} else {
		hostOrIP := host
		if hostOrIP == "" {
			hostOrIP = dstIP
		}
		slotOrder = g.pool.OrderedSlotsForClass(hostOrIP, flowClass, lbMode)
	}

	if len(slotOrder) == 0 {
		if g.killSwitch.Load() {
			g.blockedConns.Add(1)
			g.logKillSwitchBlocked(targetAddr)
			return false
		}
		// Kill switch off -> direct fallback (resolve FakeIP if needed)
		dialAddr, ok := g.resolveDirectTarget(ctx, host, targetAddr)
		if !ok {
			return false
		}
		d := net.Dialer{Timeout: 8 * time.Second}
		up, err := d.DialContext(ctx, "tcp", dialAddr)
		if err != nil {
			return false
		}
		defer up.Close()
		if len(firstPacket) > 0 {
			_, _ = up.Write(firstPacket)
		}
		pipeBidirectional(ctx, client, clientReader, up)
		return true
	}

	// Transparent hedged + sequential failover loop across healthy slots (up to 4 slots).
	// For Shadow YouTube streams, prevent cascading across foreign main slots on regional CDN/edge
	// IP literals (googlevideo/media shards or IP literals without authoritative TLS SNI), and cap
	// authoritative YouTube API/control domains to at most 1 backup slot re-resolved by SNI.
	isBackupAdFree := len(slotOrder) > 1 && slotOrder[0] == pool.ShadowSlotIndex && g.pool != nil && g.pool.IsSlotAdFreeYouTube(slotOrder[1])
	slotOrder = limitShadowSlotOrderWithCheck(slotOrder, host, targetAddr, authoritativeHost, isBackupAdFree)
	maxAttempts := len(slotOrder)
	if maxAttempts > 4 {
		maxAttempts = 4
	}

	allowHedge := shouldHedgeSlotOrder(pinnedSlot, lbMode, slotOrder) &&
		!split.IsYouTubeHost(host) &&
		!isIncompleteTLSRecord(firstPacket) &&
		split.IsIdempotentEarlyPayload(firstPacket)
	dialT0 := time.Now()
	upstream, initialReply, usedSlot := g.dialFirstWorkingSlot(ctx, slotOrder[:maxAttempts], host, targetAddr, firstPacket, allowHedge, g.hedgeDelayForTarget(host, dstIP, flowClass))

	if upstream == nil {
		return false
	}
	if usedSlot >= 0 {
		g.pool.RecordDialOutcome(usedSlot, true, int(time.Since(dialT0).Milliseconds()))
		g.pool.RecordSuccess(usedSlot)
		g.pool.BeginStream(usedSlot)
		defer g.pool.EndStream(usedSlot)
		if flowClass != split.ClassDefault {
			g.pool.RecordAdaptation(flowClass, usedSlot)
		}
	}
	var promotedVideo atomic.Bool
	var promotedBulk atomic.Bool
	if usedSlot >= 0 {
		if flowClass == split.ClassVideoStream {
			promotedVideo.Store(true)
			g.pool.BeginVideoStream(usedSlot)
		} else if flowClass == split.ClassBulkDownload {
			promotedBulk.Store(true)
			g.pool.MarkSlotBulk(usedSlot, true)
		}
		defer func(sIdx int) {
			if promotedVideo.Load() {
				g.pool.EndVideoStream(sIdx)
			}
			if promotedBulk.Load() {
				g.pool.MarkSlotBulk(sIdx, false)
			}
		}(usedSlot)
	}
	if flowClass == split.ClassSocialBurst || flowClass == split.ClassVoiceGame {
		setTCPNoDelay(client, true)
		setTCPNoDelay(upstream, true)
	}
	defer upstream.Close()
	isYTFlow := host != "" && split.IsYouTubeHost(host)
	tracked := g.trackStream(usedSlot, isYTFlow, client, upstream)
	defer g.untrackStream(tracked)

	if len(initialReply) > 0 {
		if _, err := client.Write(initialReply); err != nil {
			return true
		}
	}

	startedAt := time.Now()
	rxB, txB, _ := g.pipeBidirectionalAdaptive(
		ctx, client, clientReader, upstream,
		host, usedSlot, flowClass, &promotedVideo, &promotedBulk,
		int64(len(initialReply)), int64(len(firstPacket)), startedAt,
	)
	if g.classifier != nil && host != "" {
		g.classifier.RecordTransferCompleted(host, uint64(rxB)+uint64(len(initialReply)), uint64(txB)+uint64(len(firstPacket)), time.Since(startedAt))
	}
	return true
}

var relayBufPool16K = sync.Pool{
	New: func() any {
		b := make([]byte, 16*1024)
		return &b
	},
}

var relayBufPool64K = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

var relayBufPool128K = sync.Pool{
	New: func() any {
		b := make([]byte, 128*1024)
		return &b
	},
}

var handshakeBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 16*1024)
		return &b
	},
}

func setTCPNoDelay(c net.Conn, noDelay bool) {
	if tc, ok := c.(interface{ SetNoDelay(bool) error }); ok {
		_ = tc.SetNoDelay(noDelay)
	}
}

func relayPoolForClass(cls split.TrafficClass) *sync.Pool {
	switch cls {
	case split.ClassSocialBurst, split.ClassVoiceGame:
		// 16 KB tight interactive buffers cut RAM 8x per messenger socket and prevent userspace bufferbloat.
		return &relayBufPool16K
	case split.ClassBulkDownload:
		// 128 KB buffers minimize read/write syscalls on multi-MB downloads.
		return &relayBufPool128K
	default:
		// 64 KB sweet spot for steady 4K streaming and general browsing.
		return &relayBufPool64K
	}
}

func pipeBidirectional(ctx context.Context, client net.Conn, clientReader io.Reader, upstream net.Conn) {
	_, _, _ = pipeBidirectionalCounted(ctx, client, clientReader, upstream)
}

func pipeBidirectionalCounted(ctx context.Context, client net.Conn, clientReader io.Reader, upstream net.Conn) (rxBytes, txBytes int64, err error) {
	return pipeBidirectionalWithPool(ctx, client, clientReader, upstream, &relayBufPool64K, nil, nil)
}

type atomicCountingWriter struct {
	w       io.Writer
	counter *atomic.Int64
}

func (cw *atomicCountingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	if n > 0 && cw.counter != nil {
		cw.counter.Add(int64(n))
	}
	return n, err
}

func pipeBidirectionalWithPool(ctx context.Context, client net.Conn, clientReader io.Reader, upstream net.Conn, bufPool *sync.Pool, liveRx, liveTx *atomic.Int64) (rxBytes, txBytes int64, err error) {
	if bufPool == nil {
		bufPool = &relayBufPool64K
	}
	doneWatch := make(chan struct{})
	if ctx != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = client.SetDeadline(time.Now())
				_ = upstream.SetDeadline(time.Now())
			case <-doneWatch:
			}
		}()
	}

	var txN, rxN atomic.Int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bp)
		var dst io.Writer = upstream
		if liveTx != nil {
			dst = &atomicCountingWriter{w: upstream, counter: liveTx}
		}
		n, _ := io.CopyBuffer(dst, clientReader, *bp)
		txN.Store(n)
		if tc, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
		// Bound half-open peer teardown cleanly while preserving long chunked download tails.
		_ = upstream.SetReadDeadline(time.Now().Add(12 * time.Second))
	}()
	go func() {
		defer wg.Done()
		bp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bp)
		var dst io.Writer = client
		if liveRx != nil {
			dst = &atomicCountingWriter{w: client, counter: liveRx}
		}
		n, _ := io.CopyBuffer(dst, upstream, *bp)
		rxN.Store(n)
		if tc, ok := client.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
		_ = client.SetReadDeadline(time.Now().Add(12 * time.Second))
	}()
	wg.Wait()
	close(doneWatch)
	return rxN.Load(), txN.Load(), nil
}

// pipeBidirectionalAdaptive runs per-class sized bidirectional relay while monitoring active
// streams for mid-stream BULK/VIDEO promotion, unidirectional TX-without-RX blackholes, and video collapse.
func (g *Gateway) pipeBidirectionalAdaptive(
	ctx context.Context,
	client net.Conn,
	clientReader io.Reader,
	upstream net.Conn,
	host string,
	usedSlot int,
	initialClass split.TrafficClass,
	promotedVideo *atomic.Bool,
	promotedBulk *atomic.Bool,
	initRx int64,
	initTx int64,
	startedAt time.Time,
) (int64, int64, error) {
	bufPool := relayPoolForClass(initialClass)
	if usedSlot < 0 || g.pool == nil {
		return pipeBidirectionalWithPool(ctx, client, clientReader, upstream, bufPool, nil, nil)
	}

	canClassifyMid := g.classifier != nil &&
		initialClass != split.ClassSocialBurst &&
		initialClass != split.ClassVoiceGame &&
		initialClass != split.ClassStrictClean

	var liveRx, liveTx atomic.Int64
	stopMon := make(chan struct{})
	go func() {
		tk := time.NewTicker(2 * time.Second)
		defer tk.Stop()
		var prevRx, prevTx int64
		blackholeWindows := 0
		lowVideoWindows := 0
		for {
			select {
			case <-stopMon:
				return
			case <-tk.C:
				curRx := liveRx.Load()
				curTx := liveTx.Load()
				deltaRx := curRx - prevRx
				deltaTx := curTx - prevTx
				prevRx = curRx
				prevTx = curTx
				totalRx := uint64(curRx + initRx)
				totalTx := uint64(curTx + initTx)

				// 1. Mid-stream behavioral promotion for still-open unknown-CDN flows.
				if canClassifyMid && !promotedBulk.Load() && (initialClass == split.ClassDefault || promotedVideo.Load()) {
					midCls := g.classifier.ClassifyMidStream(host, totalRx, totalTx, time.Since(startedAt))
					if midCls == split.ClassBulkDownload && promotedBulk.CompareAndSwap(false, true) {
						g.pool.MarkSlotBulk(usedSlot, true)
						g.pool.RecordAdaptation(split.ClassBulkDownload, usedSlot)
					} else if midCls == split.ClassVideoStream && !promotedVideo.Load() && promotedVideo.CompareAndSwap(false, true) {
						g.pool.BeginVideoStream(usedSlot)
						g.pool.RecordAdaptation(split.ClassVideoStream, usedSlot)
					}
				}

				// 2. Active TX-without-RX blackhole detector (3 consecutive 2s windows = 6s freeze):
				// aborts the hung socket pair immediately so the app retries cleanly on a healthy sibling slot.
				if deltaTx > 0 && deltaRx == 0 {
					blackholeWindows++
					if blackholeWindows >= 3 {
						go g.pool.RecordSlotStallForHost(usedSlot, "gateway_blackhole", host)
						now := time.Now()
						_ = upstream.SetDeadline(now)
						_ = client.SetDeadline(now)
						return
					}
				} else if deltaRx > 0 {
					blackholeWindows = 0
				}

				// 3. Active video stall watchdog: if sustained video throughput collapses (<250 kbps
				// or 0 RX while transmitting across four 2s windows = 8s), mark slot congested and record stall.
				if promotedVideo.Load() && totalRx >= 256*1024 {
					windowKbps := (deltaRx * 8) / 2000
					if (deltaRx > 0 && windowKbps < 250) || (deltaRx == 0 && deltaTx > 0) {
						lowVideoWindows++
						if lowVideoWindows >= 4 {
							lowVideoWindows = 0
							g.pool.RecordSlotCongestion(usedSlot, 8*time.Second)
							go g.pool.RecordSlotStallForHost(usedSlot, "video_collapse", host)
						}
					} else if deltaRx > 0 {
						lowVideoWindows = 0
					}
				}
			}
		}
	}()

	rxB, txB, err := pipeBidirectionalWithPool(ctx, client, clientReader, upstream, bufPool, &liveRx, &liveTx)
	close(stopMon)
	return rxB, txB, err
}

func shouldHedgeSlotOrder(pinnedSlot int, lbMode string, slotOrder []int) bool {
	if pinnedSlot >= 0 || lbMode == split.LoadBalanceSticky || len(slotOrder) == 0 {
		return false
	}
	// Never race a dedicated Shadow YouTube slot against monetized main slots via short hedge timer.
	return slotOrder[0] != pool.ShadowSlotIndex
}

type dialAttemptRes struct {
	attempt int
	slotIdx int
	tunID   uint64
	up      net.Conn
	reply   []byte
	err     error
}

func (g *Gateway) logKillSwitchBlocked(targetAddr string) {
	nowSec := time.Now().Unix()
	prev := g.lastKSLogSec.Load()
	if prev > 0 && nowSec-prev < 3 {
		g.ksSuppressed.Add(1)
		return
	}
	if !g.lastKSLogSec.CompareAndSwap(prev, nowSec) {
		g.ksSuppressed.Add(1)
		return
	}
	sup := g.ksSuppressed.Swap(0)
	if sup > 0 {
		g.logf("WARN", "kill-switch blocked %s (0 healthy slots, +%d подавлено)", targetAddr, sup)
	} else {
		g.logf("WARN", "kill-switch blocked %s (0 healthy slots)", targetAddr)
	}
}

func isGoogleVideoHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "googlevideo.com" || strings.HasSuffix(h, ".googlevideo.com")
}

func isYouTubeMediaHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "ytimg.com" || strings.HasSuffix(h, ".ytimg.com") ||
		h == "ggpht.com" || strings.HasSuffix(h, ".ggpht.com")
}

func isIPTarget(targetAddr string) bool {
	tHost, _, err := net.SplitHostPort(targetAddr)
	if err != nil {
		tHost = targetAddr
	}
	tHost = strings.Trim(strings.TrimSpace(tHost), "[]")
	return net.ParseIP(tHost) != nil
}

func limitShadowSlotOrder(slotOrder []int, host, targetAddr string, authoritativeHost bool) []int {
	return limitShadowSlotOrderWithCheck(slotOrder, host, targetAddr, authoritativeHost, false)
}

func limitShadowSlotOrderWithCheck(slotOrder []int, host, targetAddr string, authoritativeHost bool, backupAdFree bool) []int {
	if len(slotOrder) <= 1 || slotOrder[0] != pool.ShadowSlotIndex {
		return slotOrder
	}
	if isGoogleVideoHost(host) || isYouTubeMediaHost(host) {
		return slotOrder[:1]
	}
	cleanHost := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if isIPTarget(targetAddr) && (!authoritativeHost || cleanHost == "" || net.ParseIP(cleanHost) != nil) {
		return slotOrder[:1]
	}
	// Never fail over a Shadow YouTube request to a monetized slot (prevents Cronet H2 ad leakage).
	if split.IsYouTubeHost(host) && !backupAdFree {
		return slotOrder[:1]
	}
	if len(slotOrder) > 2 {
		return slotOrder[:2]
	}
	return slotOrder
}

func tlsRecordExpectedLen(payload []byte) (int, bool) {
	if len(payload) < 5 || payload[0] != 0x16 || payload[1] != 0x03 || payload[2] > 0x04 {
		return 0, false
	}
	if len(payload) >= 6 && payload[5] != 0x01 { // HandshakeType ClientHello = 1
		return 0, false
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	if recLen <= 0 || recLen > 16384 {
		return 0, false
	}
	return 5 + recLen, true
}

func isIncompleteTLSRecord(payload []byte) bool {
	want, ok := tlsRecordExpectedLen(payload)
	return ok && len(payload) < want
}

func readInitialClientPayload(client net.Conn, clientReader io.Reader, initialTimeout, tlsContTimeout time.Duration) ([]byte, bool) {
	hbp := handshakeBufPool.Get().(*[]byte)
	defer handshakeBufPool.Put(hbp)
	buf := *hbp

	_ = client.SetReadDeadline(time.Now().Add(initialTimeout))
	n, err := clientReader.Read(buf)
	if n <= 0 {
		_ = client.SetReadDeadline(time.Time{})
		if err != nil {
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() {
				return nil, false
			}
		}
		return nil, true
	}

	if want, ok := tlsRecordExpectedLen(buf[:n]); ok && want > n && want <= len(buf) && tlsContTimeout > 0 {
		_ = client.SetReadDeadline(time.Now().Add(tlsContTimeout))
		for n < want {
			nr, rerr := clientReader.Read(buf[n:want])
			if nr > 0 {
				n += nr
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					break
				}
				var ne net.Error
				if errors.As(rerr, &ne) && ne.Timeout() {
					break
				}
				_ = client.SetReadDeadline(time.Time{})
				return nil, false
			}
		}
	}
	_ = client.SetReadDeadline(time.Time{})
	return append([]byte(nil), buf[:n]...), true
}

// targetForAttempt re-resolves by SNI/FakeIP hostname inside the chosen VPN slot:
// - ALWAYS on synthetic FakeIPs (`198.18.0.0/15`, even on attempt 0) so DNS matches the exit slot's geo.
// - On backup failover slots (`attemptIdx > 0`) when the original targetAddr was a regional IP literal.
func targetForAttempt(host, targetAddr string, attemptIdx int) string {
	if host == "" {
		return targetAddr
	}
	isFake := isFakeIPTarget(targetAddr)
	if attemptIdx <= 0 && !isFake {
		return targetAddr
	}
	h := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if h == "" || net.ParseIP(h) != nil {
		return targetAddr
	}
	tHost, tPort, err := net.SplitHostPort(targetAddr)
	if err != nil || tPort == "" {
		return targetAddr
	}
	if isFake || net.ParseIP(tHost) != nil {
		return net.JoinHostPort(h, tPort)
	}
	return targetAddr
}

// isAuthoritativeNegativeDNSErr reports DNS errors returned after all configured in-tunnel
// resolvers confirmed the hostname has no IPv4 A records or does not exist (e.g. IPv6-only
// diagnostic hosts dialed via FakeIP). Retrying across backup slots cannot resolve them.
func isAuthoritativeNegativeDNSErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "no a records for") ||
		strings.Contains(low, "no ipv4 address for") ||
		strings.Contains(low, "dns rcode rcodenameerror") ||
		strings.Contains(low, "dns rcode nxdomain") ||
		strings.Contains(low, "no such host") ||
		strings.Contains(low, "connect tcp 0.0.0.0:") ||
		strings.Contains(low, "connect tcp [::]:")
}

// dialFirstWorkingSlot executes staggered hedged dialing on slots 0 & 1 (when >=2 slots and initial
// payload can be replayed) so a stalled primary triggers slot #2 at 1.15s instead of hanging 13s,
// then falls back sequentially across slots 2..N-1 if needed.
func (g *Gateway) dialFirstWorkingSlot(ctx context.Context, slotOrder []int, host string, targetAddr string, firstPacket []byte, allowHedge bool, hedgeStagger time.Duration) (net.Conn, []byte, int) {
	if len(slotOrder) == 0 {
		return nil, nil, -1
	}

	runSingle := func(dialParent context.Context, attemptIdx, slotIdx int) dialAttemptRes {
		dialTimeout := 5500 * time.Millisecond
		readTimeout := 6 * time.Second
		if prof, _ := g.netProfile.Load().(string); prof == "cellular" {
			dialTimeout = 8000 * time.Millisecond
			readTimeout = 8500 * time.Millisecond
		}
		if slotIdx == pool.ShadowSlotIndex {
			// Give verified ad-free shadow relays slightly wider margin so 1.5-2.5s overseas links never prematurely drop.
			dialTimeout = 8 * time.Second
			readTimeout = 8 * time.Second
		}
		tunID := g.pool.SlotTunnelID(slotIdx)
		dialTarget := targetForAttempt(host, targetAddr, attemptIdx)
		dCtx, cancel := context.WithTimeout(dialParent, dialTimeout)
		up, err := g.pool.DialSlot(dCtx, slotIdx, "tcp", dialTarget)
		cancel()
		if err != nil {
			return dialAttemptRes{attempt: attemptIdx, slotIdx: slotIdx, tunID: tunID, err: err}
		}
		if dialParent.Err() != nil {
			_ = up.Close()
			return dialAttemptRes{attempt: attemptIdx, slotIdx: slotIdx, tunID: tunID, err: dialParent.Err()}
		}
		if len(firstPacket) > 0 {
			_ = up.SetWriteDeadline(time.Now().Add(4 * time.Second))
			if _, werr := up.Write(firstPacket); werr != nil {
				_ = up.Close()
				return dialAttemptRes{attempt: attemptIdx, slotIdx: slotIdx, tunID: tunID, err: werr}
			}
			_ = up.SetWriteDeadline(time.Time{})

			if isIncompleteTLSRecord(firstPacket) {
				// ClientHello exceeded capture buffer or timed out mid-record: hand off to pipeBidirectional
				// immediately instead of deadlocking readTimeout while waiting for a ServerHello.
				return dialAttemptRes{attempt: attemptIdx, slotIdx: slotIdx, tunID: tunID, up: up}
			}

			// Early-Byte Failover: only wait & replay on strictly idempotent first chunks (TLS ClientHello,
			// HTTP GET/HEAD/OPTIONS) when a backup slot or hedged racer is available and the toggle is ON.
			// Never replay non-idempotent POST/PUT/DELETE or stall the final fallback slot on slow origins.
			waitEarly := g.earlyByteFailover.Load() &&
				(allowHedge || attemptIdx+1 < len(slotOrder)) &&
				split.IsIdempotentEarlyPayload(firstPacket)
			if !waitEarly {
				return dialAttemptRes{attempt: attemptIdx, slotIdx: slotIdx, tunID: tunID, up: up}
			}

			hbp := handshakeBufPool.Get().(*[]byte)
			replyBuf := *hbp
			_ = up.SetReadDeadline(time.Now().Add(readTimeout))
			n, rerr := up.Read(replyBuf)
			_ = up.SetReadDeadline(time.Time{})
			if n <= 0 && rerr != nil {
				handshakeBufPool.Put(hbp)
				_ = up.Close()
				return dialAttemptRes{attempt: attemptIdx, slotIdx: slotIdx, tunID: tunID, err: rerr}
			}
			replyCopy := append([]byte(nil), replyBuf[:n]...)
			handshakeBufPool.Put(hbp)
			return dialAttemptRes{attempt: attemptIdx, slotIdx: slotIdx, tunID: tunID, up: up, reply: replyCopy}
		}
		return dialAttemptRes{attempt: attemptIdx, slotIdx: slotIdx, tunID: tunID, up: up}
	}

	startIdx := 0
	var failedAttempts []dialAttemptRes
	recordDeferredFailovers := func(succeeded bool) {
		if len(failedAttempts) == 0 {
			return
		}
		if succeeded {
			for _, f := range failedAttempts {
				g.pool.RecordDialOutcome(f.slotIdx, false, 0)
				g.pool.RecordFailoverForTunnel(f.slotIdx, f.tunID)
			}
			return
		}
		allAlive := true
		for _, f := range failedAttempts {
			if f.slotIdx == pool.ShadowSlotIndex || errors.Is(f.err, net.ErrClosed) || !g.pool.IsSlotAlive(f.slotIdx) {
				g.pool.RecordFailoverForTunnel(f.slotIdx, f.tunID)
				allAlive = false
			}
		}
		// If every tried slot has an intact tunnel yet failed to reach this target,
		// avoid blindly evicting healthy slots for a dead destination; run one debounced liveness check instead.
		if allAlive {
			go g.pool.ProbeActiveSlotsDebounced()
		}
	}

	if allowHedge && len(firstPacket) > 0 && len(slotOrder) >= 2 {
		raceCtx, raceCancel := context.WithCancel(ctx)
		resCh := make(chan dialAttemptRes, 2)
		launched := 1
		go func() { resCh <- runSingle(raceCtx, 0, slotOrder[0]) }()

		hedgeTimer := time.NewTimer(hedgeStagger)
		received := 0
		var winner *dialAttemptRes
		negativeDNS := false

	raceLoop:
		for received < launched {
			select {
			case <-ctx.Done():
				break raceLoop
			case <-hedgeTimer.C:
				if launched == 1 {
					launched = 2
					go func() { resCh <- runSingle(raceCtx, 1, slotOrder[1]) }()
				}
			case r := <-resCh:
				received++
				if r.err == nil && r.up != nil {
					cp := r
					winner = &cp
					if r.attempt > 0 {
						g.hedgedWins.Add(1)
					}
					break raceLoop
				}
				if isAuthoritativeNegativeDNSErr(r.err) {
					negativeDNS = true
					break raceLoop
				}
				// Defer penalty until we see whether the destination itself is reachable via another slot.
				if r.err != nil && raceCtx.Err() == nil && !errors.Is(r.err, context.Canceled) {
					failedAttempts = append(failedAttempts, r)
				}
				// Immediately fire slot #2 if slot #1 failed before hedge timer elapsed.
				if launched == 1 {
					if !hedgeTimer.Stop() {
						select {
						case <-hedgeTimer.C:
						default:
						}
					}
					launched = 2
					go func() { resCh <- runSingle(raceCtx, 1, slotOrder[1]) }()
				}
			}
		}
		hedgeTimer.Stop()
		raceCancel()

		// Drain remaining launched attempt cleanly so spare winning socket never leaks.
		if rem := launched - received; rem > 0 {
			go func(left int) {
				for i := 0; i < left; i++ {
					r := <-resCh
					if r.up != nil {
						_ = r.up.Close()
					}
				}
			}(rem)
		}

		if winner != nil {
			recordDeferredFailovers(true)
			return winner.up, winner.reply, winner.slotIdx
		}
		if negativeDNS {
			return nil, nil, -1
		}
		startIdx = 2
	}

	for attempt := startIdx; attempt < len(slotOrder); attempt++ {
		if ctx.Err() != nil {
			break
		}
		slotIdx := slotOrder[attempt]
		r := runSingle(ctx, attempt, slotIdx)
		if r.err == nil && r.up != nil {
			recordDeferredFailovers(true)
			return r.up, r.reply, slotIdx
		}
		if isAuthoritativeNegativeDNSErr(r.err) {
			return nil, nil, -1
		}
		if r.err != nil && ctx.Err() == nil && !errors.Is(r.err, context.Canceled) {
			failedAttempts = append(failedAttempts, r)
		}
		if attempt+1 < len(slotOrder) {
			nextTarget := targetForAttempt(host, targetAddr, attempt+1)
			if nextTarget != targetAddr {
				g.logf("WARN", "фейловер: слот %d -> слот %d для %s (-> %s): %v", slotIdx+1, slotOrder[attempt+1]+1, targetAddr, nextTarget, r.err)
			} else if host != "" && !strings.HasPrefix(targetAddr, host+":") {
				g.logf("WARN", "фейловер: слот %d -> слот %d для %s (%s): %v", slotIdx+1, slotOrder[attempt+1]+1, targetAddr, host, r.err)
			} else {
				g.logf("WARN", "фейловер: слот %d -> слот %d для %s: %v", slotIdx+1, slotOrder[attempt+1]+1, targetAddr, r.err)
			}
		}
	}
	recordDeferredFailovers(false)
	return nil, nil, -1
}

// BuildProxyPAC returns a standard PAC JavaScript file pointing LAN clients to proxyHostPort
// while honoring Direct mode, KillSwitch, LAN subnets, RU direct domains, and custom direct rules.
func (g *Gateway) BuildProxyPAC(proxyHostPort string) string {
	if proxyHostPort == "" {
		proxyHostPort = "127.0.0.1:17890"
	}
	if g.router != nil && g.router.Mode() == split.ModeDirect {
		return "function FindProxyForURL(url, host) {\n  return \"DIRECT\";\n}\n"
	}
	finalReturn := fmt.Sprintf("PROXY %s; DIRECT", proxyHostPort)
	if g.killSwitch.Load() {
		finalReturn = fmt.Sprintf("PROXY %s", proxyHostPort)
	}
	bypassRU := false
	var customDirect []split.Rule
	if g.router != nil {
		bypassRU = g.router.BypassRUDomainsEnabled()
		for _, r := range g.router.CustomRules() {
			if r.Action == split.ActionDirect && strings.TrimSpace(r.Value) != "" {
				customDirect = append(customDirect, r)
			}
		}
	}
	var extraClauses strings.Builder
	if bypassRU {
		extraClauses.WriteString(`
  if (dnsDomainIs(host, ".ru") || dnsDomainIs(host, ".su") || dnsDomainIs(host, ".xn--p1ai") ||
      shExpMatch(host, "*.gosuslugi.ru") || shExpMatch(host, "*.sberbank.ru") ||
      shExpMatch(host, "*.ozon.ru") || shExpMatch(host, "*.wildberries.ru") ||
      shExpMatch(host, "*.yandex.net") || shExpMatch(host, "*.vk.com")) {
    return "DIRECT";
  }`)
	}
	if len(customDirect) > 0 {
		var conds []string
		for _, r := range customDirect {
			v := pacEscape(strings.ToLower(strings.TrimPrefix(strings.TrimSpace(r.Value), ".")))
			if v == "" {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(r.Type)) {
			case "domain":
				conds = append(conds, fmt.Sprintf(`host === "%s"`, v))
			case "suffix":
				conds = append(conds, fmt.Sprintf(`(host === "%s" || dnsDomainIs(host, ".%s"))`, v, v))
			case "keyword":
				conds = append(conds, fmt.Sprintf(`host.indexOf("%s") !== -1`, v))
			}
			if len(conds) >= 64 {
				break
			}
		}
		if len(conds) > 0 {
			extraClauses.WriteString("\n  if (" + strings.Join(conds, " || ") + ") {\n    return \"DIRECT\";\n  }")
		}
	}
	return fmt.Sprintf(`function FindProxyForURL(url, host) {
  if (isPlainHostName(host) || dnsDomainIs(host, ".local") || dnsDomainIs(host, ".lan") ||
      host === "127.0.0.1" || isInNet(host, "10.0.0.0", "255.0.0.0") ||
      isInNet(host, "172.16.0.0", "255.240.0.0") || isInNet(host, "192.168.0.0", "255.255.0.0")) {
    return "DIRECT";
  }%s
  return "%s";
}
`, extraClauses.String(), finalReturn)
}

func pacEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (g *Gateway) serveProxyPAC(conn net.Conn, req *http.Request) {
	proxyAddr := req.Host
	if proxyAddr == "" {
		proxyAddr = g.ListenAddr()
	}
	body := g.BuildProxyPAC(proxyAddr)
	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body,
	)
	_, _ = conn.Write([]byte(resp))
}
