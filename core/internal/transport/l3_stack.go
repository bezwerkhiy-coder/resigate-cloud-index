package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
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
)

var (
	globalPluginSlotSeq  atomic.Uint64
	flagTransportLowRAM  atomic.Bool
)

// SetLowRAMMode caps per-slot L3 gVisor TCP buffers and channel queue depth on <=2 GB Android TVs.
func SetLowRAMMode(enabled bool) {
	flagTransportLowRAM.Store(enabled)
}

func init() {
	globalPluginSlotSeq.Store(100000)
}

// NextSlotID allocates a monotonically increasing unique identifier for modular transport slots.
func NextSlotID() uint64 {
	return globalPluginSlotSeq.Add(1)
}

const l3StackNICID = tcpip.NICID(1)

type l3DNSEntry struct {
	addrs      []string
	expiresAt  time.Time
	staleUntil time.Time
}

// L3Stack is a reusable gVisor userspace IPv4/TCP/UDP stack for L3 packet transports (e.g. MASQUE CONNECT-IP).
type L3Stack struct {
	ep         *channel.Endpoint
	stk        *stack.Stack
	localIP    netip.Addr
	dnsServers []netip.Addr
	mtu        int
	dnsMu      sync.Mutex
	dnsCache   map[string]l3DNSEntry
	closed     atomic.Bool
}

// NewL3Stack initializes a gVisor network stack bound to a local IPv4 address and MTU.
func NewL3Stack(localIP netip.Addr, dnsServers []netip.Addr, mtu int) (*L3Stack, error) {
	if !localIP.Is4() {
		localIP = netip.MustParseAddr("172.16.0.2")
	}
	if mtu < 1200 {
		mtu = 1280
	}
	if len(dnsServers) == 0 {
		dnsServers = []netip.Addr{
			netip.MustParseAddr("1.1.1.1"),
			netip.MustParseAddr("8.8.8.8"),
		}
	}
	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolCUBIC, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        true,
	}
	stk := stack.New(opts)
	sackOpt := tcpip.TCPSACKEnabled(true)
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)
	modRcv := tcpip.TCPModerateReceiveBufferOption(true)
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &modRcv)
	noDelay := tcpip.TCPDelayEnabled(false)
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &noDelay)
	sndDefault, sndMax := 256*1024, 1024*1024
	rcvDefault, rcvMax := 256*1024, 1024*1024
	chanSize := 1024
	if flagTransportLowRAM.Load() {
		sndDefault, sndMax = 96*1024, 384*1024
		rcvDefault, rcvMax = 96*1024, 384*1024
		chanSize = 512
	}
	sndRange := tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: sndDefault, Max: sndMax}
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &sndRange)
	rcvRange := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: rcvDefault, Max: rcvMax}
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvRange)
	rackOpt := tcpip.TCPRACKLossDetection
	_ = stk.SetTransportProtocolOption(tcp.ProtocolNumber, &rackOpt)

	ep := channel.New(chanSize, uint32(mtu), "")
	if err := stk.CreateNIC(l3StackNICID, ep); err != nil {
		ep.Close()
		stk.Close()
		return nil, fmt.Errorf("l3stack CreateNIC: %v", err)
	}
	protoAddr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFromSlice(localIP.AsSlice()).WithPrefix(),
	}
	if err := stk.AddProtocolAddress(l3StackNICID, protoAddr, stack.AddressProperties{}); err != nil {
		ep.Close()
		stk.Close()
		return nil, fmt.Errorf("l3stack AddProtocolAddress: %v", err)
	}
	stk.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: l3StackNICID},
	})
	return &L3Stack{
		ep:         ep,
		stk:        stk,
		localIP:    localIP,
		dnsServers: append([]netip.Addr(nil), dnsServers...),
		mtu:        mtu,
		dnsCache:   make(map[string]l3DNSEntry, 64),
	}, nil
}

func (s *L3Stack) Close() {
	if s == nil || s.closed.Swap(true) {
		return
	}
	s.ep.Close()
	s.stk.Close()
}

func (s *L3Stack) ReadOutbound(ctx context.Context) (*stack.PacketBuffer, bool) {
	if s == nil || s.closed.Load() {
		return nil, false
	}
	pkt := s.ep.ReadContext(ctx)
	if pkt == nil {
		return nil, false
	}
	return pkt, true
}

func (s *L3Stack) InjectInbound(raw []byte) {
	if s == nil || s.closed.Load() || len(raw) == 0 {
		return
	}
	var netProto tcpip.NetworkProtocolNumber
	switch raw[0] >> 4 {
	case 4:
		netProto = ipv4.ProtocolNumber
	case 6:
		netProto = ipv6.ProtocolNumber
	default:
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(raw),
	})
	defer pkt.DecRef()
	s.ep.InjectInbound(netProto, pkt)
}

func (s *L3Stack) LocalIPv4() [4]byte {
	return s.localIP.As4()
}

func (s *L3Stack) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if s == nil || s.closed.Load() {
		return nil, net.ErrClosed
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	ip, err := s.resolveIP(ctx, host)
	if err != nil {
		return nil, err
	}
	remote := tcpip.FullAddress{
		NIC:  l3StackNICID,
		Addr: tcpip.AddrFromSlice(ip.AsSlice()),
		Port: uint16(port),
	}
	netProto := ipv4.ProtocolNumber
	if ip.Is6() {
		netProto = ipv6.ProtocolNumber
	}
	switch strings.ToLower(network) {
	case "tcp", "tcp4", "tcp6":
		return gonet.DialContextTCP(ctx, s.stk, remote, netProto)
	case "udp", "udp4", "udp6":
		return gonet.DialUDP(s.stk, nil, &remote, netProto)
	default:
		return nil, fmt.Errorf("unsupported network %q", network)
	}
}

func (s *L3Stack) resolveIP(ctx context.Context, host string) (netip.Addr, error) {
	h := strings.TrimSpace(host)
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap(), nil
	}
	ips, err := s.LookupHost(ctx, h)
	if err != nil || len(ips) == 0 {
		if err == nil {
			err = errors.New("dns empty")
		}
		return netip.Addr{}, err
	}
	return netip.ParseAddr(ips[0])
}

func (s *L3Stack) LookupIPv4Cached(host string) ([4]byte, bool) {
	if s == nil {
		return [4]byte{}, false
	}
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	s.dnsMu.Lock()
	ent, ok := s.dnsCache[key]
	s.dnsMu.Unlock()
	if !ok || len(ent.addrs) == 0 || time.Now().After(ent.staleUntil) {
		return [4]byte{}, false
	}
	for _, a := range ent.addrs {
		if ip, err := netip.ParseAddr(a); err == nil && ip.Is4() {
			return ip.As4(), true
		}
	}
	return [4]byte{}, false
}

func (s *L3Stack) LookupHost(ctx context.Context, host string) ([]string, error) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return nil, errors.New("empty host")
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return []string{ip.Unmap().String()}, nil
	}
	now := time.Now()
	s.dnsMu.Lock()
	ent, ok := s.dnsCache[h]
	s.dnsMu.Unlock()
	if ok && len(ent.addrs) > 0 && now.Before(ent.staleUntil) {
		out := append([]string(nil), ent.addrs...)
		if !now.Before(ent.expiresAt) {
			go func(hostCopy string) {
				bgCtx, bgCancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
				_, _ = s.lookupHostUncached(bgCtx, hostCopy)
				bgCancel()
			}(h)
		}
		return out, nil
	}
	return s.lookupHostUncached(ctx, h)
}

func (s *L3Stack) lookupHostUncached(ctx context.Context, h string) ([]string, error) {
	now := time.Now()

	q := buildDNSQueryA(h)
	rCtx, cancel := context.WithTimeout(ctx, 1800*time.Millisecond)
	defer cancel()

	// Parallel 2-resolver race (e.g. 1.1.1.1 + 8.8.8.8) cuts cold WARP-H3 DNS tail latency cleanly.
	servers := s.dnsServers
	if len(servers) > 2 {
		servers = servers[:2]
	}
	type dnsRes struct {
		addrs []string
		ttl   time.Duration
		err   error
	}
	resCh := make(chan dnsRes, len(servers))
	for _, srv := range servers {
		go func(dst netip.Addr) {
			remote := tcpip.FullAddress{
				NIC:  l3StackNICID,
				Addr: tcpip.AddrFromSlice(dst.AsSlice()),
				Port: 53,
			}
			c, err := gonet.DialUDP(s.stk, nil, &remote, ipv4.ProtocolNumber)
			if err != nil {
				resCh <- dnsRes{err: err}
				return
			}
			defer c.Close()
			if dl, hasDL := rCtx.Deadline(); hasDL {
				_ = c.SetDeadline(dl)
			}
			if _, err := c.Write(q); err != nil {
				resCh <- dnsRes{err: err}
				return
			}
			buf := make([]byte, 1500)
			n, err := c.Read(buf)
			if err != nil {
				resCh <- dnsRes{err: err}
				return
			}
			addrs, ttl := parseDNSResponseA(buf[:n])
			if len(addrs) == 0 {
				resCh <- dnsRes{err: errors.New("no A records")}
				return
			}
			resCh <- dnsRes{addrs: addrs, ttl: ttl}
		}(srv)
	}
	var addrs []string
	var ttl time.Duration
	var lastErr error
	for i := 0; i < len(servers); i++ {
		select {
		case <-rCtx.Done():
			if lastErr == nil {
				lastErr = rCtx.Err()
			}
			return nil, lastErr
		case r := <-resCh:
			if r.err == nil && len(r.addrs) > 0 {
				addrs = r.addrs
				ttl = r.ttl
				i = len(servers) // break
			} else if r.err != nil {
				lastErr = r.err
			}
		}
	}
	if len(addrs) == 0 {
		if ctx.Err() == nil {
			tCtx, tCancel := context.WithTimeout(ctx, 2200*time.Millisecond)
			tcpAddrs, tcpErr := lookupHostOverTunnelTCP(tCtx, s.DialContext, h)
			tCancel()
			if tcpErr == nil && len(tcpAddrs) > 0 {
				addrs = tcpAddrs
				ttl = 60 * time.Second
			} else if tcpErr != nil && lastErr == nil {
				lastErr = tcpErr
			}
		}
	}
	if len(addrs) == 0 {
		if lastErr == nil {
			lastErr = errors.New("no A records")
		}
		return nil, lastErr
	}
	if ttl < 15*time.Second {
		ttl = 30 * time.Second
	}
	s.dnsMu.Lock()
	if len(s.dnsCache) > 256 {
		clear(s.dnsCache)
	}
	s.dnsCache[h] = l3DNSEntry{addrs: addrs, expiresAt: now.Add(ttl), staleUntil: now.Add(15 * time.Minute)}
	s.dnsMu.Unlock()
	return addrs, nil
}

// lookupHostOverTunnelTCP resolves IPv4 A records strictly inside the given tunnel dialer using
// RFC 1035 DNS-over-TCP (1.1.1.1:53 -> 8.8.8.8:53), avoiding both ISP DNS leaks and Android SELinux /etc denials.
func lookupHostOverTunnelTCP(ctx context.Context, dialFn func(context.Context, string, string) (net.Conn, error), host string) ([]string, error) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		return nil, errors.New("empty host")
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return []string{ip.Unmap().String()}, nil
	}
	q := buildDNSQueryA(h)
	if len(q) == 0 {
		return nil, errors.New("invalid dns host")
	}
	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(q)))
	copy(frame[2:], q)

	var lastErr error
	for _, srv := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
		qCtx, cancel := context.WithTimeout(ctx, 2200*time.Millisecond)
		c, err := dialFn(qCtx, "tcp", srv)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		_ = c.SetDeadline(time.Now().Add(2200 * time.Millisecond))
		_, werr := c.Write(frame)
		if werr != nil {
			_ = c.Close()
			lastErr = werr
			continue
		}
		var lenBuf [2]byte
		if _, rerr := io.ReadFull(c, lenBuf[:]); rerr != nil {
			_ = c.Close()
			lastErr = rerr
			continue
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if respLen < 12 || respLen > 4096 {
			_ = c.Close()
			lastErr = errors.New("invalid dns tcp response length")
			continue
		}
		resp := make([]byte, respLen)
		_, rerr := io.ReadFull(c, resp)
		_ = c.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		addrs, _ := parseDNSResponseA(resp)
		if len(addrs) > 0 {
			return addrs, nil
		}
		lastErr = errors.New("no A records")
	}
	if lastErr == nil {
		lastErr = errors.New("tunnel dns lookup failed")
	}
	return nil, lastErr
}

func buildDNSQueryA(host string) []byte {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               uint16(rand.Uint32()),
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{
			{
				Name:  name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
			},
		},
	}
	b, _ := msg.Pack()
	return b
}

func parseDNSResponseA(raw []byte) ([]string, time.Duration) {
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		return nil, 0
	}
	var addrs []string
	var minTTL time.Duration
	for _, ans := range msg.Answers {
		if a, ok := ans.Body.(*dnsmessage.AResource); ok {
			addrs = append(addrs, net.IP(a.A[:]).String())
			ttl := time.Duration(ans.Header.TTL) * time.Second
			if minTTL == 0 || (ttl > 0 && ttl < minTTL) {
				minTTL = ttl
			}
		}
	}
	return addrs, minTTL
}

// splitHostPortDefault splits host:port, substituting defaultPort if omitted.
func splitHostPortDefault(addr, defaultPort string) (string, string) {
	h, p, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err == nil && h != "" {
		if p == "" {
			p = defaultPort
		}
		return h, p
	}
	return strings.TrimSpace(addr), defaultPort
}
