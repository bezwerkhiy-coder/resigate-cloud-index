package ovpn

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

const ovpnNICID = tcpip.NICID(1)

const (
	ovpnDNSFreshTTL       = 60 * time.Second
	ovpnDNSStaleGrace     = 20 * time.Minute
	ovpnDNSHedgeDelay     = 160 * time.Millisecond
	ovpnDNSHedgeDelayCell = 260 * time.Millisecond
	ovpnDNSMaxCacheSize   = 256
	ovpnDNSMaxInflight    = 24
)

var (
	flagOVPNDNSCellular atomic.Bool
	flagOVPNLowRAM      atomic.Bool
)

// SetLowRAMMode caps per-tunnel gVisor TCP buffers and channel depth on <=2 GB Android TVs.
func SetLowRAMMode(enabled bool) {
	flagOVPNLowRAM.Store(enabled)
}

// SetDNSNetworkProfile relaxes staggered DNS hedge delay slightly on cellular LTE (260ms vs 160ms)
// so normal mobile RTT does not double DNS packets while slow resolvers are still hedged quickly.
func SetDNSNetworkProfile(profile string) {
	flagOVPNDNSCellular.Store(strings.EqualFold(strings.TrimSpace(profile), "cellular"))
}

func currentOVPNDNSHedgeDelay() time.Duration {
	if flagOVPNDNSCellular.Load() {
		return ovpnDNSHedgeDelayCell
	}
	return ovpnDNSHedgeDelay
}

type ovpnDNSEntry struct {
	addrs      []string
	expiresAt  time.Time
	staleUntil time.Time
}

// ovpnNetStack encapsulates a high-throughput gVisor TCP/IP stack bound directly to
// OpenVPN IP packet framing without intermediate tun.Device/channel hops.
type ovpnNetStack struct {
	ep            *channel.Endpoint
	stk           *stack.Stack
	localIP       netip.Addr
	dnsServers    []netip.Addr
	mtu           int
	dnsMu         sync.Mutex
	dnsCache      map[string]ovpnDNSEntry
	staleInflight map[string]struct{}
	baseCtx       context.Context
	baseCancel    context.CancelFunc
	closed        atomic.Bool
}

func newOVPNNetStack(localIP netip.Addr, dnsServers []netip.Addr, mtu int) (*ovpnNetStack, error) {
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
	if flagOVPNLowRAM.Load() {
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
	if err := stk.CreateNIC(ovpnNICID, ep); err != nil {
		ep.Close()
		stk.Close()
		return nil, fmt.Errorf("ovpn netstack CreateNIC: %v", err)
	}

	protoAddr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFromSlice(localIP.AsSlice()).WithPrefix(),
	}
	if err := stk.AddProtocolAddress(ovpnNICID, protoAddr, stack.AddressProperties{}); err != nil {
		ep.Close()
		stk.Close()
		return nil, fmt.Errorf("ovpn netstack AddProtocolAddress: %v", err)
	}
	stk.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: ovpnNICID},
	})

	baseCtx, baseCancel := context.WithCancel(context.Background())
	return &ovpnNetStack{
		ep:            ep,
		stk:           stk,
		localIP:       localIP,
		dnsServers:    append([]netip.Addr(nil), dnsServers...),
		mtu:           mtu,
		dnsCache:      make(map[string]ovpnDNSEntry, 64),
		staleInflight: make(map[string]struct{}, 16),
		baseCtx:       baseCtx,
		baseCancel:    baseCancel,
	}, nil
}

func (n *ovpnNetStack) close() {
	n.closed.Store(true)
	if n.baseCancel != nil {
		n.baseCancel()
	}
	n.ep.Close()
	n.stk.Close()
}

func (n *ovpnNetStack) readOutbound(ctx context.Context) (*stack.PacketBuffer, bool) {
	pkt := n.ep.ReadContext(ctx)
	if pkt == nil {
		return nil, false
	}
	return pkt, true
}

func (n *ovpnNetStack) injectInbound(raw []byte) {
	if len(raw) == 0 {
		return
	}
	ver := raw[0] >> 4
	var netProto tcpip.NetworkProtocolNumber
	switch ver {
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
	n.ep.InjectInbound(netProto, pkt)
}

func (n *ovpnNetStack) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}

	var addr netip.Addr
	if parsed, err := netip.ParseAddr(host); err == nil {
		addr = parsed.Unmap()
	} else {
		addrs, err := n.lookupHost(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, s := range addrs {
			if parsed, err := netip.ParseAddr(s); err == nil && parsed.Unmap().Is4() {
				addr = parsed.Unmap()
				break
			}
		}
		if !addr.IsValid() {
			return nil, fmt.Errorf("no IPv4 address for %s", host)
		}
	}

	if !addr.Is4() {
		return nil, fmt.Errorf("IPv6 unsupported on IPv4 OpenVPN tunnel: %s", addr)
	}

	laddr := tcpip.FullAddress{
		NIC:  ovpnNICID,
		Addr: tcpip.AddrFromSlice(n.localIP.AsSlice()),
	}
	raddr := tcpip.FullAddress{
		NIC:  ovpnNICID,
		Addr: tcpip.AddrFromSlice(addr.AsSlice()),
		Port: uint16(port),
	}

	switch {
	case strings.HasPrefix(network, "tcp"):
		conn, err := gonet.DialTCPWithBind(ctx, n.stk, laddr, raddr, ipv4.ProtocolNumber)
		if err != nil {
			return nil, err
		}
		return conn, nil
	case strings.HasPrefix(network, "udp"):
		return gonet.DialUDP(n.stk, &laddr, &raddr, ipv4.ProtocolNumber)
	default:
		return nil, fmt.Errorf("unsupported network %q", network)
	}
}

func (n *ovpnNetStack) triggerStaleRefresh(cacheKey, host string) {
	if n.closed.Load() || cacheKey == "" {
		return
	}
	n.dnsMu.Lock()
	if _, busy := n.staleInflight[cacheKey]; busy || len(n.staleInflight) >= ovpnDNSMaxInflight {
		n.dnsMu.Unlock()
		return
	}
	n.staleInflight[cacheKey] = struct{}{}
	n.dnsMu.Unlock()

	go func() {
		defer func() {
			n.dnsMu.Lock()
			delete(n.staleInflight, cacheKey)
			n.dnsMu.Unlock()
		}()
		if n.closed.Load() {
			return
		}
		parent := n.baseCtx
		if parent == nil {
			parent = context.Background()
		}
		rctx, cancel := context.WithTimeout(parent, 2200*time.Millisecond)
		defer cancel()
		_, _ = n.lookupHostUncached(rctx, cacheKey, host)
	}()
}

func (n *ovpnNetStack) lookupIPv4Cached(host string) ([4]byte, bool) {
	if host == "" {
		return [4]byte{}, false
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil && addr.Unmap().Is4() {
		return addr.Unmap().As4(), true
	}
	cacheKey := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	now := time.Now()
	n.dnsMu.Lock()
	entry, ok := n.dnsCache[cacheKey]
	if ok && now.Before(entry.staleUntil) && len(entry.addrs) > 0 {
		isStale := !now.Before(entry.expiresAt)
		for _, s := range entry.addrs {
			if a, err := netip.ParseAddr(s); err == nil && a.Unmap().Is4() {
				n.dnsMu.Unlock()
				if isStale {
					n.triggerStaleRefresh(cacheKey, host)
				}
				return a.Unmap().As4(), true
			}
		}
	}
	n.dnsMu.Unlock()
	return [4]byte{}, false
}

func (n *ovpnNetStack) lookupHost(ctx context.Context, host string) ([]string, error) {
	if host == "" {
		return nil, errors.New("empty host")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return []string{addr.Unmap().String()}, nil
	}
	cacheKey := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	now := time.Now()
	n.dnsMu.Lock()
	if entry, ok := n.dnsCache[cacheKey]; ok && now.Before(entry.staleUntil) && len(entry.addrs) > 0 {
		out := append([]string(nil), entry.addrs...)
		isStale := !now.Before(entry.expiresAt)
		n.dnsMu.Unlock()
		if isStale {
			n.triggerStaleRefresh(cacheKey, host)
		}
		return out, nil
	}
	n.dnsMu.Unlock()
	return n.lookupHostUncached(ctx, cacheKey, host)
}

func (n *ovpnNetStack) lookupHostUncached(ctx context.Context, cacheKey, host string) ([]string, error) {
	if n.closed.Load() {
		return nil, net.ErrClosed
	}
	if len(n.dnsServers) == 0 {
		return nil, errors.New("no DNS servers configured")
	}
	fqdn := host
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	name, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return nil, err
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               uint16(rand.UintN(65535)),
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
	query, err := msg.Pack()
	if err != nil {
		return nil, err
	}

	v4Servers := make([]netip.Addr, 0, len(n.dnsServers))
	for _, dnsAddr := range n.dnsServers {
		if dnsAddr.Is4() {
			v4Servers = append(v4Servers, dnsAddr)
		}
	}
	if len(v4Servers) == 0 {
		return nil, errors.New("dns lookup failed: no ipv4 servers")
	}

	queryOne := func(qctx context.Context, dnsAddr netip.Addr) ([]string, error) {
		raddr := &tcpip.FullAddress{
			NIC:  ovpnNICID,
			Addr: tcpip.AddrFromSlice(dnsAddr.AsSlice()),
			Port: 53,
		}
		laddr := &tcpip.FullAddress{
			NIC:  ovpnNICID,
			Addr: tcpip.AddrFromSlice(n.localIP.AsSlice()),
		}
		udpConn, derr := gonet.DialUDP(n.stk, laddr, raddr, ipv4.ProtocolNumber)
		if derr != nil {
			return nil, derr
		}
		defer udpConn.Close()
		doneCh := make(chan struct{})
		defer close(doneCh)
		go func() {
			select {
			case <-qctx.Done():
				_ = udpConn.SetDeadline(time.Now())
			case <-doneCh:
			}
		}()

		dl := time.Now().Add(3500 * time.Millisecond)
		if ctxDL, ok := qctx.Deadline(); ok && ctxDL.Before(dl) {
			dl = ctxDL
		}
		_ = udpConn.SetDeadline(dl)
		if _, werr := udpConn.Write(query); werr != nil {
			return nil, werr
		}
		var respBuf [1500]byte
		rn, rerr := udpConn.Read(respBuf[:])
		if rerr != nil || rn < 12 {
			if rerr == nil {
				rerr = errors.New("short dns reply")
			}
			return nil, rerr
		}
		if binary.BigEndian.Uint16(respBuf[:2]) != msg.Header.ID {
			return nil, errors.New("dns txid mismatch")
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(respBuf[:rn])
		if err != nil {
			return nil, err
		}
		if hdr.RCode != dnsmessage.RCodeSuccess {
			return nil, fmt.Errorf("dns rcode %v", hdr.RCode)
		}
		_ = p.SkipAllQuestions()
		answers, err := p.AllAnswers()
		if err != nil {
			return nil, err
		}
		var ips []string
		for _, a := range answers {
			if a.Header.Type == dnsmessage.TypeA {
				if body, ok := a.Body.(*dnsmessage.AResource); ok {
					ips = append(ips, netip.AddrFrom4(body.A).String())
				}
			}
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no A records for %s", host)
		}
		return ips, nil
	}

	saveAndReturn := func(ips []string) ([]string, error) {
		now := time.Now()
		n.dnsMu.Lock()
		if len(n.dnsCache) >= ovpnDNSMaxCacheSize {
			n.dnsCache = make(map[string]ovpnDNSEntry, 64)
		}
		n.dnsCache[cacheKey] = ovpnDNSEntry{
			addrs:      append([]string(nil), ips...),
			expiresAt:  now.Add(ovpnDNSFreshTTL),
			staleUntil: now.Add(ovpnDNSStaleGrace),
		}
		n.dnsMu.Unlock()
		return ips, nil
	}

	var lastErr error
	// Aggressive staggered 2-server 160ms hedging cuts tail DNS latency on slow/lossy resolvers.
	if len(v4Servers) >= 2 {
		hctx, hcancel := context.WithCancel(ctx)
		defer hcancel()
		type qRes struct {
			ips []string
			err error
		}
		ch := make(chan qRes, 2)
		go func() {
			ips, err := queryOne(hctx, v4Servers[0])
			ch <- qRes{ips: ips, err: err}
		}()

		timer := time.NewTimer(currentOVPNDNSHedgeDelay())
		launchedSecond := false
		startSecond := func() {
			if launchedSecond {
				return
			}
			launchedSecond = true
			go func() {
				ips, err := queryOne(hctx, v4Servers[1])
				ch <- qRes{ips: ips, err: err}
			}()
		}

		select {
		case r := <-ch:
			timer.Stop()
			if r.err == nil && len(r.ips) > 0 {
				hcancel()
				return saveAndReturn(r.ips)
			}
			lastErr = r.err
			startSecond()
			r2 := <-ch
			if r2.err == nil && len(r2.ips) > 0 {
				hcancel()
				return saveAndReturn(r2.ips)
			}
			if r2.err != nil {
				lastErr = r2.err
			}
		case <-timer.C:
			startSecond()
			for i := 0; i < 2; i++ {
				r := <-ch
				if r.err == nil && len(r.ips) > 0 {
					hcancel()
					return saveAndReturn(r.ips)
				}
				if r.err != nil {
					lastErr = r.err
				}
			}
		case <-ctx.Done():
			timer.Stop()
			hcancel()
			return nil, ctx.Err()
		}
		v4Servers = v4Servers[2:]
	}

	for _, dnsAddr := range v4Servers {
		ips, err := queryOne(ctx, dnsAddr)
		if err == nil && len(ips) > 0 {
			return saveAndReturn(ips)
		}
		lastErr = err
	}
	// Fallback to RFC 1035 DNS-over-TCP inside the same tunnel when UDP/53 times out or is dropped.
	if ctx.Err() == nil {
		tcpTry := allV4ServersForTCP(n.dnsServers)
		for _, dnsAddr := range tcpTry {
			tCtx, tCancel := context.WithTimeout(ctx, 1800*time.Millisecond)
			ips, terr := n.queryOneTCP(tCtx, dnsAddr, msg.Header.ID, query)
			tCancel()
			if terr == nil && len(ips) > 0 {
				return saveAndReturn(ips)
			}
			if terr != nil {
				lastErr = terr
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("dns lookup failed")
	}
	return nil, lastErr
}

func allV4ServersForTCP(servers []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, 2)
	for _, s := range servers {
		if s.Is4() {
			out = append(out, s)
			if len(out) >= 2 {
				break
			}
		}
	}
	return out
}

func (n *ovpnNetStack) queryOneTCP(qctx context.Context, dnsAddr netip.Addr, txID uint16, query []byte) ([]string, error) {
	raddr := tcpip.FullAddress{
		NIC:  ovpnNICID,
		Addr: tcpip.AddrFromSlice(dnsAddr.AsSlice()),
		Port: 53,
	}
	laddr := tcpip.FullAddress{
		NIC:  ovpnNICID,
		Addr: tcpip.AddrFromSlice(n.localIP.AsSlice()),
	}
	tc, err := gonet.DialTCPWithBind(qctx, n.stk, laddr, raddr, ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	defer tc.Close()
	dl := time.Now().Add(1800 * time.Millisecond)
	if ctxDL, ok := qctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = tc.SetDeadline(dl)
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := tc.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(tc, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > 4096 {
		return nil, errors.New("short tcp dns reply")
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(tc, resp); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint16(resp[:2]) != txID {
		return nil, errors.New("dns txid mismatch")
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(resp)
	if err != nil {
		return nil, err
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("dns rcode %v", hdr.RCode)
	}
	_ = p.SkipAllQuestions()
	answers, err := p.AllAnswers()
	if err != nil {
		return nil, err
	}
	var ips []string
	for _, a := range answers {
		if a.Header.Type == dnsmessage.TypeA {
			if body, ok := a.Body.(*dnsmessage.AResource); ok {
				ips = append(ips, netip.AddrFrom4(body.A).String())
			}
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("no A records")
	}
	return ips, nil
}
