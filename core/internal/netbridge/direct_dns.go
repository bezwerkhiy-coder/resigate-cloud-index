package netbridge

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type directDNSCacheEntry struct {
	addrs     []string
	expiresAt time.Time
}

var (
	directDNSMu    sync.Mutex
	directDNSCache = make(map[string]directDNSCacheEntry, 128)
	directDNSServs = []string{"1.1.1.1:53", "8.8.8.8:53", "77.88.8.8:53", "9.9.9.9:53"}
)

// ResolveDirectIPv4 resolves IPv4 A records directly against public resolvers (UDP -> TCP fallback)
// with a 5-minute in-memory cache and zero /etc/resolv.conf or /etc/hosts filesystem reads,
// avoiding Android SELinux AVC denials in logcat.
func ResolveDirectIPv4(ctx context.Context, host string) ([]string, error) {
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if h == "" {
		return nil, errors.New("empty host")
	}
	if h == "localhost" {
		return []string{"127.0.0.1"}, nil
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return []string{ip.Unmap().String()}, nil
	}
	now := time.Now()
	directDNSMu.Lock()
	if ent, ok := directDNSCache[h]; ok && now.Before(ent.expiresAt) && len(ent.addrs) > 0 {
		out := append([]string(nil), ent.addrs...)
		directDNSMu.Unlock()
		return out, nil
	}
	directDNSMu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	name, err := dnsmessage.NewName(h + ".")
	if err != nil {
		return nil, err
	}
	txID := uint16(rand.UintN(65535))
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: txID, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	q, err := msg.Pack()
	if err != nil {
		return nil, err
	}

	var lastErr error
	for _, srv := range directDNSServs {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		ips, qerr := queryDirectDNSUDP(ctx, srv, txID, q)
		if qerr == nil && len(ips) > 0 {
			storeDirectDNS(h, ips, now)
			return ips, nil
		}
		lastErr = qerr
	}
	for _, srv := range directDNSServs[:2] {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		ips, qerr := queryDirectDNSTCP(ctx, srv, txID, q)
		if qerr == nil && len(ips) > 0 {
			storeDirectDNS(h, ips, now)
			return ips, nil
		}
		lastErr = qerr
	}
	if lastErr == nil {
		lastErr = errors.New("direct dns resolution failed")
	}
	return nil, lastErr
}

// DirectDialContext dials TCP/UDP directly using ResolveDirectIPv4 so Go never touches /etc/resolv.conf or /etc/hosts.
func DirectDialContext(ctx context.Context, timeout time.Duration, keepAlive time.Duration, network, address string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	targetAddr := address
	if _, perr := netip.ParseAddr(strings.Trim(host, "[]")); perr != nil {
		ips, rerr := ResolveDirectIPv4(ctx, host)
		if rerr != nil || len(ips) == 0 {
			if rerr == nil {
				rerr = errors.New("no IPv4 address")
			}
			return nil, rerr
		}
		targetAddr = net.JoinHostPort(ips[0], port)
	}
	d := net.Dialer{Timeout: timeout, KeepAlive: keepAlive}
	return d.DialContext(ctx, network, targetAddr)
}

func storeDirectDNS(h string, ips []string, now time.Time) {
	directDNSMu.Lock()
	if len(directDNSCache) > 512 {
		clear(directDNSCache)
	}
	directDNSCache[h] = directDNSCacheEntry{
		addrs:     append([]string(nil), ips...),
		expiresAt: now.Add(5 * time.Minute),
	}
	directDNSMu.Unlock()
}

func queryDirectDNSUDP(ctx context.Context, srv string, txID uint16, query []byte) ([]string, error) {
	d := net.Dialer{Timeout: 1800 * time.Millisecond}
	c, err := d.DialContext(ctx, "udp4", srv)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dl := time.Now().Add(1800 * time.Millisecond)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = c.SetDeadline(dl)
	if _, err := c.Write(query); err != nil {
		return nil, err
	}
	var buf [1500]byte
	n, err := c.Read(buf[:])
	if err != nil || n < 12 {
		if err == nil {
			err = errors.New("short dns reply")
		}
		return nil, err
	}
	return parseDirectDNSA(buf[:n], txID)
}

func queryDirectDNSTCP(ctx context.Context, srv string, txID uint16, query []byte) ([]string, error) {
	d := net.Dialer{Timeout: 2000 * time.Millisecond}
	c, err := d.DialContext(ctx, "tcp4", srv)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	dl := time.Now().Add(2000 * time.Millisecond)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = c.SetDeadline(dl)
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := c.Write(frame); err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err := readFullExact(c, lb[:]); err != nil {
		return nil, err
	}
	rl := int(binary.BigEndian.Uint16(lb[:]))
	if rl < 12 || rl > 4096 {
		return nil, errors.New("invalid tcp dns length")
	}
	resp := make([]byte, rl)
	if _, err := readFullExact(c, resp); err != nil {
		return nil, err
	}
	return parseDirectDNSA(resp, txID)
}

func readFullExact(c net.Conn, buf []byte) (int, error) {
	off := 0
	for off < len(buf) {
		n, err := c.Read(buf[off:])
		off += n
		if err != nil {
			return off, err
		}
	}
	return off, nil
}

func parseDirectDNSA(raw []byte, txID uint16) ([]string, error) {
	if len(raw) < 12 || binary.BigEndian.Uint16(raw[:2]) != txID {
		return nil, errors.New("dns txid mismatch")
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil {
		return nil, err
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		return nil, errors.New("dns non-zero rcode")
	}
	_ = p.SkipAllQuestions()
	ans, err := p.AllAnswers()
	if err != nil {
		return nil, err
	}
	var ips []string
	for _, a := range ans {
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
