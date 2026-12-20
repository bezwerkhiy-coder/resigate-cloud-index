package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"resigate/core/internal/ovpn"
	"resigate/core/internal/split"
)

var (
	dpiDirectUniversal atomic.Bool
	cloudflarePrefixes = []netip.Prefix{
	netip.MustParsePrefix("103.21.244.0/22"),
	netip.MustParsePrefix("103.22.200.0/22"),
	netip.MustParsePrefix("103.31.4.0/22"),
	netip.MustParsePrefix("104.16.0.0/13"),
	netip.MustParsePrefix("104.24.0.0/14"),
	netip.MustParsePrefix("108.162.192.0/18"),
	netip.MustParsePrefix("131.0.72.0/22"),
	netip.MustParsePrefix("141.101.64.0/18"),
	netip.MustParsePrefix("162.158.0.0/15"),
	netip.MustParsePrefix("172.64.0.0/13"),
	netip.MustParsePrefix("173.245.48.0/20"),
	netip.MustParsePrefix("188.114.96.0/20"),
	netip.MustParsePrefix("190.93.240.0/20"),
	netip.MustParsePrefix("197.234.240.0/22"),
	netip.MustParsePrefix("198.41.128.0/17"),
	}
)

// IsCloudflareIP reports whether ip falls inside Cloudflare's anycast IPv4 ranges
// (which suffer TSPU stateful ~16 KiB throttling on direct MSG_OOB connections and MUST stay on VPN).
func IsCloudflareIP(ip netip.Addr) bool {
	if !ip.Is4() {
		return false
	}
	for _, p := range cloudflarePrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// SetDPIDirectUniversalEnabled enables opt-in Wilson-bandit DPI-Direct across general non-Cloudflare HTTPS hosts.
func SetDPIDirectUniversalEnabled(enabled bool) {
	dpiDirectUniversal.Store(enabled)
}

// IsDPIDirectUniversalEnabled reports whether opt-in universal DPI-Direct is active.
func IsDPIDirectUniversalEnabled() bool {
	return dpiDirectUniversal.Load()
}

// IsDPIDirectEligibleHost returns true for vetted non-Cloudflare HTTPS hosts (or any safe non-blocked host when universal DPI-Direct is enabled).
// Keeps YouTube playback/GGC (`youtube.com`, `youtubei.googleapis.com`, `googlevideo.com`),
// Cloudflare-backed sites (`discord.com`, `x.com`, `rutracker.org`), Telegram, and strict AI/bank hosts on VPN.
func IsDPIDirectEligibleHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || !strings.Contains(h, ".") || net.ParseIP(h) != nil {
		return false
	}
	if split.IsStrictCleanHost(h) {
		return false
	}
	blockedSuffixes := []string{
		"youtube.com", "youtu.be", "youtube-nocookie.com",
		"youtubei.googleapis.com", "googlevideo.com",
		"discord.com", "discord.gg", "discordapp.com", "discordapp.net",
		"x.com", "twitter.com", "twimg.com",
		"rutracker.org", "telegram.org", "t.me", "telegram.me",
		"cloudflare.com", "cloudflare.net",
	}
	for _, sfx := range blockedSuffixes {
		if h == sfx || strings.HasSuffix(h, "."+sfx) {
			return false
		}
	}
	allowedSuffixes := []string{
		"instagram.com", "cdninstagram.com", "fbcdn.net", "facebook.com",
		"ytimg.com", "ggpht.com",
		"ntc.party", "medium.com", "soundcloud.com", "sndcdn.com",
		"patreon.com", "vimeo.com", "vimeocdn.com", "wikimedia.org", "wikipedia.org",
	}
	for _, sfx := range allowedSuffixes {
		if h == sfx || strings.HasSuffix(h, "."+sfx) {
			return true
		}
	}
	return dpiDirectUniversal.Load()
}

// ComputeOOBSNIOffset finds the byte offset inside a TLS ClientHello right after the first byte
// of the primary domain label (skipping `www.`) for 1-byte TCP MSG_OOB injection.
func ComputeOOBSNIOffset(clientHello []byte, host string) (int, bool) {
	if len(clientHello) < 40 || clientHello[0] != 0x16 || clientHello[5] != 0x01 {
		return 0, false
	}
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if len(clean) < 3 {
		return 0, false
	}
	idx := bytes.Index(bytes.ToLower(clientHello), []byte(clean))
	if idx < 0 {
		return 0, false
	}
	shift := 1
	if strings.HasPrefix(clean, "www.") && len(clean) > 5 {
		shift = 5
	}
	cut := idx + shift
	if cut > 5 && cut < len(clientHello) {
		return cut, true
	}
	return 0, false
}

// DPIDirectCache tracks hosts blocked by ISP/TSPU (30-min cooldown) so failed direct attempts
// never repeat on subsequent streams.
type DPIDirectCache struct {
	mu      sync.Mutex
	blocked map[string]time.Time
}

var globalDPICache = &DPIDirectCache{
	blocked: make(map[string]time.Time, 64),
}

func GlobalDPIDirectCache() *DPIDirectCache { return globalDPICache }

func (c *DPIDirectCache) IsBlocked(host string) bool {
	k := strings.ToLower(strings.TrimSpace(host))
	c.mu.Lock()
	until, ok := c.blocked[k]
	if ok && time.Now().After(until) {
		delete(c.blocked, k)
		ok = false
	}
	c.mu.Unlock()
	return ok
}

func (c *DPIDirectCache) MarkOK(host string) {
	k := strings.ToLower(strings.TrimSpace(host))
	c.mu.Lock()
	delete(c.blocked, k)
	c.mu.Unlock()
}

func (c *DPIDirectCache) MarkBlocked(host string) {
	k := strings.ToLower(strings.TrimSpace(host))
	c.mu.Lock()
	if len(c.blocked) > 512 {
		clear(c.blocked)
	}
	c.blocked[k] = time.Now().Add(30 * time.Minute)
	c.mu.Unlock()
}

func (c *DPIDirectCache) Clear() {
	c.mu.Lock()
	clear(c.blocked)
	c.mu.Unlock()
}

func resolveIPv4UDPDirect(ctx context.Context, host, dnsAddr string, timeout time.Duration) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil && a.Unmap().Is4() {
		return a.Unmap(), true
	}
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if clean == "" {
		return netip.Addr{}, false
	}
	if dnsAddr == "" {
		dnsAddr = "8.8.8.8:53"
	} else if !strings.Contains(dnsAddr, ":") {
		dnsAddr += ":53"
	}
	txID := uint16(time.Now().UnixNano() & 0xFFFF)
	q := make([]byte, 0, len(clean)+24)
	q = append(q, byte(txID>>8), byte(txID), 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0)
	for _, lbl := range strings.Split(clean, ".") {
		if len(lbl) == 0 || len(lbl) > 63 {
			return netip.Addr{}, false
		}
		q = append(q, byte(len(lbl)))
		q = append(q, lbl...)
	}
	q = append(q, 0x00, 0x00, 0x01, 0x00, 0x01)

	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp4", dnsAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(q); err != nil {
		return netip.Addr{}, false
	}
	var resp [1500]byte
	n, err := conn.Read(resp[:])
	if err != nil || n < 12 || binary.BigEndian.Uint16(resp[:2]) != txID || resp[3]&0x0F != 0 {
		return netip.Addr{}, false
	}
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	pos := 12
	skipName := func() bool {
		for steps := 0; steps < 64 && pos < n; steps++ {
			l := int(resp[pos])
			if l == 0 {
				pos++
				return true
			}
			if l&0xC0 == 0xC0 {
				pos += 2
				return pos <= n
			}
			pos += 1 + l
		}
		return false
	}
	for i := 0; i < qd; i++ {
		if !skipName() || pos+4 > n {
			return netip.Addr{}, false
		}
		pos += 4
	}
	for i := 0; i < an; i++ {
		if !skipName() || pos+10 > n {
			return netip.Addr{}, false
		}
		rtype := binary.BigEndian.Uint16(resp[pos : pos+2])
		rdlen := int(binary.BigEndian.Uint16(resp[pos+8 : pos+10]))
		pos += 10
		if pos+rdlen > n {
			return netip.Addr{}, false
		}
		if rtype == 1 && rdlen == 4 {
			ip := netip.AddrFrom4([4]byte{resp[pos], resp[pos+1], resp[pos+2], resp[pos+3]})
			if !ip.IsUnspecified() && !ip.IsLoopback() {
				return ip, true
			}
		}
		pos += rdlen
	}
	return netip.Addr{}, false
}

// tryConnectDPIDirect attempts a direct TLS connection using userspace desynchronization
// (`tcp_split_midsld`, `oob_midsld`, `wssize_split_midsld`, `tls_rec_midsld`, `split3_2ms`) orchestrated
// by `ovpn.GlobalDPIDirectCircular()`, waiting for the first ServerHello chunk (0x16).
// Any failure returns nil without touching the client socket so callers fall back seamlessly to VPN.
func tryConnectDPIDirect(ctx context.Context, host string, port int, clientHello []byte, directDNS string) (net.Conn, []byte, string) {
	if port != 443 || !IsDPIDirectEligibleHost(host) || globalDPICache.IsBlocked(host) {
		return nil, nil, ""
	}
	midWire, midOK := ovpn.FindTLSSNIMidSLDWireOffset(clientHello)
	if !midOK {
		midWire, midOK = ComputeOOBSNIOffset(clientHello, host)
	}
	if !midOK {
		return nil, nil, ""
	}
	ip, ok := resolveIPv4UDPDirect(ctx, host, directDNS, 900*time.Millisecond)
	if !ok {
		return nil, nil, ""
	}
	if IsCloudflareIP(ip) || IsLANIP(net.IP(ip.AsSlice())) || split.IsTelegramIP(ip.String()) {
		globalDPICache.MarkBlocked(host)
		return nil, nil, ""
	}

	orch := ovpn.GlobalDPIDirectCircular()
	maxTries := 1
	if ovpn.IsDesyncCircularEnabled() {
		maxTries = 2
	}
	for attempt := 0; attempt < maxTries; attempt++ {
		if ctx != nil && ctx.Err() != nil {
			return nil, nil, ""
		}
		strat := orch.Pick(host)
		if !ovpn.IsDesyncTLSRecordSplitEnabled() &&
			(strat == ovpn.DesyncStratTLSRecMidSLD || strat == ovpn.DesyncStratMultiRec3Seg || strat == ovpn.DesyncStratWssizeRecMidSLD) {
			strat = ovpn.DesyncStratOOBMidSLD
		}
		d := net.Dialer{Timeout: 1200 * time.Millisecond, KeepAlive: 20 * time.Second}
		conn, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), "443"))
		if err != nil {
			return nil, nil, ""
		}
		tc, isTCP := conn.(*net.TCPConn)
		if !isTCP {
			_ = conn.Close()
			return nil, nil, ""
		}
		_ = tc.SetNoDelay(true)
		wssizeUsed := false
		if strat == ovpn.DesyncStratWssizeSplitMidSLD || strat == ovpn.DesyncStratWssizeRecMidSLD || ovpn.IsDesyncWssizeEnabled() {
			sz := 8192
			if strat == ovpn.DesyncStratWssizeSplitMidSLD || strat == ovpn.DesyncStratWssizeRecMidSLD {
				sz = 4096
			}
			_ = tc.SetReadBuffer(sz)
			wssizeUsed = true
		}
		_ = tc.SetWriteDeadline(time.Now().Add(1500 * time.Millisecond))
		werr := writeDPIDirectClientHello(tc, clientHello, midWire, strat)
		_ = tc.SetWriteDeadline(time.Time{})
		if werr != nil {
			_ = tc.Close()
			orch.RecordFailure(host, strat, "early_rst")
			continue
		}

		first := make([]byte, 8192)
		_ = tc.SetReadDeadline(time.Now().Add(1400 * time.Millisecond))
		n, rerr := tc.Read(first)
		_ = tc.SetReadDeadline(time.Time{})
		if rerr != nil || n < 5 || first[0] != 0x16 {
			_ = tc.Close()
			reason := "timeout"
			if rerr != nil {
				low := strings.ToLower(rerr.Error())
				if strings.Contains(low, "reset") || strings.Contains(low, "eof") {
					reason = "early_rst"
				}
			}
			orch.RecordFailure(host, strat, reason)
			continue
		}
		if wssizeUsed {
			_ = tc.SetReadBuffer(256 * 1024)
		}
		orch.RecordSuccess(host, strat)
		globalDPICache.MarkOK(host)
		return tc, first[:n], strat
	}
	globalDPICache.MarkBlocked(host)
	return nil, nil, ""
}

func writeDPIDirectClientHello(tc *net.TCPConn, clientHello []byte, midWire int, strat string) error {
	payloadCut := midWire - 5
	switch strat {
	case ovpn.DesyncStratTCPSplitMidSLD, ovpn.DesyncStratWssizeSplitMidSLD:
		if midWire > 3 && midWire < len(clientHello) {
			if _, err := tc.Write(clientHello[:midWire]); err != nil {
				return err
			}
			time.Sleep(1500 * time.Microsecond)
			_, err := tc.Write(clientHello[midWire:])
			return err
		}
	case ovpn.DesyncStratTLSRecMidSLD, ovpn.DesyncStratWssizeRecMidSLD:
		if recs, ok := ovpn.SplitTLSClientHelloRecord(clientHello, payloadCut); ok {
			for i, rec := range recs {
				if _, err := tc.Write(rec); err != nil {
					return err
				}
				if i+1 < len(recs) {
					time.Sleep(1500 * time.Microsecond)
				}
			}
			return nil
		}
	case ovpn.DesyncStratMultiRec3Seg:
		if recs, ok := ovpn.SplitTLSClientHelloRecord(clientHello, 1, payloadCut); ok {
			for i, rec := range recs {
				if _, err := tc.Write(rec); err != nil {
					return err
				}
				if i+1 < len(recs) {
					time.Sleep(1200 * time.Microsecond)
				}
			}
			return nil
		}
	case ovpn.DesyncStratSplit3:
		if len(clientHello) >= 6 {
			if _, err := tc.Write(clientHello[:3]); err != nil {
				return err
			}
			time.Sleep(1500 * time.Microsecond)
			_, err := tc.Write(clientHello[3:])
			return err
		}
	}
	// Default / oob_midsld: 1-byte TCP MSG_OOB right at midsld of SNI.
	if _, err := tc.Write(clientHello[:midWire]); err != nil {
		return err
	}
	if err := sendSingleOOBByte(tc, 'a'); err != nil {
		return err
	}
	time.Sleep(2 * time.Millisecond)
	_, err := tc.Write(clientHello[midWire:])
	return err
}

// pipeDPIDirectMonitored pipes a DPI-Direct stream while watching for TSPU stateful ~16 KiB stalls.
func pipeDPIDirectMonitored(ctx context.Context, client net.Conn, clientReader io.Reader, up net.Conn, host string, strat string, initialRX int) {
	var rxTotal atomic.Int64
	rxTotal.Store(int64(initialRX))
	var txAfterHello atomic.Bool
	var markedOK atomic.Bool
	if initialRX >= 32*1024 {
		markedOK.Store(true)
		globalDPICache.MarkOK(host)
	}
	done := make(chan struct{})
	if ctx != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = client.SetDeadline(time.Now())
				_ = up.SetDeadline(time.Now())
			case <-done:
			}
		}()
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		for {
			n, err := clientReader.Read(buf)
			if n > 0 {
				txAfterHello.Store(true)
				if _, werr := up.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		if tc, ok := up.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 64*1024)
		for {
			if !markedOK.Load() && txAfterHello.Load() {
				_ = up.SetReadDeadline(time.Now().Add(5 * time.Second))
			} else {
				_ = up.SetReadDeadline(time.Time{})
			}
			n, err := up.Read(buf)
			if n > 0 {
				tot := rxTotal.Add(int64(n))
				if tot >= 32*1024 && markedOK.CompareAndSwap(false, true) {
					globalDPICache.MarkOK(host)
				}
				if _, werr := client.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() && !markedOK.Load() {
					got := rxTotal.Load()
					if got >= 4096 && got <= 28*1024 {
						if strat != "" {
							ovpn.GlobalDPIDirectCircular().RecordFailure(host, strat, "16kb_stall")
						}
						globalDPICache.MarkBlocked(host)
						break
					}
					continue
				}
				break
			}
		}
		if tc, ok := client.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	close(done)
}
