package scanner

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"resigate/core/internal/catalog"
)

// NetProbeReport summarizes a fast (<2.5s) non-blocking network capability probe run in parallel
// with startup/network-change (strictly skipped in Global/Multi-Hop privacy modes).
type NetProbeReport struct {
	ProbedAtUnix       int64  `json:"probedAtUnix"`
	NetworkType        string `json:"networkType"`
	UDPHealthy         bool   `json:"udpHealthy"`
	HighPortUDPBlocked bool   `json:"highPortUdpBlocked,omitempty"`
	UDPRTTMs           int    `json:"udpRttMs,omitempty"`
	BaseTCPRTTMs       int    `json:"baseTcpRttMs,omitempty"`
	VPNUDPResponded    int    `json:"vpnUdpResponded,omitempty"`
	VPNUDPTested       int    `json:"vpnUdpTested,omitempty"`
	OpenPorts          []int  `json:"openPorts,omitempty"`
	PreferSoftEtherTCP bool   `json:"preferSoftEtherTcp"`
	SkippedPrivacy     bool   `json:"skippedPrivacy,omitempty"`
	Summary            string `json:"summary"`
}

// RunNetProbe probes basic WAN UDP availability (DNS :53 + up to 3 fresh cached OpenVPN-UDP relays)
// and TCP port reachability (up to 6 cached relay endpoints across distinct ports) within 2.4 seconds.
func RunNetProbe(ctx context.Context, networkType string, dnsServers []string, cachedNodes []ProbedNode) NetProbeReport {
	if ctx == nil {
		ctx = context.Background()
	}
	netLow := strings.ToLower(strings.TrimSpace(networkType))
	if netLow == "" {
		netLow = "wifi"
	}
	totalCap := 2400 * time.Millisecond
	tcpDialCap := 1200 * time.Millisecond
	udpProbeCap := 1100 * time.Millisecond
	if netLow == "cellular" {
		totalCap = 2800 * time.Millisecond
		tcpDialCap = 1800 * time.Millisecond
		udpProbeCap = 1600 * time.Millisecond
	}
	pctx, cancel := context.WithTimeout(ctx, totalCap)
	defer cancel()

	rep := NetProbeReport{
		ProbedAtUnix: time.Now().Unix(),
		NetworkType:  netLow,
		UDPHealthy:   true, // Optimistic default until proven blocked
	}

	var mu sync.Mutex
	var wg sync.WaitGroup

	// 1. Minimal UDP/53 DNS reachability test against up to 2 IPv4 resolvers.
	resolvers := make([]string, 0, 2)
	seenRes := map[string]bool{}
	addRes := func(s string) {
		if len(resolvers) >= 2 {
			return
		}
		h := strings.TrimSpace(s)
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
		if ip := net.ParseIP(h); ip == nil || ip.To4() == nil {
			return
		}
		addr := net.JoinHostPort(h, "53")
		if !seenRes[addr] {
			seenRes[addr] = true
			resolvers = append(resolvers, addr)
		}
	}
	for _, s := range dnsServers {
		addRes(s)
	}
	addRes("1.1.1.1")
	addRes("8.8.8.8")

	dnsUDPOK := false
	minUDPRTT := 0
	for _, rAddr := range resolvers {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			if rtt, ok := probeUDPDNSOnceWithTimeout(pctx, addr, udpProbeCap); ok {
				mu.Lock()
				dnsUDPOK = true
				if minUDPRTT == 0 || rtt < minUDPRTT {
					minUDPRTT = rtt
				}
				mu.Unlock()
			}
		}(rAddr)
	}

	// 2. High-port UDP check against up to 3 fresh (<3h) cached OpenVPN-UDP candidates
	// using a single RFC-clean 14-byte P_CONTROL_HARD_RESET_CLIENT_V2 datagram.
	now := time.Now()
	udpTargets := make([]string, 0, 3)
	seenEP := map[string]bool{}
	for _, n := range cachedNodes {
		if len(udpTargets) >= 3 {
			break
		}
		if !strings.EqualFold(n.Candidate.Proto, "udp") || n.Candidate.Port <= 0 {
			continue
		}
		if !n.ProbedAt.IsZero() && now.Sub(n.ProbedAt) > 3*time.Hour {
			continue
		}
		ep := n.Candidate.Endpoint()
		if ep != "" && !seenEP[ep] {
			seenEP[ep] = true
			udpTargets = append(udpTargets, ep)
		}
	}
	rep.VPNUDPTested = len(udpTargets)
	vpnUDPOK := 0
	for _, ep := range udpTargets {
		wg.Add(1)
		go func(endpoint string) {
			defer wg.Done()
			if probeOpenVPNUDPResetWithTimeout(pctx, endpoint, udpProbeCap) {
				mu.Lock()
				vpnUDPOK++
				mu.Unlock()
			}
		}(ep)
	}

	// 3. TCP port reachability across distinct cached TCP relay ports (max 6 dials, 1.2s each).
	type tcpTarget struct {
		ep   string
		port int
	}
	tcpTargets := make([]tcpTarget, 0, 6)
	portCount := map[int]int{}
	for _, n := range cachedNodes {
		if len(tcpTargets) >= 6 {
			break
		}
		if strings.EqualFold(n.Candidate.Proto, "udp") || n.Candidate.Port <= 0 {
			continue
		}
		if portCount[n.Candidate.Port] >= 1 {
			continue
		}
		ep := n.Candidate.Endpoint()
		if ep == "" || seenEP[ep] {
			continue
		}
		seenEP[ep] = true
		portCount[n.Candidate.Port]++
		tcpTargets = append(tcpTargets, tcpTarget{ep: ep, port: n.Candidate.Port})
	}
	openPortSet := map[int]bool{}
	minTCPRTT := 0
	for _, tt := range tcpTargets {
		wg.Add(1)
		go func(t tcpTarget) {
			defer wg.Done()
			dctx, dcancel := context.WithTimeout(pctx, tcpDialCap)
			defer dcancel()
			t0 := time.Now()
			c, err := (&net.Dialer{Timeout: tcpDialCap}).DialContext(dctx, "tcp4", t.ep)
			if err != nil {
				return
			}
			_ = c.Close()
			ms := maxInt(int(time.Since(t0).Milliseconds()), 1)
			mu.Lock()
			openPortSet[t.port] = true
			if minTCPRTT == 0 || ms < minTCPRTT {
				minTCPRTT = ms
			}
			mu.Unlock()
		}(tt)
	}

	wg.Wait()

	rep.UDPRTTMs = minUDPRTT
	rep.BaseTCPRTTMs = minTCPRTT
	rep.VPNUDPResponded = vpnUDPOK
	for p := range openPortSet {
		rep.OpenPorts = append(rep.OpenPorts, p)
	}
	sort.Ints(rep.OpenPorts)

	finalizeNetProbeReport(&rep, dnsUDPOK, len(resolvers))
	return rep
}

func finalizeNetProbeReport(rep *NetProbeReport, dnsUDPOK bool, numResolvers int) {
	switch {
	case !dnsUDPOK && rep.VPNUDPResponded == 0 && numResolvers > 0:
		rep.UDPHealthy = false
		rep.HighPortUDPBlocked = true
		rep.PreferSoftEtherTCP = true
		rep.Summary = fmt.Sprintf("UDP недоступен (%s) • приоритет SoftEther TCP", rep.NetworkType)
	case rep.VPNUDPTested >= 3 && rep.VPNUDPResponded == 0:
		// DNS :53 works, yet all 3 bare unprimed OpenVPN-UDP 0x38 probes timed out (often DPI/TSPU
		// filtering raw OpenVPN signatures or stale relays). Softly prioritize SoftEther in scanner,
		// while keeping UDPHealthy=true so high-entropy ChaCha20-Poly1305 SoftEther UDP Acceleration
		// is NOT falsely disabled on networks where raw UDP actually passes!
		rep.UDPHealthy = true
		rep.HighPortUDPBlocked = true
		rep.PreferSoftEtherTCP = true
		rep.Summary = fmt.Sprintf("OpenVPN-UDP 0/%d (DNS %d мс) • приоритет SoftEther TCP+UDP-Accel", rep.VPNUDPTested, rep.UDPRTTMs)
	default:
		rep.UDPHealthy = true
		rep.PreferSoftEtherTCP = false
		vpnNote := ""
		if rep.VPNUDPTested > 0 {
			vpnNote = fmt.Sprintf(", VPN-UDP %d/%d", rep.VPNUDPResponded, rep.VPNUDPTested)
		}
		tcpNote := ""
		if rep.BaseTCPRTTMs > 0 {
			tcpNote = fmt.Sprintf(" • TCP %d мс", rep.BaseTCPRTTMs)
		}
		rep.Summary = fmt.Sprintf("UDP открыт (DNS %d мс%s)%s • UDP + SE×4", rep.UDPRTTMs, vpnNote, tcpNote)
	}
}

func probeUDPDNSOnce(ctx context.Context, addr string) (int, bool) {
	return probeUDPDNSOnceWithTimeout(ctx, addr, 1100*time.Millisecond)
}

func probeUDPDNSOnceWithTimeout(ctx context.Context, addr string, timeout time.Duration) (int, bool) {
	var idBuf [2]byte
	_, _ = rand.Read(idBuf[:])
	txID := binary.BigEndian.Uint16(idBuf[:])
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: txID, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName("."),
			Type:  dnsmessage.TypeNS,
			Class: dnsmessage.ClassINET,
		}},
	}
	raw, err := msg.Pack()
	if err != nil {
		return 0, false
	}
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "udp4", addr)
	if err != nil {
		return 0, false
	}
	defer c.Close()
	dl := time.Now().Add(timeout)
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
		dl = cdl
	}
	_ = c.SetDeadline(dl)
	t0 := time.Now()
	if _, err := c.Write(raw); err != nil {
		return 0, false
	}
	var buf [512]byte
	n, err := c.Read(buf[:])
	if err != nil || n < 12 || binary.BigEndian.Uint16(buf[:2]) != txID {
		return 0, false
	}
	return maxInt(int(time.Since(t0).Milliseconds()), 1), true
}

func probeOpenVPNUDPReset(ctx context.Context, endpoint string) bool {
	return probeOpenVPNUDPResetWithTimeout(ctx, endpoint, 1100*time.Millisecond)
}

func probeOpenVPNUDPResetWithTimeout(ctx context.Context, endpoint string, timeout time.Duration) bool {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "udp4", endpoint)
	if err != nil {
		return false
	}
	defer c.Close()
	dl := time.Now().Add(timeout)
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
		dl = cdl
	}
	_ = c.SetDeadline(dl)
	// P_CONTROL_HARD_RESET_CLIENT_V2 (opcode=7 << 3 = 0x38, key_id=0) + 8-byte session_id + 0 ack + pid 0.
	var pkt [14]byte
	pkt[0] = 0x38
	_, _ = rand.Read(pkt[1:9])
	if _, err := c.Write(pkt[:]); err != nil {
		return false
	}
	var resp [128]byte
	n, err := c.Read(resp[:])
	if err != nil || n < 14 {
		return false
	}
	// Expect P_CONTROL_HARD_RESET_SERVER_V2 (opcode=8 << 3 = 0x40).
	return (resp[0] >> 3) == 8
}

// ApplyNetProbeOrdering softly reorders candidates using measured NetProbe hints without dropping
// any candidate (prevents false-positive lockouts on dynamic networks).
func ApplyNetProbeOrdering(cands []catalog.Candidate, rep NetProbeReport) {
	if len(cands) < 2 || rep.ProbedAtUnix == 0 || rep.SkippedPrivacy {
		return
	}
	openSet := make(map[int]bool, len(rep.OpenPorts))
	for _, p := range rep.OpenPorts {
		openSet[p] = true
	}
	rank := func(c catalog.Candidate) int {
		isUDP := strings.EqualFold(c.Proto, "udp")
		if rep.PreferSoftEtherTCP {
			if isUDP {
				return 3 // Softly demote UDP behind TCP when carrier blocks/shapes UDP
			}
			if openSet[c.Port] {
				return 0
			}
			if c.Port == 443 || c.Port == 995 {
				return 1
			}
			return 2
		}
		// UDP healthy: keep UDP & proven-open TCP ports right at the front.
		if isUDP || openSet[c.Port] {
			return 0
		}
		if c.Port == 443 || c.Port == 995 {
			return 1
		}
		return 2
	}
	sort.SliceStable(cands, func(i, j int) bool {
		return rank(cands[i]) < rank(cands[j])
	})
}
