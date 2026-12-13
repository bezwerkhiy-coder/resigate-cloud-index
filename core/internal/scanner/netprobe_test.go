package scanner

import (
	"context"
	"net"
	"testing"
	"time"

	"resigate/core/internal/catalog"
)

func TestApplyNetProbeOrdering(t *testing.T) {
	base := []catalog.Candidate{
		{ID: "u1", Proto: "udp", Port: 1194},
		{ID: "t1", Proto: "tcp", Port: 1844},
		{ID: "t2", Proto: "tcp", Port: 995},
		{ID: "t3", Proto: "tcp", Port: 1443},
		{ID: "u2", Proto: "udp", Port: 1700},
	}

	// 1. PreferSoftEtherTCP: open TCP port (1443) first, then 995/443, then other TCP, then UDP last (0 dropped!).
	c1 := append([]catalog.Candidate(nil), base...)
	ApplyNetProbeOrdering(c1, NetProbeReport{
		ProbedAtUnix:       time.Now().Unix(),
		UDPHealthy:         false,
		PreferSoftEtherTCP: true,
		OpenPorts:          []int{1443},
	})
	want1 := []string{"t3", "t2", "t1", "u1", "u2"}
	if len(c1) != len(want1) {
		t.Fatalf("candidates dropped: got %d want %d", len(c1), len(want1))
	}
	for i, id := range want1 {
		if c1[i].ID != id {
			t.Fatalf("PreferSoftEtherTCP order[%d]=%s want %s (full=%v)", i, c1[i].ID, id, c1)
		}
	}

	// 2. UDPHealthy: UDP and proven-open TCP ports come first, stable relative order preserved.
	c2 := append([]catalog.Candidate(nil), base...)
	ApplyNetProbeOrdering(c2, NetProbeReport{
		ProbedAtUnix:       time.Now().Unix(),
		UDPHealthy:         true,
		PreferSoftEtherTCP: false,
		OpenPorts:          []int{1443},
	})
	want2 := []string{"u1", "t3", "u2", "t2", "t1"}
	for i, id := range want2 {
		if c2[i].ID != id {
			t.Fatalf("UDPHealthy order[%d]=%s want %s", i, c2[i].ID, id)
		}
	}

	// 3. SkippedPrivacy: must be a strict no-op.
	c3 := append([]catalog.Candidate(nil), base...)
	ApplyNetProbeOrdering(c3, NetProbeReport{
		ProbedAtUnix:       time.Now().Unix(),
		PreferSoftEtherTCP: true,
		SkippedPrivacy:     true,
		OpenPorts:          []int{1443},
	})
	for i := range base {
		if c3[i].ID != base[i].ID {
			t.Fatalf("SkippedPrivacy mutated candidate order at %d", i)
		}
	}
}

func TestProbeOpenVPNUDPResetLoopback(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer srv.Close()

	go func() {
		var buf [64]byte
		_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, src, rerr := srv.ReadFromUDP(buf[:])
		if rerr != nil || n != 14 || buf[0] != 0x38 {
			return
		}
		// Reply with valid P_CONTROL_HARD_RESET_SERVER_V2 (opcode 8 << 3 = 0x40).
		var rep [26]byte
		rep[0] = 0x40
		_, _ = srv.WriteToUDP(rep[:], src)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if !probeOpenVPNUDPReset(ctx, srv.LocalAddr().String()) {
		t.Fatal("expected probeOpenVPNUDPReset to succeed on 0x38 -> 0x40 loopback")
	}

	// Non-OpenVPN reply (e.g. opcode != 8) must return false.
	srvBad, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen bad udp: %v", err)
	}
	defer srvBad.Close()
	go func() {
		var buf [64]byte
		_ = srvBad.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, src, rerr := srvBad.ReadFromUDP(buf[:])
		if rerr != nil {
			return
		}
		var rep [20]byte
		rep[0] = 0x30
		_, _ = srvBad.WriteToUDP(rep[:], src)
	}()
	if probeOpenVPNUDPReset(ctx, srvBad.LocalAddr().String()) {
		t.Fatal("expected probeOpenVPNUDPReset to reject opcode != 8")
	}
}

func TestNetProbeKeepsSoftEtherUDPAccelWhenDNSWorksButBareOVPNFails(t *testing.T) {
	// Case A: DNS :53 UDP succeeded, bare unprimed 0x38 OpenVPN probes got 0/3 (typical TSPU/DPI).
	// Must prioritize SoftEther TCP in scanner WITHOUT disabling SoftEther ChaCha20 UDP Acceleration!
	repDPI := NetProbeReport{
		ProbedAtUnix:    time.Now().Unix(),
		NetworkType:     "wifi",
		UDPRTTMs:        18,
		VPNUDPTested:    3,
		VPNUDPResponded: 0,
		OpenPorts:       []int{443},
	}
	finalizeNetProbeReport(&repDPI, true, 2)
	if !repDPI.UDPHealthy || !repDPI.PreferSoftEtherTCP || !repDPI.HighPortUDPBlocked {
		t.Fatalf("unexpected DPI report: %+v", repDPI)
	}

	// Case B: Neither DNS :53 UDP nor OpenVPN-UDP responded -> raw WAN UDP blocked -> UDPHealthy=false.
	repDead := NetProbeReport{
		ProbedAtUnix:    time.Now().Unix(),
		NetworkType:     "cellular",
		VPNUDPTested:    3,
		VPNUDPResponded: 0,
	}
	finalizeNetProbeReport(&repDead, false, 2)
	if repDead.UDPHealthy || !repDead.PreferSoftEtherTCP {
		t.Fatalf("expected UDPHealthy=false when DNS and VPN-UDP both fail: %+v", repDead)
	}
}
