package ovpn

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type recordConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (r *recordConn) Write(b []byte) (int, error) {
	r.mu.Lock()
	cp := append([]byte(nil), b...)
	r.writes = append(r.writes, cp)
	r.mu.Unlock()
	return len(b), nil
}

func (r *recordConn) Close() error { return nil }

type stubDialer struct{ conn net.Conn }

func (s stubDialer) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	return s.conn, nil
}

func TestDPISplitDialerFragmentsFirstTCPWriteOnly(t *testing.T) {
	rc := &recordConn{}
	d := &dpiSplitDialer{inner: stubDialer{conn: rc}, splitDelay: time.Millisecond}

	conn, err := d.DialContext(context.Background(), "tcp", "127.0.0.1:443")
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	first := []byte("\x00\x0e\x38\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d")
	n, err := conn.Write(first)
	if err != nil || n != len(first) {
		t.Fatalf("first write got n=%d err=%v", n, err)
	}
	second := []byte("\x00\x05\x40hello")
	n2, err := conn.Write(second)
	if err != nil || n2 != len(second) {
		t.Fatalf("second write got n=%d err=%v", n2, err)
	}

	if len(rc.writes) != 3 {
		t.Fatalf("expected 3 underlying writes (3B + rest + second), got %d", len(rc.writes))
	}
	if !bytes.Equal(rc.writes[0], first[:3]) || !bytes.Equal(rc.writes[1], first[3:]) || !bytes.Equal(rc.writes[2], second) {
		t.Fatalf("unexpected write segmentation: %x | %x | %x", rc.writes[0], rc.writes[1], rc.writes[2])
	}

	// UDP must not be split
	rcUDP := &recordConn{}
	dUDP := &dpiSplitDialer{inner: stubDialer{conn: rcUDP}, splitDelay: time.Millisecond}
	uConn, _ := dUDP.DialContext(context.Background(), "udp", "127.0.0.1:1194")
	_, _ = uConn.Write(first)
	if len(rcUDP.writes) != 1 {
		t.Fatalf("expected UDP write untouched (1 segment), got %d", len(rcUDP.writes))
	}

	// Verify Split2Multi fragments first multiple writes and Split1Tri creates 3 chunks on write 1
	rcMulti := &recordConn{}
	dMulti := &dpiSplitDialer{inner: stubDialer{conn: rcMulti}, strategy: DPIStrategySplit2Multi, splitDelay: time.Millisecond}
	mConn, _ := dMulti.DialContext(context.Background(), "tcp", "127.0.0.1:443")
	_, _ = mConn.Write(first)
	_, _ = mConn.Write(second)
	if len(rcMulti.writes) != 4 {
		t.Fatalf("expected 4 underlying writes for 2 multi-split calls, got %d", len(rcMulti.writes))
	}

	rcTri := &recordConn{}
	dTri := &dpiSplitDialer{inner: stubDialer{conn: rcTri}, strategy: DPIStrategySplit1Tri, splitDelay: time.Millisecond}
	tConn, _ := dTri.DialContext(context.Background(), "tcp", "127.0.0.1:443")
	_, _ = tConn.Write(first)
	if len(rcTri.writes) != 3 || !bytes.Equal(rcTri.writes[0], first[:1]) || !bytes.Equal(rcTri.writes[1], first[1:3]) {
		t.Fatalf("unexpected triple-split chunks: %d", len(rcTri.writes))
	}

	// Verify ProbeUDPOpenVPN discards priming packets like SoftEther and accepts HARD_RESET_SERVER_V2 (0x40)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket failed: %v", err)
	}
	defer pc.Close()
	go func() {
		var buf [2048]byte
		for {
			n, addr, rerr := pc.ReadFrom(buf[:])
			if rerr != nil {
				return
			}
			if n >= 14 && (buf[0]>>3) == 7 {
				kid := buf[0] & 0x07
				reply := []byte{(8 << 3) | kid, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0}
				_, _ = pc.WriteTo(reply, addr)
				return
			}
		}
	}()
	rtt, err := ProbeUDPOpenVPN(context.Background(), pc.LocalAddr().String(), time.Second)
	if err != nil || rtt <= 0 {
		t.Fatalf("ProbeUDPOpenVPN failed: rtt=%d err=%v", rtt, err)
	}
}

func TestUDPDPIDialerPrimingAndPolymorphicReset(t *testing.T) {
	reset0 := []byte{0x38, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0}
	dataPkt := []byte{0x30, 0xaa, 0xbb, 0xcc, 0xdd}

	// 1) udp_quic_plain: 3x QUIC v1 Initial (1200..1231B, byte[9]>=0x80) + untouched reset + untouched data
	rcQP := &recordConn{}
	dQP := &udpDPIDialer{inner: stubDialer{conn: rcQP}, strategy: UDPDPIQuicPlain}
	cQP, err := dQP.DialContext(context.Background(), "udp4", "127.0.0.1:1194")
	if err != nil {
		t.Fatalf("dial quic_plain failed: %v", err)
	}
	if n, err := cQP.Write(reset0); err != nil || n != len(reset0) {
		t.Fatalf("quic_plain reset write got n=%d err=%v", n, err)
	}
	if n, err := cQP.Write(dataPkt); err != nil || n != len(dataPkt) {
		t.Fatalf("quic_plain data write got n=%d err=%v", n, err)
	}
	if len(rcQP.writes) != 5 {
		t.Fatalf("expected 5 writes (3 QUIC + reset + data), got %d", len(rcQP.writes))
	}
	for i := 0; i < 3; i++ {
		w := rcQP.writes[i]
		if len(w) < 1200 || len(w) > 1231 || w[0] != 0xC3 || w[9] < 0x80 {
			t.Fatalf("priming packet %d malformed: len=%d b0=%#x b9=%#x", i, len(w), w[0], w[9])
		}
	}
	if !bytes.Equal(rcQP.writes[3], reset0) || !bytes.Equal(rcQP.writes[4], dataPkt) {
		t.Fatalf("quic_plain must not alter reset or data payloads")
	}

	// 2) udp_quic_keyid: 3x QUIC + expanded HARD_RESET preserving keyID & packetID=0 + untouched data
	reset5 := []byte{(7 << 3) | 5, 9, 8, 7, 6, 5, 4, 3, 2, 0, 0, 0, 0, 0}
	rcQK := &recordConn{}
	dQK := &udpDPIDialer{inner: stubDialer{conn: rcQK}, strategy: UDPDPIQuicKeyID}
	cQK, _ := dQK.DialContext(context.Background(), "udp4", "127.0.0.1:1194")
	if n, err := cQK.Write(reset5); err != nil || n != len(reset5) {
		t.Fatalf("quic_keyid Write must return original len(b)=%d, got n=%d err=%v", len(reset5), n, err)
	}
	data5 := []byte{(6 << 3) | 5, 0x11, 0x22}
	_, _ = cQK.Write(data5)
	if len(rcQK.writes) != 5 {
		t.Fatalf("expected 5 writes, got %d", len(rcQK.writes))
	}
	poly := rcQK.writes[3]
	if len(poly) < 30+64 || poly[0] != reset5[0] || !bytes.Equal(poly[1:9], reset5[1:9]) || poly[9] != 2 || !bytes.Equal(poly[26:30], []byte{0, 0, 0, 0}) {
		t.Fatalf("polymorphic HARD_RESET invalid: len=%d b0=%#x b9=%d pid=%x", len(poly), poly[0], poly[9], poly[26:30])
	}
	if !bytes.Equal(rcQK.writes[4], data5) {
		t.Fatalf("quic_keyid must not mutate P_DATA_V1")
	}

	// 3) udp_rand_plain: 4x compact random packets (64..159B, safe opcode, byte[9]>=0x80)
	rcRP := &recordConn{}
	dRP := &udpDPIDialer{inner: stubDialer{conn: rcRP}, strategy: UDPDPIRandPlain}
	cRP, _ := dRP.DialContext(context.Background(), "udp4", "127.0.0.1:1194")
	_, _ = cRP.Write(reset0)
	if len(rcRP.writes) != 5 {
		t.Fatalf("expected 5 writes (4 rand + reset), got %d", len(rcRP.writes))
	}
	for i := 0; i < 4; i++ {
		w := rcRP.writes[i]
		op := w[0] >> 3
		if len(w) < 64 || len(w) >= 160 || op == 6 || op == 7 || w[9] < 0x80 {
			t.Fatalf("compact random priming %d invalid: len=%d op=%d b9=%#x", i, len(w), op, w[9])
		}
	}

	// 4) Strategy normalization maps TCP/empty strategies to udp_quic_plain
	if got := NormalizeUDPDPIStrategy(""); got != UDPDPIQuicPlain {
		t.Fatalf("expected %s, got %s", UDPDPIQuicPlain, got)
	}
	if got := NormalizeUDPDPIStrategy(DPIStrategySplit3Delay); got != UDPDPIQuicPlain {
		t.Fatalf("expected %s for TCP strategy, got %s", UDPDPIQuicPlain, got)
	}
	if got := NormalizeUDPDPIStrategy(UDPDPIQuicKeyID); got != UDPDPIQuicKeyID {
		t.Fatalf("expected %s, got %s", UDPDPIQuicKeyID, got)
	}
}

func TestProbeUDPOpenVPNAutoFallback(t *testing.T) {
	// Simulated DPI: drops any KeyID=0 (0x38) packet, answers only primed non-zero KeyID (0x39..0x3F).
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket failed: %v", err)
	}
	defer pc.Close()
	go func() {
		var buf [2048]byte
		primed := map[string]int{}
		for {
			n, addr, rerr := pc.ReadFrom(buf[:])
			if rerr != nil {
				return
			}
			k := addr.String()
			op := buf[0] >> 3
			kid := buf[0] & 0x07
			if op != 7 {
				if n >= 10 && buf[9] >= 0x80 {
					primed[k]++
				}
				continue
			}
			if kid == 0 {
				continue // simulate strict DPI dropping 0x38 even after QUIC
			}
			if primed[k] >= 3 {
				reply := []byte{(8 << 3) | kid, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 0, 0, 0, 9, 8, 7, 6, 5, 4, 3, 2, 0, 0, 0, 0}
				_, _ = pc.WriteTo(reply, addr)
				return
			}
		}
	}()
	rtt, matched, err := ProbeUDPOpenVPNAuto(context.Background(), pc.LocalAddr().String(), 1200*time.Millisecond, UDPDPIQuicPlain)
	if err != nil || rtt <= 0 || matched != UDPDPIRandKeyID {
		t.Fatalf("expected fallback to %s, got matched=%q rtt=%d err=%v", UDPDPIRandKeyID, matched, rtt, err)
	}
}

func TestHasTLSAuthOrCryptIgnoresComments(t *testing.T) {
	commentOnly := []byte("# Enable tls-auth if needed\n; tls-crypt key.txt\nproto udp\ncipher AES-128-CBC\n")
	if hasTLSAuthOrCrypt(commentOnly) {
		t.Fatalf("commented tls-auth/tls-crypt must not trigger detection")
	}
	for _, sample := range []string{
		"proto udp\ntls-auth ta.key 1\n",
		"proto udp\n<tls-auth>\nKEY\n</tls-auth>\n",
		"proto udp\ntls-crypt tc.key\n",
		"proto udp\n<tls-crypt-v2>\nKEY\n</tls-crypt-v2>\n",
	} {
		if !hasTLSAuthOrCrypt([]byte(sample)) {
			t.Fatalf("expected active directive detected in %q", sample)
		}
	}
}

func TestOVPNNetStackInitAndLookupLiteral(t *testing.T) {
	stk, err := newOVPNNetStack(
		netip.MustParseAddr("10.211.1.2"),
		[]netip.Addr{netip.MustParseAddr("1.1.1.1")},
		1280,
	)
	if err != nil {
		t.Fatalf("newOVPNNetStack failed: %v", err)
	}
	defer stk.close()

	ips, err := stk.lookupHost(context.Background(), "8.8.8.8")
	if err != nil || len(ips) != 1 || ips[0] != "8.8.8.8" {
		t.Fatalf("expected literal lookup 8.8.8.8, got %v err=%v", ips, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, _, err := func() (any, bool, error) {
		p, ok := stk.readOutbound(ctx)
		if ok {
			p.DecRef()
		}
		return p, ok, nil
	}(); err != nil {
		t.Fatal(err)
	}
}
