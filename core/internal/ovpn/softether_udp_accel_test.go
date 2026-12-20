package ovpn

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestSoftEtherUDPAccelCodecV2AndV1(t *testing.T) {
	var cliKeyV2, srvKeyV2 [seUDPKeySizeV2]byte
	_, _ = rand.Read(cliKeyV2[:])
	_, _ = rand.Read(srvKeyV2[:])

	cliV2, err := newSEUDPAccelCodec(2, 0x11223344, 0x55667788, cliKeyV2[:], srvKeyV2[:])
	if err != nil {
		t.Fatalf("cliV2: %v", err)
	}
	srvV2, err := newSEUDPAccelCodec(2, 0x55667788, 0x11223344, srvKeyV2[:], cliKeyV2[:])
	if err != nil {
		t.Fatalf("srvV2: %v", err)
	}

	// Full L3NAT MSS 1340 Ethernet frame (14 + 20 + 20 + 1340 = 1394 B) must fit inside seUDPMaxPacketSize (1460 B).
	frame1394 := make([]byte, 1394)
	_, _ = rand.Read(frame1394)
	pkt1, err := cliV2.Seal(frame1394, 0, 1234, 5678, seUDPMaxPacketSize)
	if err != nil {
		t.Fatalf("v2 seal 1394: %v", err)
	}
	if len(pkt1) > seUDPMaxPacketSize {
		t.Fatalf("v2 sealed 1394B frame exceeds max packet size: got %d > %d", len(pkt1), seUDPMaxPacketSize)
	}
	dec, comp, pTick, eTick, ok := srvV2.Open(pkt1)
	if !ok || comp || pTick != 1234 || eTick != 5678 || !bytes.Equal(dec, frame1394) {
		t.Fatalf("v2 round-trip mismatch: ok=%v comp=%v pTick=%d eTick=%d len=%d", ok, comp, pTick, eTick, len(dec))
	}

	// Nonce uniqueness across consecutive calls.
	pkt2, err := cliV2.Seal(nil, 0, 1250, 5678, 1000)
	if err != nil {
		t.Fatalf("v2 keepalive seal: %v", err)
	}
	if bytes.Equal(pkt1[:seUDPIVSizeV2], pkt2[:seUDPIVSizeV2]) {
		t.Fatal("v2 reused nonce across consecutive packets")
	}
	kaData, _, kaTick, kaEcho, kaOK := srvV2.Open(pkt2)
	if !kaOK || len(kaData) != 0 || kaTick != 1250 || kaEcho != 5678 {
		t.Fatalf("v2 keepalive decode mismatch: ok=%v len=%d tick=%d echo=%d", kaOK, len(kaData), kaTick, kaEcho)
	}

	// Tamper rejection (AEAD Poly1305 tag).
	tampered := append([]byte(nil), pkt1...)
	tampered[len(tampered)-1] ^= 0x01
	if _, _, _, _, ok := srvV2.Open(tampered); ok {
		t.Fatal("v2 accepted tampered ciphertext")
	}

	// Wrong cookie rejection even with valid encryption key.
	wrongCookie, _ := newSEUDPAccelCodec(2, 0x99999999, 0x11223344, srvKeyV2[:], cliKeyV2[:])
	if _, _, _, _, ok := wrongCookie.Open(pkt1); ok {
		t.Fatal("v2 accepted wrong cookie")
	}

	// Zlib compressed frame (flag=1) decoding.
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	orig := bytes.Repeat([]byte("SoftEtherUDPAccel-"), 40)
	_, _ = zw.Write(orig)
	_ = zw.Close()
	zpkt, err := srvV2.Seal(zbuf.Bytes(), 1, 7000, 1250, seUDPMaxPacketSize)
	if err != nil {
		t.Fatalf("v2 zlib seal: %v", err)
	}
	zdec, zcomp, _, _, zok := cliV2.Open(zpkt)
	if !zok || !zcomp || !bytes.Equal(zdec, orig) {
		t.Fatalf("v2 zlib decode mismatch: ok=%v comp=%v len=%d", zok, zcomp, len(zdec))
	}

	// Version 1 (SHA1+RC4 + 20-byte zero verify) + concurrent IV uniqueness under -race.
	var cliKeyV1, srvKeyV1 [seUDPKeySizeV1]byte
	_, _ = rand.Read(cliKeyV1[:])
	_, _ = rand.Read(srvKeyV1[:])
	cliV1, err := newSEUDPAccelCodec(1, 0x0A0B0C0D, 0x01020304, cliKeyV1[:], srvKeyV1[:])
	if err != nil {
		t.Fatalf("cliV1: %v", err)
	}
	srvV1, err := newSEUDPAccelCodec(1, 0x01020304, 0x0A0B0C0D, srvKeyV1[:], cliKeyV1[:])
	if err != nil {
		t.Fatalf("srvV1: %v", err)
	}

	const nConc = 24
	ivs := make([][seUDPIVSizeV1]byte, nConc)
	var wg sync.WaitGroup
	for i := 0; i < nConc; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			msg := []byte{byte(idx), 0xDE, 0xAD, 0xBE, 0xEF}
			p, serr := cliV1.Seal(msg, 0, uint64(100+idx), 50, seUDPMaxPacketSize)
			if serr != nil {
				t.Errorf("v1 seal %d: %v", idx, serr)
				return
			}
			copy(ivs[idx][:], p[:seUDPIVSizeV1])
			d, _, _, _, dok := srvV1.Open(p)
			if !dok || !bytes.Equal(d, msg) {
				t.Errorf("v1 open %d failed: ok=%v data=%x", idx, dok, d)
			}
		}(i)
	}
	wg.Wait()
	seenIV := make(map[[seUDPIVSizeV1]byte]bool, nConc)
	for _, iv := range ivs {
		if seenIV[iv] {
			t.Fatal("v1 concurrent Seal reused an RC4 IV")
		}
		seenIV[iv] = true
	}

	v1Pkt, _ := cliV1.Seal([]byte("hello-v1"), 0, 999, 888, seUDPMaxPacketSize)
	v1Bad := append([]byte(nil), v1Pkt...)
	v1Bad[len(v1Bad)-3] ^= 0x80
	if _, _, _, _, ok := srvV1.Open(v1Bad); ok {
		t.Fatal("v1 accepted tampered zero-verify trailer")
	}
}

func TestSoftEtherUDPAccelWelcomeValidationAndPackIPv4(t *testing.T) {
	// Little-endian IPToUINT encoding: 198.51.100.42 -> 0x2A6433C6
	leIP := binary.LittleEndian.Uint32([]byte{198, 51, 100, 42})
	addr, ok := parseSEPackIPv4(map[string]packElem{
		"udp_acceleration_server_ip": {name: "udp_acceleration_server_ip", kind: packInt, i32: leIP},
	}, "udp_acceleration_server_ip")
	if !ok || addr != netip.MustParseAddr("198.51.100.42") {
		t.Fatalf("parseSEPackIPv4 mismatch: ok=%v addr=%v", ok, addr)
	}
	if _, ok := parseSEPackIPv4(map[string]packElem{
		"udp_acceleration_server_ip": {kind: packInt, i32: binary.LittleEndian.Uint32([]byte{127, 0, 0, 1})},
	}, "udp_acceleration_server_ip"); ok {
		t.Fatal("loopback IPv4 must be rejected by parseSEPackIPv4")
	}

	keys, err := prepareSEUDPAccelSocket()
	if err != nil {
		t.Fatalf("prepare socket: %v", err)
	}
	defer keys.close()

	var srvKeyV2 [seUDPKeySizeV2]byte
	_, _ = rand.Read(srvKeyV2[:])
	// Reject plaintext mode (udp_acceleration_use_encryption == 0).
	plainWelcome := map[string]packElem{
		"use_udp_acceleration":            {kind: packInt, i32: 1},
		"udp_acceleration_use_encryption": {kind: packInt, i32: 0},
		"udp_acceleration_version":        {kind: packInt, i32: 2},
		"udp_acceleration_server_port":    {kind: packInt, i32: 40000},
		"udp_acceleration_server_cookie":  {kind: packInt, i32: 111},
		"udp_acceleration_client_cookie":  {kind: packInt, i32: 222},
		"udp_acceleration_server_key_v2":  {kind: packData, data: srvKeyV2[:]},
	}
	if u := startSEUDPAccelFromWelcome(keys, plainWelcome, netip.MustParseAddr("198.51.100.42"), nil); u != nil {
		u.Close()
		t.Fatal("plaintext UDP acceleration MUST be rejected")
	}

	// Reject unexpected forced HMAC on v1.
	var srvKeyV1 [seUDPKeySizeV1]byte
	_, _ = rand.Read(srvKeyV1[:])
	hmacV1Welcome := map[string]packElem{
		"use_udp_acceleration":            {kind: packInt, i32: 1},
		"udp_acceleration_use_encryption": {kind: packInt, i32: 1},
		"use_hmac_on_udp_acceleration":    {kind: packInt, i32: 1},
		"udp_acceleration_version":        {kind: packInt, i32: 1},
		"udp_acceleration_server_port":    {kind: packInt, i32: 40000},
		"udp_acceleration_server_cookie":  {kind: packInt, i32: 111},
		"udp_acceleration_client_cookie":  {kind: packInt, i32: 222},
		"udp_acceleration_server_key":     {kind: packData, data: srvKeyV1[:]},
	}
	if u := startSEUDPAccelFromWelcome(keys, hmacV1Welcome, netip.MustParseAddr("198.51.100.42"), nil); u != nil {
		u.Close()
		t.Fatal("unexpected v1 HMAC mode MUST be rejected")
	}
}

func TestSoftEtherUDPAccelLoopbackLifecycle(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen srv udp: %v", err)
	}
	defer srvConn.Close()
	srvPort := srvConn.LocalAddr().(*net.UDPAddr).Port

	keys, err := prepareSEUDPAccelSocket()
	if err != nil {
		t.Fatalf("prepare client udp: %v", err)
	}
	defer keys.close()

	var srvKeyV2 [seUDPKeySizeV2]byte
	_, _ = rand.Read(srvKeyV2[:])
	const srvCookie = uint32(0xCAFEBABE)
	const cliCookie = uint32(0x13572468)

	srvCodec, err := newSEUDPAccelCodec(2, srvCookie, cliCookie, srvKeyV2[:], keys.keyV2[:])
	if err != nil {
		t.Fatalf("srvCodec: %v", err)
	}

	gotSrvEth := make(chan []byte, 4)
	gotCliEth := make(chan []byte, 4)
	srvStop := make(chan struct{})
	defer close(srvStop)

	go func() {
		buf := make([]byte, 2048)
		var srvTick uint64 = 10
		for {
			select {
			case <-srvStop:
				return
			default:
			}
			_ = srvConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, src, rerr := srvConn.ReadFromUDP(buf)
			if rerr != nil {
				continue
			}
			eth, _, cliTick, _, ok := srvCodec.Open(buf[:n])
			if !ok {
				continue
			}
			srvTick += 100
			if len(eth) > 0 {
				select {
				case gotSrvEth <- eth:
				default:
				}
				// Echo payload back over encrypted UDP.
				rep, _ := srvCodec.Seal(eth, 0, srvTick, cliTick, seUDPMaxPacketSize)
				_, _ = srvConn.WriteToUDP(rep, src)
				continue
			}
			// Echo keepalive with client's tick so client reaches stable Ready state.
			ka, _ := srvCodec.Seal(nil, 0, srvTick, cliTick, 1000)
			_, _ = srvConn.WriteToUDP(ka, src)
		}
	}()

	_, activeBefore, _, _, _, _ := SoftEtherUDPAccelStats()
	welcome := map[string]packElem{
		"use_udp_acceleration":             {kind: packInt, i32: 1},
		"udp_acceleration_use_encryption":  {kind: packInt, i32: 1},
		"udp_acceleration_version":         {kind: packInt, i32: 2},
		"udp_acceleration_server_port":     {kind: packInt, i32: uint32(srvPort)},
		"udp_acceleration_server_cookie":   {kind: packInt, i32: srvCookie},
		"udp_acceleration_client_cookie":   {kind: packInt, i32: cliCookie},
		"udp_acceleration_server_key_v2":   {kind: packData, data: srvKeyV2[:]},
		"udp_accel_fast_disconnect_detect": {kind: packInt, i32: 1},
	}
	u := startSEUDPAccelFromWelcome(keys, welcome, netip.MustParseAddr("127.0.0.1"), func(fr []byte) {
		select {
		case gotCliEth <- append([]byte(nil), fr...):
		default:
		}
	})
	if u == nil {
		t.Fatal("expected startSEUDPAccelFromWelcome to succeed on v2 welcome")
	}
	defer u.Close()

	// Wait for bidirectional keepalive + 1.5s continuous stability window.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && !u.IsReady() {
		time.Sleep(80 * time.Millisecond)
	}
	if !u.IsReady() {
		t.Fatal("seUDPAccel did not become Ready after bidirectional loopback keepalives")
	}

	// Send a full L3NAT 1394-byte Ethernet frame over UDP and verify round-trip echo!
	want := make([]byte, 1394)
	want[12], want[13] = 0x08, 0x00
	_, _ = rand.Read(want[14:])
	if !u.SendEth(want) {
		t.Fatal("SendEth rejected 1394B L3NAT frame on v2 UDP acceleration")
	}
	// Oversized 1514-byte Ethernet frame must cleanly return false so softEtherTransport falls back to TCP.
	if u.SendEth(make([]byte, 1514)) {
		t.Fatal("SendEth must fall back to TCP for 1514B frame")
	}

	select {
	case srvGot := <-gotSrvEth:
		if !bytes.Equal(srvGot, want) {
			t.Fatal("server received corrupted UDP eth frame")
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timed out waiting for server RX eth frame")
	}
	select {
	case cliGot := <-gotCliEth:
		if !bytes.Equal(cliGot, want) {
			t.Fatal("client received corrupted UDP eth echo")
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timed out waiting for client RX eth echo")
	}

	u.Close()
	_, activeAfter, _, _, _, _ := SoftEtherUDPAccelStats()
	if activeAfter != activeBefore {
		t.Fatalf("activeNow leak after Close(): before=%d after=%d", activeBefore, activeAfter)
	}
}

func TestAnyTLSPaddingHeadersAndInitialKeepalive(t *testing.T) {
	defer SetDesyncRuntimeFlags(true, true, true, true, true, true)
	SetDesyncRuntimeFlags(true, true, true, true, true, true)

	seenLen := map[int]bool{}
	for i := 0; i < 16; i++ {
		var buf bytes.Buffer
		if err := sendSEHTTPPost(&buf, "1.2.3.4", "/vpnsvc/connect.cgi", "image/jpeg", []byte("body")); err != nil {
			t.Fatalf("sendSEHTTPPost: %v", err)
		}
		raw := buf.String()
		if !strings.Contains(raw, "User-Agent: Mozilla/5.0") || !strings.Contains(raw, "X-Client-Data: ") {
			t.Fatalf("missing AnyTLS padding headers: %s", raw)
		}
		idx := strings.Index(raw, "X-Client-Data: ")
		val := raw[idx+len("X-Client-Data: "):]
		val = val[:strings.Index(val, "\r\n")]
		if len(val) < 24 || len(val) > 192 || len(val) > 1024 {
			t.Fatalf("X-Client-Data out of bounds: len=%d", len(val))
		}
		seenLen[len(val)] = true
	}
	if len(seenLen) < 3 {
		t.Fatalf("expected variable AnyTLS padding lengths, got only %d distinct lengths", len(seenLen))
	}

	// Verify initial keepalive is a valid SoftEther keepalive frame parseable by recvSEEthBatch.
	var kaBuf bytes.Buffer
	if err := sendSEInitialPaddingKeepalive(&kaBuf); err != nil {
		t.Fatalf("sendSEInitialPaddingKeepalive: %v", err)
	}
	if kaBuf.Len() < 8+48 || kaBuf.Len() > 8+240 {
		t.Fatalf("unexpected initial keepalive size: %d", kaBuf.Len())
	}
	frames, err := recvSEEthBatch(&kaBuf)
	if err != nil || len(frames) != 0 {
		t.Fatalf("recvSEEthBatch failed to accept initial padding keepalive: frames=%d err=%v", len(frames), err)
	}
}

func TestOVPNNetStackServeStaleAndHedgeConstants(t *testing.T) {
	if ovpnDNSHedgeDelay != 160*time.Millisecond {
		t.Fatalf("expected ovpnDNSHedgeDelay=160ms, got %v", ovpnDNSHedgeDelay)
	}
	if ovpnDNSFreshTTL != 60*time.Second || ovpnDNSStaleGrace != 20*time.Minute {
		t.Fatalf("unexpected TTLs: fresh=%v stale=%v", ovpnDNSFreshTTL, ovpnDNSStaleGrace)
	}
	ns, err := newOVPNNetStack(netip.MustParseAddr("10.211.1.10"), []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("8.8.8.8"),
	}, 1500)
	if err != nil {
		t.Fatalf("newOVPNNetStack: %v", err)
	}
	now := time.Now()
	ns.dnsMu.Lock()
	ns.dnsCache["example.test"] = ovpnDNSEntry{
		addrs:      []string{"93.184.216.34"},
		expiresAt:  now.Add(-5 * time.Second), // expired fresh window
		staleUntil: now.Add(5 * time.Minute),  // still inside stale grace
	}
	ns.dnsMu.Unlock()

	t0 := time.Now()
	ips, err := ns.lookupHost(context.Background(), "example.test")
	if err != nil || len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatalf("expected immediate serve-stale hit, got ips=%v err=%v", ips, err)
	}
	if time.Since(t0) > 100*time.Millisecond {
		t.Fatalf("serve-stale blocked unexpectedly: %v", time.Since(t0))
	}
	// Closing stack cancels background stale refresh cleanly without racing.
	ns.close()
	if _, err := ns.lookupHostUncached(context.Background(), "cold.test", "cold.test"); err == nil {
		t.Fatal("expected error after ovpnNetStack.close()")
	}
}

func TestSoftEtherUDPCellularMTUAndStepDown(t *testing.T) {
	defer SetSoftEtherUDPNetworkProfile("wifi")
	defer SetDNSNetworkProfile("wifi")

	var k1, k2 [seUDPKeySizeV2]byte
	_, _ = rand.Read(k1[:])
	_, _ = rand.Read(k2[:])
	cV2, err := newSEUDPAccelCodec(2, 1, 2, k1[:], k2[:])
	if err != nil {
		t.Fatalf("codec v2: %v", err)
	}
	cV1, err := newSEUDPAccelCodec(1, 1, 2, k1[:seUDPKeySizeV1], k2[:seUDPKeySizeV1])
	if err != nil {
		t.Fatalf("codec v1: %v", err)
	}

	// Wi-Fi baseline: 1460B UDP payload, 1408B v2 frame, 1396B v1 frame, 2800ms fast timeout, 160ms DNS hedge.
	SetSoftEtherUDPNetworkProfile("wifi")
	SetDNSNetworkProfile("wifi")
	u2 := &seUDPAccel{codec: cV2, fastDetect: true}
	u2.localMaxPkt.Store(int32(SoftEtherUDPMaxPacketSize()))
	u1 := &seUDPAccel{codec: cV1, fastDetect: true}
	u1.localMaxPkt.Store(int32(SoftEtherUDPMaxPacketSize()))
	if SoftEtherUDPMaxPacketSize() != 1460 || u2.maxFrameSize() != 1408 || u1.maxFrameSize() != 1396 {
		t.Fatalf("wifi limits mismatch: pkt=%d v2=%d v1=%d", SoftEtherUDPMaxPacketSize(), u2.maxFrameSize(), u1.maxFrameSize())
	}
	if u2.timeoutMs() != 2800 || currentOVPNDNSHedgeDelay() != 160*time.Millisecond {
		t.Fatalf("wifi timers mismatch: to=%d dns=%v", u2.timeoutMs(), currentOVPNDNSHedgeDelay())
	}

	// Cellular LTE (ccmni1 MTU 1400 -> 1372B UDP payload): ceiling drops to 1340B immediately on existing sockets!
	SetSoftEtherUDPNetworkProfile("cellular")
	SetDNSNetworkProfile("cellular")
	if SoftEtherUDPMaxPacketSize() != 1340 || u2.maxFrameSize() != 1288 || u1.maxFrameSize() != 1276 {
		t.Fatalf("cellular limits mismatch: pkt=%d v2=%d v1=%d", SoftEtherUDPMaxPacketSize(), u2.maxFrameSize(), u1.maxFrameSize())
	}
	if u2.timeoutMs() != 3600 || currentOVPNDNSHedgeDelay() != 260*time.Millisecond {
		t.Fatalf("cellular timers mismatch: to=%d dns=%v", u2.timeoutMs(), currentOVPNDNSHedgeDelay())
	}
	// Full cellular L3NAT MSS 1232 frame (14 + 20 + 20 + 1232 = 1286 B) seals strictly <= 1340 B (even with random padding!).
	lteFrame := make([]byte, 1286)
	for i := 0; i < 16; i++ {
		sealed, serr := cV2.Seal(lteFrame, 0, uint64(i+1), 1, u2.effectiveMaxPacketSize())
		if serr != nil || len(sealed) > 1340 {
			t.Fatalf("cellular sealed frame exceeded 1340B LTE ceiling: len=%d err=%v", len(sealed), serr)
		}
	}
	// Wi-Fi 1394B frame is rejected from LTE UDP offload (> 1288 B -> transparent TCP fallback).
	if 1394 <= u2.maxFrameSize() {
		t.Fatalf("1394B Wi-Fi frame must NOT fit cellular v2 maxFrameSize (%d)", u2.maxFrameSize())
	}

	// Dynamic EMSGSIZE step-down stops cleanly at seUDPMinPacketSize (1180 B).
	if !isUDPMsgSizeErr(syscall.EMSGSIZE) {
		t.Fatal("expected syscall.EMSGSIZE recognized")
	}
	u2.localMaxPkt.Store(1340)
	u2.stepDownMTU()
	if got := u2.localMaxPkt.Load(); got != 1276 {
		t.Fatalf("expected stepDownMTU 1340 -> 1276, got %d", got)
	}
	for i := 0; i < 10; i++ {
		u2.stepDownMTU()
	}
	if got := u2.localMaxPkt.Load(); got != seUDPMinPacketSize {
		t.Fatalf("expected floor %d, got %d", seUDPMinPacketSize, got)
	}
}
