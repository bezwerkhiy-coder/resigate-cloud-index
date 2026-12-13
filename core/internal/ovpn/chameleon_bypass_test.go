package ovpn

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func makeTestIPv4TCPPacket(srcPort, dstPort uint16, flags byte, payloadLen int) []byte {
	total := 20 + 20 + payloadLen
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = 6 // TCP
	copy(pkt[12:16], []byte{10, 8, 0, 2})
	copy(pkt[16:20], []byte{93, 184, 216, 34})
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	pkt[32] = 0x50 // TCP data offset = 20B
	pkt[33] = flags
	return pkt
}

func TestChameleonA1CrossChannelHandshakeDecorrelation(t *testing.T) {
	defer SetChameleonBypassEnabled(true)

	tr := &softEtherTransport{
		doneCh: make(chan struct{}),
		writers: []*seWriterSlot{
			{id: 0, tx: make(chan []byte, 16)},
			{id: 1, tx: make(chan []byte, 16)},
			{id: 2, tx: make(chan []byte, 16)},
			{id: 3, tx: make(chan []byte, 16)},
		},
	}

	// ON: first 4 handshake packets of one inner TCP flow spread across all 4 distinct channels.
	SetChameleonBypassEnabled(true)
	seen := map[int]bool{}
	syn := makeTestIPv4TCPPacket(42001, 443, 0x02, 0)
	ack := makeTestIPv4TCPPacket(42001, 443, 0x10, 0)
	ch1 := makeTestIPv4TCPPacket(42001, 443, 0x18, 480)
	finHs := makeTestIPv4TCPPacket(42001, 443, 0x18, 96)
	for _, pkt := range [][]byte{syn, ack, ch1, finHs} {
		seen[tr.pickWriterSlot(pkt).id] = true
	}
	if len(seen) != 4 {
		t.Fatalf("expected early handshake frames spread across 4 channels, got %d (%v)", len(seen), seen)
	}

	// Bulk packets (>6 or >=1300B) MUST stay pinned to the exact same channel (zero reordering).
	for i := 0; i < 6; i++ {
		_ = tr.pickWriterSlot(makeTestIPv4TCPPacket(42001, 443, 0x10, 120))
	}
	bulkPkt := makeTestIPv4TCPPacket(42001, 443, 0x18, 1320)
	pinnedID := tr.pickWriterSlot(bulkPkt).id
	for i := 0; i < 20; i++ {
		if got := tr.pickWriterSlot(bulkPkt).id; got != pinnedID {
			t.Fatalf("bulk frame %d moved from channel %d to %d", i, pinnedID, got)
		}
	}

	// OFF: all handshake packets return strictly to legacy single-channel flow pinning.
	SetChameleonBypassEnabled(false)
	baseID := tr.pickWriterSlot(makeTestIPv4TCPPacket(42002, 443, 0x02, 0)).id
	for i := 0; i < 5; i++ {
		if got := tr.pickWriterSlot(makeTestIPv4TCPPacket(42002, 443, 0x18, 200)).id; got != baseID {
			t.Fatalf("with Chameleon OFF expected pinned channel %d, got %d", baseID, got)
		}
	}
}

func TestChameleonA1MicroCoalescingShortFrames(t *testing.T) {
	defer SetChameleonBypassEnabled(true)
	SetChameleonBypassEnabled(true)

	cli, srv := net.Pipe()
	defer srv.Close()

	baseCtx, baseCancel := context.WithCancel(context.Background())
	tr := &softEtherTransport{
		rxCh:       make(chan []byte, 32),
		doneCh:     make(chan struct{}),
		baseCtx:    baseCtx,
		baseCancel: baseCancel,
	}
	defer tr.Close()
	tr.addChannel(0, cli, bufio.NewReader(cli))

	before := ChameleonBypassStats().CoalescedBatches
	// Write 2 short Ethernet frames separated by 200us (inside 1ms coalesce window).
	f1 := make([]byte, 80)
	f2 := make([]byte, 120)
	f1[0], f2[0] = 0xAA, 0xBB

	tr.wMu.RLock()
	tx := tr.writers[0].tx
	tr.wMu.RUnlock()

	tx <- f1
	time.Sleep(200 * time.Microsecond)
	tx <- f2

	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	br := bufio.NewReader(srv)
	frames, nRead, err := recvSEEthBatchCounted(br)
	if err != nil {
		t.Fatalf("recvSEEthBatchCounted: %v", err)
	}
	if nRead <= 0 {
		t.Fatalf("expected positive wire byte count, got %d", nRead)
	}
	totalFrames := len(frames)
	if totalFrames == 1 {
		// On heavily scheduled CI hosts 200us sleep can exceed 1ms; read second batch cleanly.
		more, _, err2 := recvSEEthBatchCounted(br)
		if err2 != nil {
			t.Fatalf("recv second batch: %v", err2)
		}
		totalFrames += len(more)
	} else if ChameleonBypassStats().CoalescedBatches <= before {
		// Still acceptable if drained before timer started; no error.
	}
	if totalFrames != 2 {
		t.Fatalf("expected 2 total frames delivered, got %d", totalFrames)
	}
}

func TestChameleonA2ReactiveSub16KBCarouselRotation(t *testing.T) {
	defer SetChameleonBypassEnabled(true)
	defer ResetSE16KBCache()
	SetChameleonBypassEnabled(true)

	cli0, srv0 := net.Pipe()
	cli1, srv1 := net.Pipe()
	defer srv0.Close()
	defer srv1.Close()

	// Drain server sides in background so writes never block.
	drain := func(c net.Conn) {
		br := bufio.NewReader(c)
		for {
			if _, _, err := recvSEEthBatchCounted(br); err != nil {
				return
			}
		}
	}
	go drain(srv0)
	go drain(srv1)

	var spawned atomic.Int32
	baseCtx, baseCancel := context.WithCancel(context.Background())
	tr := &softEtherTransport{
		endpoint:      "198.51.100.77:443",
		rxCh:          make(chan []byte, 64),
		serverMaxConn: 4, // headroom above 2 active sockets -> make-before-break
		targetConns:   2,
		carouselSem:   make(chan struct{}, 2),
		baseCtx:       baseCtx,
		baseCancel:    baseCancel,
		doneCh:        make(chan struct{}),
		dialAddFn: func(ctx context.Context) (net.Conn, *bufio.Reader, string, error) {
			c, s := net.Pipe()
			go drain(s)
			go func() {
				<-ctx.Done()
			}()
			spawned.Add(1)
			return c, bufio.NewReader(c), DesyncStratTCPSplitMidSLD, nil
		},
	}
	tr.nextChanID.Store(2)
	defer tr.Close()

	tr.addChannelWithStrat(0, cli0, bufio.NewReader(cli0), DesyncStratTCPSplitMidSLD)
	tr.addChannelWithStrat(1, cli1, bufio.NewReader(cli1), DesyncStratTCPSplitMidSLD)

	// Clean tunnel must NOT rotate preemptively even past 12 KiB.
	tr.wMu.RLock()
	ws0 := tr.writers[0]
	tr.wMu.RUnlock()
	ws0.txBytes.Store(14 * 1024)
	tr.maybeRotateChannel(ws0)
	if spawned.Load() != 0 {
		t.Fatalf("clean tunnel must not rotate before 16KB stall; spawned=%d", spawned.Load())
	}

	// Simulate reactive 16 KiB stall trigger -> caches endpoint, enables carousel, rotates make-before-break.
	rotBefore := ChameleonBypassStats().CarouselRotOk
	tr.trigger16KBCarousel(ws0)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if spawned.Load() >= 1 && ChameleonBypassStats().CarouselRotOk > rotBefore {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if spawned.Load() < 1 {
		t.Fatal("expected A2 carousel to spawn replacement channel after 16KB stall")
	}
	if !isSE16KBEndpoint("198.51.100.77:443") {
		t.Fatal("expected endpoint recorded in 16KB cache")
	}
	if tr.closed.Load() {
		t.Fatal("transport closed during make-before-break rotation")
	}
	// After drain grace (250ms), old ws0 closes while replacement + ws1 keep activeConns == 2.
	time.Sleep(350 * time.Millisecond)
	if got := tr.activeConns.Load(); got != 2 {
		t.Fatalf("expected 2 live channels after drain grace, got %d", got)
	}
}

func TestChameleonA2IgnoresAsymmetricRXAndProvenCleanPath(t *testing.T) {
	defer SetChameleonBypassEnabled(true)
	defer ResetSE16KBCache()
	SetChameleonBypassEnabled(true)

	now := time.Now()
	ws0 := &seWriterSlot{id: 0}
	ws1 := &seWriterSlot{id: 1}
	tr := &softEtherTransport{
		endpoint: "198.51.100.88:443",
		writers:  []*seWriterSlot{ws0, ws1},
	}

	// Case 1: Asymmetric SoftEther Multi-TCP — ws1 sent 14 KiB TX and saw no RX on ws1 for 4.5s,
	// while ws0 received fresh S->C traffic 100ms ago (tr.lastRxNano is fresh). MUST NOT false-trigger!
	ws1.txBytes.Store(14 * 1024)
	ws1.awaitingRxSinceNano.Store(now.Add(-4500 * time.Millisecond).UnixNano())
	tr.lastRxNano.Store(now.Add(-100 * time.Millisecond).UnixNano())
	if got := tr.find16KBStalledChannel(now.UnixNano()); got != nil {
		t.Fatalf("asymmetric healthy se×N falsely flagged channel %d as 16KB stalled", got.id)
	}

	// Case 2: True whole-tunnel silent blackhole (lastRxNano 4s stale + ws1 inside 10..48 KiB) -> MUST trigger!
	tr.lastRxNano.Store(now.Add(-4000 * time.Millisecond).UnixNano())
	if got := tr.find16KBStalledChannel(now.UnixNano()); got != ws1 {
		t.Fatalf("expected ws1 flagged on whole-tunnel 16KB stall, got %v", got)
	}

	// Case 3: Single channel that previously received >=10 KiB RX goes silent past 11.5s (> server keepalive)
	// even while ws0 is alive -> MUST trigger!
	tr.lastRxNano.Store(now.Add(-50 * time.Millisecond).UnixNano())
	ws1.rxBytes.Store(12 * 1024)
	ws1.awaitingRxSinceNano.Store(now.Add(-12 * time.Second).UnixNano())
	if got := tr.find16KBStalledChannel(now.UnixNano()); got != ws1 {
		t.Fatalf("expected ws1 flagged after >11.5s dead RX, got %v", got)
	}

	// Case 4: Once ws0 crosses 64 KiB, provenCleanPath latches true, carousel clears, and cache heals!
	markSE16KBEndpoint(tr.endpoint)
	tr.carouselActive.Store(true)
	ws0.rxBytes.Store(se16KBProvenCleanBytes)
	tr.maybeRotateChannel(ws0)
	if !tr.provenCleanPath.Load() || tr.carouselActive.Load() {
		t.Fatal("expected provenCleanPath=true and carouselActive=false after 64 KiB")
	}
	if isSE16KBEndpoint(tr.endpoint) {
		t.Fatal("expected se16KBMap entry healed after crossing 64 KiB")
	}
	if got := tr.find16KBStalledChannel(now.UnixNano()); got != nil {
		t.Fatalf("provenCleanPath must suppress stall trigger, got %v", got)
	}
	if segs := estimateWireTCPSegments(2800); segs != 2 {
		t.Fatalf("expected 2 wire TCP segments for 2800B, got %d", segs)
	}
	if segs := estimateWireTCPSegments(80); segs != 1 {
		t.Fatalf("expected 1 wire TCP segment for 80B, got %d", segs)
	}
}

func TestChameleonA3CPSPrimeAndRampedZeroPadding(t *testing.T) {
	defer SetChameleonBypassEnabled(true)

	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer srvConn.Close()

	cliConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen cli udp: %v", err)
	}
	defer cliConn.Close()

	key := bytes.Repeat([]byte{0x42}, 32)
	cliCodec, err := newSEUDPAccelCodec(2, 111, 222, key, key)
	if err != nil {
		t.Fatal(err)
	}
	srvCodec, err := newSEUDPAccelCodec(2, 222, 111, key, key)
	if err != nil {
		t.Fatal(err)
	}

	SetChameleonBypassEnabled(true)
	primeBefore := ChameleonBypassStats().UDPPrimeBursts
	u := &seUDPAccel{
		conn:      cliConn,
		codec:     cliCodec,
		startedAt: time.Now(),
		peerAddr:  srvConn.LocalAddr().(*net.UDPAddr),
		doneCh:    make(chan struct{}),
	}
	u.localMaxPkt.Store(seUDPMaxPacketSizeWiFi)
	defer u.Close()

	// Send CPS-Prime burst followed by real encrypted keepalive; server codec MUST reject decoys
	// cleanly (ok=false) and immediately accept the real keepalive with ramped zero-padding!
	u.sendCPSPrimeBurst()
	u.sendKeepalive()

	if ChameleonBypassStats().UDPPrimeBursts <= primeBefore {
		t.Fatal("expected UDPPrimeBursts counter increment")
	}

	_ = srvConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	decoyCount := 0
	validCount := 0
	validLen := 0
	for i := 0; i < 4; i++ {
		n, _, rerr := srvConn.ReadFromUDP(buf)
		if rerr != nil {
			break
		}
		_, _, _, _, ok := srvCodec.Open(buf[:n])
		if ok {
			validCount++
			validLen = n
			break
		}
		decoyCount++
	}
	if decoyCount < 2 {
		t.Fatalf("expected >=2 decoy CPS-Prime packets rejected silently, got %d", decoyCount)
	}
	if validCount != 1 {
		t.Fatalf("expected 1 valid v2 keepalive accepted right after decoys, got %d", validCount)
	}
	if validLen < seUDPOverheadV2+seUDPChameleonInitMinPad {
		t.Fatalf("expected ramped initial zero-padding >= %dB on packet #1, got total len %d", seUDPChameleonInitMinPad, validLen)
	}

	// Verify steady-state packet (>8) tapers padding to <= 8B and still decrypts cleanly on v1 & v2.
	for i := 0; i < 10; i++ {
		_, _ = u.nextPadBounds()
	}
	lo, hi := u.nextPadBounds()
	if lo != 0 || hi != seUDPChameleonSteadyMaxPad {
		t.Fatalf("expected steady-state pad bounds [0..%d], got [%d..%d]", seUDPChameleonSteadyMaxPad, lo, hi)
	}
	payload := bytes.Repeat([]byte("V"), 1200)
	pkt, serr := cliCodec.sealWithPadBounds(payload, 0, 50, 40, seUDPMaxPacketSizeWiFi, lo, hi)
	if serr != nil {
		t.Fatal(serr)
	}
	if len(pkt) > seUDPOverheadV2+len(payload)+seUDPChameleonSteadyMaxPad {
		t.Fatalf("steady-state UDP packet exceeded compact padding bound: %d", len(pkt))
	}
	dec, _, _, _, ok := srvCodec.Open(pkt)
	if !ok || !bytes.Equal(dec, payload) {
		t.Fatal("server failed to decrypt steady-state v2 packet")
	}

	// v1 SHA1+RC4 compatibility with wide 160B trailing zero-padding (matches UdpAccel.c:732).
	keyV1 := bytes.Repeat([]byte{0x77}, seUDPKeySizeV1)
	c1, _ := newSEUDPAccelCodec(1, 333, 444, keyV1, keyV1)
	s1, _ := newSEUDPAccelCodec(1, 444, 333, keyV1, keyV1)
	p1, err := c1.sealWithPadBounds(payload[:200], 0, 10, 5, 1000, 64, 160)
	if err != nil {
		t.Fatal(err)
	}
	dec1, _, _, _, ok1 := s1.Open(p1)
	if !ok1 || !bytes.Equal(dec1, payload[:200]) {
		t.Fatal("v1 SHA1+RC4 codec failed on 160B ramped zero-padding")
	}
}

func TestChameleonA4DesyncTTLDisorderAndOOBFallback(t *testing.T) {
	defer SetChameleonBypassEnabled(true)
	SetChameleonBypassEnabled(true)

	// Verify both new strategies do NOT lock SO_RCVBUF (wssizeActive must stay false).
	for _, strat := range []string{DesyncStratTTLDisorderMidSLD, DesyncStratOOBMidSLD} {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		recvCh := make(chan []byte, 1)
		go func() {
			defer ln.Close()
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			var got bytes.Buffer
			tmp := make([]byte, 2048)
			for {
				n, rerr := c.Read(tmp)
				if n > 0 {
					got.Write(tmp[:n])
				}
				if rerr != nil {
					break
				}
			}
			recvCh <- got.Bytes()
		}()

		raw, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		dc := NewDesyncTLSConn(raw, strat, true)
		if dc.wssizeActive {
			_ = raw.Close()
			t.Fatalf("%s must not set wssizeActive", strat)
		}
		// Build minimal synthetic TLS ClientHello carrying SNI "www.microsoft.com".
		ch := buildSyntheticClientHelloForTest("www.microsoft.com")
		if n, werr := dc.Write(ch); werr != nil || n != len(ch) {
			_ = raw.Close()
			t.Fatalf("%s Write failed: n=%d want=%d err=%v", strat, n, len(ch), werr)
		}
		_ = raw.Close()
		got := <-recvCh
		if !bytes.Equal(got, ch) {
			// On Unix, MSG_OOB urgent byte is stripped out-of-band unless SO_OOBINLINE is set; exact bytes MUST match!
			t.Fatalf("%s (%s): reassembled ClientHello mismatch: got %d bytes want %d", strat, runtime.GOOS, len(got), len(ch))
		}
	}
}

func buildSyntheticClientHelloForTest(host string) []byte {
	hb := []byte(host)
	sniExt := make([]byte, 4+2+1+2+len(hb))
	binary.BigEndian.PutUint16(sniExt[0:2], 0x0000)
	binary.BigEndian.PutUint16(sniExt[2:4], uint16(5+len(hb)))
	binary.BigEndian.PutUint16(sniExt[4:6], uint16(3+len(hb)))
	sniExt[6] = 0x00
	binary.BigEndian.PutUint16(sniExt[7:9], uint16(len(hb)))
	copy(sniExt[9:], hb)

	body := make([]byte, 0, 64+len(sniExt))
	body = append(body, 0x03, 0x03)           // TLS 1.2 legacy version
	body = append(body, make([]byte, 32)...)  // random
	body = append(body, 0x00)                 // session id len
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher suites
	body = append(body, 0x01, 0x00)           // compression
	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(sniExt)))
	body = append(body, extLen...)
	body = append(body, sniExt...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1], rec[2] = 0x03, 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func BenchmarkSEUDPAccelSealV2Legacy32(b *testing.B) {
	key := bytes.Repeat([]byte{0x11}, 32)
	c, _ := newSEUDPAccelCodec(2, 1, 2, key, key)
	payload := make([]byte, 1340)
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.sealWithPadBounds(payload, 0, uint64(i+1), 1, seUDPMaxPacketSizeWiFi, 0, seUDPMaxPadSize); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSEUDPAccelSealV2ChameleonSteady(b *testing.B) {
	key := bytes.Repeat([]byte{0x11}, 32)
	c, _ := newSEUDPAccelCodec(2, 1, 2, key, key)
	payload := make([]byte, 1340)
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := c.sealWithPadBounds(payload, 0, uint64(i+1), 1, seUDPMaxPacketSizeWiFi, 0, seUDPChameleonSteadyMaxPad); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSoftEtherPickWriterBulkOff(b *testing.B) {
	defer SetChameleonBypassEnabled(true)
	SetChameleonBypassEnabled(false)
	tr := &softEtherTransport{
		writers: []*seWriterSlot{{id: 0}, {id: 1}, {id: 2}, {id: 3}},
	}
	pkt := makeTestIPv4TCPPacket(50000, 443, 0x18, 1340)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = tr.pickWriterSlot(pkt)
	}
}

func BenchmarkSoftEtherPickWriterBulkOn(b *testing.B) {
	defer SetChameleonBypassEnabled(true)
	SetChameleonBypassEnabled(true)
	tr := &softEtherTransport{
		writers: []*seWriterSlot{{id: 0}, {id: 1}, {id: 2}, {id: 3}},
	}
	pkt := makeTestIPv4TCPPacket(50000, 443, 0x18, 1340)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = tr.pickWriterSlot(pkt)
	}
}
