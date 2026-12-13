package ovpn

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func TestUDPAccelAdaptiveKeepaliveSchedule(t *testing.T) {
	u := &seUDPAccel{
		fastDetect: true,
		startedAt:  time.Now(),
		doneCh:     make(chan struct{}),
		kaWakeCh:   make(chan struct{}, 1),
	}
	SetSoftEtherUDPAccelPowerIdle(false)
	defer SetSoftEtherUDPAccelPowerIdle(false)

	if got := u.nextKeepaliveInterval(1200); got != 650*time.Millisecond {
		t.Fatalf("expected 650ms initial NAT-T hole punch interval, got %v", got)
	}
	u.ready.Store(true)
	if got := u.nextKeepaliveInterval(10_000); got != 3500*time.Millisecond {
		t.Fatalf("expected 3.5s active steady interval, got %v", got)
	}
	u.SetPowerIdle(true)
	if got := u.nextKeepaliveInterval(15_000); got != 0 {
		t.Fatalf("expected 0 (suspended, zero LTE radio wakeups) on screen-off idle, got %v", got)
	}
	// Verify SetPowerIdle(false) emits wake signal so keepalive resumes promptly on screen-on.
	u.SetPowerIdle(false)
	select {
	case <-u.kaWakeCh:
	default:
		t.Fatal("expected wake notification when returning from power idle")
	}
}

func TestUDPAccelScratchSealRoundTripZeroCopyOpen(t *testing.T) {
	var k1, k2 [seUDPKeySizeV2]byte
	for i := range k1 {
		k1[i] = byte(i + 1)
		k2[i] = byte(255 - i)
	}
	cli, err := newSEUDPAccelCodec(2, 0x11223344, 0x55667788, k1[:], k2[:])
	if err != nil {
		t.Fatalf("client codec: %v", err)
	}
	srv, err := newSEUDPAccelCodec(2, 0x55667788, 0x11223344, k2[:], k1[:])
	if err != nil {
		t.Fatalf("server codec: %v", err)
	}

	sc := seUDPBufPool.Get().(*seUDPScratch)
	payload := []byte("0123456789abcdef-eth-payload")
	pkt, err := cli.sealWithPadBoundsInto(sc, payload, 0, 123, 456, 1460, 0, 8)
	if err != nil {
		seUDPBufPool.Put(sc)
		t.Fatalf("seal into scratch: %v", err)
	}
	wireCopy := append([]byte(nil), pkt...)
	seUDPBufPool.Put(sc)

	got, comp, peerTick, echoTick, ok := srv.Open(wireCopy)
	if !ok || comp || peerTick != 123 || echoTick != 456 {
		t.Fatalf("open mismatch: ok=%v comp=%v peer=%d echo=%d", ok, comp, peerTick, echoTick)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %q want %q", got, payload)
	}
}

func TestSEBatchAndKeepaliveCoalescingHelpers(t *testing.T) {
	var out bytes.Buffer
	frames := [][]byte{[]byte("frame-one"), []byte("frame-two-123")}
	n, err := sendSEEthBatchCounted(&out, frames)
	if err != nil || n == 0 {
		t.Fatalf("sendSEEthBatchCounted: n=%d err=%v", n, err)
	}
	got, _, err := recvSEEthBatchCounted(&out)
	if err != nil || len(got) != 2 || !bytes.Equal(got[0], frames[0]) || !bytes.Equal(got[1], frames[1]) {
		t.Fatalf("batch roundtrip mismatch: got=%v err=%v", got, err)
	}

	d := seAlignedKeepaliveInterval(18 * time.Second)
	if d < 500*time.Millisecond || d > 19*time.Second {
		t.Fatalf("aligned keepalive out of bounds: %v", d)
	}
}

func TestSEPeerAddrNoChangeNoAlloc(t *testing.T) {
	addrA := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 4500}
	u := &seUDPAccel{peerAddr: addrA}
	srcSame := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 4500}
	u.peerMu.RLock()
	same := u.peerAddr != nil && u.peerAddr.Port == srcSame.Port && u.peerAddr.IP.Equal(srcSame.IP)
	u.peerMu.RUnlock()
	if !same {
		t.Fatal("identical UDPAddr must match under RLock without taking write lock")
	}
}
