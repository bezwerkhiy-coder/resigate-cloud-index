package ovpn

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sync/atomic"
	"testing"
)

func TestSoftEtherPackRoundTrip(t *testing.T) {
	raw := packEncode([]packElem{
		{name: "method", kind: packStr, str: "login"},
		{name: "max_connection", kind: packInt, i32: 4},
		{name: "session_key", kind: packData, data: []byte{0xDE, 0xAD, 0xBE, 0xEF}},
		{name: "timestamp", kind: packInt64, i64: 0x0102030405060708},
	})
	dec, err := packDecode(raw)
	if err != nil {
		t.Fatalf("packDecode failed: %v", err)
	}
	if dec["method"].str != "login" {
		t.Fatalf("expected method=login, got %q", dec["method"].str)
	}
	if dec["max_connection"].i32 != 4 {
		t.Fatalf("expected max_connection=4, got %d", dec["max_connection"].i32)
	}
	if !bytes.Equal(dec["session_key"].data, []byte{0xDE, 0xAD, 0xBE, 0xEF}) {
		t.Fatalf("session_key mismatch: %x", dec["session_key"].data)
	}
	if dec["timestamp"].i64 != 0x0102030405060708 {
		t.Fatalf("timestamp mismatch: %x", dec["timestamp"].i64)
	}
}

func TestSoftEtherWatermarkAndSNI(t *testing.T) {
	if len(seWatermark) != 1411 || !bytes.HasPrefix(seWatermark, []byte("GIF89a")) {
		t.Fatalf("unexpected se_watermark.bin: len=%d prefix=%q", len(seWatermark), seWatermark[:min(6, len(seWatermark))])
	}
	body := buildSEWatermarkBody()
	if len(body) < len(seWatermark)+16 || !bytes.HasPrefix(body, seWatermark) {
		t.Fatalf("invalid watermark body len=%d", len(body))
	}
	sni := pickSoftEtherSNI(netip.MustParseAddr("1.2.3.4"), 443)
	if sni == "" {
		t.Fatal("empty fake SNI")
	}
}

func TestSoftEtherARPReply(t *testing.T) {
	myMAC := [6]byte{0x5E, 0x52, 0x47, 0x01, 0x02, 0x03}
	myIP := [4]byte{10, 211, 1, 55}
	gwMAC := [6]byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	gwIP := [4]byte{10, 211, 254, 254}

	req := make([]byte, 42)
	copy(req[0:6], []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})
	copy(req[6:12], gwMAC[:])
	req[12], req[13] = 0x08, 0x06
	copy(req[14:22], []byte{0, 1, 8, 0, 6, 4, 0, 1})
	copy(req[22:28], gwMAC[:])
	copy(req[28:32], gwIP[:])
	copy(req[38:42], myIP[:])

	rep := MaybeBuildSEARPReply(req, myMAC, myIP)
	if len(rep) != 60 {
		t.Fatalf("expected 60-byte ARP reply, got %d", len(rep))
	}
	if !bytes.Equal(rep[0:6], gwMAC[:]) || !bytes.Equal(rep[6:12], myMAC[:]) || rep[21] != 2 {
		t.Fatalf("malformed ARP reply header: %x", rep[:22])
	}
	// Foreign target IP must be ignored.
	req[41] = 99
	if MaybeBuildSEARPReply(req, myMAC, myIP) != nil {
		t.Fatal("expected nil reply for foreign IP")
	}
}

func TestSoftEtherEthBatchRejectsHugeLengths(t *testing.T) {
	// High bit set (0x80000000) must be rejected cleanly on both 32-bit ARM and 64-bit targets.
	var ka [8]byte
	binary.BigEndian.PutUint32(ka[0:4], seKeepAliveMagic)
	binary.BigEndian.PutUint32(ka[4:8], 0x80000000)
	if _, err := recvSEEthBatch(bytes.NewReader(ka[:])); err == nil {
		t.Fatal("expected error for oversized keepalive")
	}
	var fr [8]byte
	binary.BigEndian.PutUint32(fr[0:4], 1)
	binary.BigEndian.PutUint32(fr[4:8], 0x80000000)
	if _, err := recvSEEthBatch(bytes.NewReader(fr[:])); err == nil {
		t.Fatal("expected error for oversized ethernet frame")
	}
}

func TestRuntimeFlagsAndTCPSoftResetScan(t *testing.T) {
	defer SetRuntimeTunnelFlags(true, true, true, 4)
	SetRuntimeTunnelFlags(true, true, true, 99)
	en, n := SoftEtherConfig()
	if !en || n != 8 {
		t.Fatalf("expected (true, 8), got (%v, %d)", en, n)
	}
	SetRuntimeTunnelFlags(false, true, false, 0)
	en, n = SoftEtherConfig()
	if en || n != 1 || IsDeadPeerDetectionEnabled() {
		t.Fatalf("unexpected flags: se=(%v,%d) dpd=%v", en, n, IsDeadPeerDetectionEnabled())
	}

	var rekey atomic.Bool
	rc := &rxTrackConn{isTCP: true, rekeyReq: &rekey}
	// Frame 1: P_DATA_V1 (opcode 6, len=4) fed while inSessionRekey=true (must stay frame-synced).
	f1 := []byte{0x00, 0x04, 6 << 3, 0x01, 0x02, 0x03}
	rc.scanTCPOpcodes(f1[:3])
	rc.scanTCPOpcodes(f1[3:])
	if rekey.Load() {
		t.Fatal("unexpected rekey on P_DATA_V1")
	}
	// Flip inSessionRekey=false mid-stream and feed split P_CONTROL_SOFT_RESET_V1 (opcode 3).
	SetRuntimeTunnelFlags(true, false, true, 4)
	f2 := []byte{0x00, 0x03, (3 << 3) | 1, 0xAA, 0xBB}
	rc.scanTCPOpcodes(f2[:1])
	rc.scanTCPOpcodes(f2[1:])
	if !rekey.Load() {
		t.Fatal("expected rekey flag on P_CONTROL_SOFT_RESET_V1 after mid-stream toggle")
	}
}
