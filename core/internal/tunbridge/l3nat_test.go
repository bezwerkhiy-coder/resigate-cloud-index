package tunbridge

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestBuildIPv4TCPRSTChecksumsAndFlags(t *testing.T) {
	src := [4]byte{142, 250, 74, 14}
	dst := [4]byte{10, 88, 0, 2}

	rst := BuildIPv4TCPRST(src, 443, dst, 51234, 9001, 0, false)
	if len(rst) != 40 || rst[0]>>4 != 4 || rst[9] != 6 {
		t.Fatalf("unexpected RST packet shape len=%d ver=%d proto=%d", len(rst), rst[0]>>4, rst[9])
	}
	if rst[33] != 0x04 {
		t.Fatalf("expected plain RST flag 0x04, got 0x%02x", rst[33])
	}
	if onesComplementChecksum(rst[:20]) != 0 {
		t.Fatal("invalid IPv4 header checksum on plain RST")
	}
	var pseudo [12]byte
	copy(pseudo[0:4], src[:])
	copy(pseudo[4:8], dst[:])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], 20)
	if onesComplementChecksum(pseudo[:], rst[20:40]) != 0 {
		t.Fatal("invalid TCP checksum on plain RST")
	}

	rstAck := BuildIPv4TCPRST(src, 443, dst, 51235, 0, 12346, true)
	if rstAck[33] != 0x14 {
		t.Fatalf("expected RST|ACK flag 0x14, got 0x%02x", rstAck[33])
	}
	if binary.BigEndian.Uint32(rstAck[28:32]) != 12346 {
		t.Fatalf("expected RST|ACK ack=12346, got %d", binary.BigEndian.Uint32(rstAck[28:32]))
	}
	if onesComplementChecksum(pseudo[:], rstAck[20:40]) != 0 {
		t.Fatal("invalid TCP checksum on RST|ACK")
	}
}

func TestL3NatPopStalledFlowsAndFlushSlotFlows(t *testing.T) {
	tbl := NewL3NatTable()
	var removedCount int
	tbl.SetOnRemove(func(L3NatEntry) {
		removedCount++
	})

	origSrc := [4]byte{10, 88, 0, 2}
	origDst := [4]byte{198, 18, 0, 10}
	realDst := [4]byte{142, 250, 74, 14}
	tunLoc := [4]byte{10, 211, 1, 7}

	// 1. SYN blackhole flow: 2 SYNs with no SYN-ACK after 4s must pop + emit RST|ACK.
	e1, ok := tbl.InsertWithClassSeq(origSrc, 50001, origDst, 443, realDst, tunLoc, 1240, 2, 100, 1, 777)
	if !ok {
		t.Fatal("InsertWithClassSeq e1 failed")
	}
	k1 := l3OutKey{origSrc, 50001, origDst, 443}
	tbl.LookupOutboundPkt(k1, false, true, false, 0)
	// Force backdated timestamps for deterministic blackhole test.
	tbl.mu.Lock()
	tbl.outbound[k1].lastRxAt = time.Now().Add(-5 * time.Second)
	tbl.outbound[k1].lastTxAt = time.Now().Add(-1 * time.Second)
	tbl.mu.Unlock()

	// 2. Active mid-stream data blackhole: server previously replied, then 4 outbound packets got zero RX for 10s.
	if _, ok := tbl.InsertWithClassSeq(origSrc, 50002, origDst, 443, realDst, tunLoc, 1240, 2, 100, 1, 888); !ok {
		t.Fatal("InsertWithClassSeq e2 failed")
	}
	k2 := l3OutKey{origSrc, 50002, origDst, 443}
	tbl.mu.Lock()
	tbl.outbound[k2].synOnly = false
	tbl.outbound[k2].lastRxAt = time.Now().Add(-11 * time.Second)
	tbl.outbound[k2].lastTxAt = time.Now().Add(-1 * time.Second)
	tbl.outbound[k2].txPktsSinceRx = 4
	tbl.outbound[k2].lastClientAck = 424242
	tbl.mu.Unlock()

	// 3. Healthy active flow on slot 1 must NOT be flagged stalled.
	if _, ok := tbl.InsertWithClassSeq(origSrc, 50003, origDst, 443, realDst, tunLoc, 1240, 1, 101, 1, 999); !ok {
		t.Fatal("InsertWithClassSeq e3 failed")
	}
	k3 := l3OutKey{origSrc, 50003, origDst, 443}
	tbl.mu.Lock()
	tbl.outbound[k3].synOnly = false
	tbl.outbound[k3].lastRxAt = time.Now().Add(-1 * time.Second)
	tbl.outbound[k3].lastTxAt = time.Now()
	tbl.mu.Unlock()

	stalled := tbl.PopStalledFlows(time.Now(), 5*time.Second, 10*time.Second)
	if len(stalled) != 2 {
		t.Fatalf("expected 2 stalled flows popped, got %d", len(stalled))
	}
	for _, s := range stalled {
		pkt := s.ResetPacket()
		if len(pkt) != 40 {
			t.Fatalf("expected 40-byte RST packet, got %d", len(pkt))
		}
		if s.OrigSrcPort == 50001 && pkt[33] != 0x14 {
			t.Fatalf("expected RST|ACK for SYN blackhole, got 0x%02x", pkt[33])
		}
		if s.OrigSrcPort == 50002 && binary.BigEndian.Uint32(pkt[24:28]) != 424242 {
			t.Fatalf("expected data RST seq=424242, got %d", binary.BigEndian.Uint32(pkt[24:28]))
		}
	}
	if _, still := tbl.LookupOutbound(k3, false); !still {
		t.Fatal("healthy flow e3 should remain in NAT table")
	}

	// Verify FlushSlotFlows removes remaining slot 1 flows and triggers onRemove.
	_ = e1
	flushed := tbl.FlushSlotFlows(1)
	if len(flushed) != 1 || flushed[0].OrigSrcPort != 50003 {
		t.Fatalf("expected FlushSlotFlows(1) to return e3, got %+v", flushed)
	}
	if removedCount != 3 {
		t.Fatalf("expected onRemove callback invoked 3 times, got %d", removedCount)
	}
}

func TestL3NatFlushAllFlows(t *testing.T) {
	tbl := NewL3NatTable()
	var removedCount int
	tbl.SetOnRemove(func(L3NatEntry) {
		removedCount++
	})
	origSrc := [4]byte{10, 88, 0, 2}
	origDst := [4]byte{198, 18, 0, 20}
	realDst := [4]byte{142, 250, 74, 14}
	tunLoc := [4]byte{10, 211, 1, 7}

	if _, ok := tbl.InsertWithClassSeq(origSrc, 51001, origDst, 443, realDst, tunLoc, 1240, 0, 10, 1, 100); !ok {
		t.Fatal("insert flow 1 failed")
	}
	if _, ok := tbl.InsertWithClassSeq(origSrc, 51002, origDst, 443, realDst, tunLoc, 1240, 1, 11, 1, 200); !ok {
		t.Fatal("insert flow 2 failed")
	}
	flushed := tbl.FlushAllFlows()
	if len(flushed) != 2 {
		t.Fatalf("expected FlushAllFlows to return 2 flows, got %d", len(flushed))
	}
	if removedCount != 2 {
		t.Fatalf("expected onRemove called 2 times, got %d", removedCount)
	}
	for _, f := range flushed {
		if pkt := f.ResetPacket(); len(pkt) != 40 {
			t.Fatalf("expected 40-byte RST packet from flushed flow, got %d", len(pkt))
		}
	}
	if again := tbl.FlushAllFlows(); len(again) != 0 {
		t.Fatalf("expected empty table after FlushAllFlows, got %d", len(again))
	}
}

func TestL3NatByteAccountingAndMidStreamPromotion(t *testing.T) {
	tbl := NewL3NatTable()
	origSrc := [4]byte{10, 88, 0, 2}
	origDst := [4]byte{198, 18, 0, 33}
	realDst := [4]byte{93, 184, 216, 34}
	tunLoc := [4]byte{10, 211, 1, 7}

	e, ok := tbl.InsertWithHostClassSeq(origSrc, 52001, origDst, 443, realDst, tunLoc, 1240, 2, 77, "cdn.example.org", 0, 1000)
	if !ok {
		t.Fatal("InsertWithHostClassSeq failed")
	}
	if e.Host != "cdn.example.org" || e.CreatedAt.IsZero() {
		t.Fatalf("expected host and CreatedAt set, got %+v", e)
	}

	k := l3OutKey{origSrc, 52001, origDst, 443}
	got, ok := tbl.LookupOutboundPktBytes(k, false, false, true, 128, 1)
	if !ok || got.TxBytes != 128 {
		t.Fatalf("expected TxBytes=128, got %d ok=%v", got.TxBytes, ok)
	}

	// Build a minimal 60-byte inbound IPv4 TCP packet (20 IP + 20 TCP + 20 payload) from tunnelID 77.
	pkt := make([]byte, 60)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 60)
	pkt[9] = 6
	copy(pkt[12:16], realDst[:])
	copy(pkt[16:20], tunLoc[:])
	binary.BigEndian.PutUint16(pkt[20:22], 443)
	binary.BigEndian.PutUint16(pkt[22:24], e.NatPort)
	pkt[32] = 0x50 // doff = 20B
	pkt[33] = 0x10 // ACK
	if !tbl.TryRewriteInboundTCP(77, pkt) {
		t.Fatal("TryRewriteInboundTCP failed")
	}

	now := time.Now()
	tbl.mu.Lock()
	tbl.outbound[k].CreatedAt = now.Add(-4 * time.Second)
	tbl.outbound[k].RxBytes += 2 * 1024 * 1024
	tbl.mu.Unlock()

	cands := tbl.SnapshotPromotableFlows(now, 1200*time.Millisecond, 512*1024)
	if len(cands) != 1 || cands[0].RxBytes != 2*1024*1024+20 {
		t.Fatalf("unexpected candidates: %+v", cands)
	}
	oldCls, slotIdx, changed := tbl.ApplyMidStreamPromotion(origSrc, 52001, origDst, 443, 77, 1)
	if !changed || oldCls != 0 || slotIdx != 2 {
		t.Fatalf("unexpected promotion result: old=%d slot=%d changed=%v", oldCls, slotIdx, changed)
	}
	// Second promotion of same flow must be a no-op (midPromoted == true).
	if _, _, again := tbl.ApplyMidStreamPromotion(origSrc, 52001, origDst, 443, 77, 2); again {
		t.Fatal("expected midPromoted flow not to re-promote")
	}
}

func TestL3NatFlushHostFlowsExceptSlot(t *testing.T) {
	tbl := NewL3NatTable()
	origSrc := [4]byte{10, 88, 0, 2}
	realDst := [4]byte{142, 250, 74, 14}
	tunLoc := [4]byte{10, 211, 1, 7}

	// Non-shadow YouTube flow -> MUST be flushed.
	if _, ok := tbl.InsertWithHostClassSeq(origSrc, 53001, [4]byte{198, 18, 0, 1}, 443, realDst, tunLoc, 1240, 2, 10, "rr1.googlevideo.com", 1, 100); !ok {
		t.Fatal("insert yt non-shadow failed")
	}
	// Shadow #99 YouTube flow -> MUST be preserved.
	if _, ok := tbl.InsertWithHostClassSeq(origSrc, 53002, [4]byte{198, 18, 0, 2}, 443, realDst, tunLoc, 1240, 99, 11, "youtubei.googleapis.com", 1, 200); !ok {
		t.Fatal("insert yt shadow failed")
	}
	// Non-YouTube flow on slot 2 -> MUST be preserved.
	if _, ok := tbl.InsertWithHostClassSeq(origSrc, 53003, [4]byte{198, 18, 0, 3}, 443, realDst, tunLoc, 1240, 2, 10, "example.com", 0, 300); !ok {
		t.Fatal("insert non-yt failed")
	}
	flushed := tbl.FlushHostFlowsExceptSlot(99, func(h string) bool {
		return h == "rr1.googlevideo.com" || h == "youtubei.googleapis.com"
	})
	if len(flushed) != 1 || flushed[0].OrigSrcPort != 53001 {
		t.Fatalf("expected only non-shadow YT flow 53001 flushed, got %+v", flushed)
	}
	if _, ok := tbl.LookupOutbound(l3OutKey{origSrc, 53002, [4]byte{198, 18, 0, 2}, 443}, false); !ok {
		t.Fatal("expected shadow #99 YT flow preserved")
	}
	if _, ok := tbl.LookupOutbound(l3OutKey{origSrc, 53003, [4]byte{198, 18, 0, 3}, 443}, false); !ok {
		t.Fatal("expected non-YT flow preserved")
	}
}
