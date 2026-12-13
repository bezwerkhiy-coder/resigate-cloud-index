package networkio

import (
	"bytes"
	"net"
	"testing"
)

type seqDatagramConn struct {
	net.Conn
	pkts [][]byte
	idx  int
}

func (s *seqDatagramConn) Read(b []byte) (int, error) {
	if s.idx >= len(s.pkts) {
		return 0, net.ErrClosed
	}
	n := copy(b, s.pkts[s.idx])
	s.idx++
	return n, nil
}

func TestDatagramConnReadRawPacketCopiesSafely(t *testing.T) {
	first := []byte("packet-one-12345")
	second := []byte("PACKET-TWO-99999")
	dc := &datagramConn{Conn: &seqDatagramConn{pkts: [][]byte{first, second}}}

	p1, err := dc.ReadRawPacket()
	if err != nil {
		t.Fatalf("read 1 failed: %v", err)
	}
	p2, err := dc.ReadRawPacket()
	if err != nil {
		t.Fatalf("read 2 failed: %v", err)
	}
	if !bytes.Equal(p1, first) {
		t.Fatalf("first packet overwritten by second read: got %q want %q", p1, first)
	}
	if !bytes.Equal(p2, second) {
		t.Fatalf("second packet mismatch: got %q want %q", p2, second)
	}
	if cap(p1) > len(first)*2 {
		t.Fatalf("expected compact backing slice, got cap=%d len=%d", cap(p1), len(first))
	}
}
