//go:build linux || android

package ovpn

import (
	"net"

	"golang.org/x/net/ipv4"
)

type seUDPBatchReader struct {
	pc   *ipv4.PacketConn
	conn *net.UDPConn
	msgs []ipv4.Message
	bufs [][]byte
}

func newSEUDPBatchReader(conn *net.UDPConn) *seUDPBatchReader {
	const batchN = 16
	r := &seUDPBatchReader{
		pc:   ipv4.NewPacketConn(conn),
		conn: conn,
		msgs: make([]ipv4.Message, batchN),
		bufs: make([][]byte, batchN),
	}
	for i := 0; i < batchN; i++ {
		r.bufs[i] = make([]byte, 2048)
		r.msgs[i].Buffers = [][]byte{r.bufs[i]}
	}
	return r
}

// readBatch reads up to 16 UDP datagrams in a single recvmmsg syscall when supported by Linux/Android.
func (r *seUDPBatchReader) readBatch(emit func(pkt []byte, src *net.UDPAddr)) error {
	nMsgs, err := r.pc.ReadBatch(r.msgs, 0)
	if err != nil {
		// Clean fallback to standard ReadFromUDP if kernel/sandbox returns ENOSYS/EINVAL on recvmmsg.
		n, src, rerr := r.conn.ReadFromUDP(r.bufs[0])
		if rerr != nil {
			return rerr
		}
		if n > 0 && src != nil {
			emit(r.bufs[0][:n], src)
		}
		return nil
	}
	for i := 0; i < nMsgs; i++ {
		m := &r.msgs[i]
		if m.N <= 0 {
			continue
		}
		if src, ok := m.Addr.(*net.UDPAddr); ok && src != nil {
			emit(r.bufs[i][:m.N], src)
		}
	}
	return nil
}

type seUDPBatchWriter struct {
	pc   *ipv4.PacketConn
	conn *net.UDPConn
	msgs []ipv4.Message
}

func newSEUDPBatchWriter(conn *net.UDPConn) *seUDPBatchWriter {
	const batchN = 16
	w := &seUDPBatchWriter{
		pc:   ipv4.NewPacketConn(conn),
		conn: conn,
		msgs: make([]ipv4.Message, batchN),
	}
	for i := range w.msgs {
		w.msgs[i].Buffers = make([][]byte, 1)
	}
	return w
}

// writeBatch sends up to 16 encrypted UDP datagrams in a single sendmmsg syscall when supported by Linux/Android.
func (w *seUDPBatchWriter) writeBatch(pkts [][]byte, dst *net.UDPAddr) int {
	if w == nil || len(pkts) == 0 || dst == nil {
		return 0
	}
	sentTotal := 0
	for off := 0; off < len(pkts); off += len(w.msgs) {
		end := off + len(w.msgs)
		if end > len(pkts) {
			end = len(pkts)
		}
		cnt := end - off
		for i := 0; i < cnt; i++ {
			w.msgs[i].Buffers[0] = pkts[off+i]
			w.msgs[i].Addr = dst
		}
		nSent, err := w.pc.WriteBatch(w.msgs[:cnt], 0)
		if err != nil {
			for i := 0; i < cnt; i++ {
				if _, werr := w.conn.WriteToUDP(pkts[off+i], dst); werr == nil {
					sentTotal++
				}
			}
			continue
		}
		sentTotal += nSent
	}
	return sentTotal
}
