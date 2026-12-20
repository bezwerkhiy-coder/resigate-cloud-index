//go:build !linux && !android

package ovpn

import "net"

type seUDPBatchReader struct {
	conn *net.UDPConn
	buf  []byte
}

func newSEUDPBatchReader(conn *net.UDPConn) *seUDPBatchReader {
	return &seUDPBatchReader{
		conn: conn,
		buf:  make([]byte, 2048),
	}
}

func (r *seUDPBatchReader) readBatch(emit func(pkt []byte, src *net.UDPAddr)) error {
	n, src, err := r.conn.ReadFromUDP(r.buf)
	if err != nil {
		return err
	}
	if n > 0 && src != nil {
		emit(r.buf[:n], src)
	}
	return nil
}

type seUDPBatchWriter struct {
	conn *net.UDPConn
}

func newSEUDPBatchWriter(conn *net.UDPConn) *seUDPBatchWriter {
	return &seUDPBatchWriter{conn: conn}
}

func (w *seUDPBatchWriter) writeBatch(pkts [][]byte, dst *net.UDPAddr) int {
	if w == nil || dst == nil || len(pkts) == 0 {
		return 0
	}
	sent := 0
	for _, pkt := range pkts {
		if len(pkt) == 0 {
			continue
		}
		if _, err := w.conn.WriteToUDP(pkt, dst); err == nil {
			sent++
		}
	}
	return sent
}
