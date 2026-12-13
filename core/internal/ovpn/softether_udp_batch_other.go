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
