package networkio

import (
	"math"
	"net"
)

// datagramConn wraps a datagram socket and implements OpenVPN framing.
type datagramConn struct {
	net.Conn
	readBuf []byte
}

var _ FramingConn = &datagramConn{}

// ReadRawPacket implements FramingConn (called sequentially by networkio moveUpWorker).
// Reusing readBuf and copying only count bytes avoids retaining 64 KiB backing arrays per packet.
func (c *datagramConn) ReadRawPacket() ([]byte, error) {
	if c.readBuf == nil {
		c.readBuf = make([]byte, math.MaxUint16)
	}
	count, err := c.Read(c.readBuf)
	if err != nil {
		return nil, err
	}
	pkt := make([]byte, count)
	copy(pkt, c.readBuf[:count])
	return pkt, nil
}

// WriteRawPacket implements FramingConn
func (c *datagramConn) WriteRawPacket(pkt []byte) error {
	if len(pkt) > math.MaxUint16 {
		return ErrPacketTooLarge
	}
	_, err := c.Conn.Write(pkt)
	return err
}
