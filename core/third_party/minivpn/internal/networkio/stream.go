package networkio

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"sync"
)

// streamConn wraps a stream socket and implements buffered OpenVPN TCP framing.
type streamConn struct {
	net.Conn
	rmu sync.Mutex
	r   *bufio.Reader
	wmu sync.Mutex
}

var _ FramingConn = &streamConn{}

func (c *streamConn) reader() *bufio.Reader {
	if c.r == nil {
		c.r = bufio.NewReaderSize(c.Conn, 64*1024)
	}
	return c.r
}

// ReadRawPacket implements FramingConn using a 64KB buffered reader to cut syscalls under streaming loads.
func (c *streamConn) ReadRawPacket() ([]byte, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	r := c.reader()
	var lenbuf [2]byte
	if _, err := io.ReadFull(r, lenbuf[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint16(lenbuf[:])
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// ErrPacketTooLarge means that a packet is larger than [math.MaxUint16].
var ErrPacketTooLarge = errors.New("openvpn: packet too large")

// WriteRawPacket implements FramingConn with single-allocation framing.
func (c *streamConn) WriteRawPacket(pkt []byte) error {
	if len(pkt) > math.MaxUint16 {
		return ErrPacketTooLarge
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	framed := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(pkt)))
	copy(framed[2:], pkt)
	_, err := c.Conn.Write(framed)
	return err
}
