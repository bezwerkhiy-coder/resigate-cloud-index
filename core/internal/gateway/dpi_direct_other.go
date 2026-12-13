//go:build !unix && !windows

package gateway

import (
	"errors"
	"net"
)

func sendSingleOOBByte(_ *net.TCPConn, _ byte) error {
	return errors.New("TCP MSG_OOB unsupported on this platform")
}
