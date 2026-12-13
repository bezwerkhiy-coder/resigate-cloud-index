//go:build !unix

package ovpn

import (
	"errors"
	"net"
	"syscall"
)

var errSockOptUnsupported = errors.New("ovpn: socket desync option unsupported on this platform")

func socketControl(_, _ string, _ syscall.RawConn) error {
	return nil
}

func setTCPMaxSegOption(_ string, _ syscall.RawConn, _ int) error {
	return nil
}

func setTCPTTL(_ *net.TCPConn, _ int) (int, error) {
	return 64, errSockOptUnsupported
}

func sendTCPFakeOOBByte(_ *net.TCPConn, _ byte) error {
	return errSockOptUnsupported
}
