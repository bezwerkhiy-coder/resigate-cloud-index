//go:build unix

package gateway

import (
	"net"
	"syscall"
)

func sendSingleOOBByte(tc *net.TCPConn, b byte) error {
	raw, err := tc.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	data := []byte{b}
	if werr := raw.Write(func(fd uintptr) bool {
		err := syscall.Sendto(int(fd), data, syscall.MSG_OOB, nil)
		if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
			return false
		}
		sendErr = err
		return true
	}); werr != nil {
		return werr
	}
	return sendErr
}
