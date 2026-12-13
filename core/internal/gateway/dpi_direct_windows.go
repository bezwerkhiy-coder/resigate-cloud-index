//go:build windows

package gateway

import (
	"net"
	"syscall"
	"unsafe"
)

var (
	modWs2_32 = syscall.NewLazyDLL("ws2_32.dll")
	procSend  = modWs2_32.NewProc("send")
)

const winMsgOOB = 0x1

func sendSingleOOBByte(tc *net.TCPConn, b byte) error {
	raw, err := tc.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	if werr := raw.Control(func(fd uintptr) {
		r1, _, e1 := procSend.Call(fd, uintptr(unsafe.Pointer(&b)), 1, winMsgOOB)
		if int32(r1) != 1 {
			if e1 != nil && e1 != syscall.Errno(0) {
				sendErr = e1
			} else {
				sendErr = syscall.EIO
			}
		}
	}); werr != nil {
		return werr
	}
	return sendErr
}
