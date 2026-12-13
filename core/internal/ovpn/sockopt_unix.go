//go:build unix

package ovpn

import (
	"net"
	"syscall"
)

// socketControl enlarges OS socket buffers for high-BDP LTE/4K streams and disables Nagle on TCP.
func socketControl(network, _ string, c syscall.RawConn) error {
	_ = c.Control(func(fd uintptr) {
		if len(network) >= 3 && network[:3] == "tcp" {
			// Keep TCP-over-TCP send queue compact (256KB) to avoid multi-second bufferbloat stalls.
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 512*1024)
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 256*1024)
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
		} else {
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1024*1024)
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 512*1024)
		}
	})
	return nil
}

// setTCPMaxSegOption clamps TCP MSS before connect() on 16 KiB-throttled control sockets so the kernel
// splits ~1.8 KB post-quantum ClientHello into genuine RFC segments without userspace sleeps.
func setTCPMaxSegOption(network string, c syscall.RawConn, mss int) error {
	if mss < 536 || len(network) < 3 || network[:3] != "tcp" {
		return nil
	}
	var setErr error
	if err := c.Control(func(fd uintptr) {
		setErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, mss)
	}); err != nil {
		return err
	}
	return setErr
}

// setTCPTTL temporarily overrides IP_TTL (IPv4) or IPV6_UNICAST_HOPS (IPv6) on an unprivileged TCP
// socket to induce kernel-driven out-of-order TCP retransmission (non-root disorder) past nearby DPI.
func setTCPTTL(tc *net.TCPConn, ttl int) (prev int, err error) {
	prev = 64
	if tc == nil || ttl < 1 || ttl > 255 {
		return prev, syscall.EINVAL
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return prev, err
	}
	isV6 := false
	if ra, ok := tc.RemoteAddr().(*net.TCPAddr); ok && ra.IP != nil && ra.IP.To4() == nil {
		isV6 = true
	}
	var opErr error
	if cerr := raw.Control(func(fd uintptr) {
		if isV6 {
			if cur, gerr := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS); gerr == nil && cur >= 1 && cur <= 255 {
				prev = cur
			}
			opErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, ttl)
			return
		}
		if cur, gerr := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL); gerr == nil && cur >= 1 && cur <= 255 {
			prev = cur
		}
		opErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
	}); cerr != nil {
		return prev, cerr
	}
	return prev, opErr
}

// sendTCPFakeOOBByte transmits a single TCP urgent (MSG_OOB) byte at the SNI split boundary.
// Standard TLS servers without SO_OOBINLINE drop the urgent byte out-of-band while stateful DPI desyncs.
func sendTCPFakeOOBByte(tc *net.TCPConn, b byte) error {
	if tc == nil {
		return syscall.EINVAL
	}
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
