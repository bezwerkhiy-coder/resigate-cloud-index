//go:build unix

package tunbridge

import "syscall"

func setNonBlock(fd int) error {
	return syscall.SetNonblock(fd, true)
}

// CloseFD safely closes a detached POSIX TUN file descriptor on error paths.
func CloseFD(fd int) {
	if fd >= 0 {
		_ = syscall.Close(fd)
	}
}
