//go:build !unix

package tunbridge

func setNonBlock(fd int) error {
	return nil
}

// CloseFD is a no-op on non-Unix hosts where Android TUN fds are unused.
func CloseFD(fd int) {}
