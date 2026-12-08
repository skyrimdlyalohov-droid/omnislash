//go:build windows

package omnislash

import (
	"syscall"
)

// tuneDialSocket keeps the portable subset of the socket tuning. Windows takes
// a syscall.Handle instead of an int file descriptor, and TCP_QUICKACK is not
// available there.
func tuneDialSocket(_, _ string, c syscall.RawConn) error {
	_ = c.Control(func(fd uintptr) {
		handle := syscall.Handle(fd)
		_ = syscall.SetsockoptInt(handle, syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
		_ = syscall.SetsockoptInt(handle, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1)
	})
	return nil
}
