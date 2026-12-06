//go:build linux

package obfuscation

import (
	"net"
	"syscall"
)

func setCorkConn(conn net.Conn, on bool) error {
	type syscallConn interface {
		SyscallConn() (syscall.RawConn, error)
	}
	sc, ok := conn.(syscallConn)
	if !ok {
		return errCorkUnsupported
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var cerr error
	err = raw.Control(func(fd uintptr) {
		v := 0
		if on {
			v = 1
		}
		cerr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CORK, v)
	})
	if err != nil {
		return err
	}
	return cerr
}
