//go:build !linux

package obfuscation

import "net"

func setCorkConn(conn net.Conn, on bool) error {
	_ = conn
	_ = on
	return errCorkUnsupported
}
