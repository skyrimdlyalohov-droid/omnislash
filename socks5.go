package omnislash

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
)

const (
	socks5Version = 0x05

	socks5AuthNone     = 0x00
	socks5AuthPassword = 0x02
	socks5AuthNoMethod = 0xff

	socks5CmdConnect      = 0x01
	socks5CmdUDPAssociate = 0x03

	socks5ATYPIPv4   = 0x01
	socks5ATYPDomain = 0x03
	socks5ATYPIPv6   = 0x04
)

// socks5Connect performs RFC 1928 CONNECT, optionally with RFC 1929 username
// and password authentication. Domain names are resolved by the proxy, which
// avoids DNS leaks and matches the socks5h convention.
// socks5Handshake performs the RFC 1928 greeting and optional RFC 1929
// username/password exchange. CONNECT and UDP ASSOCIATE share it.
func socks5Handshake(conn net.Conn, p *Proxy) error {
	method := byte(socks5AuthNone)
	useAuth := p.Username != "" || p.Password != ""
	if useAuth {
		method = socks5AuthPassword
	}
	if _, err := conn.Write([]byte{socks5Version, 1, method}); err != nil {
		return fmt.Errorf("socks5 greeting: %w", err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil {
		return fmt.Errorf("socks5 greeting response: %w", err)
	}
	if greeting[0] != socks5Version {
		return fmt.Errorf("socks5: unexpected version %d", greeting[0])
	}
	switch greeting[1] {
	case socks5AuthNone:
		return nil
	case socks5AuthPassword:
		if !useAuth {
			return errors.New("socks5: proxy requires username/password")
		}
		return socks5Auth(conn, p.Username, p.Password)
	case socks5AuthNoMethod:
		return errors.New("socks5: no acceptable authentication method")
	default:
		return fmt.Errorf("socks5: unsupported auth method %d", greeting[1])
	}
}

func socks5Connect(conn net.Conn, p *Proxy, target string) error {
	host, port, err := splitHostPort(target)
	if err != nil {
		return err
	}
	if err := socks5Handshake(conn, p); err != nil {
		return err
	}

	req := []byte{socks5Version, socks5CmdConnect, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, socks5ATYPIPv4)
			req = append(req, v4...)
		} else {
			v6 := ip.To16()
			if v6 == nil {
				return fmt.Errorf("socks5: invalid IPv6 address %q", host)
			}
			req = append(req, socks5ATYPIPv6)
			req = append(req, v6...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return fmt.Errorf("socks5: invalid domain length %d", len(host))
		}
		req = append(req, socks5ATYPDomain, byte(len(host)))
		req = append(req, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	req = append(req, portBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 CONNECT: %w", err)
	}

	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return fmt.Errorf("socks5 CONNECT response: %w", err)
	}
	if head[0] != socks5Version {
		return fmt.Errorf("socks5: unexpected response version %d", head[0])
	}
	if head[1] != 0x00 {
		return fmt.Errorf("socks5 CONNECT rejected: %s", socks5ReplyText(head[1]))
	}
	switch head[3] {
	case socks5ATYPIPv4:
		if _, err := io.CopyN(io.Discard, conn, 4+2); err != nil {
			return fmt.Errorf("socks5 bound address: %w", err)
		}
	case socks5ATYPIPv6:
		if _, err := io.CopyN(io.Discard, conn, 16+2); err != nil {
			return fmt.Errorf("socks5 bound address: %w", err)
		}
	case socks5ATYPDomain:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return fmt.Errorf("socks5 bound domain length: %w", err)
		}
		if _, err := io.CopyN(io.Discard, conn, int64(l[0])+2); err != nil {
			return fmt.Errorf("socks5 bound domain: %w", err)
		}
	default:
		return fmt.Errorf("socks5: unsupported bound address type %d", head[3])
	}
	return nil
}

func socks5Auth(conn net.Conn, username, password string) error {
	if len(username) > 255 || len(password) > 255 {
		return errors.New("socks5: username or password longer than 255 bytes")
	}
	req := make([]byte, 0, 3+len(username)+len(password))
	req = append(req, 0x01, byte(len(username)))
	req = append(req, username...)
	req = append(req, byte(len(password)))
	req = append(req, password...)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 auth: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5 auth response: %w", err)
	}
	if resp[0] != 0x01 {
		return fmt.Errorf("socks5 auth: unexpected version %d", resp[0])
	}
	if resp[1] != 0x00 {
		return errors.New("socks5: authentication failed")
	}
	return nil
}

func splitHostPort(target string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return "", 0, fmt.Errorf("invalid target %q: %w", target, err)
	}
	if host == "" {
		return "", 0, fmt.Errorf("invalid target %q: empty host", target)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid target port %q", portStr)
	}
	return host, port, nil
}

func socks5ReplyText(code byte) string {
	switch code {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return fmt.Sprintf("unknown reply %d", code)
	}
}

// socks5UDPAssociate performs RFC 1928 UDP ASSOCIATE and returns the relay
// address. The TCP control connection must stay open for the association
// lifetime; closing it tears the relay down. The request advertises 0.0.0.0:0
// because the local UDP socket is created after the relay is known.
func socks5UDPAssociate(conn net.Conn, p *Proxy) (*net.UDPAddr, error) {
	if err := socks5Handshake(conn, p); err != nil {
		return nil, err
	}
	req := []byte{
		socks5Version, socks5CmdUDPAssociate, 0x00,
		socks5ATYPIPv4, 0, 0, 0, 0, 0, 0,
	}
	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("socks5 UDP ASSOCIATE: %w", err)
	}
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return nil, fmt.Errorf("socks5 UDP ASSOCIATE response: %w", err)
	}
	if head[0] != socks5Version {
		return nil, fmt.Errorf("socks5: unexpected response version %d", head[0])
	}
	if head[1] != 0x00 {
		if head[1] == 0x07 {
			return nil, ErrUDPUnsupported
		}
		return nil, fmt.Errorf("socks5 UDP ASSOCIATE rejected: %s", socks5ReplyText(head[1]))
	}
	host, port, err := readSocks5Addr(conn, head[3])
	if err != nil {
		return nil, err
	}
	return socks5RelayAddr(host, port, controlPeerIP(conn, p))
}

// socks5RelayAddr chooses the UDP relay address without a second DNS lookup.
//
// RFC 1928 servers frequently return 0.0.0.0, 127.0.0.1 or an RFC 1918 address
// in BND.ADDR because they do not know their public address. Sending datagrams
// to that private address sends them into the proxy's internal network, not to
// the relay. The TCP control connection already proves which peer address is
// reachable, so it wins for unspecified, loopback, link-local and private BND
// addresses. A public BND.ADDR is kept because it may be a relay on another
// host. A domain in BND.ADDR is never resolved locally: the peer IP with the
// returned port is used instead.
func socks5RelayAddr(bndHost string, port int, peer net.IP) (*net.UDPAddr, error) {
	bnd := net.ParseIP(bndHost)
	switch {
	case bnd == nil:
		if peer == nil {
			return nil, fmt.Errorf("socks5: relay host %q is a domain and the control peer has no IP", bndHost)
		}
		return &net.UDPAddr{IP: peer, Port: port}, nil
	case bnd.IsUnspecified() || bnd.IsLoopback() || bnd.IsPrivate() || bnd.IsLinkLocalUnicast():
		if peer != nil {
			return &net.UDPAddr{IP: peer, Port: port}, nil
		}
		return &net.UDPAddr{IP: bnd, Port: port}, nil
	default:
		return &net.UDPAddr{IP: bnd, Port: port}, nil
	}
}

// controlPeerIP returns the IP actually used by the authenticated TCP control
// connection. It never resolves a proxy hostname: the kernel already did that,
// and a second lookup could land on a different backend behind round-robin DNS.
func controlPeerIP(conn net.Conn, p *Proxy) net.IP {
	if conn != nil {
		if ip := ipFromNetAddr(conn.RemoteAddr()); ip != nil {
			return ip
		}
	}
	if p != nil {
		host, _, err := net.SplitHostPort(p.Addr)
		if err == nil {
			if ip := net.ParseIP(host); ip != nil {
				return ip
			}
		}
	}
	return nil
}

func ipFromNetAddr(addr net.Addr) net.IP {
	if addr == nil {
		return nil
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.IP
	case *net.UDPAddr:
		return a.IP
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

func readSocks5Addr(conn net.Conn, atyp byte) (string, int, error) {
	var host string
	switch atyp {
	case socks5ATYPIPv4:
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", 0, fmt.Errorf("socks5 bound address: %w", err)
		}
		host = net.IP(b).String()
	case socks5ATYPIPv6:
		b := make([]byte, 16)
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", 0, fmt.Errorf("socks5 bound address: %w", err)
		}
		host = net.IP(b).String()
	case socks5ATYPDomain:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return "", 0, fmt.Errorf("socks5 bound domain length: %w", err)
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", 0, fmt.Errorf("socks5 bound domain: %w", err)
		}
		host = string(b)
	default:
		return "", 0, fmt.Errorf("socks5: unsupported bound address type %d", atyp)
	}
	var pb [2]byte
	if _, err := io.ReadFull(conn, pb[:]); err != nil {
		return "", 0, fmt.Errorf("socks5 bound port: %w", err)
	}
	return host, int(binary.BigEndian.Uint16(pb[:])), nil
}
