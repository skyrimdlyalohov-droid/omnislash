package omnislash

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

var (
	// ErrUDPUnsupported means the pinned proxy cannot carry UDP (HTTP CONNECT
	// has no UDP ASSOCIATE). It is fail-closed: the caller must not fall back
	// to a direct datagram.
	ErrUDPUnsupported = errors.New("omnislash: proxy does not support UDP ASSOCIATE")

	// ErrUDPAddressMismatch means a datagram tried to leave the single target
	// that was scope-checked for this association.
	ErrUDPAddressMismatch = errors.New("omnislash: UDP datagram address does not match the pinned target")

	// ErrUDPFragment means the relay used SOCKS5 UDP fragmentation, which this
	// path deliberately does not reassemble.
	ErrUDPFragment = errors.New("omnislash: fragmented SOCKS5 UDP datagrams are not supported")

	// ErrUDPControlClosed means the TCP control connection that owns the SOCKS5
	// UDP association went away. The relay is dead even if the local UDP
	// socket would still accept writes, so callers must stop immediately.
	ErrUDPControlClosed = errors.New("omnislash: UDP control connection closed")

	// ErrNoUDPProxy means the configured pool has no endpoint that passed the
	// RFC 1928 UDP ASSOCIATE capability check.
	ErrNoUDPProxy = errors.New("omnislash: no UDP-capable proxy in the pool")
)

// defaultUDPAssociationTTL only bounds session creation for Dialer.ListenPacket.
// A PacketConn is already bound to one proxy once it exists.
const defaultUDPAssociationTTL = 10 * time.Minute

// ListenPacket pins one proxy for the datagram flow and returns a PacketConn
// that only accepts the scope-checked target. The proxy must support SOCKS5
// UDP ASSOCIATE; an HTTP CONNECT proxy returns ErrUDPUnsupported, never a
// direct datagram fallback.
func (s *Session) ListenPacket(ctx context.Context, network, addr string) (net.PacketConn, error) {
	if s == nil || s.dialer == nil || s.dialer.pool == nil {
		return nil, fmt.Errorf("omnislash: nil session")
	}
	if err := s.check(); err != nil {
		return nil, err
	}
	switch network {
	case "udp", "udp4", "udp6":
	default:
		return nil, fmt.Errorf("omnislash: unsupported network %q", network)
	}
	if s.dialer.pool.closed.Load() {
		return nil, ErrPoolClosed
	}
	target, err := s.dialer.pool.scope.CheckTarget(ctx, addr)
	if err != nil {
		return nil, err
	}
	ctx, err = s.dialer.pool.WaitGlobal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.dialer.pool.Allow(); err != nil {
		return nil, err
	}
	host := target
	if original := s.dialer.pool.scope.OriginalHost(target); original != "" {
		host = original
	}
	if err := s.dialer.pool.WaitHost(ctx, host); err != nil {
		return nil, err
	}
	if s.proxy == nil {
		return listenDirectUDP(network, target)
	}
	return s.dialer.listenUDPProxy(ctx, s.proxy, network, target)
}

// ListenPacket creates a short-lived pinned session and delegates to
// Session.ListenPacket. It keeps the same one-flow/one-exit rule as DialContext.
func (d *Dialer) ListenPacket(ctx context.Context, network, addr string) (net.PacketConn, error) {
	if d == nil || d.pool == nil {
		return nil, fmt.Errorf("omnislash: nil dialer or pool")
	}
	session, err := d.NewSession(defaultUDPAssociationTTL)
	if err != nil {
		return nil, err
	}
	return session.ListenPacket(ctx, network, addr)
}

func (d *Dialer) listenUDPProxy(ctx context.Context, pr *Proxy, network, target string) (net.PacketConn, error) {
	if pr == nil {
		return nil, ErrNoProxyAvailable
	}
	switch pr.Scheme {
	case "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("%s: %w", pr.Label(), ErrUDPUnsupported)
	}
	if err := pr.acquire(ctx); err != nil {
		return nil, err
	}
	release := true
	defer func() {
		if release {
			pr.release()
		}
	}()

	start := time.Now()
	control, relay, err := d.dialUDPControl(ctx, pr)
	if err != nil {
		if !errors.Is(err, ErrUDPUnsupported) && ctx.Err() == nil {
			pr.markFailure(d.pool.now(), err, d.pool.cfg.Cooldown)
		}
		return nil, err
	}
	pc, err := net.ListenUDP(udpListenNetwork(network, relay), nil)
	if err != nil {
		_ = control.Close()
		return nil, fmt.Errorf("omnislash: listen UDP relay: %w", err)
	}
	pr.markSuccess(d.pool.now(), time.Since(start))
	release = false
	conn := &udpProxyConn{
		control: control,
		pc:      pc,
		relay:   relay,
		target:  target,
		proxy:   pr,
		release: pr.release,
	}
	go conn.watchControl()
	return conn, nil
}

func (d *Dialer) dialUDPControl(ctx context.Context, pr *Proxy) (net.Conn, *net.UDPAddr, error) {
	connect := d.pool.cfg.ProxyConnectTimeout.Std()
	handshake := d.pool.cfg.HandshakeTimeout.Std()
	if handshake <= 0 {
		handshake = 10 * time.Second
	}
	if connect <= 0 || connect > handshake {
		connect = handshake
	}
	dialCtx, cancel := context.WithTimeout(ctx, connect)
	conn, err := d.base.DialContext(dialCtx, "tcp", pr.Addr)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, fmt.Errorf("dial proxy: %w", err)
	}
	deadline := time.Now().Add(handshake)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	relay, err := socks5UDPAssociate(conn, pr)
	if !stop() {
		_ = conn.Close()
		return nil, nil, ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, fmt.Errorf("%s: %w", pr.Label(), err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("omnislash: clear UDP control deadline: %w", err)
	}
	return conn, relay, nil
}

func listenDirectUDP(network, target string) (net.PacketConn, error) {
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return nil, fmt.Errorf("omnislash: resolve UDP target %s: %w", target, err)
	}
	pc, err := net.ListenUDP(udpListenNetwork(network, raddr), nil)
	if err != nil {
		return nil, fmt.Errorf("omnislash: listen UDP: %w", err)
	}
	return &directUDPConn{pc: pc, target: target, targetAddr: raddr}, nil
}

func udpListenNetwork(network string, raddr *net.UDPAddr) string {
	if network == "udp4" || network == "udp6" {
		return network
	}
	if raddr != nil && raddr.IP != nil {
		if raddr.IP.To4() != nil {
			return "udp4"
		}
		return "udp6"
	}
	return "udp"
}

// udpTargetAddr is the stable peer identity returned by ReadFrom. It is the
// same host:port that was scope-checked when the association was created.
type udpTargetAddr string

func (a udpTargetAddr) Network() string { return "udp" }
func (a udpTargetAddr) String() string  { return string(a) }

// udpProxyConn implements net.PacketConn over one SOCKS5 UDP ASSOCIATE. It
// refuses to send to any address other than the pinned target and ignores
// datagrams that did not come from the relay.
type udpProxyConn struct {
	control net.Conn
	pc      *net.UDPConn
	relay   *net.UDPAddr
	target  string
	proxy   *Proxy
	release func()

	closeOnce sync.Once
	mu        sync.Mutex
	closed    bool
	failedErr error
}

// watchControl ties the UDP association to its RFC 1928 TCP control socket.
// When the proxy or an intermediate NAT closes it, the local UDP socket can
// still look healthy while the relay is gone; surfacing the close immediately
// stops QUIC from waiting for its own idle timeout.
func (c *udpProxyConn) watchControl() {
	if c == nil || c.control == nil {
		return
	}
	var b [1]byte
	n, err := c.control.Read(b[:])
	if n > 0 {
		c.fail(errors.New("unexpected data on UDP control connection"))
		return
	}
	if err == nil {
		err = io.EOF
	}
	c.fail(err)
}

func (c *udpProxyConn) fail(cause error) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.failedErr = fmt.Errorf("%w: %v", ErrUDPControlClosed, cause)
	c.mu.Unlock()
	_ = c.Close()
}

func (c *udpProxyConn) failure() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failedErr
}

func (c *udpProxyConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if err := c.failure(); err != nil {
		return 0, nil, err
	}
	for {
		n, src, err := c.pc.ReadFromUDP(b)
		if err != nil {
			if f := c.failure(); f != nil {
				return 0, nil, f
			}
			return 0, nil, err
		}
		if !src.IP.Equal(c.relay.IP) || src.Port != c.relay.Port {
			continue // not the relay; never let an injected packet become evidence
		}
		off, host, port, err := parseSocks5UDPDatagram(b[:n])
		if err != nil {
			return 0, nil, err
		}
		if net.JoinHostPort(host, strconv.Itoa(port)) != c.target {
			return 0, nil, fmt.Errorf("%w: got %s:%d want %s", ErrUDPAddressMismatch, host, port, c.target)
		}
		copy(b, b[off:n])
		return n - off, udpTargetAddr(c.target), nil
	}
}

func (c *udpProxyConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if err := c.failure(); err != nil {
		return 0, err
	}
	if addr != nil && addr.String() != c.target {
		return 0, fmt.Errorf("%w: got %s want %s", ErrUDPAddressMismatch, addr, c.target)
	}
	header, err := appendSocks5UDPHeader(nil, c.target)
	if err != nil {
		return 0, err
	}
	packet := make([]byte, len(header)+len(b))
	copy(packet, header)
	copy(packet[len(header):], b)
	if _, err := c.pc.WriteToUDP(packet, c.relay); err != nil {
		if f := c.failure(); f != nil {
			return 0, f
		}
		return 0, err
	}
	return len(b), nil
}

func (c *udpProxyConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		if c.pc != nil {
			err = c.pc.Close()
		}
		if c.control != nil {
			if cerr := c.control.Close(); err == nil {
				err = cerr
			}
		}
		if c.release != nil {
			c.release()
		}
	})
	return err
}

func (c *udpProxyConn) LocalAddr() net.Addr                { return c.pc.LocalAddr() }
func (c *udpProxyConn) RemoteAddr() net.Addr               { return udpTargetAddr(c.target) }
func (c *udpProxyConn) SetDeadline(t time.Time) error      { return c.pc.SetDeadline(t) }
func (c *udpProxyConn) SetReadDeadline(t time.Time) error  { return c.pc.SetReadDeadline(t) }
func (c *udpProxyConn) SetWriteDeadline(t time.Time) error { return c.pc.SetWriteDeadline(t) }

// Proxy exposes the pinned proxy for attribution. Nil means explicit direct.
func (c *udpProxyConn) Proxy() *Proxy { return c.proxy }

// directUDPConn is the explicit-direct variant. It enforces the same single
// target restriction as the proxied path, so a caller cannot use it to escape
// the scope that was checked at session creation.
type directUDPConn struct {
	pc         *net.UDPConn
	target     string
	targetAddr *net.UDPAddr
}

func (c *directUDPConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, src, err := c.pc.ReadFromUDP(b)
		if err != nil {
			return 0, nil, err
		}
		if src.IP.Equal(c.targetAddr.IP) && src.Port == c.targetAddr.Port {
			return n, udpTargetAddr(c.target), nil
		}
	}
}

func (c *directUDPConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr != nil && addr.String() != c.target {
		return 0, fmt.Errorf("%w: got %s want %s", ErrUDPAddressMismatch, addr, c.target)
	}
	return c.pc.WriteToUDP(b, c.targetAddr)
}

func (c *directUDPConn) Close() error                       { return c.pc.Close() }
func (c *directUDPConn) LocalAddr() net.Addr                { return c.pc.LocalAddr() }
func (c *directUDPConn) RemoteAddr() net.Addr               { return udpTargetAddr(c.target) }
func (c *directUDPConn) SetDeadline(t time.Time) error      { return c.pc.SetDeadline(t) }
func (c *directUDPConn) SetReadDeadline(t time.Time) error  { return c.pc.SetReadDeadline(t) }
func (c *directUDPConn) SetWriteDeadline(t time.Time) error { return c.pc.SetWriteDeadline(t) }

func (c *directUDPConn) Proxy() *Proxy { return nil }

func appendSocks5UDPHeader(dst []byte, target string) ([]byte, error) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("omnislash: invalid UDP target %q: %w", target, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("omnislash: invalid UDP target port %q", portText)
	}
	dst = append(dst, 0x00, 0x00, 0x00) // RSV, RSV, FRAG
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			dst = append(dst, socks5ATYPIPv4)
			dst = append(dst, v4...)
		} else {
			v6 := ip.To16()
			if v6 == nil {
				return nil, fmt.Errorf("omnislash: invalid IPv6 UDP target %q", host)
			}
			dst = append(dst, socks5ATYPIPv6)
			dst = append(dst, v6...)
		}
	} else {
		if host == "" || len(host) > 255 {
			return nil, fmt.Errorf("omnislash: invalid UDP target host %q", host)
		}
		dst = append(dst, socks5ATYPDomain, byte(len(host)))
		dst = append(dst, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	return append(dst, pb[:]...), nil
}

// parseSocks5UDPDatagram returns the payload offset and claimed source.
func parseSocks5UDPDatagram(b []byte) (int, string, int, error) {
	if len(b) < 4 {
		return 0, "", 0, errors.New("omnislash: short SOCKS5 UDP datagram")
	}
	if b[0] != 0 || b[1] != 0 {
		return 0, "", 0, errors.New("omnislash: SOCKS5 UDP reserved bytes are not zero")
	}
	if b[2] != 0 {
		return 0, "", 0, ErrUDPFragment
	}
	atyp := b[3]
	off := 4
	var host string
	switch atyp {
	case socks5ATYPIPv4:
		if len(b) < off+4 {
			return 0, "", 0, errors.New("omnislash: short SOCKS5 UDP IPv4 address")
		}
		host = net.IP(b[off : off+4]).String()
		off += 4
	case socks5ATYPIPv6:
		if len(b) < off+16 {
			return 0, "", 0, errors.New("omnislash: short SOCKS5 UDP IPv6 address")
		}
		host = net.IP(b[off : off+16]).String()
		off += 16
	case socks5ATYPDomain:
		if len(b) < off+1 {
			return 0, "", 0, errors.New("omnislash: short SOCKS5 UDP domain length")
		}
		l := int(b[off])
		off++
		if len(b) < off+l {
			return 0, "", 0, errors.New("omnislash: short SOCKS5 UDP domain")
		}
		host = string(b[off : off+l])
		off += l
	default:
		return 0, "", 0, fmt.Errorf("omnislash: unsupported SOCKS5 UDP address type %d", atyp)
	}
	if len(b) < off+2 {
		return 0, "", 0, errors.New("omnislash: short SOCKS5 UDP port")
	}
	port := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	return off, host, port, nil
}
