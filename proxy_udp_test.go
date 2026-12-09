package omnislash

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func startUDPEcho(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String()
}

// startSocks5UDPProxy starts a SOCKS5 TCP server that accepts UDP ASSOCIATE and
// relays datagrams to the target carried in each SOCKS5 UDP header.
func startSocks5UDPProxy(t *testing.T, username, password string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSocks5UDP(conn, username, password)
		}
	}()
	return ln.Addr().String()
}

func serveSocks5UDP(conn net.Conn, username, password string) {
	defer conn.Close()
	if !socks5TestHandshake(conn, username, password) {
		return
	}
	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 5 || req[1] != 3 {
		return
	}
	if _, err := readSocksTarget(conn, req[3]); err != nil {
		return
	}

	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		return
	}
	defer relay.Close()
	ip := relay.LocalAddr().(*net.UDPAddr).IP.To4()
	port := relay.LocalAddr().(*net.UDPAddr).Port
	reply := make([]byte, 10)
	reply[0], reply[1], reply[3] = 5, 0, 1
	copy(reply[4:8], ip)
	binary.BigEndian.PutUint16(reply[8:10], uint16(port))
	if _, err := conn.Write(reply); err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			n, client, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			off, host, port, err := parseSocks5UDPDatagram(buf[:n])
			if err != nil {
				continue
			}
			target, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
			if err != nil {
				continue
			}
			out, err := net.DialUDP("udp", nil, target)
			if err != nil {
				continue
			}
			_, _ = out.Write(buf[off:n])
			_ = out.SetReadDeadline(time.Now().Add(2 * time.Second))
			resp := make([]byte, 65535)
			rn, err := out.Read(resp)
			_ = out.Close()
			if err != nil {
				continue
			}
			header, err := appendSocks5UDPHeader(nil, net.JoinHostPort(host, strconv.Itoa(port)))
			if err != nil {
				continue
			}
			packet := append(header, resp[:rn]...)
			_, _ = relay.WriteToUDP(packet, client)
		}
	}()

	_, _ = io.Copy(io.Discard, conn) // control connection lifetime
	_ = relay.Close()
	<-done
}

func socks5TestHandshake(conn net.Conn, username, password string) bool {
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil || head[0] != 5 {
		return false
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return false
	}
	method := byte(0)
	if username != "" {
		method = 2
	}
	if _, err := conn.Write([]byte{5, method}); err != nil {
		return false
	}
	if method == 2 {
		var v [2]byte
		if _, err := io.ReadFull(conn, v[:]); err != nil || v[0] != 1 {
			return false
		}
		u := make([]byte, v[1])
		if _, err := io.ReadFull(conn, u); err != nil {
			return false
		}
		var pl [1]byte
		if _, err := io.ReadFull(conn, pl[:]); err != nil {
			return false
		}
		p := make([]byte, pl[0])
		if _, err := io.ReadFull(conn, p); err != nil {
			return false
		}
		if string(u) != username || string(p) != password {
			_, _ = conn.Write([]byte{1, 1})
			return false
		}
		_, _ = conn.Write([]byte{1, 0})
	}
	return true
}

func TestSessionListenPacketSOCKS5UDP(t *testing.T) {
	proxyAddr := startSocks5UDPProxy(t, "", "")
	echoAddr := startUDPEcho(t)
	cfg := testConfig()
	pool := newTestPool(t, cfg, mustProxy(t, "socks5://"+proxyAddr))
	d := NewDialer(pool, testLogger())
	session, err := d.NewSession(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := session.ListenPacket(context.Background(), "udp", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	proxied, ok := pc.(interface{ Proxy() *Proxy })
	if !ok || proxied.Proxy() == nil || proxied.Proxy().Addr != proxyAddr {
		t.Fatalf("packet conn did not expose its pinned proxy: %#v", pc)
	}
	target, err := net.ResolveUDPAddr("udp", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pc.WriteTo([]byte("ping"), target); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "ping" {
		t.Fatalf("echo = %q", buf[:n])
	}
	if from.String() != echoAddr {
		t.Fatalf("source = %s, want %s", from, echoAddr)
	}
	_ = pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, _, err := pc.ReadFrom(buf); err == nil {
		t.Fatal("read deadline did not fire on an idle association")
	}
	if err := pc.Close(); err != nil {
		t.Fatal(err)
	}
	if got := pool.Stats().Proxies[0].Inflight; got != 0 {
		t.Fatalf("inflight after close = %d", got)
	}
}

func TestDialerListenPacket(t *testing.T) {
	proxyAddr := startSocks5UDPProxy(t, "", "")
	echoAddr := startUDPEcho(t)
	cfg := testConfig()
	pool := newTestPool(t, cfg, mustProxy(t, "socks5://"+proxyAddr))
	d := NewDialer(pool, testLogger())
	pc, err := d.ListenPacket(context.Background(), "udp", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	target, _ := net.ResolveUDPAddr("udp", echoAddr)
	if _, err := pc.WriteTo([]byte("dialer"), target); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "dialer" {
		t.Fatalf("echo = %q err=%v", buf[:n], err)
	}
}

func TestSessionListenPacketSOCKS5Auth(t *testing.T) {
	proxyAddr := startSocks5UDPProxy(t, "user", "pass")
	echoAddr := startUDPEcho(t)
	cfg := testConfig()
	pool := newTestPool(t, cfg, mustProxy(t, "socks5://user:pass@"+proxyAddr))
	d := NewDialer(pool, testLogger())
	session, err := d.NewSession(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := session.ListenPacket(context.Background(), "udp", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	target, _ := net.ResolveUDPAddr("udp", echoAddr)
	if _, err := pc.WriteTo([]byte("ok"), target); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _, err := pc.ReadFrom(buf); err != nil || string(buf[:n]) != "ok" {
		t.Fatalf("echo = %q err=%v", buf[:n], err)
	}
}

func TestSessionListenPacketScopeAndTargetPin(t *testing.T) {
	proxyAddr := startSocks5UDPProxy(t, "", "")
	echoAddr := startUDPEcho(t)
	_, portText, _ := net.SplitHostPort(echoAddr)
	port, _ := strconv.Atoi(portText)
	cfg := testConfig()
	cfg.Scope = ScopeConfig{
		Enabled:      true,
		AllowHosts:   []string{"127.0.0.1"},
		AllowPorts:   []int{port},
		AllowPrivate: true,
	}
	pool := newTestPool(t, cfg, mustProxy(t, "socks5://"+proxyAddr))
	d := NewDialer(pool, testLogger())
	session, err := d.NewSession(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.ListenPacket(context.Background(), "udp", "127.0.0.1:1"); err == nil {
		t.Fatal("out-of-scope UDP target was accepted")
	}
	pc, err := session.ListenPacket(context.Background(), "udp", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	other, _ := net.ResolveUDPAddr("udp", "127.0.0.1:2")
	if _, err := pc.WriteTo([]byte("x"), other); !errors.Is(err, ErrUDPAddressMismatch) {
		t.Fatalf("WriteTo other target error = %v, want ErrUDPAddressMismatch", err)
	}
}

func TestSessionListenPacketHTTPProxyFailsClosed(t *testing.T) {
	cfg := testConfig()
	pool := newTestPool(t, cfg, mustProxy(t, "http://127.0.0.1:1"))
	d := NewDialer(pool, testLogger())
	session, err := d.NewSession(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, err = session.ListenPacket(context.Background(), "udp", "127.0.0.1:9")
	if !errors.Is(err, ErrUDPUnsupported) {
		t.Fatalf("error = %v, want ErrUDPUnsupported", err)
	}
}

func TestSessionListenPacketDirectIsTargetPinned(t *testing.T) {
	echoAddr := startUDPEcho(t)
	cfg := testConfig()
	cfg.TrustTier = TrustTierTrusted
	cfg.AllowDirect = true
	pool := newTestPool(t, cfg)
	d := NewDialer(pool, testLogger())
	session, err := d.NewSession(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := session.ListenPacket(context.Background(), "udp", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	target, _ := net.ResolveUDPAddr("udp", echoAddr)
	if _, err := pc.WriteTo([]byte("direct"), target); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	n, _, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "direct" {
		t.Fatalf("echo = %q err=%v", buf[:n], err)
	}
	other, _ := net.ResolveUDPAddr("udp", "127.0.0.1:2")
	if _, err := pc.WriteTo([]byte("x"), other); !errors.Is(err, ErrUDPAddressMismatch) {
		t.Fatalf("direct WriteTo other target error = %v", err)
	}
}

func TestSocks5UDPAssociateUnsupportedReply(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		br := make([]byte, 2)
		_, _ = io.ReadFull(server, br)
		methods := make([]byte, int(br[1]))
		_, _ = io.ReadFull(server, methods)
		_, _ = server.Write([]byte{5, 0})
		req := make([]byte, 10)
		_, _ = io.ReadFull(server, req)
		_, _ = server.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
	}()
	_, err := socks5UDPAssociate(client, &Proxy{Scheme: "socks5"})
	if !errors.Is(err, ErrUDPUnsupported) {
		t.Fatalf("error = %v, want ErrUDPUnsupported", err)
	}
}

func TestSocks5UDPHeaderRoundTrip(t *testing.T) {
	header, err := appendSocks5UDPHeader(nil, "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 53}
	if string(header) != string(want) {
		t.Fatalf("header = %v, want %v", header, want)
	}
	packet := append(append([]byte(nil), header...), []byte("dns")...)
	off, host, port, err := parseSocks5UDPDatagram(packet)
	if err != nil {
		t.Fatal(err)
	}
	if off != len(header) || host != "127.0.0.1" || port != 53 {
		t.Fatalf("off=%d host=%s port=%d", off, host, port)
	}
	if string(packet[off:]) != "dns" {
		t.Fatalf("payload = %q", packet[off:])
	}
	bad := append([]byte(nil), header...)
	bad[2] = 1
	if _, _, _, err := parseSocks5UDPDatagram(bad); !errors.Is(err, ErrUDPFragment) {
		t.Fatalf("fragment error = %v", err)
	}

	domainHeader, err := appendSocks5UDPHeader(nil, "example.test:53")
	if err != nil {
		t.Fatal(err)
	}
	off, host, port, err = parseSocks5UDPDatagram(domainHeader)
	if err != nil || off != len(domainHeader) || host != "example.test" || port != 53 {
		t.Fatalf("domain header off=%d host=%q port=%d err=%v", off, host, port, err)
	}
}

func TestSessionListenPacketRejectsInvalidState(t *testing.T) {
	echoAddr := startUDPEcho(t)
	cfg := testConfig()
	cfg.AllowDirect = true
	cfg.TrustTier = TrustTierTrusted
	pool := newTestPool(t, cfg)
	d := NewDialer(pool, testLogger())

	session, err := d.NewSession(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.ListenPacket(context.Background(), "tcp", echoAddr); err == nil {
		t.Fatal("tcp network was accepted for a UDP association")
	}
	session.Close()
	if _, err := session.ListenPacket(context.Background(), "udp", echoAddr); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("closed session error = %v", err)
	}

	expired, err := d.NewSession(time.Nanosecond)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Millisecond)
	if _, err := expired.ListenPacket(context.Background(), "udp", echoAddr); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expired session error = %v", err)
	}

	live, err := d.NewSession(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()
	if _, err := live.ListenPacket(context.Background(), "udp", echoAddr); !errors.Is(err, ErrPoolClosed) {
		t.Fatalf("closed pool error = %v", err)
	}
}

func TestDialerListenPacketNil(t *testing.T) {
	var d *Dialer
	if _, err := d.ListenPacket(context.Background(), "udp", "127.0.0.1:53"); err == nil {
		t.Fatal("nil dialer accepted ListenPacket")
	}
}

func TestUDPSocksHeaderValidation(t *testing.T) {
	for _, target := range []string{"", "bad", "host:0", "host:70000", ":53"} {
		if _, err := appendSocks5UDPHeader(nil, target); err == nil {
			t.Fatalf("target %q was accepted", target)
		}
	}
	bad := [][]byte{
		{},
		{0, 0, 0},
		{1, 0, 0, 1},
		{0, 0, 0, 2},
		{0, 0, 0, 1, 127, 0, 0},
		{0, 0, 0, 3, 5, 'a'},
	}
	for _, packet := range bad {
		if _, _, _, err := parseSocks5UDPDatagram(packet); err == nil {
			t.Fatalf("packet %v was accepted", packet)
		}
	}
}

func TestUDPListenNetworkSelection(t *testing.T) {
	if got := udpListenNetwork("udp4", nil); got != "udp4" {
		t.Fatalf("udp4 = %q", got)
	}
	if got := udpListenNetwork("udp6", nil); got != "udp6" {
		t.Fatalf("udp6 = %q", got)
	}
	if got := udpListenNetwork("udp", nil); got != "udp" {
		t.Fatalf("nil = %q", got)
	}
	if got := udpListenNetwork("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")}); got != "udp4" {
		t.Fatalf("v4 = %q", got)
	}
	if got := udpListenNetwork("udp", &net.UDPAddr{IP: net.ParseIP("::1")}); got != "udp6" {
		t.Fatalf("v6 = %q", got)
	}
}

func TestUDPProxyConnPinsRelayAndTarget(t *testing.T) {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	other, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	target := "127.0.0.1:53"
	clientAddr := client.LocalAddr().(*net.UDPAddr)
	conn := &udpProxyConn{
		pc:     client,
		relay:  relay.LocalAddr().(*net.UDPAddr),
		target: target,
	}
	if _, err := other.WriteToUDP([]byte("evil"), clientAddr); err != nil {
		t.Fatal(err)
	}
	header, err := appendSocks5UDPHeader(nil, target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := relay.WriteToUDP(append(header, []byte("ok")...), clientAddr); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	n, from, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "ok" || from.String() != target {
		t.Fatalf("payload=%q from=%s", buf[:n], from)
	}

	badHeader, err := appendSocks5UDPHeader(nil, "127.0.0.1:54")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := relay.WriteToUDP(append(badHeader, []byte("bad")...), clientAddr); err != nil {
		t.Fatal(err)
	}
	if _, _, err := conn.ReadFrom(buf); !errors.Is(err, ErrUDPAddressMismatch) {
		t.Fatalf("mismatch error = %v", err)
	}
}

func TestUDPProxyConnFailsWhenControlCloses(t *testing.T) {
	controlClient, controlServer := net.Pipe()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	conn := &udpProxyConn{
		control: controlClient,
		pc:      pc,
		relay:   relay.LocalAddr().(*net.UDPAddr),
		target:  "127.0.0.1:53",
	}
	defer conn.Close()
	go conn.watchControl()
	if err := controlServer.Close(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if _, _, err := conn.ReadFrom(buf); !errors.Is(err, ErrUDPControlClosed) {
		t.Fatalf("ReadFrom error = %v, want ErrUDPControlClosed", err)
	}
}

func TestSocks5UDPAssociateUnspecifiedRelay(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		br := make([]byte, 2)
		_, _ = io.ReadFull(server, br)
		_, _ = io.ReadFull(server, make([]byte, int(br[1])))
		_, _ = server.Write([]byte{5, 0})
		req := make([]byte, 10)
		_, _ = io.ReadFull(server, req)
		_, _ = server.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0x12, 0x34})
	}()
	relay, err := socks5UDPAssociate(client, &Proxy{Scheme: "socks5", Addr: "127.0.0.1:1080"})
	if err != nil {
		t.Fatal(err)
	}
	if relay.IP.String() != "127.0.0.1" || relay.Port != 0x1234 {
		t.Fatalf("relay = %s, want 127.0.0.1:4660", relay)
	}
}

func TestUDPRelayCarries1200ByteInitial(t *testing.T) {
	proxyAddr := startSocks5UDPProxy(t, "", "")
	echoAddr := startUDPEcho(t)
	cfg := testConfig()
	pool := newTestPool(t, cfg, mustProxy(t, "socks5://"+proxyAddr))
	d := NewDialer(pool, testLogger())
	session, err := d.NewSession(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := session.ListenPacket(context.Background(), "udp", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	target, _ := net.ResolveUDPAddr("udp", echoAddr)
	payload := make([]byte, 1200)
	for i := range payload {
		payload[i] = byte(i)
	}
	if n, err := pc.WriteTo(payload, target); err != nil || n != len(payload) {
		t.Fatalf("WriteTo = %d, %v", n, err)
	}
	buf := make([]byte, 2048)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(payload) {
		t.Fatalf("echo length = %d, want %d", n, len(payload))
	}
	for i := 0; i < len(payload); i++ {
		if buf[i] != payload[i] {
			t.Fatalf("echo differs at byte %d", i)
		}
	}
}

type remoteAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c remoteAddrConn) RemoteAddr() net.Addr { return c.remote }

func pipeUDPAssociate(t *testing.T, reply []byte) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		br := make([]byte, 2)
		_, _ = io.ReadFull(server, br)
		_, _ = io.ReadFull(server, make([]byte, int(br[1])))
		_, _ = server.Write([]byte{5, 0})
		req := make([]byte, 10)
		_, _ = io.ReadFull(server, req)
		_, _ = server.Write(reply)
	}()
	return client
}

func TestSocks5UDPRelayAddressSelection(t *testing.T) {
	peer := &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 1080}
	cases := []struct {
		name     string
		reply    []byte
		wantIP   string
		wantPort int
	}{
		{
			name:     "private BND uses control peer",
			reply:    []byte{5, 0, 0, 1, 10, 1, 2, 3, 0x12, 0x34},
			wantIP:   "203.0.113.10",
			wantPort: 0x1234,
		},
		{
			name:     "unspecified BND uses control peer",
			reply:    []byte{5, 0, 0, 1, 0, 0, 0, 0, 0x12, 0x34},
			wantIP:   "203.0.113.10",
			wantPort: 0x1234,
		},
		{
			name:     "loopback BND never points at the client",
			reply:    []byte{5, 0, 0, 1, 127, 0, 0, 1, 0x12, 0x34},
			wantIP:   "203.0.113.10",
			wantPort: 0x1234,
		},
		{
			name:     "public BND is kept",
			reply:    []byte{5, 0, 0, 1, 203, 0, 113, 20, 0x12, 0x34},
			wantIP:   "203.0.113.20",
			wantPort: 0x1234,
		},
		{
			name:     "domain BND is not resolved locally",
			reply:    []byte{5, 0, 0, 3, 13, 'r', 'e', 'l', 'a', 'y', '.', 'i', 'n', 'v', 'a', 'l', 'i', 'd', 0x12, 0x34},
			wantIP:   "203.0.113.10",
			wantPort: 0x1234,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := remoteAddrConn{Conn: pipeUDPAssociate(t, tc.reply), remote: peer}
			relay, err := socks5UDPAssociate(conn, &Proxy{Scheme: "socks5", Addr: "proxy.invalid:1080"})
			if err != nil {
				t.Fatal(err)
			}
			if relay.IP.String() != tc.wantIP || relay.Port != tc.wantPort {
				t.Fatalf("relay = %s, want %s:%d", relay, tc.wantIP, tc.wantPort)
			}
		})
	}
}
