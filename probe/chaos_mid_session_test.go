package probe

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

type chaosReadProbe struct{}

func (chaosReadProbe) Name() string { return "chaos/read-after-connect" }

func (chaosReadProbe) Execute(_ context.Context, target Target, conn net.Conn) (*Result, error) {
	res := &Result{Probe: "chaos/read-after-connect", Target: target.Addr}
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: chaos.example\r\n\r\n")); err != nil {
		return res, err
	}
	buf := make([]byte, 1)
	_, err := conn.Read(buf)
	return res, err
}

// resetConnectProxy completes HTTP CONNECT and immediately resets the tunnel.
// It stands in for a proxy that passed the first check but dies mid-session.
func resetConnectProxy(t *testing.T) string {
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
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				if tcp, ok := conn.(*net.TCPConn); ok {
					_ = tcp.SetLinger(0)
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestChaosMidSessionResetCoolsProxyAndNeverFallsBackDirect(t *testing.T) {
	proxyAddr := resetConnectProxy(t)
	cfg := omnislash.DefaultConfig()
	cfg.Health.Enabled = false
	cfg.AllowDirect = false
	cfg.MaxDialAttempts = 1
	cfg.DialTimeout = omnislash.Duration(2 * time.Second)
	cfg.HandshakeTimeout = omnislash.Duration(2 * time.Second)
	cfg.Cooldown.Initial = omnislash.Duration(time.Minute)
	cfg.Cooldown.Max = omnislash.Duration(time.Minute)
	cfg.Cooldown.FailuresBeforeCooldown = 1

	proxy, err := omnislash.NewProxy("http://"+proxyAddr, "http")
	if err != nil {
		t.Fatal(err)
	}
	pool, err := omnislash.NewPool(&cfg, []*omnislash.Proxy{proxy},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	dialer := omnislash.NewDialer(pool, slog.New(slog.NewTextHandler(io.Discard, nil)))
	runner := NewRunner(dialer)
	runner.ProxyRetries = 1

	res, err := runner.Run(context.Background(),
		Target{Addr: "127.0.0.1:9", Host: "127.0.0.1"}, chaosReadProbe{})
	if err == nil {
		t.Fatalf("mid-session reset was reported as success: %+v", res)
	}
	if res != nil && len(res.Responses) > 0 {
		t.Fatalf("reset fabricates a response: %+v", res)
	}
	if !errors.Is(err, omnislash.ErrProxyTransport) && !isProxyTransportCause(err) {
		t.Fatalf("reset classification = %v", err)
	}
	stats := pool.Stats().Proxies
	if len(stats) != 1 {
		t.Fatalf("proxy stats = %+v", stats)
	}
	if !stats[0].InCooldown {
		t.Fatalf("mid-session reset did not cool the proxy down: %+v", stats[0])
	}
	if stats[0].Failures == 0 {
		t.Fatalf("cooldown stats = %+v", stats[0])
	}
}
