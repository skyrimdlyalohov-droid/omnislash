package probe

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

type fakeConnSource struct {
	dial func(context.Context) (net.Conn, error)
}

func (f fakeConnSource) Dial(ctx context.Context) (net.Conn, error) { return f.dial(ctx) }

func TestPauseDesyncProbe_HeaderTimeout_UsesSplitAndCalibrates(t *testing.T) {
	// Local mock server: reads requests and replies 200 OK. No external network.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tmp := make([]byte, 16384)
				for {
					_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
					n, err := conn.Read(tmp)
					if n > 0 {
						_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"))
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	src := fakeConnSource{dial: func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}}

	p := &PauseDesyncProbe{
		Mode:     PauseHeaderTimeout,
		Hold:     10 * time.Millisecond, // explicit small hold for test speed
		Samples:  2,
		Attempts: 1,
		Timeout:  500 * time.Millisecond,
		Idle:     50 * time.Millisecond,
	}
	res, err := p.ExecuteMulti(context.Background(), Target{Addr: ln.Addr().String(), Host: "127.0.0.1", Path: "/"}, src)
	if err != nil {
		t.Fatalf("ExecuteMulti: %v", err)
	}
	if res == nil {
		t.Fatal("nil result")
	}
	if res.Burst == nil || res.Burst.Mode != string(PauseHeaderTimeout) {
		t.Fatalf("missing burst/mode: %+v", res.Burst)
	}
	if res.Burst.HoldMS <= 0 {
		t.Fatalf("expected hold_ms > 0, got %+v", res.Burst)
	}
	if len(res.Exchanges) < 2 {
		t.Fatalf("expected exchanges from split/baseline writes, got %d", len(res.Exchanges))
	}
	if !strings.Contains(res.Mutation, "header-timeout") && !strings.Contains(res.Mutation, "cegis") {
		t.Fatalf("expected mutation label, got %q", res.Mutation)
	}
	if res.Math.NoiseMS <= 0 {
		t.Fatalf("expected math noise to be set, got %+v", res.Math)
	}
}

func TestMaybeCEGISMutate_ComposesRules(t *testing.T) {
	base := []byte("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n")
	out, name, ok := maybeCEGISMutate(base, []string{"cegis_grammar"}, nil)
	if !ok {
		t.Fatal("expected cegis mutation")
	}
	if len(out) == 0 || name == "" {
		t.Fatalf("empty output/name: %q", name)
	}
	if !strings.Contains(string(out), "\r\n\r\n") {
		t.Fatalf("mutated request lost header terminator: %q", string(out))
	}
}
