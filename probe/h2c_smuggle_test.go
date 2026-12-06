package probe

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestH2CSmuggleProbe_UpgradeRejected_NoConfirm(t *testing.T) {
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
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
			}(c)
		}
	}()
	src := fakeConnSource{dial: func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}}
	p := &H2CSmuggleProbe{Mode: "upgrade", TunnelPath: "/admin", ControlPath: "/", SuccessContains: "SECRET", Timeout: 500 * time.Millisecond, Idle: 100 * time.Millisecond}
	res, err := p.ExecuteMulti(context.Background(), Target{Addr: ln.Addr().String(), Host: "127.0.0.1", Path: "/"}, src)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	for _, f := range res.Findings {
		if f.Kind == "h2c_tunnel_confirmed" {
			t.Fatalf("unexpected confirmation: %+v", f)
		}
	}
	if res.Mutation != "h2c/upgrade" {
		t.Fatalf("mutation=%q", res.Mutation)
	}
}
