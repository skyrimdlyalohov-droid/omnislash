// Command h3-probe runs the frame-level HTTP/3 differential probe against a
// lab front-end. It opens a direct UDP socket; the production path uses
// Session.ListenPacket so every datagram stays on the pinned proxy.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

type directDialer struct{ remote net.Addr }

func (d directDialer) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	pc, err := net.ListenPacket("udp", "0.0.0.0:0")
	if err != nil {
		return nil, err
	}
	return &remotePacketConn{PacketConn: pc, remote: d.remote}, nil
}

type remotePacketConn struct {
	net.PacketConn
	remote net.Addr
}

func (c *remotePacketConn) RemoteAddr() net.Addr { return c.remote }

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "H3 front-end UDP address")
	mode := flag.String("mode", "differential", "probe mode: differential or cl")
	host := flag.String("host", "localhost", "authority and TLS server name")
	path := flag.String("path", "/", "request path")
	insecure := flag.Bool("insecure", true, "skip TLS verification (lab only)")
	cases := flag.Int("cases", 0, "maximum mutation cases (0 = all)")
	victims := flag.Int("victims", 4, "H3.CL victim stream burst size")
	out := flag.String("out", "", "optional JSON result path")
	timeout := flag.Duration("timeout", 5*time.Second, "per-request timeout")
	flag.Parse()

	var runner interface {
		ExecutePacket(context.Context, probe.Target, probe.H3PacketDialer) (*probe.Result, error)
	}
	switch *mode {
	case "cl":
		runner = &probe.H3CLProbe{Path: *path, Timeout: *timeout, Insecure: *insecure, VictimBurst: *victims}
	case "differential", "":
		runner = &probe.H3DifferentialProbe{Path: *path, Timeout: *timeout, Insecure: *insecure, MaxCases: *cases}
	default:
		fmt.Fprintln(os.Stderr, "unknown -mode:", *mode)
		os.Exit(2)
	}
	// The lab CLI resolves its own operator-supplied address once; the probe
	// itself only consumes the pinned PacketConn remote address.
	udpAddr, err := net.ResolveUDPAddr("udp", *addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "h3-probe:", err)
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout+10*time.Second)
	defer cancel()
	res, err := runner.ExecutePacket(ctx, probe.Target{Addr: *addr, Host: *host, Path: *path}, directDialer{remote: udpAddr})
	if err != nil {
		fmt.Fprintln(os.Stderr, "h3-probe:", err)
		os.Exit(1)
	}
	if *out != "" {
		data, _ := json.MarshalIndent(res, "", "  ")
		if err := os.WriteFile(*out, data, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "h3-probe:", err)
			os.Exit(1)
		}
	}
	fmt.Printf("probe=%s target=%s findings=%d\n", res.Probe, res.Target, len(res.Findings))
	for _, f := range res.Findings {
		fmt.Printf("  [%s] %s: %s\n", f.Confidence, f.Kind, f.Detail)
	}
	for _, p := range res.Payloads {
		fmt.Println(" ", p)
	}
	if len(res.Findings) == 0 {
		fmt.Println("  NO_EFFECT: no frame-level cross-stream evidence")
	}
}
