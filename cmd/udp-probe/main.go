// Command udp-probe verifies one SOCKS5 UDP association end to end: it binds a
// Session.ListenPacket to the proxy, performs a real QUIC handshake at the
// 1200-byte Initial size, and issues one HTTP/3 request.
//
// It is an opt-in operator tool, not part of the default scan path.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

func main() {
	proxyURL := flag.String("proxy", os.Getenv("UDP_PROXY"), "socks5://host:port")
	addr := flag.String("addr", "", "target host:port")
	host := flag.String("host", "", "TLS server name (default: target host)")
	insecure := flag.Bool("insecure", true, "skip TLS verification")
	allowPrivate := flag.Bool("allow-private", false, "allow private target addresses")
	timeout := flag.Duration("timeout", 20*time.Second, "overall timeout")
	flag.Parse()

	if *proxyURL == "" || *addr == "" {
		fmt.Fprintln(os.Stderr, "-proxy and -addr are required")
		os.Exit(2)
	}
	targetHost, targetPort, err := net.SplitHostPort(*addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bad -addr:", err)
		os.Exit(2)
	}
	port, _ := strconv.Atoi(targetPort)
	serverName := *host
	if serverName == "" {
		serverName = targetHost
	}

	cfg := omnislash.DefaultConfig()
	cfg.Scope.Enabled = true
	cfg.Scope.AllowHosts = []string{targetHost}
	cfg.Scope.AllowPorts = []int{port}
	cfg.Scope.AllowPrivate = *allowPrivate
	cfg.AllowDirect = false

	proxies, err := omnislash.ParseProxyList(strings.NewReader(*proxyURL), "socks5")
	if err != nil {
		fmt.Fprintln(os.Stderr, "parse proxy:", err)
		os.Exit(1)
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	pool, err := omnislash.NewPool(&cfg, proxies, logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pool:", err)
		os.Exit(1)
	}
	dialer := omnislash.NewDialer(pool, logger)

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	result := map[string]any{"proxy": *proxyURL, "addr": *addr}
	start := time.Now()
	pc, err := dialer.ListenPacket(ctx, "udp", *addr)
	if err != nil {
		result["ok"] = false
		result["error"] = err.Error()
		emit(result)
		os.Exit(1)
	}
	defer pc.Close()
	udpAddr, err := net.ResolveUDPAddr("udp", *addr)
	if err != nil {
		result["ok"] = false
		result["error"] = err.Error()
		emit(result)
		os.Exit(1)
	}
	tr, err := probe.DialH3(ctx, pc, udpAddr, serverName, *insecure)
	if err != nil {
		result["ok"] = false
		result["error"] = err.Error()
		emit(result)
		os.Exit(1)
	}
	defer tr.Close()
	resp, err := tr.Do(ctx, probe.H3Request{
		Method: "GET", Authority: serverName, Path: "/",
		Headers: []probe.H3Header{{Name: "user-agent", Value: "omnislash-udp-probe/1"}},
	}, *timeout)
	result["handshake_ms"] = time.Since(start).Milliseconds()
	if err != nil {
		result["ok"] = false
		result["error"] = err.Error()
		emit(result)
		os.Exit(1)
	}
	result["ok"] = true
	result["status"] = resp.Status
	result["frames"] = len(resp.Frames)
	emit(result)
}

func emit(v map[string]any) {
	data, _ := json.Marshal(v)
	fmt.Println(string(data))
}
