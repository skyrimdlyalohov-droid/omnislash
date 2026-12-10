package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

type tcpSource struct{ s *omnislash.Session }

func (s tcpSource) Dial(ctx context.Context) (net.Conn, error) {
	return s.s.DialContext(ctx, "tcp", "127.0.0.1:18080")
}

type tlsSource struct {
	s    *omnislash.Session
	addr string
	tls  *tls.Config
}

func (s tlsSource) Dial(ctx context.Context) (net.Conn, error) {
	return s.s.DialTLSContext(ctx, "tcp", s.addr, s.tls)
}

func fds() int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(entries)
}

func snapshot() (int, int) { return runtime.NumGoroutine(), fds() }

func main() {
	cfg := omnislash.DefaultConfig()
	cfg.AllowDirect = false
	cfg.Scope.Enabled = true
	cfg.Scope.AllowHosts = []string{"127.0.0.1", "localhost"}
	cfg.Scope.AllowPorts = []int{18080, 18443, 9443}
	cfg.Scope.AllowPrivate = true
	cfg.Scope.ResolveLocally = true
	cfg.TLSFingerprints = []string{}
	cfg.RateLimit.GlobalRPS = 2
	cfg.RateLimit.PerHostMinInterval = omnislash.Duration(500 * time.Millisecond)
	proxies, err := omnislash.ParseProxyList(strings.NewReader("socks5://127.0.0.1:1080\n"), "socks5")
	if err != nil {
		panic(err)
	}
	pool, err := omnislash.NewPool(&cfg, proxies, nil)
	if err != nil {
		panic(err)
	}
	dialer := omnislash.NewDialer(pool, nil)
	beforeG, beforeFD := snapshot()
	sess, err := dialer.NewSession(5 * time.Minute)
	if err != nil {
		panic(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	h1 := &probe.SmuggleChainProbe{Variant: probe.VariantCLTE, VictimMethod: "GET", VictimPath: "/", Attempts: 1, Timeout: 5 * time.Second, Idle: 300 * time.Millisecond}
	h2 := &probe.H2CLProbe{DeclaredLength: 0, Method: "POST", Path: "/", Authority: "127.0.0.1", Scheme: "https", SmuggledMethod: "GET", SmuggledPath: "/omni-h2cl-marker", SmuggledHost: "127.0.0.1", VictimMethod: "GET", VictimPath: "/victim", SuccessContains: "OMNI-H2-CL-TP", Attempts: 1, Timeout: 5 * time.Second, Idle: 300 * time.Millisecond}
	h3 := &probe.H3CLProbe{Path: "/stand", Timeout: 5 * time.Second, Insecure: true, VictimBurst: 4}

	var wg sync.WaitGroup
	results := make(chan string, 3)
	wg.Add(3)
	go func() {
		defer wg.Done()
		r, err := h1.ExecuteMulti(ctx, probe.Target{Addr: "127.0.0.1:18080", Host: "127.0.0.1", Path: "/"}, tcpSource{s: sess})
		results <- fmt.Sprintf("h1 err=%v findings=%v", err, findingKinds(r))
	}()
	go func() {
		defer wg.Done()
		r, err := h2.ExecuteMulti(ctx, probe.Target{Addr: "127.0.0.1:18443", Host: "127.0.0.1", Path: "/"}, tlsSource{s: sess, addr: "127.0.0.1:18443", tls: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}, ServerName: "127.0.0.1"}})
		results <- fmt.Sprintf("h2 err=%v findings=%v", err, findingKinds(r))
	}()
	go func() {
		defer wg.Done()
		r, err := h3.ExecutePacket(ctx, probe.Target{Addr: "127.0.0.1:9443", Host: "localhost", Path: "/stand"}, sess)
		results <- fmt.Sprintf("h3 err=%v findings=%v", err, findingKinds(r))
	}()
	done := make(chan struct{})
	maxG, maxFD := 0, 0
	go func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				g, fd := snapshot()
				if g > maxG {
					maxG = g
				}
				if fd > maxFD {
					maxFD = fd
				}
			}
		}
	}()
	wg.Wait()
	close(done)
	duringG, duringFD := maxG, maxFD
	close(results)
	for line := range results {
		fmt.Fprintln(os.Stderr, line)
	}
	sess.Close()
	time.Sleep(time.Second)
	afterG, afterFD := snapshot()
	out := map[string]any{
		"before": map[string]int{"goroutines": beforeG, "fds": beforeFD},
		"during": map[string]int{"goroutines": duringG, "fds": duringFD},
		"after":  map[string]int{"goroutines": afterG, "fds": afterFD},
	}
	data, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(data))
}

func findingKinds(r *probe.Result) []string {
	if r == nil {
		return nil
	}
	out := make([]string, 0, len(r.Findings))
	for _, f := range r.Findings {
		out = append(out, f.Kind+"/"+f.Confidence)
	}
	return out
}
