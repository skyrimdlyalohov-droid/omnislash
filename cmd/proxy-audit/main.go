// Command proxy-audit checks a proxy file for TCP CONNECT and SOCKS5 UDP
// ASSOCIATE against fixed public canaries. It is an operator tool, not part of
// the scanner runtime.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

type result struct {
	Proxy string `json:"proxy"`
	TCP   bool   `json:"tcp"`
	UDP   bool   `json:"udp"`
	Error string `json:"error,omitempty"`
}

func main() {
	file := flag.String("proxies", "proxies.txt", "proxy list")
	conc := flag.Int("concurrency", 8, "parallel checks")
	timeout := flag.Duration("timeout", 5*time.Second, "per-check timeout")
	tcpOut := flag.String("tcp-out", "", "write TCP-OK proxies here (socks5://)")
	udpOut := flag.String("udp-out", "", "write UDP-OK proxies here (socks5+udp://)")
	flag.Parse()

	proxies, err := omnislash.LoadProxyFile(*file, "socks5")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cfg := omnislash.DefaultConfig()
	cfg.AllowDirect = false
	cfg.Scope.Enabled = true
	cfg.Scope.AllowHosts = []string{"example.com", "1.1.1.1"}
	cfg.Scope.AllowPorts = []int{80, 53}
	cfg.Scope.AllowPrivate = false
	cfg.Scope.ResolveLocally = true

	out := make([]result, len(proxies))
	sem := make(chan struct{}, *conc)
	var wg sync.WaitGroup
	for i, proxy := range proxies {
		wg.Add(1)
		go func(i int, proxy *omnislash.Proxy) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = check(cfg, proxy, *timeout)
		}(i, proxy)
	}
	wg.Wait()
	tcpOK, udpOK, both := 0, 0, 0
	for _, r := range out {
		if r.TCP {
			tcpOK++
		}
		if r.UDP {
			udpOK++
		}
		if r.TCP && r.UDP {
			both++
		}
	}
	var tcpLines, udpLines []string
	for i, r := range out {
		if r.TCP && !r.UDP {
			tcpLines = append(tcpLines, proxies[i].String())
		}
		if r.UDP {
			line := proxies[i].String()
			if strings.HasPrefix(line, "socks5://") {
				line = "socks5+udp://" + strings.TrimPrefix(line, "socks5://")
			}
			udpLines = append(udpLines, line)
		}
	}
	if *tcpOut != "" {
		if err := writeLines(*tcpOut, tcpLines); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if *udpOut != "" {
		if err := writeLines(*udpOut, udpLines); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	summary := map[string]any{
		"file": *file, "total": len(proxies), "tcp_ok": tcpOK, "udp_ok": udpOK, "both": both,
		"tcp_out": *tcpOut, "udp_out": *udpOut,
	}
	data, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Println(string(data))
	for _, r := range out {
		if !r.TCP && !r.UDP {
			fmt.Fprintf(os.Stderr, "FAIL %s: %s\n", r.Proxy, r.Error)
		}
	}
}

func check(base omnislash.Config, proxy *omnislash.Proxy, timeout time.Duration) result {
	res := result{Proxy: proxy.Label()}
	pool, err := omnislash.NewPool(&base, []*omnislash.Proxy{proxy}, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	dialer := omnislash.NewDialer(pool, nil)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	sess, err := dialer.NewSession(time.Minute)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer sess.Close()
	conn, err := sess.DialContext(ctx, "tcp", "example.com:80")
	if err == nil {
		_ = conn.SetDeadline(time.Now().Add(timeout))
		_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"))
		buf := make([]byte, 64)
		n, _ := conn.Read(buf)
		res.TCP = n > 0
		_ = conn.Close()
	} else {
		res.Error = "tcp: " + err.Error()
	}

	pc, err := sess.ListenPacket(ctx, "udp", "1.1.1.1:53")
	if err == nil {
		defer pc.Close()
		_ = pc.SetDeadline(time.Now().Add(timeout))
		query := dnsQuery("example.com")
		remote := &net.UDPAddr{IP: net.ParseIP("1.1.1.1"), Port: 53}
		if _, werr := pc.WriteTo(query, remote); werr == nil {
			buf := make([]byte, 512)
			if n, _, rerr := pc.ReadFrom(buf); rerr == nil && n > 0 {
				res.UDP = true
			} else if rerr != nil {
				res.Error += " udp: " + rerr.Error()
			}
		} else {
			res.Error += " udp: " + werr.Error()
		}
	} else {
		res.Error += " udp: " + err.Error()
	}
	return res
}

func writeLines(path string, lines []string) error {
	sort.Strings(lines)
	data := []byte(strings.Join(lines, "\n"))
	if len(data) > 0 {
		data = append(data, '\n')
	}
	return os.WriteFile(path, data, 0o644)
}

func dnsQuery(name string) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[0:], 0x1234)
	binary.BigEndian.PutUint16(out[2:], 0x0100)
	binary.BigEndian.PutUint16(out[4:], 1)
	for _, label := range splitLabels(name) {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0, 0, 1, 0, 1)
	return out
}

func splitLabels(name string) [][]byte {
	var out [][]byte
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			if i > start {
				out = append(out, []byte(name[start:i]))
			}
			start = i + 1
		}
	}
	return out
}
