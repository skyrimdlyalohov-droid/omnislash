// Command bench-faultproxy is a real TCP fault injector for the benchmark:
// it adds 50-300 ms jitter, drops a fraction of reads (connection reset) and
// occasionally closes the client with RST. It is intentionally small and
// deterministic enough for a reproducible FPR check.
package main

import (
	"flag"
	"log"
	"math/rand"
	"net"
	"sync"
	"time"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:19091", "listen address")
	target := flag.String("target", "127.0.0.1:19090", "upstream address")
	minJitter := flag.Duration("min-jitter", 50*time.Millisecond, "minimum delay")
	maxJitter := flag.Duration("max-jitter", 300*time.Millisecond, "maximum delay")
	loss := flag.Float64("loss", 0.03, "fraction of reads that reset the connection")
	rst := flag.Float64("rst", 0.03, "fraction of connections reset at accept")
	flag.Parse()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("fault proxy %s -> %s jitter=%s..%s loss=%.2f rst=%.2f", *listen, *target, *minJitter, *maxJitter, *loss, *rst)
	rng := rand.New(rand.NewSource(7))
	var mu sync.Mutex
	delay := func() {
		mu.Lock()
		d := *minJitter + time.Duration(rng.Int63n(int64(*maxJitter-*minJitter)+1))
		mu.Unlock()
		time.Sleep(d)
	}
	drop := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return rng.Float64() < *loss
	}
	reset := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return rng.Float64() < *rst
	}
	abort := func(c net.Conn) {
		if tcp, ok := c.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0)
		}
		_ = c.Close()
	}
	for {
		client, err := ln.Accept()
		if err != nil {
			return
		}
		if reset() {
			abort(client)
			continue
		}
		go func(client net.Conn) {
			upstream, err := net.Dial("tcp", *target)
			if err != nil {
				abort(client)
				return
			}
			pipe := func(dst, src net.Conn) {
				buf := make([]byte, 32<<10)
				for {
					n, err := src.Read(buf)
					if n > 0 {
						delay()
						if drop() {
							abort(client)
							abort(upstream)
							return
						}
						if _, werr := dst.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						if tcp, ok := dst.(*net.TCPConn); ok {
							_ = tcp.CloseWrite()
						}
						return
					}
				}
			}
			go pipe(upstream, client)
			pipe(client, upstream)
		}(client)
	}
}
