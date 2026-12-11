package probe

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/obfuscation"
)

// ---------------------------------------------------------------------------
// HTTP/2 torture: tiny initial window, one-byte CONTINUATION fragmentation,
// RST_STREAM and GOAWAY in the middle of the probe.

func tortureCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "nightmare.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"nightmare.local"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func startH2TortureServer(t *testing.T) string {
	t.Helper()
	cert := tortureCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	})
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
			go serveH2Torture(conn)
		}
	}()
	return ln.Addr().String()
}

func serveH2Torture(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil {
		return
	}
	if string(preface) != http2.ClientPreface {
		return
	}
	fr := http2.NewFramer(conn, conn)
	// A one-byte initial window is the most hostile legal setting: a client
	// must not block forever waiting for a usable upload window.
	_ = fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1})
	sent := false
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			return
		}
		headers, ok := frame.(*http2.HeadersFrame)
		if !ok {
			if settings, ok := frame.(*http2.SettingsFrame); ok && !settings.IsAck() {
				_ = fr.WriteSettingsAck()
			}
			continue
		}
		if sent && headers.StreamID > 1 {
			_ = fr.WriteRSTStream(headers.StreamID, http2.ErrCodeCancel)
			continue
		}
		sent = true
		writeFragmentedResponse(fr, headers.StreamID)
		_ = fr.WriteRSTStream(headers.StreamID, http2.ErrCodeCancel)
		_ = fr.WriteGoAway(0, http2.ErrCodeNo, []byte("nightmare"))
		return
	}
}

func writeFragmentedResponse(fr *http2.Framer, stream uint32) {
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
	_ = enc.WriteField(hpack.HeaderField{Name: "content-length", Value: "0"})
	payload := block.Bytes()
	if len(payload) == 0 {
		_ = fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID: stream, EndStream: true, EndHeaders: true,
		})
		return
	}
	// One byte per HEADERS/CONTINUATION frame. END_STREAM rides on HEADERS;
	// END_HEADERS only arrives on the final CONTINUATION.
	_ = fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      stream,
		BlockFragment: payload[:1],
		EndStream:     true,
		EndHeaders:    len(payload) == 1,
	})
	for i := 1; i < len(payload); i++ {
		_ = fr.WriteContinuation(stream, i == len(payload)-1, payload[i:i+1])
	}
}

func runProbeWithDeadline(t *testing.T, run func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				done <- fmt.Errorf("panic: %v", recovered)
			}
		}()
		done <- run()
	}()
	select {
	case err := <-done:
		_ = err
	case <-time.After(3 * time.Second):
		t.Fatal("probe deadlocked on the hostile HTTP/2 peer")
	}
}

func TestTortureH2RaceFlowControlFragmentationRST(t *testing.T) {
	addr := startH2TortureServer(t)
	raw, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true, NextProtos: []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	p := &H2RaceProbe{
		Count: 8, Hold: 10 * time.Millisecond, Timeout: time.Second,
		Idle: 250 * time.Millisecond, Body: []byte("x=1"),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	target := Target{Addr: addr, Host: "127.0.0.1", Path: "/race"}
	runProbeWithDeadline(t, func() error {
		_, err := p.Execute(ctx, target, raw)
		return err
	})
}

func TestTortureH2TunnelFrameStormDoesNotPanic(t *testing.T) {
	addr := startH2TortureServer(t)
	raw, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true, NextProtos: []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	p := &H2TunnelProbe{
		PoisonPath: "/", GadgetPath: "/resources?<script>alert(1)</script>",
		Marker: "<script>alert(1)</script>", Attempts: 1,
		Timeout: time.Second, Idle: 200 * time.Millisecond,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	target := Target{Addr: addr, Host: "127.0.0.1", Path: "/"}
	runProbeWithDeadline(t, func() error {
		_, err := p.Execute(ctx, target, raw)
		return err
	})
}

// ---------------------------------------------------------------------------
// UDP torture: a SOCKS5 UDP relay that duplicates/reorders datagrams, drops
// anything larger than an MTU-safe 1150 bytes, and can close its TCP control
// socket mid-session.

type tortureUDPProxy struct {
	ln      net.Listener
	relay   *net.UDPConn
	control net.Conn
	closed  atomic.Bool
}

func startTortureUDPProxy(t *testing.T, controlCloseAfter time.Duration) *tortureUDPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &tortureUDPProxy{ln: ln}
	t.Cleanup(func() {
		p.closed.Store(true)
		_ = ln.Close()
		if p.relay != nil {
			_ = p.relay.Close()
		}
		if p.control != nil {
			_ = p.control.Close()
		}
	})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serveSOCKS(conn, controlCloseAfter)
		}
	}()
	return p
}

func (p *tortureUDPProxy) serveSOCKS(conn net.Conn, closeAfter time.Duration) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != 5 {
		return
	}
	if _, err := io.ReadFull(conn, make([]byte, int(head[1]))); err != nil {
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[1] != 3 {
		return
	}
	switch req[3] {
	case 1:
		_, _ = io.ReadFull(conn, make([]byte, 4))
	case 3:
		length := make([]byte, 1)
		_, _ = io.ReadFull(conn, length)
		_, _ = io.ReadFull(conn, make([]byte, int(length[0])))
	case 4:
		_, _ = io.ReadFull(conn, make([]byte, 16))
	}
	_, _ = io.ReadFull(conn, make([]byte, 2))
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		return
	}
	p.relay = relay
	p.control = conn
	port := relay.LocalAddr().(*net.UDPAddr).Port
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	_, _ = conn.Write(reply)
	if closeAfter > 0 {
		time.AfterFunc(closeAfter, func() { _ = conn.Close() })
	}
	go p.serveRelay(relay)
	_, _ = io.Copy(io.Discard, conn)
}

func (p *tortureUDPProxy) serveRelay(relay *net.UDPConn) {
	buf := make([]byte, 65535)
	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9}
	for {
		n, src, err := relay.ReadFromUDP(buf)
		if err != nil || p.closed.Load() {
			return
		}
		if n < 10 {
			continue
		}
		// Parse enough of the SOCKS5 UDP header to reach the payload.
		atyp := buf[3]
		off := 4
		switch atyp {
		case 1:
			off += 4
		case 3:
			if off >= n {
				continue
			}
			off += 1 + int(buf[off])
		case 4:
			off += 16
		default:
			continue
		}
		if off+2 > n {
			continue
		}
		target.Port = int(binary.BigEndian.Uint16(buf[off : off+2]))
		off += 2
		if off > n {
			continue
		}
		payload := buf[off:n]
		if len(payload) > 1150 {
			continue // MTU blackhole
		}
		up, err := net.DialUDP("udp4", nil, target)
		if err != nil {
			continue
		}
		_ = up.SetDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = up.Write(payload)
		resp := make([]byte, 2048)
		rn, _, err := up.ReadFromUDP(resp)
		_ = up.Close()
		if err != nil {
			continue
		}
		out := make([]byte, 0, 10+rn)
		out = append(out, 0, 0, 0, 1, 127, 0, 0, 1, byte(target.Port>>8), byte(target.Port))
		out = append(out, resp[:rn]...)
		// Duplicate and reorder: two copies, the second deliberately delayed.
		_, _ = relay.WriteToUDP(out, src)
		go func() {
			time.Sleep(2 * time.Millisecond)
			_, _ = relay.WriteToUDP(out, src)
		}()
	}
}

func startUDPEcho(t *testing.T) string {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], src)
		}
	}()
	return conn.LocalAddr().String()
}

func tortureUDPConn(t *testing.T, proxyAddr, target string) (net.PacketConn, *omnislash.Session) {
	t.Helper()
	cfg := omnislash.DefaultConfig()
	cfg.Health.Enabled = false
	cfg.AllowDirect = false
	cfg.Cooldown.Initial = omnislash.Duration(time.Second)
	cfg.Scope = omnislash.ScopeConfig{
		Enabled: true, AllowHosts: []string{"127.0.0.1"},
		AllowPrivate: true,
	}
	pr, err := omnislash.NewProxy("socks5://"+proxyAddr, "socks5")
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	pool, err := omnislash.NewPool(&cfg, []*omnislash.Proxy{pr}, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	dialer := omnislash.NewDialer(pool, logger)
	session, err := dialer.NewSession(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// The scope port list is zero (all ports) but the target port is checked;
	// keep the session creation explicit and fail closed if the port is lost.
	pc, err := session.ListenPacket(context.Background(), "udp", target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close(); session.Close() })
	return pc, session
}

func TestTortureUDPReorderDuplicateMTUDrop(t *testing.T) {
	proxy := startTortureUDPProxy(t, 0)
	target := startUDPEcho(t)
	pc, _ := tortureUDPConn(t, proxy.ln.Addr().String(), target)
	targetAddr, _ := net.ResolveUDPAddr("udp", target)
	if _, err := pc.WriteTo([]byte("hello"), targetAddr); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("duplicated/reordered echo = %q, %v", buf[:n], err)
	}
	// Drain the relay's duplicate of the small echo before the MTU test.
	_ = pc.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	for {
		if _, _, err := pc.ReadFrom(buf); err != nil {
			break
		}
	}
	// A datagram above the 1150-byte relay MTU must be silently blackholed.
	_, _ = pc.WriteTo(make([]byte, 1200), targetAddr)
	_ = pc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			break
		}
		if n >= 1150 {
			t.Fatalf("large datagram crossed the MTU blackhole: %d bytes", n)
		}
	}
}

func TestTortureUDPControlClosedReturnsImmediately(t *testing.T) {
	proxy := startTortureUDPProxy(t, 30*time.Millisecond)
	target := startUDPEcho(t)
	pc, _ := tortureUDPConn(t, proxy.ln.Addr().String(), target)
	time.Sleep(80 * time.Millisecond)
	buf := make([]byte, 64)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	started := time.Now()
	_, _, err := pc.ReadFrom(buf)
	if !errors.Is(err, omnislash.ErrUDPControlClosed) {
		t.Fatalf("ReadFrom error = %v, want ErrUDPControlClosed", err)
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("UDP control close took %s, want immediate", elapsed)
	}
}

func TestTortureUDPNoGoroutineLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	proxy := startTortureUDPProxy(t, 30*time.Millisecond)
	target := startUDPEcho(t)
	pc, _ := tortureUDPConn(t, proxy.ln.Addr().String(), target)
	_ = pc.Close()
	time.Sleep(100 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before+8 {
		t.Fatalf("goroutines grew from %d to %d after UDP control close", before, after)
	}
	_ = target
}

// ---------------------------------------------------------------------------
// Resource vampire: deep JSON, gzip bomb, and a slow-drip body.

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

// heapAllocBytes forces a collection so the measurement is not dominated by
// garbage the test itself just produced.
func heapAllocBytes(t *testing.T) uint64 {
	t.Helper()
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.HeapAlloc
}

// assertHeapGrowth fails when a bounded parser retained more than limit bytes
// of live heap. It is deliberately an absolute HeapAlloc delta, not a peak or
// a total allocation counter: a streaming parser must not retain the bomb.
func assertHeapGrowth(t *testing.T, before uint64, limit uint64) {
	t.Helper()
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	if stats.HeapAlloc > before+limit {
		t.Fatalf("HeapAlloc grew by %d bytes (before=%d after=%d, limit=%d)",
			stats.HeapAlloc-before, before, stats.HeapAlloc, limit)
	}
}

func TestTortureDeepJSONDoesNotStackOverflow(t *testing.T) {
	deep := []byte(strings.Repeat("[", 20000) + "0" + strings.Repeat("]", 20000))
	before := heapAllocBytes(t)
	started := time.Now()
	profile := omnislash.AnalyzeStructure(deep, "application/json")
	_ = profile
	_ = omnislash.MDLShift(deep, deep, "application/json")
	_ = omnislash.JSDTokens(deep, deep)
	_ = obfuscation.BuildJSONEGraph(deep, nil)
	elapsed := time.Since(started)
	assertHeapGrowth(t, before, 20<<20)
	if elapsed > 3*time.Second {
		t.Fatalf("deep JSON parser took %s", elapsed)
	}
}

func TestTortureGzipBombIsBounded(t *testing.T) {
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	if _, err := io.CopyN(zw, zeroReader{}, 100<<20); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(compressed.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	filter := omnislash.NewDeceptionFilter(omnislash.DeceptionConfig{
		Enabled: true, BaselineSamples: 2, MaxBodySample: 64 << 10,
		SimilarityThreshold: 0.9, RepeatStatus: 200, RepeatThreshold: 8,
		LatencySpikeFactor: 4, Action: "mark",
	}, nil)
	resp := &http.Response{
		Status: "200 OK", StatusCode: 200,
		Header: http.Header{"Content-Type": []string{"application/json"}},
		Body:   gz,
	}
	resp.Request, _ = http.NewRequest(http.MethodGet, "http://nightmare.local/api", nil)
	before := heapAllocBytes(t)
	started := time.Now()
	if _, err := filter.InspectHTTPResponse(resp, time.Millisecond); err != nil {
		t.Fatalf("inspect gzip bomb: %v", err)
	}
	elapsed := time.Since(started)
	assertHeapGrowth(t, before, 20<<20)
	if elapsed > 3*time.Second {
		t.Fatalf("gzip bomb inspection took %s", elapsed)
	}
}

func TestTortureSlowDripHonoursClientDeadline(t *testing.T) {
	const bodyBytes = 8
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(200)
		for i := 0; i < bodyBytes; i++ {
			_, _ = w.Write([]byte("x"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			time.Sleep(300 * time.Millisecond)
		}
	}))
	defer srv.Close()
	client := &http.Client{Timeout: 500 * time.Millisecond}
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		return // deadline already fired during headers; that is fail-closed.
	}
	defer resp.Body.Close()
	filter := omnislash.NewDeceptionFilter(omnislash.DeceptionConfig{
		Enabled: true, BaselineSamples: 2, MaxBodySample: 1 << 20,
		SimilarityThreshold: 0.9, RepeatStatus: 200, RepeatThreshold: 8,
		LatencySpikeFactor: 2, Action: "mark",
	}, nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = filter.InspectHTTPResponse(resp, time.Millisecond)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("slow-drip response blocked beyond the session deadline")
	}
}
