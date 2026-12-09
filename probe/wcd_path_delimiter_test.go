package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type wcdMock struct {
	mu         sync.Mutex
	canary     string
	cachedBody string
	cacheHit   bool
}

func (m *wcdMock) serve(conn net.Conn) {
	defer conn.Close()
	req, err := readGadgetRequest(conn)
	if err != nil {
		return
	}
	_, authenticated := req.headers["authorization"]
	if canary := req.headers["x-omni-wcd"]; canary != "" {
		m.mu.Lock()
		m.canary = canary
		m.mu.Unlock()
	}
	if strings.Contains(req.path, ".css") || strings.Contains(req.path, ".js") || strings.Contains(req.path, ".ico") {
		if !authenticated && m.cacheHit {
			m.mu.Lock()
			canary := m.canary
			body := m.cachedBody
			m.mu.Unlock()
			if canary != "" {
				body = fmt.Sprintf(`{"private":true,"canary":"%s"}`, canary)
			}
			writeWCDResponse(conn, 200, map[string]string{
				"CF-Cache-Status": "HIT", "X-Cache": "HIT", "Age": "30", "Cache-Control": "public, max-age=300",
			}, body)
			return
		}
		writeWCDResponse(conn, 200, map[string]string{
			"CF-Cache-Status": "MISS", "X-Cache": "MISS", "Cache-Control": "public, max-age=300",
		}, `{"private":true,"entries":[]}`)
		return
	}
	writeWCDResponse(conn, 200, map[string]string{
		"CF-Cache-Status": "MISS", "X-Cache": "MISS", "Cache-Control": "private, no-store",
	}, `{"private":true,"entries":[]}`)
}

func writeWCDResponse(conn net.Conn, status int, extra map[string]string, body string) {
	var out strings.Builder
	fmt.Fprintf(&out, "HTTP/1.1 %d OK\r\nContent-Type: application/json\r\n", status)
	for key, value := range extra {
		fmt.Fprintf(&out, "%s: %s\r\n", key, value)
	}
	fmt.Fprintf(&out, "Content-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	_, _ = conn.Write([]byte(out.String()))
}

func TestWCDPathDelimiterVariants(t *testing.T) {
	variants := pathDelimiterVariants("/account/profile", nil)
	for _, want := range []string{
		"/account/profile/nonexistent.css",
		"/account/profile%2f..%2ftest.js",
		"/account/profile;.ico",
		"/account/profile%0a.css",
		"/account/profile%23.js",
	} {
		found := false
		for _, variant := range variants {
			if variant == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing variant %q in %v", want, variants)
		}
	}
	for _, variant := range variants {
		if strings.Contains(variant, "://") || !strings.Contains(variant, "account") {
			t.Fatalf("variant escaped canonical path: %q", variant)
		}
	}
}

func TestWCDIsolatePathUsesOneCacheBuster(t *testing.T) {
	a := wcdIsolatePath("/account", "abc123")
	b := wcdIsolatePath("/account/nonexistent.css", "abc123")
	if !strings.Contains(a, "_omni_cb=abc123") || !strings.Contains(b, "_omni_cb=abc123") {
		t.Fatalf("isolated paths = %q, %q", a, b)
	}
	if got := wcdIsolatePath("/x?_omni_cb=existing", "abc123"); got != "/x?_omni_cb=existing" {
		t.Fatalf("isolator duplicated: %q", got)
	}
}

func TestWCDPathDelimiterConfirmsCachedPrivateResponse(t *testing.T) {
	mock := &wcdMock{cacheHit: true, cachedBody: `{"private":true}`}
	p := &WCDPathDelimiterProbe{Threshold: 0.02, MaxRequests: 12, Timeout: time.Second}
	res, err := p.ExecuteMulti(context.Background(),
		Target{Addr: "lab.test:80", Host: "lab.test", Path: "/account/profile",
			Headers: []Header{{Key: "Authorization", Value: "Bearer capsule-token"}}},
		&pipeGadgetSource{mock: mock})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, f := range res.Findings {
		kinds[f.Kind] = true
	}
	if !kinds["wcd_path_delimiter"] || !kinds["wcd_cache_poisoned"] {
		t.Fatalf("findings = %+v", res.Findings)
	}
	if res.RawPair == nil || !strings.Contains(res.RawPair.Clean, "Bearer capsule-token") ||
		strings.Contains(res.RawPair.Minimal, "Bearer capsule-token") {
		t.Fatalf("RawPair = %+v", res.RawPair)
	}
	if !strings.Contains(res.RawPair.Minimal, "_omni_cb=") {
		t.Fatalf("control request lost the cache isolator: %q", res.RawPair.Minimal)
	}
}

func TestWCDPathDelimiterIgnoresPlainCacheMiss(t *testing.T) {
	mock := &wcdMock{cacheHit: false}
	p := &WCDPathDelimiterProbe{Threshold: 0.02, MaxRequests: 12, Timeout: time.Second}
	res, err := p.ExecuteMulti(context.Background(),
		Target{Addr: "lab.test:80", Host: "lab.test", Path: "/account/profile"},
		&pipeGadgetSource{mock: mock})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Confidence == ConfidenceHigh {
			t.Fatalf("plain cache miss produced a high-confidence finding: %+v", f)
		}
	}
}

func TestWCDCacheEvidenceReadsRequiredHeaders(t *testing.T) {
	base := &Response{Headers: []Header{
		{Key: "CF-Cache-Status", Value: "MISS"}, {Key: "X-Cache", Value: "MISS"},
		{Key: "Age", Value: "0"}, {Key: "Cache-Control", Value: "private, no-store"},
	}}
	sample := &Response{Headers: []Header{
		{Key: "CF-Cache-Status", Value: "HIT"}, {Key: "X-Cache", Value: "HIT"},
		{Key: "Age", Value: "12"}, {Key: "Cache-Control", Value: "public, max-age=60"},
	}}
	detail, changed := wcdCacheEvidence(base, sample)
	if !changed {
		t.Fatal("cache header change not detected")
	}
	for _, name := range []string{"CF-Cache-Status", "X-Cache", "Age", "Cache-Control"} {
		if !strings.Contains(detail, name) {
			t.Fatalf("detail %q missing %s", detail, name)
		}
	}
}

type tlsTestConnSource struct {
	addr string
	cfg  *tls.Config
}

func (s *tlsTestConnSource) Dial(ctx context.Context) (net.Conn, error) {
	d := &net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(conn, s.cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tlsConn, nil
}

func TestWCDPathDelimiterProbeTLSBaselineAndDelimiter(t *testing.T) {
	type seenReq struct {
		path  string
		ua    string
		host  string
		alpn  string
		cl    string
		clLen int64
		auth  string
	}
	var (
		mu   sync.Mutex
		seen []seenReq
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, seenReq{
			path:  r.URL.RequestURI(),
			ua:    r.Header.Get("User-Agent"),
			host:  r.Host,
			alpn:  r.TLS.NegotiatedProtocol,
			cl:    r.Header.Get("Content-Length"),
			clLen: r.ContentLength,
			auth:  r.Header.Get("Authorization"),
		})
		mu.Unlock()
		if strings.Contains(r.URL.Path, ".css") {
			w.Header().Set("Content-Type", "text/css")
			w.Header().Set("CF-Cache-Status", "HIT")
			w.Header().Set("Cache-Control", "public, max-age=300")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("body{private:1}"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "private, no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"private":true,"data":"secret"}`))
	}))
	defer srv.Close()

	src := &tlsTestConnSource{
		addr: srv.Listener.Addr().String(),
		cfg:  &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}, ServerName: "127.0.0.1"},
	}
	p := &WCDPathDelimiterProbe{Delimiters: []string{".css"}, Verify: boolPtr(false)}
	target := Target{Addr: srv.Listener.Addr().String(), Host: "127.0.0.1", Path: "/account", Headers: []Header{{Key: "Authorization", Value: "Bearer secret"}}}
	res, err := p.ExecuteMulti(context.Background(), target, src)
	if err != nil {
		t.Fatalf("ExecuteMulti: %v", err)
	}

	mu.Lock()
	got := append([]seenReq(nil), seen...)
	mu.Unlock()
	if len(got) < 2 {
		t.Fatalf("expected baseline+variant requests, got %d: %+v", len(got), got)
	}
	for i, r := range got {
		if r.ua != "omnislash-probe/1" {
			t.Fatalf("req %d UA=%q", i, r.ua)
		}
		if r.alpn != "http/1.1" {
			t.Fatalf("req %d ALPN=%q", i, r.alpn)
		}
		if r.host != "127.0.0.1" {
			t.Fatalf("req %d Host=%q", i, r.host)
		}
		if r.cl != "" {
			t.Fatalf("req %d unexpected Content-Length header %q", i, r.cl)
		}
	}
	if got[0].path != "/account?_omni_cb="+strings.Split(got[0].path, "_omni_cb=")[1] {
		t.Fatalf("baseline path unexpected: %q", got[0].path)
	}
	if !strings.Contains(got[1].path, "/account.css?_omni_cb=") {
		t.Fatalf("delimiter path not observed: %+v", got)
	}
	hasBaselineErr := false
	for _, f := range res.Findings {
		if f.Kind == "wcd_baseline_error" {
			hasBaselineErr = true
		}
	}
	if hasBaselineErr {
		t.Fatalf("unexpected baseline error: %+v", res.Findings)
	}
	if len(res.Responses) == 0 || res.Responses[0].Status != 200 {
		t.Fatalf("baseline not successful: %+v", res.Responses)
	}
}

func boolPtr(v bool) *bool { return &v }

type eofThenWCDSource struct {
	failFirst int32
	dials     atomic.Int32
	recs      atomic.Int32
	rots      atomic.Int32
	mock      *wcdMock
}

type eofReadConn struct {
	net.Conn
	reads atomic.Int32
}

func (c *eofReadConn) Read(p []byte) (int, error) {
	if c.reads.Add(1) == 1 {
		return 0, io.EOF
	}
	return c.Conn.Read(p)
}

func (s *eofThenWCDSource) RecordFailure(error) { s.recs.Add(1) }
func (s *eofThenWCDSource) Rotate(context.Context, error) error {
	s.rots.Add(1)
	return nil
}

func (s *eofThenWCDSource) Dial(context.Context) (net.Conn, error) {
	n := s.dials.Add(1)
	client, server := net.Pipe()
	if n <= atomic.LoadInt32(&s.failFirst) {
		go func() {
			defer server.Close()
			_, _ = io.Copy(io.Discard, server)
		}()
		return &eofReadConn{Conn: client}, nil
	}
	go s.mock.serve(server)
	return client, nil
}

func TestWCDPathDelimiterRetriesBaselineOnEOF(t *testing.T) {
	mock := &wcdMock{cacheHit: true, cachedBody: `{"private":true}`}
	src := &eofThenWCDSource{failFirst: 1, mock: mock}
	p := &WCDPathDelimiterProbe{Threshold: 0.02, MaxRequests: 12, Timeout: time.Second}
	res, err := p.ExecuteMulti(context.Background(),
		Target{Addr: "lab.test:80", Host: "lab.test", Path: "/account/profile",
			Headers: []Header{{Key: "Authorization", Value: "Bearer capsule-token"}}},
		src)
	if err != nil {
		t.Fatalf("ExecuteMulti: %v", err)
	}
	if src.dials.Load() < 2 {
		t.Fatalf("dials=%d recs=%d rots=%d findings=%+v", src.dials.Load(), src.recs.Load(), src.rots.Load(), res.Findings)
	}
	for _, f := range res.Findings {
		if f.Kind == "wcd_baseline_error" {
			t.Fatalf("unexpected wcd_baseline_error after EOF retry: %+v", res.Findings)
		}
	}
	if len(res.Responses) == 0 || res.Responses[0].Status == 0 {
		t.Fatalf("no valid response after retry: %+v", res.Responses)
	}
}

func TestWCDPathDelimiterIgnoresRedirectsAnd404(t *testing.T) {
	addr, _ := rawServer(t, func(conn net.Conn) error {
		req, err := readGadgetRequest(conn)
		if err != nil {
			return err
		}
		switch {
		case strings.Contains(req.path, "%2f"):
			_, _ = io.WriteString(conn,
				"HTTP/1.1 301 Moved Permanently\r\nLocation: /normalized\r\nContent-Length: 0\r\n\r\n")
		case strings.Contains(req.path, ".css"):
			_, _ = io.WriteString(conn,
				"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
		default:
			_, _ = io.WriteString(conn,
				"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nprivate")
		}
		return nil
	})
	p := &WCDPathDelimiterProbe{
		Paths:       []string{"/dashboard"},
		Delimiters:  []string{"%2f..%2ftest.js", ".css"},
		Verify:      boolPtr(false),
		MaxRequests: 16,
		Timeout:     time.Second,
	}
	res, err := p.ExecuteMulti(context.Background(),
		Target{Addr: addr, Host: "lab.test"}, &countingSource{addr: addr})
	if err != nil {
		t.Fatal(err)
	}
	if hasFinding(res, "wcd_path_delimiter") {
		t.Fatalf("redirect/404 variants produced a WCD finding: %+v", res.Findings)
	}
}
