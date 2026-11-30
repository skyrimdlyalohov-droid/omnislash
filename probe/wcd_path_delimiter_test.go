package probe

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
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
