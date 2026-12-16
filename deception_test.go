package omnislash

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDeceptionFilterFlagsSynthetic200Baseline(t *testing.T) {
	cfg := DeceptionConfig{
		Enabled:             true,
		BaselineSamples:     2,
		MaxBodySample:       64 << 10,
		SimilarityThreshold: 0.85,
		RepeatStatus:        200,
		RepeatThreshold:     8,
		LatencySpikeFactor:  4,
		QuarantineSecrets:   true,
		Action:              "cooldown",
	}
	f := NewDeceptionFilter(cfg, nil)

	// Simulated tarpit: nonexistent paths return 200 with admin/token content.
	tarpit := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"admin_panel":true,"endpoints":["/api/v1/users","/api/v1/admin"],"token":"SECRET_TOKEN_ABC12345"}`))
	}))
	defer tarpit.Close()

	_, err := f.CalibrateBaseline(context.Background(), tarpit.URL, "/api/v1", func(ctx context.Context, target string) (*http.Response, time.Duration, error) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		resp, err := tarpit.Client().Do(req)
		return resp, 10 * time.Millisecond, err
	})
	if err != nil {
		t.Fatalf("calibrate: %v", err)
	}
	d, ok := f.IsFlagged("127.0.0.1", "/api/v1")
	if !ok || !d.Flagged {
		t.Fatalf("expected tarpit to be flagged, got ok=%v d=%+v", ok, d)
	}
	if d.Kind != DeceptionSynthetic200 {
		t.Fatalf("kind = %s, want %s", d.Kind, DeceptionSynthetic200)
	}
}

func TestDeceptionFilterQuarantinesSecrets(t *testing.T) {
	f := NewDeceptionFilter(DeceptionConfig{Enabled: true, QuarantineSecrets: true, Action: "mark", BaselineSamples: 2, MaxBodySample: 64 << 10, SimilarityThreshold: 0.92, RepeatStatus: 200, RepeatThreshold: 8, LatencySpikeFactor: 4}, nil)
	body := []byte(`{"token":"api_key=ABCD1234EFGH5678","endpoint":"/api/internal/debug"}`)
	d, _ := f.InspectResponse("example.com", "/api/v1/users", 200, body, 50*time.Millisecond)
	_ = d
	q := f.Quarantined()
	if len(q) == 0 {
		t.Fatalf("expected quarantined secrets/paths, got none")
	}
	for _, s := range q {
		if s.Verified {
			t.Fatalf("quarantined item should be unverified: %+v", s)
		}
	}
}

func TestDeceptionFilterRepeatAnomaly(t *testing.T) {
	f := NewDeceptionFilter(DeceptionConfig{Enabled: true, QuarantineSecrets: true, Action: "cooldown", BaselineSamples: 2, MaxBodySample: 64 << 10, SimilarityThreshold: 0.92, RepeatStatus: 200, RepeatThreshold: 3, LatencySpikeFactor: 4}, nil)
	body := []byte(`{"admin panel":true,"endpoints":["/api/v1/a","/api/v1/b","/api/v1/c","/api/v1/d"]}`)
	var d DeceptionDecision
	for i := 0; i < 4; i++ {
		d, _ = f.InspectResponse("example.com", "/api/v1/items", 200, body, 30*time.Millisecond)
	}
	if !d.Flagged {
		d2, ok := f.IsFlagged("example.com", "/api/v1")
		if !ok || !d2.Flagged {
			t.Fatalf("expected repeat anomaly to be flagged, got d=%+v ok=%v d2=%+v", d, ok, d2)
		}
	}
}

func TestDeceptionFilterShouldBlockByAction(t *testing.T) {
	f := NewDeceptionFilter(DeceptionConfig{Enabled: true, Action: "mark", BaselineSamples: 2, MaxBodySample: 64 << 10, SimilarityThreshold: 0.92, RepeatStatus: 200, RepeatThreshold: 3, LatencySpikeFactor: 4}, nil)
	f.flag(DeceptionDecision{Flagged: true, Kind: DeceptionSynthetic200, Host: "example.com", Prefix: "/api"})
	if _, block := f.ShouldBlock("example.com", "/api/v1"); block {
		t.Fatalf("mark action should not block")
	}
	f2 := NewDeceptionFilter(DeceptionConfig{Enabled: true, Action: "cooldown", BaselineSamples: 2, MaxBodySample: 64 << 10, SimilarityThreshold: 0.92, RepeatStatus: 200, RepeatThreshold: 3, LatencySpikeFactor: 4}, nil)
	f2.flag(DeceptionDecision{Flagged: true, Kind: DeceptionSynthetic200, Host: "example.com", Prefix: "/api"})
	if _, block := f2.ShouldBlock("example.com", "/api/v1"); !block {
		t.Fatalf("cooldown action should block")
	}
}

func TestInspectHTTPResponsePreservesBody(t *testing.T) {
	f := NewDeceptionFilter(DeceptionConfig{Enabled: true, Action: "mark", QuarantineSecrets: true, BaselineSamples: 2, MaxBodySample: 64 << 10, SimilarityThreshold: 0.92, RepeatStatus: 200, RepeatThreshold: 8, LatencySpikeFactor: 4}, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("hello-body"))
	}))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/ok", nil)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Request = req
	if _, err := f.InspectHTTPResponse(resp, 10*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 64)
	n, _ := resp.Body.Read(b)
	_ = resp.Body.Close()
	if string(b[:n]) != "hello-body" {
		t.Fatalf("body = %q", string(b[:n]))
	}
}

func TestRotatingTransportBlocksFlaggedDeception(t *testing.T) {
	proxy := startConnectProxy(t, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	cfg := testConfig()
	cfg.Safety.Deception.Enabled = true
	cfg.Safety.Deception.Action = "cooldown"
	cfg.HTTP.MaxRetries = 0
	pool := newTestPool(t, cfg, mustProxy(t, proxy.URL()))
	// Pre-flag host as deception/tarpit to simulate prior calibration/detection.
	pool.Deception().flag(DeceptionDecision{Flagged: true, Kind: DeceptionSynthetic200, Host: "127.0.0.1", Prefix: "/", Reason: "synthetic tarpit"})
	d := NewDialer(pool, testLogger())
	tr := NewRotatingTransport(pool, d, cfg.HTTP, testLogger())
	defer tr.Close()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	_, err := client.Get(srv.URL)
	if err == nil {
		t.Fatal("expected deception error, got nil")
	}
	if !strings.Contains(err.Error(), "deception/tarpit") {
		t.Fatalf("error = %v, want deception/tarpit", err)
	}
}

// TestCalibrateBaselineSkipsInvalidStatusSamples proves a transport-garbage
// sample (status 0, e.g. a raw h2 SETTINGS frame captured instead of an HTTP
// response) is not promoted into the baseline: with no valid sample the
// baseline is dropped entirely (fail-open), and with one valid sample only
// that sample is counted.
func TestCalibrateBaselineSkipsInvalidStatusSamples(t *testing.T) {
	cfg := DeceptionConfig{
		Enabled:             true,
		BaselineSamples:     2,
		MaxBodySample:       64 << 10,
		SimilarityThreshold: 0.85,
		RepeatStatus:        200,
		RepeatThreshold:     8,
		LatencySpikeFactor:  4,
		QuarantineSecrets:   true,
		Action:              "cooldown",
	}
	// h2 SETTINGS frame prefix: length 0x001e, type 0x04 (SETTINGS), flags 0.
	h2Frame := []byte("\x00\x00\x1e\x04\x00\x00\x00\x00\x00\x00\x05\x00\x10\x00\x00\x00\x03\x00\x00\x00\x00\x06\x00\x10\x01\x40\x00\x01\x00\x00\x10\x00\x00\x04\x00\x10\x00\x00")

	t.Run("all invalid -> no baseline", func(t *testing.T) {
		f := NewDeceptionFilter(cfg, nil)
		n := 0
		prof, err := f.CalibrateBaseline(context.Background(), "https://target.example", "/", func(ctx context.Context, rawURL string) (*http.Response, time.Duration, error) {
			n++
			return &http.Response{
				StatusCode: 0,
				Header:     http.Header{},
				Body:       io.NopCloser(bytes.NewReader(h2Frame)),
			}, 5 * time.Millisecond, nil
		})
		if err != nil {
			t.Fatalf("calibrate: %v", err)
		}
		if prof != nil {
			t.Fatalf("baseline promoted from invalid samples: %+v", prof)
		}
		if n != 2 {
			t.Fatalf("samples requested = %d, want 2", n)
		}
		// The poisoned baseline must not flag a perfectly normal 200.
		d, err := f.InspectResponse("target.example", "/", 200, []byte(`{"ok":true,"endpoints":["/a"]}`), 10*time.Millisecond)
		if err != nil {
			t.Fatalf("inspect: %v", err)
		}
		if d.Flagged {
			t.Fatalf("200 flagged against empty baseline: %+v", d)
		}
	})

	t.Run("mixed -> only valid sample counted", func(t *testing.T) {
		f := NewDeceptionFilter(cfg, nil)
		call := 0
		prof, err := f.CalibrateBaseline(context.Background(), "https://target.example", "/", func(ctx context.Context, rawURL string) (*http.Response, time.Duration, error) {
			call++
			if call == 1 {
				return &http.Response{StatusCode: 404, Header: http.Header{"Content-Type": []string{"text/html"}}, Body: io.NopCloser(strings.NewReader("<html>not found</html>"))}, 5 * time.Millisecond, nil
			}
			return &http.Response{StatusCode: 0, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(h2Frame))}, 5 * time.Millisecond, nil
		})
		if err != nil {
			t.Fatalf("calibrate: %v", err)
		}
		if prof == nil {
			t.Fatalf("baseline should be promoted from the one valid sample")
		}
		if prof.Samples != 1 || prof.Status != 404 {
			t.Fatalf("profile = %+v, want Samples=1 Status=404", prof)
		}
	})
}

// TestInspectResponseSkipsEmptyBaselineSample guards the raw-NCD branch: an
// empty baseline sample must never yield a structural-shift flag.
func TestInspectResponseSkipsEmptyBaselineSample(t *testing.T) {
	cfg := DeceptionConfig{
		Enabled:             true,
		BaselineSamples:     2,
		MaxBodySample:       64 << 10,
		SimilarityThreshold: 0.85,
		NCDStructural:       0.85,
		RepeatStatus:        200,
		RepeatThreshold:     8,
		LatencySpikeFactor:  4,
		QuarantineSecrets:   true,
		Action:              "cooldown",
	}
	f := NewDeceptionFilter(cfg, nil)
	// Inject a baseline with valid status but empty sample (e.g. 204 from a
	// healthy proxy): it must not produce a synthetic-200 flag.
	f.mu.Lock()
	f.baselines[baselineKey("target.example", "/")] = &BaselineProfile{
		Host: "target.example", Prefix: "/", Status: 204, Samples: 2, BodyLen: 0,
	}
	f.mu.Unlock()
	body := []byte(`{"admin":true,"endpoints":["/a","/b","/c"],"token":"x"}`)
	d, err := f.InspectResponse("target.example", "/", 200, body, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if d.Flagged {
		t.Fatalf("flagged against empty baseline sample: %+v", d)
	}
}
