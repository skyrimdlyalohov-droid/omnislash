package omnislash

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeUIScraper struct{ calls int }

func (s *fakeUIScraper) Refresh(context.Context) (ScraperStats, error) {
	s.calls++
	return ScraperStats{Accepted: 7, Candidates: 9, Sources: 3}, nil
}

type uiCaidoCapture struct {
	findings int
	url      string
	pat      string
}

func uiTestOptions(t *testing.T) (UIOptions, *fakeUIScraper, *uiCaidoCapture, *UIRunRequest) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o755); err != nil {
		t.Fatal(err)
	}
	weights := `{
  "schema": "omnislash.learned-weights/v1",
  "examples": 17,
  "holdout": {"metrics": {"accuracy": 0.93, "examples": 4}}
}`
	vault := `{"version":1,"keys":[{"id":"k1","tech_stack_hash":"h2","tech_stack":["h2"],"provenance":"solution-derived"}]}`
	audit := strings.Join([]string{
		`{"time":"2026-11-25T01:00:00Z","job":"lab","target":"127.0.0.1:8080","probe":"smuggle-chain","tls":"h1","success":true,"findings":[{"kind":"smuggle_confirmed","confidence":"high","detail":"victim echo ncd=0.42"}],"result":{"responses":[{"raw":"HTTP/1.1 200 OK\r\n\r\nclean"},{"raw":"HTTP/1.1 200 OK\r\n\r\nGPOST"}]}}`,
		`{"time":"2026-11-25T01:01:00Z","job":"lab","target":"127.0.0.1:8080","success":true,"findings":[{"kind":"smuggle_confirmed","confidence":"low","detail":"unverified heuristic"}]}`,
		`{"time":"2026-11-25T01:02:00Z","job":"lab","target":"127.0.0.1:8080","success":false,"findings":[{"kind":"smuggle_confirmed","confidence":"high","detail":"failed attempt"}]}`,
	}, "\n") + "\n"
	for name, data := range map[string]string{
		"state/learned_weights.json": weights,
		"state/zero_day_vault.json":  vault,
		"audit.jsonl":                audit,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cfg := DefaultConfig()
	cfg.Scope.Enabled = true
	cfg.Scope.AllowHosts = []string{"127.0.0.1"}
	cfg.Scope.AllowPorts = []int{80}
	cfg.Scope.AllowPrivate = true
	scope, err := NewScope(cfg.Scope)
	if err != nil {
		t.Fatal(err)
	}

	scraper := &fakeUIScraper{}
	caido := &uiCaidoCapture{}
	var lastRun UIRunRequest
	opts := UIOptions{
		Config:      &cfg,
		Scope:       scope,
		WorkDir:     dir,
		WeightsPath: "state/learned_weights.json",
		VaultPath:   "state/zero_day_vault.json",
		AuditPaths:  []string{"audit.jsonl"},
		Scraper:     scraper,
		Calibrate: func(context.Context) (string, error) {
			return `{"examples":42}`, nil
		},
		CaidoPush: func(_ context.Context, findings []json.RawMessage, url, pat string) (int, error) {
			caido.findings = len(findings)
			caido.url = url
			caido.pat = pat
			return len(findings), nil
		},
		Run: func(_ context.Context, req UIRunRequest) (UIRunResult, error) {
			lastRun = req
			return UIRunResult{Message: "probe completed", Probe: req.Probe, Target: req.Target, Success: true}, nil
		},
	}
	return opts, scraper, caido, &lastRun
}

func uiServer(t *testing.T, opts UIOptions) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	RegisterUI(mux, opts)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func uiPostJSON(t *testing.T, url string, body any) *http.Response {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(url, "application/json", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func uiReadJSON(t *testing.T, resp *http.Response, dst any) {
	t.Helper()
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
		t.Fatalf("decode response: %v", err)
	}
}

func TestUIIndexIsEmbedded(t *testing.T) {
	srv := uiServer(t, UIOptions{})
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Fatalf("Content-Type = %q", got)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"<title>OmniSlash Control</title>", "/api/dashboard", "/api/run", "/api/caido/push"} {
		if !strings.Contains(string(body), marker) {
			t.Errorf("embedded page is missing %q", marker)
		}
	}
}

func TestUIAPIDashboardAndActions(t *testing.T) {
	opts, scraper, caido, lastRun := uiTestOptions(t)
	srv := uiServer(t, opts)

	resp, err := http.Get(srv.URL + "/api/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	var dash UIDashboard
	uiReadJSON(t, resp, &dash)
	if dash.Brain.Examples == nil || *dash.Brain.Examples != 17 {
		t.Errorf("brain examples = %v, want 17", dash.Brain.Examples)
	}
	if dash.Brain.HoldoutAccuracy == nil || math.Abs(*dash.Brain.HoldoutAccuracy-0.93) > 1e-9 {
		t.Errorf("holdout accuracy = %v, want 0.93", dash.Brain.HoldoutAccuracy)
	}
	if dash.Vault.Keys != 1 || len(dash.Vault.TechStacks) != 1 || dash.Vault.TechStacks[0] != "h2" {
		t.Errorf("vault summary = %+v", dash.Vault)
	}
	if !dash.Scope.Enabled || len(dash.Scope.AllowHosts) != 1 || dash.Scope.AllowHosts[0] != "127.0.0.1" {
		t.Errorf("scope summary = %+v", dash.Scope)
	}
	if len(dash.Findings) != 1 {
		t.Fatalf("findings = %d, want 1 (confirmed only)", len(dash.Findings))
	}
	finding := dash.Findings[0]
	if finding.Kind != "smuggle_confirmed" || finding.Confidence != "high" {
		t.Errorf("finding = %+v", finding)
	}
	if finding.ConfidenceScore == nil || *finding.ConfidenceScore != 90 {
		t.Errorf("confidence score = %v, want 90", finding.ConfidenceScore)
	}
	if finding.NCD == nil || math.Abs(*finding.NCD-0.42) > 1e-9 {
		t.Errorf("ncd = %v, want 0.42", finding.NCD)
	}
	if !json.Valid(finding.Record) {
		t.Errorf("finding record is not valid JSON: %s", finding.Record)
	}
	wrapper, err := json.Marshal(map[string]any{"record": finding.Record})
	if err != nil {
		t.Fatal(err)
	}
	payload := uiFindingRecordPayload(wrapper)
	var compactRecord, compactPayload bytes.Buffer
	if err := json.Compact(&compactRecord, finding.Record); err != nil {
		t.Fatal(err)
	}
	if err := json.Compact(&compactPayload, payload); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(compactRecord.Bytes(), compactPayload.Bytes()) {
		t.Errorf("finding envelope was not unwrapped: %s", payload)
	}

	resp = uiPostJSON(t, srv.URL+"/api/scrape", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/scrape status = %d", resp.StatusCode)
	}
	var scrape map[string]any
	uiReadJSON(t, resp, &scrape)
	if scraper.calls != 1 {
		t.Errorf("scraper calls = %d, want 1", scraper.calls)
	}

	resp = uiPostJSON(t, srv.URL+"/api/calibrate", map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/calibrate status = %d", resp.StatusCode)
	}
	var calibrate map[string]any
	uiReadJSON(t, resp, &calibrate)
	if calibrate["output"] != `{"examples":42}` {
		t.Errorf("calibrate output = %v", calibrate["output"])
	}

	resp = uiPostJSON(t, srv.URL+"/api/caido/push", map[string]any{
		"findings": []json.RawMessage{finding.Record},
		"url":      "http://127.0.0.1:8080/graphql",
		"pat":      "topsecret",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/caido/push status = %d", resp.StatusCode)
	}
	var pushed map[string]any
	uiReadJSON(t, resp, &pushed)
	if pushed["pushed"] != float64(1) || caido.findings != 1 || caido.pat != "topsecret" {
		t.Errorf("caido capture = %+v, response = %+v", caido, pushed)
	}

	resp = uiPostJSON(t, srv.URL+"/api/caido/push", map[string]any{
		"findings": []json.RawMessage{finding.Record},
		"url":      "http://example.com/graphql",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("non-local Caido URL status = %d, want 400", resp.StatusCode)
	}
	resp.Body.Close()

	resp = uiPostJSON(t, srv.URL+"/api/run", map[string]any{
		"target": "127.0.0.1:80",
		"probe":  "adaptive",
		"path":   "/",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("in-scope POST /api/run status = %d", resp.StatusCode)
	}
	var run UIRunResult
	uiReadJSON(t, resp, &run)
	if !run.Success || lastRun.Target != "127.0.0.1:80" || lastRun.Probe != "adaptive" {
		t.Errorf("run result = %+v, request = %+v", run, *lastRun)
	}

	resp = uiPostJSON(t, srv.URL+"/api/run", map[string]any{
		"target": "127.0.0.2:80",
		"probe":  "adaptive",
		"path":   "/",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("out-of-scope POST /api/run status = %d, want 403", resp.StatusCode)
	}
	var denied map[string]string
	uiReadJSON(t, resp, &denied)
	if !strings.Contains(denied["error"], "not in scope.allow_hosts") {
		t.Errorf("denial error = %q", denied["error"])
	}
	if lastRun.Target != "127.0.0.1:80" {
		t.Errorf("out-of-scope request reached the runner: %+v", *lastRun)
	}

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/api/scrape", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodPost {
		t.Fatalf("GET /api/scrape status = %d, Allow = %q", resp.StatusCode, resp.Header.Get("Allow"))
	}
	resp.Body.Close()
}

func TestServeStatsKeepsLegacyRoutesWithUI(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Health.Enabled = false
	cfg.Audit.Enabled = false
	cfg.Gateway.Listen = ""
	proxy, err := NewProxy("http://127.0.0.1:18080", "http")
	if err != nil {
		t.Fatal(err)
	}
	pool, err := NewPool(&cfg, []*Proxy{proxy}, nil)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	uiOpts := UIOptions{
		Status: func() any {
			return map[string]any{"jobs": []any{map[string]any{"name": "lab"}}}
		},
		Experience: func() any {
			return map[string]any{"enabled": true, "cells": []any{}}
		},
	}
	go func() { errCh <- ServeStats(ctx, addr, pool, nil, uiOpts) }()

	base := "http://" + addr
	var lastErr error
	for i := 0; i < 200; i++ {
		resp, err := http.Get(base + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			lastErr = nil
			break
		}
		lastErr = err
		time.Sleep(10 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("stats server never started: %v", lastErr)
	}

	for path, want := range map[string]string{
		"/healthz": "ok\n",
		"/readyz":  "ready\n",
	} {
		resp, err := http.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || string(body) != want {
			t.Errorf("GET %s = %d %q, want 200 %q", path, resp.StatusCode, body, want)
		}
	}
	resp, err := http.Get(base + "/stats")
	if err != nil {
		t.Fatal(err)
	}
	var stats Stats
	uiReadJSON(t, resp, &stats)
	if stats.Total != 1 {
		t.Errorf("stats total = %d, want 1", stats.Total)
	}
	resp, err = http.Get(base + "/status")
	if err != nil {
		t.Fatal(err)
	}
	var status struct {
		Jobs []struct {
			Name string `json:"name"`
		} `json:"jobs"`
	}
	uiReadJSON(t, resp, &status)
	if len(status.Jobs) != 1 || status.Jobs[0].Name != "lab" {
		t.Errorf("status jobs = %+v", status.Jobs)
	}
	resp, err = http.Get(base + "/experience")
	if err != nil {
		t.Fatal(err)
	}
	var experience struct {
		Enabled bool `json:"enabled"`
	}
	uiReadJSON(t, resp, &experience)
	if !experience.Enabled {
		t.Errorf("experience enabled = false, want true")
	}
	resp, err = http.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET / status = %d", resp.StatusCode)
	}
	resp.Body.Close()

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServeStats returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeStats did not shut down")
	}
}

func TestUIMissingRunCallbackIsNotSilentlySuccessful(t *testing.T) {
	srv := uiServer(t, UIOptions{})
	resp := uiPostJSON(t, srv.URL+"/api/run", map[string]any{
		"target": "127.0.0.1:80",
		"probe":  "adaptive",
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("POST /api/run without callback status = %d, want 501", resp.StatusCode)
	}
	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body["error"], "not available") {
		t.Errorf("error = %q", body["error"])
	}
}

func TestUIWithEnvOverridesInheritedValues(t *testing.T) {
	got := uiWithEnv([]string{"A=old", "B=keep", "CAIDO_PAT=inherited"}, "A=new", "CAIDO_PAT=request")
	want := []string{"B=keep", "A=new", "CAIDO_PAT=request"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("env = %q, want %q", got, want)
	}
}

func TestUIDefaultCalibrateRunsNativeShellEntrypoint(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-calibrate.sh")
	body := "#!/bin/sh\nprintf 'WEIGHTS=%s\\n' \"$WEIGHTS\"\nprintf 'NATIVE_CORPUS=%s\\n' \"$NATIVE_CORPUS\"\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	o := UIOptions{
		WorkDir:         dir,
		WeightsPath:     "state/weights.json",
		CalibrateScript: "fake-calibrate.sh",
	}.withDefaults(nil)
	out, err := o.Calibrate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "WEIGHTS="+filepath.Join(dir, "state/weights.json")) {
		t.Errorf("calibration did not receive WEIGHTS: %q", out)
	}
	if !strings.Contains(out, "NATIVE_CORPUS="+filepath.Join(dir, "state/native_pair_corpus.jsonl")) {
		t.Errorf("calibration did not receive NATIVE_CORPUS: %q", out)
	}
}

func TestNewCaidoPushClientInstallsDefault(t *testing.T) {
	client := NewCaidoPushClient(UIOptions{})
	if client == nil {
		t.Fatal("default Caido client is nil")
	}
	if _, err := CaidoPushURL("http://127.0.0.1:8080/graphql"); err != nil {
		t.Fatalf("default Caido URL must be accepted: %v", err)
	}
}

func TestUIConfirmedKindAcceptsGadgetPrefix(t *testing.T) {
	for _, kind := range []string{"gadget_reflected", "gadget_stop", "GADGET_CACHE_KEY"} {
		if !uiConfirmedKind(kind) {
			t.Fatalf("uiConfirmedKind(%q) = false, want true", kind)
		}
	}
	// The helper classifies names only; confidence is checked by the caller.
	if !uiConfirmedKind("gadget_no_signal") {
		t.Fatal("gadget_* prefix must be accepted by the kind classifier")
	}
}

func TestUIPoolSummaryCountsTiersWithoutChangingStatsSchema(t *testing.T) {
	cfg := DefaultConfig()
	proxy, err := NewProxy("http://127.0.0.1:18081", "http")
	if err != nil {
		t.Fatal(err)
	}
	pool, err := NewPool(&cfg, []*Proxy{proxy}, nil)
	if err != nil {
		t.Fatal(err)
	}
	summary := uiPoolSummary(pool)
	if summary.Sniper+summary.Infantry != 1 {
		t.Fatalf("tier counts = %+v", summary)
	}
	stats := pool.Stats()
	if _, err := json.Marshal(stats); err != nil {
		t.Fatal(fmt.Errorf("stats must stay JSON-serializable: %w", err))
	}
}
