package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

func mathAuditJob() *JobConfig {
	return &JobConfig{
		Name:  "local-math",
		Probe: "differential-fuzz",
		Target: TargetConfig{
			Addr: "127.0.0.1:3001", Host: "127.0.0.1", Path: "/api/v1/orders",
		},
	}
}

func mathAuditResult() *probe.Result {
	return &probe.Result{
		Probe:  "differential-fuzz",
		Target: "127.0.0.1:3001",
		Findings: []probe.Finding{
			{Kind: "combined_weak_shift", Confidence: "medium", Detail: "mahalanobis=4.2"},
		},
		Responses: []probe.Response{
			{Seq: 1, Status: 200, Headers: []probe.Header{
				{Key: "Authorization", Value: "Bearer AUDIT_LEAK_SENTINEL"},
			}, Body: "AUDIT_LEAK_SENTINEL", Raw: "AUDIT_LEAK_SENTINEL"},
		},
		Math: probe.MathEvidence{
			CleanResiduals: []float64{1, 2, 3, 2, 1, 2, 3, 2},
			MutResiduals:   []float64{12, 14, 13, 15, 14, 13, 15, 14},
			MutLatencies:   []float64{50, 60, 70, 80, 50, 60, 70, 80},
			MetricVectors: [][]float64{
				{4, 1, 8, 0.4, 0.2}, {5, 1, 8, 0.4, 0.2}, {6, 1, 8, 0.4, 0.2},
			},
			MetricNoise:    []float64{10, 0.25, 64, 0.1, 0.1},
			NoiseMS:        10,
			CSObservations: 5,
			CSStopped:      true,
		},
	}
}

func TestMathTelemetryIsPromotedToJSONLWithoutCredentials(t *testing.T) {
	audit := &bytes.Buffer{}
	d, err := New(testConfig(testJob()), &fakeExec{}, nil, audit)
	if err != nil {
		t.Fatal(err)
	}
	d.record(mathAuditJob(), 1, mathAuditResult(), nil, true)

	line := strings.TrimSpace(audit.String())
	if line == "" {
		t.Fatal("no audit line written")
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal([]byte(line), &envelope); err != nil {
		t.Fatal(err)
	}
	raw, ok := envelope["math_telemetry"]
	if !ok {
		t.Fatalf("math_telemetry missing from audit line: %s", line)
	}
	var report omnislash.MathTelemetry
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if report.Route != "127.0.0.1/api/v1/orders" {
		t.Errorf("route = %q", report.Route)
	}
	if report.AnytimeCSStoppedAtStep != 5 || report.MDLDeltaBits <= 0 || report.BDMScore <= 0 {
		t.Errorf("telemetry not computed: %+v", report)
	}
	// Result keeps byte-exact evidence by design; the promoted telemetry must
	// never copy those values into math_telemetry.
	if strings.Contains(string(raw), "AUDIT_LEAK_SENTINEL") || strings.Contains(string(raw), "Authorization") {
		t.Errorf("math_telemetry leaked credentials: %s", raw)
	}
	if latest := d.LatestMath(); latest == nil || latest.Route != report.Route {
		t.Errorf("LatestMath = %+v", latest)
	}
	if routes := d.LatestMathRoutes(); len(routes) != 1 {
		t.Errorf("LatestMathRoutes = %d routes", len(routes))
	}
}

func TestControlStatsExposesMathTelemetryOnLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	cfg := testConfig(testJob())
	cfg.ControlAddr = addr
	d, err := New(cfg, &fakeExec{}, nil, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	d.SetUI(omnislash.UIOptions{})
	d.record(mathAuditJob(), 1, mathAuditResult(), nil, true)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.serveControl(ctx)

	base := "http://" + addr + "/stats"
	var body []byte
	for i := 0; i < 200; i++ {
		resp, getErr := http.Get(base) // #nosec G107 -- fixed loopback address in a test
		if getErr == nil {
			body, getErr = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}
		if getErr == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(body) == 0 {
		t.Fatal("control /stats never responded")
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"math_telemetry", "math_routes"} {
		value, ok := payload[key]
		if !ok {
			t.Errorf("/stats missing %q: %s", key, body)
			continue
		}
		if strings.Contains(string(value), "AUDIT_LEAK_SENTINEL") {
			t.Errorf("/stats %s leaked credentials: %s", key, value)
		}
	}
}
