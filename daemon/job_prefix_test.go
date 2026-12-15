package daemon

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

type orderExec struct {
	mu    sync.Mutex
	order []string
}

func (e *orderExec) Run(_ context.Context, target probe.Target, _ probe.Probe, _ string) (*probe.Result, error) {
	e.mu.Lock()
	e.order = append(e.order, target.Addr)
	e.mu.Unlock()
	// This executor tests prefix filtering and ordering, not the success gate.
	// It returns the post-replay shape a real probe produces: an objective
	// finding promoted by the Judge plus ReplayPassed, with no Carrier so the
	// fake never dials a replay socket.
	res := &probe.Result{
		Probe:     "test",
		Target:    target.Addr,
		Duration:  time.Millisecond,
		Responses: []probe.Response{{Seq: 1, Status: 200, Body: "OK"}},
		Findings: []probe.Finding{{
			Kind: "smuggle_confirmed", Confidence: probe.ConfidenceHigh, Response: 1,
		}},
		Verdict: &probe.Verdict{ReplayPassed: true},
	}
	return res, nil
}

func prefixJob(name, addr string) JobConfig {
	return JobConfig{
		Name:            name,
		Target:          TargetConfig{Addr: addr, Host: "lab.test", Path: "/"},
		Probe:           "smuggle-chain",
		Variant:         string(probe.VariantCLTE),
		SuccessContains: "OK",
		Attempts:        1,
	}
}

func TestRunJobPrefixFiltersAndRunsSequentially(t *testing.T) {
	jobs := []JobConfig{
		prefixJob("zz-other", "other.test:443"),
		prefixJob("wcd-metrics", "metrics.test:443"),
		prefixJob("wcd-forgot", "forgot.test:443"),
		prefixJob("h2bin-admin", "admin.test:443"),
		prefixJob("wcd-auth", "auth.test:443"),
	}
	exec := &orderExec{}
	d, err := New(testConfig(jobs...), exec, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := d.RunJobPrefix(context.Background(), "wcd-")
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 3 {
		t.Fatalf("outcomes = %d, want 3: %+v", len(out), out)
	}
	for i, want := range []string{"wcd-metrics", "wcd-forgot", "wcd-auth"} {
		if out[i].Job != want {
			t.Fatalf("outcome[%d].Job = %q, want %q", i, out[i].Job, want)
		}
		if !out[i].Success {
			t.Fatalf("outcome[%d] not successful: %+v", i, out[i])
		}
	}
	exec.mu.Lock()
	got := append([]string(nil), exec.order...)
	exec.mu.Unlock()
	wantOrder := []string{"metrics.test:443", "forgot.test:443", "auth.test:443"}
	if len(got) != len(wantOrder) {
		t.Fatalf("exec order = %v, want %v", got, wantOrder)
	}
	for i := range wantOrder {
		if got[i] != wantOrder[i] {
			t.Fatalf("exec order = %v, want %v", got, wantOrder)
		}
	}
}

func TestRunJobPrefixRejectsEmptyAndUnknown(t *testing.T) {
	d, err := New(testConfig(prefixJob("wcd-metrics", "metrics.test:443")), &orderExec{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RunJobPrefix(context.Background(), "  "); err == nil {
		t.Fatal("expected empty prefix to fail")
	}
	if _, err := d.RunJobPrefix(context.Background(), "h2bin-"); err == nil || !strings.Contains(err.Error(), "no jobs match") {
		t.Fatalf("unknown prefix error = %v", err)
	}
}
