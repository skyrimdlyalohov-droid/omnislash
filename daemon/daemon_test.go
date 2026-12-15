package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

type fakeExec struct {
	mu      sync.Mutex
	calls   int
	failFor int // number of leading calls that end without a replayed objective
	tls     []string
}

func (f *fakeExec) Run(ctx context.Context, target probe.Target, p probe.Probe, tlsMode string) (*probe.Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.calls++
	n := f.calls
	f.tls = append(f.tls, tlsMode)
	f.mu.Unlock()

	body := `"No"`
	if n > f.failFor {
		body = `"Unrecognized method GPOST"`
	}
	res := &probe.Result{
		Probe:       p.Name(),
		Target:      target.Addr,
		Duration:    5 * time.Millisecond,
		Attribution: probe.Attribution{Verified: false},
		Responses:   []probe.Response{{Seq: 1, Status: 403, Body: body}},
	}
	if n > f.failFor {
		// Model a result after the replay gate: a high-confidence objective
		// finding that the smuggling Judge promotes, plus ReplayPassed. The
		// fake has no Carrier, so replayVerdict returns before dialing and the
		// daemon's RefreshVerdict recomputes ObjectiveMet while preserving
		// ReplayPassed.
		res.Findings = []probe.Finding{{
			Kind: "smuggle_confirmed", Confidence: probe.ConfidenceHigh,
			Detail: "test replay confirmation", Response: 1,
		}}
		res.Verdict = &probe.Verdict{ReplayPassed: true}
	}
	return res, nil
}

func testConfig(jobs ...JobConfig) *Config {
	return &Config{
		OmnislashConfig: "transport.json",
		Jobs:            jobs,
	}
}

func testJob() JobConfig {
	return JobConfig{
		Name:            "lab-clte-gpost",
		Target:          TargetConfig{Addr: "lab.test:443", Host: "lab.test", Path: "/"},
		Probe:           "smuggle-chain",
		SuccessContains: "Unrecognized method GPOST",
		Attempts:        3,
		RetryDelay:      omnislash.Duration(time.Millisecond),
	}
}

func TestRunOnceRetriesUntilReplay(t *testing.T) {
	cfg := testConfig(testJob())
	audit := &bytes.Buffer{}
	exec := &fakeExec{failFor: 2}
	d, err := New(cfg, exec, nil, audit)
	if err != nil {
		t.Fatal(err)
	}
	out := d.RunOnce(context.Background())
	if len(out) != 1 || !out[0].Success {
		t.Fatalf("outcomes = %+v, want one success", out)
	}
	if exec.calls != 3 {
		t.Fatalf("calls = %d, want 3 (two misses then a replay)", exec.calls)
	}
	lines := strings.Split(strings.TrimSpace(audit.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("audit lines = %d, want 3: %s", len(lines), audit.String())
	}
	var rec Record
	if err := json.Unmarshal([]byte(lines[2]), &rec); err != nil {
		t.Fatal(err)
	}
	if !rec.Success || rec.Attempt != 3 || rec.Statuses[0] != 403 {
		t.Fatalf("last record = %+v", rec)
	}
	if !strings.Contains(rec.Result.Responses[0].Body, "GPOST") {
		t.Fatal("audit record lost the evidence body")
	}
	if rec.Result.Verdict == nil || !rec.Result.Verdict.ObjectiveMet ||
		!rec.Result.Verdict.ReplayPassed || rec.Result.Verdict.FindingKind != "smuggle_confirmed" {
		t.Fatalf("last record verdict = %+v, want replayed smuggle_confirmed objective", rec.Result.Verdict)
	}
}

func TestRunOnceWithoutMarkerRequiresReplay(t *testing.T) {
	job := testJob()
	job.SuccessContains = ""
	job.Attempts = 1

	plain, err := New(testConfig(job), &fakeExec{failFor: 1}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := plain.RunOnce(context.Background())
	if len(out) != 1 || out[0].Success {
		t.Fatalf("outcomes = %+v, want failure without a replayed objective", out)
	}

	replayed, err := New(testConfig(job), &fakeExec{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	out = replayed.RunOnce(context.Background())
	if len(out) != 1 || !out[0].Success {
		t.Fatalf("outcomes = %+v, want success with a replayed objective", out)
	}
}

func TestRunJobRejectsUnknown(t *testing.T) {
	d, err := New(testConfig(testJob()), &fakeExec{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RunJob(context.Background(), "nope"); err == nil {
		t.Fatal("expected an error for an unknown job")
	}
}

func TestRunExitsOnSuccess(t *testing.T) {
	job := testJob()
	job.Attempts = 1
	job.UntilSuccess = true
	job.Interval = omnislash.Duration(5 * time.Millisecond)
	cfg := testConfig(job)
	cfg.PollInterval = omnislash.Duration(5 * time.Millisecond)
	cfg.ExitOnSuccess = true
	d, err := New(cfg, &fakeExec{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("daemon did not stop after success")
	}
	states := d.Status()
	if len(states) != 1 || states[0].Successes != 1 {
		t.Fatalf("states = %+v", states)
	}
}

func TestValidate(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		want string
	}{
		{
			name: "no jobs",
			cfg:  Config{OmnislashConfig: "transport.json"},
			want: "at least one job",
		},
		{
			name: "duplicate",
			cfg:  Config{OmnislashConfig: "transport.json", Jobs: []JobConfig{testJob(), testJob()}},
			want: "duplicate job",
		},
		{
			name: "bad probe",
			cfg: Config{OmnislashConfig: "transport.json", Jobs: []JobConfig{{
				Name: "x", Target: TargetConfig{Addr: "a:1"}, Probe: "sqlmap",
			}}},
			want: "unsupported probe",
		},
		{
			name: "h2race without h2",
			cfg: Config{OmnislashConfig: "transport.json", Jobs: []JobConfig{{
				Name: "x", Target: TargetConfig{Addr: "a:1"}, Probe: "h2race",
			}}},
			want: "requires tls=h2",
		},
		{
			name: "h2-tunnel without h2",
			cfg: Config{OmnislashConfig: "transport.json", Jobs: []JobConfig{{
				Name: "x", Target: TargetConfig{Addr: "a:1"}, Probe: "h2-tunnel",
			}}},
			want: "requires tls=h2",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestBuildProbeTypes(t *testing.T) {
	cases := []struct {
		probe string
		want  string
	}{
		{"smuggle-chain", "smuggling/cl.te-chain"},
		{"smuggle", "smuggling/cl.te"},
		{"race", "race/single-packet"},
		{"h2race", "race/h2-last-frame"},
		{"h2-tunnel", "cache/h2-request-tunnel"},
		{"cache-poison", "cache-poison"},
		{"pause-desync", "desync-pause/0cl"},
		{"h2c-smuggle", "h2c-smuggle"},
		{"h2-flow-desync", "h2-flow-desync"},
	}
	for _, tc := range cases {
		j := JobConfig{Name: "x", Target: TargetConfig{Addr: "a:1"}, Probe: tc.probe}
		p, err := buildProbe(&j)
		if err != nil {
			t.Fatal(err)
		}
		if p.Name() != tc.want {
			t.Fatalf("%s probe name = %q, want %q", tc.probe, p.Name(), tc.want)
		}
	}
}

func TestJobSucceededRequiresObjectiveAndReplay(t *testing.T) {
	j := &JobConfig{}
	if jobSucceeded(j, &probe.Result{}, nil) {
		t.Fatal("an empty result counted as success")
	}
	findingOnly := &probe.Result{Findings: []probe.Finding{{
		Kind: "smuggle_confirmed", Confidence: probe.ConfidenceHigh,
	}}}
	if jobSucceeded(j, findingOnly, nil) {
		t.Fatal("a high finding without ReplayPassed counted as success")
	}
	objectiveNoReplay := &probe.Result{Verdict: &probe.Verdict{ObjectiveMet: true}}
	if jobSucceeded(j, objectiveNoReplay, nil) {
		t.Fatal("ObjectiveMet without ReplayPassed counted as success")
	}
	evidenceOnly := &probe.Result{
		Findings: []probe.Finding{{Kind: "smuggled_response_observed", Confidence: probe.ConfidenceHigh}},
		Verdict:  &probe.Verdict{ReplayPassed: true},
	}
	probe.RefreshVerdict(evidenceOnly)
	if jobSucceeded(j, evidenceOnly, nil) {
		t.Fatal("an evidence-only finding counted as an objective")
	}
	replayed := &probe.Result{
		Findings: []probe.Finding{{Kind: "smuggle_confirmed", Confidence: probe.ConfidenceHigh}},
		Verdict:  &probe.Verdict{ReplayPassed: true},
	}
	probe.RefreshVerdict(replayed)
	if !jobSucceeded(j, replayed, nil) {
		t.Fatal("a replayed objective finding did not count as success")
	}
	if jobSucceeded(j, replayed, errors.New("dial failed")) {
		t.Fatal("an error must never count as success")
	}
	j.SuccessContains = "GPOST"
	if !jobSucceeded(j, replayed, nil) {
		t.Fatal("success must not depend on a marker")
	}
}

func TestJobSucceededIgnoresMarker(t *testing.T) {
	j := &JobConfig{SuccessContains: "unrecognized method gpost"}
	res := &probe.Result{Responses: []probe.Response{{
		Status: 403, Headers: []probe.Header{{Key: "X-Error", Value: "Unrecognized method GPOST"}},
	}}}
	if jobSucceeded(j, res, nil) {
		t.Fatal("a marker in a header without a replayed objective counted as success")
	}
	if jobSucceeded(j, nil, errors.New("dial failed")) {
		t.Fatal("an error must never count as success")
	}
	res.Findings = []probe.Finding{{Kind: "smuggle_confirmed", Confidence: probe.ConfidenceHigh}}
	res.Verdict = &probe.Verdict{ReplayPassed: true}
	probe.RefreshVerdict(res)
	if !jobSucceeded(j, res, nil) {
		t.Fatal("a replayed objective must succeed independently of the marker")
	}
}
