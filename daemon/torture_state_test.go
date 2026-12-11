package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

type failingAuditWriter struct {
	calls int
}

func (w *failingAuditWriter) Write(p []byte) (int, error) {
	w.calls++
	return 0, errors.New("audit disk is read-only")
}

func TestTortureCorruptedWeightsPreservePrior(t *testing.T) {
	dir := t.TempDir()
	weights := filepath.Join(dir, "learned_weights.json")
	jobs := filepath.Join(dir, "jobs.json")
	if err := os.WriteFile(weights, []byte(`{
		"exact_weight": 0.8,
		"min_exact_attempts": 2,
		"global": {"probe:smuggle-chain": {"attempts": 4, "successes": 3, "ema": 0.75}},
		"hosts": {}, "tech": {}, "beta": {}, "mps_pair_weights": {}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jobs, []byte(`{"schema":"","jobs":[],"candidates":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &Config{OnlinePaths: OnlineLearningPaths{
		WeightsPath: weights,
		JobsPath:    jobs,
	}}
	d := &Daemon{cfg: *cfg, log: logger}
	runtime := newOnlineRuntime(d, cfg)
	if err := runtime.reload(true); err != nil {
		t.Fatalf("initial reload: %v", err)
	}
	runtime.mu.Lock()
	before := runtime.prior
	runtime.mu.Unlock()
	if before == nil || before.Global["probe:smuggle-chain"].Attempts != 4 {
		t.Fatalf("initial prior = %+v", before)
	}

	// A partial write is exactly what a crashed learner leaves behind.
	if err := os.WriteFile(weights, []byte(`{"global": {"probe:smuggle-chain": `), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runtime.reload(true); err == nil {
		t.Fatal("corrupted weights were accepted")
	}
	runtime.mu.Lock()
	after := runtime.prior
	runtime.mu.Unlock()
	if after != before {
		t.Fatalf("corrupted reload replaced the valid prior: before=%p after=%p", before, after)
	}
	if got := after.Global["probe:smuggle-chain"]; got.Attempts != 4 || got.Successes != 3 {
		t.Fatalf("previous valid cell was mutated: %+v", got)
	}
}

func TestTortureAuditWriteFailureFailsClosed(t *testing.T) {
	writer := &failingAuditWriter{}
	cfg := testConfig(testJob())
	cfg.LogFile = filepath.Join(t.TempDir(), "audit.jsonl")
	cfg.OnlinePaths.WeightsPath = filepath.Join(t.TempDir(), "missing_weights.json")
	d, err := New(cfg, &fakeExec{}, slog.New(slog.NewTextHandler(io.Discard, nil)), writer)
	if err != nil {
		t.Fatal(err)
	}
	out := d.RunOnce(context.Background())
	if len(out) != 1 {
		t.Fatalf("outcomes = %+v, want one", out)
	}
	if out[0].Success {
		t.Fatalf("audit failure was reported as success: %+v", out[0])
	}
	if !errors.Is(out[0].Err, ErrAuditUnavailable) {
		t.Fatalf("error = %v, want ErrAuditUnavailable", out[0].Err)
	}
	if writer.calls == 0 {
		t.Fatal("the failing audit writer was never exercised")
	}
}
