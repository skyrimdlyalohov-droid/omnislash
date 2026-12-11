package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

func writeOnlineWeights(t *testing.T, path string, positiveCL int) {
	t.Helper()
	// Exactly two candidate lengths: 5 and 9. One is learned as a clean
	// success, the other as a parser reject, with enough attempts to trigger
	// the exact-cell branch of the online prior.
	positive := fmt.Sprintf(`"cl:%d":{"attempts":4,"successes":4,"ema":1,"sources":["online-audit"]}`, positiveCL)
	negativeCL := 5
	if positiveCL == 5 {
		negativeCL = 9
	}
	negative := fmt.Sprintf(`"cl:%d":{"attempts":4,"successes":0,"ema":0,"sources":["online-audit"]}`, negativeCL)
	payload := fmt.Sprintf(`{"exact_weight":0.8,"min_exact_attempts":2,"global":{%s,%s},"hosts":{},"tech":{}}`, positive, negative)
	if err := os.WriteFile(path, []byte(payload), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestOnlineHotReloadReranksDeclaredLengthsWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	weightsPath := filepath.Join(dir, "learned_weights.json")
	writeOnlineWeights(t, weightsPath, 9)

	cfg := testConfig(testJob())
	cfg.OnlinePaths.WeightsPath = weightsPath
	d, err := New(cfg, &fakeExec{}, nil, &strings.Builder{})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.online.reload(true); err != nil {
		t.Fatal(err)
	}

	job := &JobConfig{
		Target:          TargetConfig{Addr: "lab.test:443", Host: "lab.test", Path: "/"},
		TLS:             "h1",
		Probe:           "smuggle-chain",
		DeclaredLengths: []int{5, 9},
	}
	got := d.applyLearning(job)
	if got.DeclaredLengths[0] != 9 {
		t.Fatalf("initial ranking = %v, want cl:9 first", got.DeclaredLengths)
	}
	if job.DeclaredLengths[0] != 5 {
		t.Fatalf("original job mutated: %v", job.DeclaredLengths)
	}

	// The streaming worker rewrites weights atomically; the daemon notices by
	// mtime/size on its next 500ms poll, with no process restart.
	time.Sleep(10 * time.Millisecond)
	writeOnlineWeights(t, weightsPath, 5)
	if err := d.online.reload(false); err != nil {
		t.Fatal(err)
	}
	got = d.applyLearning(job)
	if got.DeclaredLengths[0] != 5 {
		t.Fatalf("hot-reloaded ranking = %v, want cl:5 first", got.DeclaredLengths)
	}
}

func TestOnlineRankingRefinesDaemonVariantOrder(t *testing.T) {
	d := &Daemon{
		cfg:      *testConfig(),
		learning: NewExperienceStore(""),
		online:   &onlineRuntime{},
	}
	d.learning.Observe(learningRecord("lab.test", "h1", "smuggle-chain", "cl.te", "", false))
	d.learning.Observe(learningRecord("lab.test", "h1", "smuggle-chain", "te.cl", "", true))

	job := &JobConfig{
		Target:  TargetConfig{Addr: "lab.test:443", Host: "lab.test"},
		TLS:     "h1",
		Probe:   "smuggle-chain",
		Variant: "auto",
	}
	got := d.applyLearning(job)
	if got.Variant != "te.cl" {
		t.Fatalf("variant = %q, want daemon experience te.cl", got.Variant)
	}
	if job.Variant != "auto" {
		t.Fatalf("original job mutated: variant = %q", job.Variant)
	}
}

func TestOnlinePriorLoadsMPSPairWeights(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "weights.json")
	data := `{"exact_weight":0.8,"min_exact_attempts":2,"global":{},"hosts":{},"tech":{},"beta":{},"mps_pair_weights":{"chunk_ext|ows":0.75}}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	prior, err := loadOnlinePrior(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := prior.mpsPairWeights()["chunk_ext|ows"]; got != 0.75 {
		t.Fatalf("mps pair weight = %v", got)
	}
}

func TestOnlineLoopScriptUpdatesWeightsAndOffset(t *testing.T) {
	dir := t.TempDir()
	audit := filepath.Join(dir, "audit.jsonl")
	weights := filepath.Join(dir, "weights.json")
	offset := filepath.Join(dir, "offset.json")
	status := filepath.Join(dir, "status.json")
	control := filepath.Join(dir, "control.json")
	if err := os.WriteFile(weights, []byte(`{"global":{},"hosts":{},"tech":{},"examples":0}`), 0o600); err != nil {
		t.Fatal(err)
	}
	record := `{"success":true,"outcome":"Target Response",` +
		`"learning":{"host":"a.test","tls":"h2","mutation":"chunk_ext"},` +
		`"result":{"exchanges":[{"raw":"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\n"}],` +
		`"responses":[{"status":200}]},` +
		`"findings":[{"kind":"h2_cl_confirmed","confidence":"high"}]}`
	if err := os.WriteFile(audit, []byte(record+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	opts := omnislash.DefaultOnlineLoopOptions(repoRoot)
	opts.ScriptPath = filepath.Join(repoRoot, "research", "online_loop.py")
	opts.AuditPath = audit
	opts.WeightsPath = weights
	opts.OffsetPath = offset
	opts.StatusPath = status
	opts.ControlPath = control
	if err := omnislash.RunOnlineLoopOnce(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	prior, err := loadOnlinePrior(weights)
	if err != nil {
		t.Fatal(err)
	}
	if prior.Global["mutation:chunk_ext"].Attempts != 1 {
		t.Fatalf("online cell = %+v", prior.Global["mutation:chunk_ext"])
	}
	rawOffset, err := os.ReadFile(offset)
	if err != nil {
		t.Fatal(err)
	}
	var offsetState map[string]any
	if err := json.Unmarshal(rawOffset, &offsetState); err != nil {
		t.Fatal(err)
	}
	if int(offsetState["offset"].(float64)) <= 0 {
		t.Fatalf("offset = %v", offsetState)
	}
	if _, err := omnislash.ApplyOnlineFeedback(context.Background(), opts, omnislash.UIFeedbackRequest{
		Kind: "confirm", Host: "a.test", Tech: "h2", Finding: "h2_cl_confirmed",
		Features: map[string]string{"mutation:chunk_ext": "1"},
	}); err != nil {
		t.Fatal(err)
	}
}
