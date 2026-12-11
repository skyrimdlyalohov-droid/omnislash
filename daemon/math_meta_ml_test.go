package daemon

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

// stubMetaMLWeights forces an anomaly without depending on corpus feature
// values. The probe/ package pins exact parity against the real forests.
const stubMetaMLWeights = `{
  "model_manifest": {
    "schema": "omnislash.model-manifest/v1",
    "model_id": "stub",
    "gbdt_sha256": "",
    "iso_sha256": "",
    "gbdt_trees": 1,
    "iso_trees": 1,
    "feature_count": 18,
    "created_at": "deterministic",
    "conformal": {
      "score": "max(gbdt,iso)",
      "alphas": {"0.01": {"alpha": 0.01, "threshold": 0.5, "calibration": 32}},
      "noise_buckets": {"low_max": 0.5, "mid_max": 2.0}
    }
  },
  "gbdt_forest": {
    "base_logit": 10.0,
    "learning_rate": 0.15,
    "trees": [{"leaf": true, "weight": 0.0}]
  },
  "iso_forest": {
    "subsample": 64,
    "sample_size": 64,
    "trees": [{"leaf": true, "height": 0, "size": 64, "split_feat": 0, "split_val": 0.0}]
  }
}`

func TestMetaMLFindingIsAuditedAndExportedAsPoC(t *testing.T) {
	dir := t.TempDir()
	weightsPath := filepath.Join(dir, "weights.json")
	if err := os.WriteFile(weightsPath, []byte(stubMetaMLWeights), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(prefixJob("meta-ml", "ml.example.test:443"))
	cfg.PoCDir = filepath.Join(dir, "poc")
	audit := &bytes.Buffer{}
	d, err := New(cfg, &orderExec{}, nil, audit)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.reloadMetaML(weightsPath); err != nil {
		t.Fatal(err)
	}

	raw := "GET /api/v1/orders HTTP/1.1\r\nHost: ml.example.test\r\n\r\n"
	res := &probe.Result{
		Probe:  "differential-fuzz",
		Target: "ml.example.test:443",
		RawPair: &probe.RawPair{
			Clean: raw, Mutated: raw, Minimal: raw, Mutation: "meta-ml",
		},
		Responses: []probe.Response{{Seq: 1, Status: 200}, {Seq: 2, Status: 400}},
		Math: probe.MathEvidence{
			Statuses:     []int{200, 400},
			FindingKinds: []string{"combined_weak_shift"},
		},
	}

	job := &cfg.Jobs[0]
	d.record(job, 1, res, nil, true)

	telemetry := d.LatestMath()
	if telemetry == nil || !telemetry.MLMetaAnomaly {
		t.Fatalf("meta-ML tag missing from telemetry: %+v", telemetry)
	}
	if telemetry.GBDTProb < 0.75 {
		t.Errorf("gbdt_prob = %.6f, want >= 0.75", telemetry.GBDTProb)
	}
	if telemetry.ISOAnomalyScore <= 0 || telemetry.ISOAnomalyScore > 1 {
		t.Errorf("iso_anomaly_score = %.6f, want in (0,1]", telemetry.ISOAnomalyScore)
	}
	if telemetry.W2Source == "location_shift" {
		t.Fatal("test evidence must not be quarantined as a location shift")
	}

	var tagged bool
	for _, finding := range res.Findings {
		if finding.Kind == "ml_meta_anomaly" {
			tagged = true
			if finding.Score < 0.5 {
				t.Errorf("ml_meta_anomaly score = %.6f, want >= 0.5", finding.Score)
			}
			if !strings.Contains(finding.Detail, "gbdt=") || !strings.Contains(finding.Detail, "iso=") {
				t.Errorf("finding detail has no scores: %q", finding.Detail)
			}
		}
	}
	if !tagged {
		t.Fatalf("ml_meta_anomaly finding missing: %+v", res.Findings)
	}

	var envelope struct {
		MathTelemetry *omnislash.MathTelemetry `json:"math_telemetry"`
		Findings      []probe.Finding          `json:"findings"`
	}
	if err := json.Unmarshal(audit.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.MathTelemetry == nil || !envelope.MathTelemetry.MLMetaAnomaly {
		t.Fatalf("audit line lost meta-ML telemetry: %s", audit.String())
	}
	var audited bool
	for _, finding := range envelope.Findings {
		if finding.Kind == "ml_meta_anomaly" {
			audited = true
		}
	}
	if !audited {
		t.Fatalf("audit line lost ml_meta_anomaly finding: %s", audit.String())
	}

	d.maybeExportPoC(job, res)
	files, err := filepath.Glob(filepath.Join(cfg.PoCDir, "*.http"))
	if err != nil || len(files) != 1 {
		t.Fatalf("PoC files = %v, err=%v, want one", files, err)
	}
	body, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, want := range []string{
		"# finding=ml_meta_anomaly",
		"# shift=GBDT/Isolation Forest crossed the meta-ML anomaly threshold",
		raw,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("PoC missing %q:\n%s", want, text)
		}
	}
}

// TestMetaMLFailedConformalPassIsNotExported keeps the fail-closed gate: a
// forced-anomalous score above an impossible conformal threshold must not
// create a finding or a PoC file.
func TestMetaMLFailedConformalPassIsNotExported(t *testing.T) {
	dir := t.TempDir()
	weightsPath := filepath.Join(dir, "weights.json")
	stub := strings.Replace(stubMetaMLWeights, `"threshold": 0.5`, `"threshold": 2.0`, 1)
	if err := os.WriteFile(weightsPath, []byte(stub), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(prefixJob("meta-ml-quiet", "ml.example.test:443"))
	cfg.PoCDir = filepath.Join(dir, "poc")
	d, err := New(cfg, &orderExec{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.reloadMetaML(weightsPath); err != nil {
		t.Fatal(err)
	}

	clean := []float64{1, 1, 1, 1, 1, 1, 1, 1}
	shifted := []float64{50, 50, 50, 50, 50, 50, 50, 50}
	res := &probe.Result{
		Probe: "differential-fuzz",
		RawPair: &probe.RawPair{
			Clean: "GET / HTTP/1.1\r\nHost: ml.example.test\r\n\r\n",
		},
		Math: probe.MathEvidence{
			CleanResiduals: clean, MutResiduals: shifted,
			Statuses: []int{200, 200},
		},
	}

	report := d.observeMath(&cfg.Jobs[0], res)
	if report.W2Source != "location_shift" {
		t.Fatalf("W2Source = %q, want location_shift", report.W2Source)
	}
	if report.GBDTProb < 0.75 {
		t.Fatalf("stub model did not fire: %+v", report)
	}
	if report.MLMetaAnomaly {
		t.Fatalf("failed conformal pass must suppress the meta-ML tag: %+v", report)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("location shift was promoted: %+v", res.Findings)
	}
	d.maybeExportPoC(&cfg.Jobs[0], res)
	if files, _ := filepath.Glob(filepath.Join(cfg.PoCDir, "*.http")); len(files) != 0 {
		t.Fatalf("failed conformal pass wrote %v", files)
	}
}

func TestDaemonExposesIncompatibleModelStatus(t *testing.T) {
	dir := t.TempDir()
	weightsPath := filepath.Join(dir, "weights.json")
	doc := `{
  "gbdt_forest": {"base_logit": 0, "learning_rate": 0.15, "trees": [{"leaf": true, "weight": 0}]},
  "iso_forest": {"subsample": 1, "sample_size": 1, "trees": [{"leaf": true, "height": 0, "size": 1}]},
  "model_manifest": {"schema": "omnislash.model-manifest/v1", "model_id": "bad",
    "gbdt_trees": 1, "iso_trees": 1, "feature_count": 17}
}`
	if err := os.WriteFile(weightsPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(prefixJob("meta-ml-status", "ml.example.test:443"))
	d, err := New(cfg, &orderExec{}, nil, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.reloadMetaML(weightsPath); err != nil {
		t.Fatal(err)
	}
	summary, ok := d.ModelStatus().(map[string]any)
	if !ok {
		t.Fatalf("status type = %T", d.ModelStatus())
	}
	if summary["status"] != string(probe.ModelStatusNeutralIncompatible) {
		t.Fatalf("status = %v", summary["status"])
	}
	if summary["model_id"] != "bad" {
		t.Fatalf("model_id = %v", summary["model_id"])
	}
}
