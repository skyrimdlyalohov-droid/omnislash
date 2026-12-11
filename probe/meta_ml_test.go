package probe

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

const metaMLWeightsPath = "../state/learned_weights.json"

func metaMLTelemetry(source string, anomalous bool) *omnislash.MathTelemetry {
	t := &omnislash.MathTelemetry{
		CUSUMScore:             0.6,
		HInfBaselineMS:         120.0,
		AnytimeCSStoppedAtStep: 3,
		W2LocationMS:           42.0,
		W2ScaleMS:              2.5,
		W2ShapeScore:           1.4,
		MDLDeltaBits:           18.0,
		BDMScore:               2.0,
		JSDTokens:              11.0,
		MahalanobisD:           8.0,
		GrangerFStat:           25.0,
		KoopmanPeriodMS:        500.0,
		TDABeta0:               7,
		TDABeta1:               6,
		TDAMaxPersistence:      4.0,
		ACLOracleScore:         1.6,
		BellCHSHS:              3.5,
		KripkeCountermodels:    12,
		W2Source:               source,
	}
	if anomalous {
		// Real blind-timing-desync scale from honest_field_bench: HInf ~57 ms,
		// W2 location ~70 ms, scale ~6 ms, shape ~0.01, CUSUM ~0.2.
		t.CUSUMScore = 0.2
		t.HInfBaselineMS = 57.0
		t.AnytimeCSStoppedAtStep = 1
		t.W2LocationMS = 70.0
		t.W2ScaleMS = 6.0
		t.W2ShapeScore = 0.01
		t.MDLDeltaBits = 512.0
		t.BDMScore = 0.15
		t.JSDTokens = 0.52
		t.MahalanobisD = 10.0
		t.GrangerFStat = 1.0
		t.KoopmanPeriodMS = 20.0
		t.TDABeta0 = 0
		t.TDABeta1 = 0
		t.TDAMaxPersistence = 0.0
		t.ACLOracleScore = 0.1
		t.BellCHSHS = 0.0
		t.KripkeCountermodels = 0
	}
	return t
}

func requireMetaMLScores(t *testing.T, m *MetaML, telemetry *omnislash.MathTelemetry,
	wantGBDT, wantISO float64, wantAnomaly bool) {
	t.Helper()
	got := m.Run(telemetry)
	if math.Abs(got.GBDTProb-wantGBDT) > 1e-6 {
		t.Errorf("gbdt_prob = %.12f, want %.12f", got.GBDTProb, wantGBDT)
	}
	if math.Abs(got.ISOAnomaly-wantISO) > 1e-6 {
		t.Errorf("iso_anomaly_score = %.12f, want %.12f", got.ISOAnomaly, wantISO)
	}
	if got.IsAnomaly != wantAnomaly {
		t.Errorf("is_anomaly = %t, want %t (gbdt=%.6f iso=%.6f)",
			got.IsAnomaly, wantAnomaly, got.GBDTProb, got.ISOAnomaly)
	}
}

// TestMetaMLParityWithPython pins Go inference to the deterministic values
// produced by research/meta_ml.py for the committed forests. Expected values
// are computed once by the python trainer and never recomputed in Go.
func TestMetaMLParityWithPython(t *testing.T) {
	m, err := NewMetaML(metaMLWeightsPath)
	if err != nil {
		t.Fatal(err)
	}
	if m.gbdt == nil || len(m.gbdt.Trees) != 14 {
		t.Fatalf("GBDT trees = %d, want 14", treeCount(m.gbdt))
	}
	if m.iso == nil || len(m.iso.Trees) != 32 {
		t.Fatalf("ISO trees = %d, want 32", treeCountISO(m.iso))
	}
	requireMetaMLScores(t, m, metaMLTelemetry("backend_tail", false),
		0.032325202154, 0.658493011796, false)
	// The retrained model on real blind-timing scales crosses the calibrated
	// Mondrian threshold; this is the production meta-ML signal.
	requireMetaMLScores(t, m, metaMLTelemetry("backend_tail", true),
		0.911812478938, 0.468267943290, true)
}

func treeCount(f *gbdtForest) int {
	if f == nil {
		return 0
	}
	return len(f.Trees)
}

func treeCountISO(f *isoForest) int {
	if f == nil {
		return 0
	}
	return len(f.Trees)
}

// TestMetaMLLocationShiftWithCalibratedManifestIsPromoted proves the new
// contract: a calibrated conformal manifest is authoritative and a real
// location-dominant blind delay is allowed to corroborate the W2 verdict.
// Legacy unconformal models keep the old quarantine.
func TestMetaMLLocationShiftWithCalibratedManifestIsPromoted(t *testing.T) {
	m, err := NewMetaML(metaMLWeightsPath)
	if err != nil {
		t.Fatal(err)
	}
	requireMetaMLScores(t, m, metaMLTelemetry("location_shift", true),
		0.911812478938, 0.468267943290, true)
}

// TestMetaMLMissingWeightsIsNeutral proves the daemon can start before the
// python trainer has produced a state file.
func TestMetaMLMissingWeightsIsNeutral(t *testing.T) {
	m, err := NewMetaML(t.TempDir() + "/missing.json")
	if err != nil {
		t.Fatal(err)
	}
	requireMetaMLScores(t, m, metaMLTelemetry("backend_tail", true), 0, 0.5, false)
}

func BenchmarkMetaML(b *testing.B) {
	m, err := NewMetaML(metaMLWeightsPath)
	if err != nil {
		b.Fatal(err)
	}
	telemetry := metaMLTelemetry("backend_tail", true)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.Run(telemetry)
	}
}

func writeMetaMLWeights(t *testing.T, manifest map[string]any) string {
	t.Helper()
	gbdt := map[string]any{
		"base_logit":    0.0,
		"learning_rate": 0.15,
		"trees":         []any{map[string]any{"leaf": true, "weight": 0.0}},
	}
	iso := map[string]any{
		"subsample":   1,
		"sample_size": 1,
		"trees":       []any{map[string]any{"leaf": true, "height": 0, "size": 1}},
	}
	doc := map[string]any{"gbdt_forest": gbdt, "iso_forest": iso}
	if manifest != nil {
		doc["model_manifest"] = manifest
	}
	path := filepath.Join(t.TempDir(), "weights.json")
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func validManifest() map[string]any {
	return map[string]any{
		"schema":        modelManifestSchema,
		"model_id":      "test-model",
		"gbdt_trees":    1,
		"iso_trees":     1,
		"feature_count": metaMLFeatureCount,
		"created_at":    "2026-01-01T00:00:00Z",
	}
}

func TestMetaMLLoadsCompatibleManifest(t *testing.T) {
	m, err := NewMetaML(writeMetaMLWeights(t, validManifest()))
	if err != nil {
		t.Fatal(err)
	}
	if m.Status() != ModelStatusLoaded {
		t.Fatalf("status = %s (%s)", m.Status(), m.note)
	}
	if m.Manifest() == nil || m.Manifest().ModelID != "test-model" {
		t.Fatalf("manifest = %+v", m.Manifest())
	}
}

func TestMetaMLLegacyWeightsWithoutManifestStillLoad(t *testing.T) {
	m, err := NewMetaML(writeMetaMLWeights(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if m.Status() != ModelStatusLoaded {
		t.Fatalf("status = %s", m.Status())
	}
	if m.gbdt == nil || m.iso == nil {
		t.Fatal("legacy forests were not loaded")
	}
}

func TestMetaMLIncompatibleManifestFailsClosed(t *testing.T) {
	manifest := validManifest()
	manifest["feature_count"] = metaMLFeatureCount - 1
	m, err := NewMetaML(writeMetaMLWeights(t, manifest))
	if err != nil {
		t.Fatal(err)
	}
	if m.Status() != ModelStatusNeutralIncompatible {
		t.Fatalf("status = %s", m.Status())
	}
	requireMetaMLScores(t, m, metaMLTelemetry("backend_tail", true), 0, 0.5, false)
	if summary := m.Summary(); summary["status"] != string(ModelStatusNeutralIncompatible) {
		t.Fatalf("summary = %+v", summary)
	}
}

func TestMetaMLTreeCountMismatchFailsClosed(t *testing.T) {
	manifest := validManifest()
	manifest["gbdt_trees"] = 2
	m, err := NewMetaML(writeMetaMLWeights(t, manifest))
	if err != nil {
		t.Fatal(err)
	}
	if m.Status() != ModelStatusNeutralIncompatible {
		t.Fatalf("status = %s", m.Status())
	}
}

func TestMetaMLMissingFileStatus(t *testing.T) {
	m, err := NewMetaML(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Status() != ModelStatusNeutralMissing {
		t.Fatalf("status = %s", m.Status())
	}
}

func TestMetaMLConformalFlagAndLegacyFallback(t *testing.T) {
	threshold := 0.20
	model := &MetaML{manifest: &ModelManifest{Conformal: &ConformalManifest{
		Alphas: map[string]ConformalThreshold{
			"0.01": {Alpha: 0.01, Threshold: &threshold, Calibration: 16},
		},
	}}}
	result := model.Run(&omnislash.MathTelemetry{})
	if result.ConformalAlpha != 0.01 || result.ConformalThreshold != 0.20 || !result.ConformalPass {
		t.Fatalf("conformal result = %+v, want pass at alpha 0.01", result)
	}
	legacy := &MetaML{}
	result = legacy.Run(&omnislash.MathTelemetry{})
	if result.ConformalPass || result.ConformalAlpha != 0 {
		t.Fatalf("legacy manifest must keep pre-conformal behavior: %+v", result)
	}
}

func TestMetaMLMondrianStrataAndStrictTie(t *testing.T) {
	low := 0.40
	high := 0.90
	model := &MetaML{manifest: &ModelManifest{Conformal: &ConformalManifest{
		Alphas: map[string]ConformalThreshold{
			"0.01": {Alpha: 0.01, Threshold: &high, Calibration: 10},
		},
		NoiseBuckets: &NoiseBuckets{LowMax: 0.5, MidMax: 2.0},
		Strata: map[string]map[string]ConformalThreshold{
			"low":  {"0.01": {Alpha: 0.01, Threshold: &low, Calibration: 10}},
			"high": {"0.01": {Alpha: 0.01, Threshold: &high, Calibration: 10}},
		},
	}}}
	lowResult := model.Run(&omnislash.MathTelemetry{W2ScaleMS: 0.1})
	if !lowResult.ConformalPass || lowResult.ConformalThreshold != low {
		t.Fatalf("low stratum result = %+v", lowResult)
	}
	highResult := model.Run(&omnislash.MathTelemetry{W2ScaleMS: 7.0})
	if highResult.ConformalPass || highResult.ConformalThreshold != high {
		t.Fatalf("high stratum result = %+v", highResult)
	}
	tie := 0.5
	tieModel := &MetaML{manifest: &ModelManifest{Conformal: &ConformalManifest{
		Alphas: map[string]ConformalThreshold{"0.01": {Alpha: 0.01, Threshold: &tie}},
	}}}
	if tieModel.Run(&omnislash.MathTelemetry{}).ConformalPass {
		t.Fatal("an exact quantile tie must not be a conformal pass")
	}
}

func TestMetaMLConformalGatesRawAnomaly(t *testing.T) {
	high := 0.999
	model := &MetaML{
		gbdt: &gbdtForest{BaseLogit: 5, LR: 1, Trees: []*gbdtNode{{Leaf: true, Weight: 1}}},
		manifest: &ModelManifest{Conformal: &ConformalManifest{
			Alphas: map[string]ConformalThreshold{"0.01": {Alpha: 0.01, Threshold: &high}},
		}},
	}
	result := model.Run(&omnislash.MathTelemetry{})
	if result.GBDTProb < 0.99 {
		t.Fatalf("gbdt fixture = %.4f", result.GBDTProb)
	}
	if result.IsAnomaly {
		t.Fatalf("raw anomaly was not gated by conformal: %+v", result)
	}
}
