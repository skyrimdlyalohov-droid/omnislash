package probe

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

const (
	defaultGBDTLearningRate = 0.15
	defaultISOSubsample     = 64
	eulerGamma              = 0.5772156649
	metaMLFeatureCount      = 18
	modelManifestSchema     = "omnislash.model-manifest/v1"
)

// ModelStatus is the explicit load state of the meta-ML forest pair. An
// incompatible model is never silently scored: the loader keeps neutral scores
// and exposes the reason to the daemon and /stats.
type ModelStatus string

const (
	ModelStatusLoaded              ModelStatus = "loaded"
	ModelStatusNeutralMissing      ModelStatus = "neutral_missing"
	ModelStatusNeutralIncompatible ModelStatus = "neutral_incompatible"
)

// ModelManifest mirrors research/meta_ml.py build_model_manifest. It carries
// integrity and feature-contract metadata only, never training data.
type ModelManifest struct {
	Schema       string             `json:"schema"`
	ModelID      string             `json:"model_id"`
	GBDTSHA256   string             `json:"gbdt_sha256"`
	ISOSHA256    string             `json:"iso_sha256"`
	GBDTTrees    int                `json:"gbdt_trees"`
	ISOTrees     int                `json:"iso_trees"`
	FeatureCount int                `json:"feature_count"`
	FeatureNames []string           `json:"feature_names"`
	CreatedAt    string             `json:"created_at"`
	Conformal    *ConformalManifest `json:"conformal,omitempty"`
}

// ConformalManifest is the Python-side SplitConformal document: a score name
// plus per-alpha quantiles.
type ConformalManifest struct {
	Score        string                                   `json:"score,omitempty"`
	Alphas       map[string]ConformalThreshold            `json:"alphas,omitempty"`
	NoiseBuckets *NoiseBuckets                            `json:"noise_buckets,omitempty"`
	Strata       map[string]map[string]ConformalThreshold `json:"strata,omitempty"`
}

// NoiseBuckets are the Mondrian edges shared with research/meta_ml.py.
type NoiseBuckets struct {
	LowMax float64 `json:"low_max"`
	MidMax float64 `json:"mid_max"`
}

// ConformalThreshold is one Split-Conformal calibration quantile. A nil
// Threshold means the manifest was written without calibration and inference
// must keep the pre-conformal behaviour.
type ConformalThreshold struct {
	Alpha       float64  `json:"alpha"`
	Threshold   *float64 `json:"threshold"`
	Calibration int      `json:"calibration"`
}

// MetaMLResult holds the computed meta-ML scores.
type MetaMLResult struct {
	GBDTProb           float64 `json:"gbdt_prob"`
	ISOAnomaly         float64 `json:"iso_anomaly_score"`
	IsAnomaly          bool    `json:"is_anomaly"`
	ConformalAlpha     float64 `json:"conformal_alpha,omitempty"`
	ConformalThreshold float64 `json:"conformal_threshold,omitempty"`
	ConformalPass      bool    `json:"conformal_pass,omitempty"`
}

// gbdtNode is one explicitly serialised CART node. Splits and leaf weights are
// read verbatim from the python trainer: Go never retrains and never guesses a
// tree shape.
type gbdtNode struct {
	Leaf      bool      `json:"leaf"`
	Weight    float64   `json:"weight"`
	Feature   int       `json:"feature"`
	Threshold float64   `json:"threshold"`
	Left      *gbdtNode `json:"left"`
	Right     *gbdtNode `json:"right"`
}

type gbdtForest struct {
	BaseLogit float64
	LR        float64
	Trees     []*gbdtNode
}

type gbdtForestData struct {
	BaseLogit    float64     `json:"base_logit"`
	LearningRate *float64    `json:"learning_rate"`
	Trees        []*gbdtNode `json:"trees"`
}

// isoNode is one isolation-tree node. The leaf subtree size is required by the
// Lund path-length correction, so it is stored explicitly beside the split.
type isoNode struct {
	Leaf      bool     `json:"leaf"`
	Height    int      `json:"height"`
	Size      int      `json:"size"`
	SplitFeat int      `json:"split_feat"`
	SplitVal  float64  `json:"split_val"`
	Left      *isoNode `json:"left"`
	Right     *isoNode `json:"right"`
}

type isoForest struct {
	SampleSize int
	Trees      []*isoNode
}

type isoForestData struct {
	Subsample  int        `json:"subsample"`
	SampleSize *int       `json:"sample_size"`
	Trees      []*isoNode `json:"trees"`
}

// MetaML is the Go mirror of research/meta_ml.py. It loads the exact trees
// produced by the python trainer and evaluates the same 18-feature telemetry.
type MetaML struct {
	gbdt     *gbdtForest
	iso      *isoForest
	status   ModelStatus
	manifest *ModelManifest
	note     string
}

// Status reports the explicit load state of the forest pair.
func (m *MetaML) Status() ModelStatus {
	if m == nil || m.status == "" {
		return ModelStatusNeutralMissing
	}
	return m.status
}

// Manifest returns a copy of the integrity manifest, if one was present.
func (m *MetaML) Manifest() *ModelManifest {
	if m == nil || m.manifest == nil {
		return nil
	}
	copy := *m.manifest
	copy.FeatureNames = append([]string(nil), m.manifest.FeatureNames...)
	return &copy
}

// Summary is the score-only view exposed on /stats. It never includes trees or
// raw telemetry.
func (m *MetaML) Summary() map[string]any {
	status := m.Status()
	summary := map[string]any{"status": string(status)}
	if m != nil && m.note != "" {
		summary["note"] = m.note
	}
	if manifest := m.Manifest(); manifest != nil {
		summary["schema"] = manifest.Schema
		summary["model_id"] = manifest.ModelID
		summary["gbdt_trees"] = manifest.GBDTTrees
		summary["iso_trees"] = manifest.ISOTrees
		summary["feature_count"] = manifest.FeatureCount
		summary["created_at"] = manifest.CreatedAt
		if manifest.Conformal != nil {
			if entry, ok := manifest.Conformal.Alphas["0.01"]; ok && entry.Threshold != nil {
				summary["conformal_alpha"] = entry.Alpha
				summary["conformal_threshold"] = *entry.Threshold
			}
		}
	}
	return summary
}

// NewMetaML loads gbdt_forest and iso_forest from a learned-weights document.
// A missing file is a valid neutral state (no tag, ISO score 0.5) so a daemon
// can start before the trainer has ever run. A malformed file is an error.
func NewMetaML(weightsPath string) (*MetaML, error) {
	if weightsPath == "" {
		weightsPath = "state/learned_weights.json"
	}
	resolved, err := resolveWeightsPath(weightsPath)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		if os.IsNotExist(err) {
			return &MetaML{status: ModelStatusNeutralMissing, note: "weights file missing"}, nil
		}
		return nil, fmt.Errorf("read meta-ML weights: %w", err)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse meta-ML weights: %w", err)
	}
	m := &MetaML{status: ModelStatusNeutralMissing, note: "forest pair missing"}
	if encoded, ok := raw["model_manifest"]; ok {
		var manifest ModelManifest
		if err := json.Unmarshal(encoded, &manifest); err != nil {
			return nil, fmt.Errorf("parse model_manifest: %w", err)
		}
		m.manifest = &manifest
	}
	if encoded, ok := raw["gbdt_forest"]; ok {
		forest, err := parseGBDTForest(encoded)
		if err != nil {
			return nil, fmt.Errorf("parse gbdt_forest: %w", err)
		}
		m.gbdt = forest
	}
	if encoded, ok := raw["iso_forest"]; ok {
		forest, err := parseISOForest(encoded)
		if err != nil {
			return nil, fmt.Errorf("parse iso_forest: %w", err)
		}
		m.iso = forest
	}
	m.applyStatus()
	return m, nil
}

// applyStatus validates the manifest against the parsed forests. Legacy files
// without a manifest still load (the committed warmup predates the manifest),
// but a present-and-mismatched manifest fails closed to neutral scores.
func (m *MetaML) applyStatus() {
	if m.gbdt == nil || m.iso == nil {
		m.status = ModelStatusNeutralMissing
		m.note = "forest pair missing"
		return
	}
	if m.manifest == nil {
		m.status = ModelStatusLoaded
		m.note = "legacy model without manifest"
		return
	}
	manifest := m.manifest
	switch {
	case manifest.Schema != modelManifestSchema:
		m.neutralise("manifest schema mismatch")
	case manifest.FeatureCount != metaMLFeatureCount:
		m.neutralise("manifest feature_count mismatch")
	case manifest.GBDTTrees != len(m.gbdt.Trees):
		m.neutralise("manifest gbdt_trees mismatch")
	case manifest.ISOTrees != len(m.iso.Trees):
		m.neutralise("manifest iso_trees mismatch")
	default:
		m.status = ModelStatusLoaded
		m.note = ""
	}
}

func (m *MetaML) neutralise(reason string) {
	m.gbdt = nil
	m.iso = nil
	m.status = ModelStatusNeutralIncompatible
	m.note = reason
}

// resolveWeightsPath lets package tests run from any package directory while
// the daemon still honours the configured absolute path first.
func resolveWeightsPath(path string) (string, error) {
	if filepath.IsAbs(path) {
		return path, nil
	}
	if _, err := os.Stat(path); err == nil {
		return path, nil
	}
	dir, err := os.Getwd()
	if err != nil {
		return path, nil
	}
	for {
		dir = filepath.Dir(dir)
		candidate := filepath.Join(dir, path)
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
		if parent := filepath.Dir(dir); parent == dir {
			break
		}
	}
	return path, nil
}

func parseGBDTForest(encoded json.RawMessage) (*gbdtForest, error) {
	var data gbdtForestData
	if err := json.Unmarshal(encoded, &data); err != nil {
		return nil, err
	}
	lr := defaultGBDTLearningRate
	if data.LearningRate != nil {
		lr = *data.LearningRate
	}
	return &gbdtForest{
		BaseLogit: data.BaseLogit,
		LR:        lr,
		Trees:     data.Trees,
	}, nil
}

func parseISOForest(encoded json.RawMessage) (*isoForest, error) {
	var data isoForestData
	if err := json.Unmarshal(encoded, &data); err != nil {
		return nil, err
	}
	sample := data.Subsample
	if data.SampleSize != nil {
		sample = *data.SampleSize
	}
	if sample <= 0 {
		sample = defaultISOSubsample
	}
	return &isoForest{SampleSize: sample, Trees: data.Trees}, nil
}

// sigmoid mirrors python's numerically stable `_sigmoid`, including the
// >= 0 branch, so the last bit agrees to 1e-6.
func sigmoid(value float64) float64 {
	if value >= 0 {
		return 1.0 / (1.0 + math.Exp(-value))
	}
	expValue := math.Exp(value)
	return expValue / (1.0 + expValue)
}

// cScale is the Lund size-correction constant used by the isolation forest.
func cScale(n int) float64 {
	if n < 2 {
		return 1.0
	}
	value := 2.0*(math.Log(float64(n-1))+eulerGamma) - (2.0 * float64(n-1) / float64(n))
	if value > 0 {
		return value
	}
	return 1.0
}

func (f *gbdtForest) predict(x []float64) float64 {
	logit := f.BaseLogit
	for _, tree := range f.Trees {
		logit += f.LR * gbdtLeafWeight(tree, x)
	}
	return sigmoid(logit)
}

// gbdtLeafWeight follows the explicit left/right branches. A malformed node is
// treated as a zero-weight leaf, matching python's defensive `_leaf_for`.
func gbdtLeafWeight(node *gbdtNode, x []float64) float64 {
	for node != nil && !node.Leaf {
		if node.Left == nil || node.Right == nil ||
			node.Feature < 0 || node.Feature >= len(x) {
			return 0
		}
		if x[node.Feature] <= node.Threshold {
			node = node.Left
		} else {
			node = node.Right
		}
	}
	if node == nil {
		return 0
	}
	return node.Weight
}

func (f *isoForest) pathLength(tree *isoNode, x []float64) float64 {
	node := tree
	depth := 0
	for node != nil && !node.Leaf && node.Left != nil && node.Right != nil {
		value := 0.0
		if node.SplitFeat >= 0 && node.SplitFeat < len(x) {
			value = x[node.SplitFeat]
		}
		if value <= node.SplitVal {
			node = node.Left
		} else {
			node = node.Right
		}
		depth++
	}
	length := float64(depth)
	if node != nil && node.Size > 1 {
		length += cScale(node.Size)
	}
	return length
}

func (f *isoForest) anomalyScore(x []float64) float64 {
	if len(f.Trees) == 0 {
		return 0.5
	}
	total := 0.0
	for _, tree := range f.Trees {
		total += f.pathLength(tree, x)
	}
	avg := total / float64(len(f.Trees))
	score := math.Pow(2.0, -avg/cScale(f.SampleSize))
	if math.IsNaN(score) || score < 0 {
		return 0
	}
	if score > 1 {
		return 1
	}
	return score
}

// Run computes gbdt_prob and iso_anomaly_score for the given MathTelemetry.
// A calibrated manifest is authoritative: the raw tag (gbdt_prob >= 0.75 OR
// iso_anomaly_score >= 0.70) becomes a finding only when the Mondrian
// conformal stratum agrees. Legacy, unconformal models keep the historical
// location_shift quarantine; a calibrated model deliberately allows a
// location-dominant blind timing shift, because that is the case the ML layer
// is meant to corroborate.
func (m *MetaML) Run(telemetry *omnislash.MathTelemetry) *MetaMLResult {
	result := &MetaMLResult{ISOAnomaly: 0.5}
	if telemetry == nil {
		return result
	}
	if m != nil && m.gbdt != nil {
		result.GBDTProb = m.gbdt.predict(extractFeatures(telemetry))
	}
	if m != nil && m.iso != nil {
		result.ISOAnomaly = m.iso.anomalyScore(extractFeatures(telemetry))
	}
	rawAnomaly := result.GBDTProb >= 0.75 || result.ISOAnomaly >= 0.70
	result.IsAnomaly = rawAnomaly
	if entry, ok := conformalEntry(m, telemetry); ok && entry.Threshold != nil {
		score := math.Max(result.GBDTProb, result.ISOAnomaly)
		result.ConformalAlpha = entry.Alpha
		result.ConformalThreshold = *entry.Threshold
		// Strict comparison avoids a discrete GBDT leaf tying the quantile and
		// turning every clean jitter sample into a conformal pass.
		result.ConformalPass = score > result.ConformalThreshold
		// A calibrated manifest is authoritative: the raw model tag only
		// becomes a finding when the Mondrian stratum agrees.
		result.IsAnomaly = rawAnomaly && result.ConformalPass
	} else if telemetry.W2Source == "location_shift" {
		// Legacy models without a conformal manifest retain the old
		// quarantine: an uncalibrated location shift must not be promoted.
		result.IsAnomaly = false
	}
	return result
}

func conformalEntry(m *MetaML, telemetry *omnislash.MathTelemetry) (ConformalThreshold, bool) {
	if m == nil || m.manifest == nil || m.manifest.Conformal == nil || telemetry == nil {
		return ConformalThreshold{}, false
	}
	manifest := m.manifest.Conformal
	thresholds := manifest.Alphas
	if manifest.NoiseBuckets != nil && len(manifest.Strata) > 0 {
		noise := math.Max(telemetry.W2ScaleMS, math.Max(0, telemetry.CUSUMScore)*5.0)
		bucket := "high"
		switch {
		case noise <= manifest.NoiseBuckets.LowMax:
			bucket = "low"
		case noise <= manifest.NoiseBuckets.MidMax:
			bucket = "mid"
		}
		if selected, ok := manifest.Strata[bucket]; ok && len(selected) > 0 {
			thresholds = selected
		}
	}
	entry, ok := thresholds["0.01"]
	return entry, ok
}

// extractFeatures maps the 18 MathTelemetry fields to the canonical feature
// vector declared by research/meta_ml.py FEATURE_NAMES.
func extractFeatures(t *omnislash.MathTelemetry) []float64 {
	return []float64{
		t.CUSUMScore,
		t.HInfBaselineMS,
		float64(t.AnytimeCSStoppedAtStep),
		t.W2LocationMS,
		t.W2ScaleMS,
		t.W2ShapeScore,
		t.MDLDeltaBits,
		t.BDMScore,
		t.JSDTokens,
		t.MahalanobisD,
		t.GrangerFStat,
		t.KoopmanPeriodMS,
		float64(t.TDABeta0),
		float64(t.TDABeta1),
		t.TDAMaxPersistence,
		t.ACLOracleScore,
		t.BellCHSHS,
		float64(t.KripkeCountermodels),
	}
}
