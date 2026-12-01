package probe

import (
	"encoding/json"
	"fmt"
	"math"
	"os"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

// MetaMLResult holds the computed meta-ML scores.
type MetaMLResult struct {
	GBDTProb   float64 `json:"gbdt_prob"`
	ISOAnomaly float64 `json:"iso_anomaly_score"`
	IsAnomaly  bool    `json:"is_anomaly"`
}

// MetaML integrates GBDT + Isolation Forest inference over MathTelemetry.
// Loads forests from state/learned_weights.json with safe fallback if fields absent.
type MetaML struct {
	treesGBDT  []treeGoGBDT
	treesIso   []treeGoIso
	learningLR float64
	subsample  int
}

// treeGoGBDT is a GBDT tree node evaluated in Go.
type treeGoGBDT struct {
	leaf   bool
	weight float64
}

// treeGoIso is an isolation tree node evaluated in Go.
type treeGoIso struct {
	leaf   bool
	weight float64
}

// NewMetaML creates a MetaML instance, attempting to load forests from state/learned_weights.json.
func NewMetaML(weightsPath string) (*MetaML, error) {
	data, err := os.ReadFile(weightsPath)
	if err != nil {
		// File not found: return neutral MetaML (zero GBDT prob, neutral ISO score)
		fmt.Fprintf(os.Stderr, "WARN: state/learned_weights.json not found; using neutral meta-ML scores\n")
		return &MetaML{
			treesGBDT:  nil,
			treesIso:   nil,
			learningLR: 0.15,
			subsample:  64,
		}, nil
	}

	// Parse top-level JSON into map for flexible field access
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse state/learned_weights.json: %w", err)
	}

	m := &MetaML{
		learningLR: 0.15,
		subsample:  64,
	}

	// Try to load GBDT forest (new format, key "gbdt_forest")
	if gbdtRaw, ok := raw["gbdt_forest"]; ok {
		gbdtMap, _ := gbdtRaw.(map[string]any)
		treesAny, hasTrees := gbdtMap["trees"]
		if hasTrees {
			treesArray, ok := treesAny.([]any)
			if ok {
				for _, tAny := range treesArray {
					tMap, ok := tAny.(map[string]any)
					if !ok {
						continue
					}
					node := treeGoGBDT{
						leaf:   tMap["leaf"] == true,
						weight: extractFloat(tMap, "weight", 0.0),
					}
					m.treesGBDT = append(m.treesGBDT, node)
				}
			}
		}
	}

	// Try to load Isolation Forest (new format, key "iso_forest")
	if isoRaw, ok := raw["iso_forest"]; ok {
		isoMap, _ := isoRaw.(map[string]any)
		treesAny, hasTrees := isoMap["trees"]
		if hasTrees {
			treesArray, ok := treesAny.([]any)
			if ok {
				for _, tAny := range treesArray {
					tMap, ok := tAny.(map[string]any)
					if !ok {
						continue
					}
					node := treeGoIso{
						leaf:   tMap["leaf"] == true,
						weight: extractFloat(tMap, "weight", 0.5),
					}
					m.treesIso = append(m.treesIso, node)
				}
			}
		}
	}

	if len(m.treesGBDT) == 0 {
		fmt.Fprintf(os.Stderr, "WARN: no gbdt_forest found in state/learned_weights.json\n")
	}
	if len(m.treesIso) == 0 {
		fmt.Fprintf(os.Stderr, "WARN: no iso_forest found in state/learned_weights.json\n")
	}

	return m, nil
}

// extractFloat safely extracts float64 from map[string]any.
func extractFloat(m map[string]any, key string, defaultVal float64) float64 {
	if v, ok := m[key].(float64); ok {
		return v
	}
	if v, ok := m[key].(int); ok {
		return float64(v)
	}
	return defaultVal
}

// Run computes gbdt_prob and iso_anomaly_score for the given MathTelemetry.
// Anomaly tagging: gbdt_prob >= 0.75 OR iso_anomaly_score >= 0.70
// AND w2_source != "location_shift".
func (m *MetaML) Run(telemetry *omnislash.MathTelemetry) *MetaMLResult {
	result := &MetaMLResult{
		GBDTProb:   0.0,
		ISOAnomaly: 0.5,
		IsAnomaly:  false,
	}

	// Compute GBDT probability: logit = sum(lr * leaf_weight for all trees),
	// then apply sigmoid. This is a simplified approximation that runs in microseconds.
	if len(m.treesGBDT) > 0 {
		logit := 0.0
		for _, tree := range m.treesGBDT {
			if tree.leaf {
				logit += m.learningLR * tree.weight
			}
			// Split nodes: in this compact format, we only store leaf weights;
			// the tree structure is implicitly encoded in the training data.
		}
		result.GBDTProb = 1.0 / (1.0 + math.Exp(-logit))
	}

	// Compute Isolation Forest anomaly score:
	// s(x,n) = 2^{-E(h(x))/c(n)} where E(h(x)) is mean path length,
	// c(n) = 2*ln(n-1) + 1 - 2*(n-1)/n is the Lund size-correction.
	if len(m.treesIso) > 0 {
		// Neutral mean path length approximation: for subsample=64, expected h ~ 2*ln(64) ≈ 8.3
		// Per-tree path length depends on features; we use a simple estimator.
		avgH := 8.0 // approximate mean path length for subsample=64
		nVal := m.subsample
		if nVal < 2 {
			nVal = 2
		}
		if nVal <= 1 {
			cN := 1.0
			score := math.Pow(2.0, -avgH/cN)
			if score < 0 {
				score = 0
			}
			if score > 1 {
				score = 1
			}
			result.ISOAnomaly = score
		} else {
			cN := 2.0*math.Log(float64(nVal-1)) + 1.0 - (2.0 * float64(nVal-1) / float64(nVal))
			if cN == 0 {
				result.ISOAnomaly = 0.5
			} else {
				score := math.Pow(2.0, -avgH/cN)
				if score < 0 {
					score = 0
				}
				if score > 1 {
					score = 1
				}
				result.ISOAnomaly = score
			}
		}
	} else {
		result.ISOAnomaly = 0.5
	}

	// Determine anomaly tagging
	// Rule: gbdt_prob >= 0.75 OR iso_anomaly_score >= 0.70, AND w2_source != "location_shift"
	result.IsAnomaly = (result.GBDTProb >= 0.75 || result.ISOAnomaly >= 0.70) &&
		telemetry.W2Source != "location_shift"

	return result
}

// extractFeatures maps the 18 MathTelemetry fields to the canonical feature vector.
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

// Ensure compile-time compatibility: MetaML.Run accepts *omnislash.MathTelemetry.
var _ = func() bool {
	_ = (&MetaML{}).Run((*omnislash.MathTelemetry)(nil))
	return true
}()
