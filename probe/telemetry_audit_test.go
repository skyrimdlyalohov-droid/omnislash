package probe

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func mathTestEvidence() MathEvidence {
	clean := []float64{1, 2, 3, 2, 1, 2, 3, 2}
	mutated := []float64{12, 14, 13, 15, 14, 13, 15, 14}
	latencies := []float64{50, 60, 70, 80, 50, 60, 70, 80}
	vectors := make([][]float64, 0, len(latencies))
	for i := range latencies {
		vectors = append(vectors, []float64{
			latencies[i] - clean[i], float64(i % 3), 4, 0.5, 0.3,
		})
	}
	return MathEvidence{
		CleanResiduals: clean,
		MutResiduals:   mutated,
		MutLatencies:   latencies,
		MetricVectors:  vectors,
		MetricNoise:    []float64{10, 0.25, 64, 0.1, 0.1},
		NoiseMS:        10,
		SigmaMS:        8,
		Hold:           time.Millisecond,
		CSObservations: 6,
		CSStopped:      true,
		Statuses:       []int{200, 200, 200, 200, 403, 403, 403, 403},
		FindingKinds:   []string{"combined_weak_shift", "tda_persistent_loop", "koopman_buffer_phase"},
	}
}

func TestBuildMathAuditReportPopulatesEveryModule(t *testing.T) {
	report := BuildMathAuditReport(mathTestEvidence())
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	required := []string{
		"cusum_score", "hinf_baseline_ms", "anytime_cs_stopped_at_step",
		"w2_location_ms", "w2_scale_ms", "w2_shape_score", "w2_source",
		"mdl_delta_bits", "bdm_score", "jsd_tokens", "mahalanobis_d",
		"granger_f_stat", "koopman_period_ms", "tda_beta0", "tda_beta1",
		"tda_max_persistence", "cech_status", "acl_oracle_score", "bell_chsh_s",
		"kripke_countermodels", "leray_serre_diff", "octagon_bounds_found",
		"dmrg_best_energy",
	}
	for _, key := range required {
		if _, ok := fields[key]; !ok {
			t.Errorf("math_telemetry is missing %q", key)
		}
	}
	if report.W2LocationMS <= 0 || report.W2ScaleMS < 0 || report.W2ShapeScore < 0 {
		t.Errorf("W2 breakdown not computed: %+v", report)
	}
	if report.W2Source == "" {
		t.Error("w2_source is empty")
	}
	if report.MDLDeltaBits <= 0 || report.BDMScore <= 0 || report.JSDTokens <= 0 {
		t.Errorf("structure scores not computed: mdl=%v bdm=%v jsd=%v",
			report.MDLDeltaBits, report.BDMScore, report.JSDTokens)
	}
	if report.MahalanobisD <= 0 {
		t.Errorf("mahalanobis_d = %v, want > 0", report.MahalanobisD)
	}
	if report.AnytimeCSStoppedAtStep != 6 || !report.AnytimeCSStopped {
		t.Errorf("CS telemetry = %d/%t, want 6/true",
			report.AnytimeCSStoppedAtStep, report.AnytimeCSStopped)
	}
	if report.TDABeta0 <= 0 || report.TDASamples != 8 || report.TDAMaxPersistence <= 0 {
		t.Errorf("TDA telemetry not computed: %+v", report)
	}
	if report.KoopmanPeriodMS <= 0 {
		t.Errorf("koopman_period_ms = %v, want > 0", report.KoopmanPeriodMS)
	}
	if report.GrangerFStat <= 0 {
		t.Errorf("granger_f_stat = %v, want > 0", report.GrangerFStat)
	}
	if report.CECHStatus != "H0" && report.CECHStatus != "H1" {
		t.Errorf("cech_status = %q", report.CECHStatus)
	}
	if report.ACLOracleScore <= 0 || report.BellCHSHS <= 0 {
		t.Errorf("escalation scores not computed: acl=%v chsh=%v",
			report.ACLOracleScore, report.BellCHSHS)
	}
	if report.KripkeCountermodels <= 0 || report.LeraySerreDiff <= 0 || report.OctagonBoundsFound <= 0 {
		t.Errorf("access algebra not computed: %+v", report)
	}
	if report.DMRGBestEnergy > 0 || report.DMRGStatus == "" {
		t.Errorf("dmrg proxy not computed: %+v", report)
	}
	if report.CUSUMScore <= 0 || report.HInfBaselineMS <= 0 {
		t.Errorf("transport telemetry not computed: %+v", report)
	}
}

func TestMathAuditReportDoesNotLeakCredentials(t *testing.T) {
	evidence := mathTestEvidence()
	evidence.FindingKinds = append(evidence.FindingKinds,
		"Authorization: Bearer AUDIT_LEAK_SENTINEL", "SECRET_COOKIE_VALUE")
	report := BuildMathAuditReport(evidence)
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	lower := strings.ToLower(string(encoded))
	for _, forbidden := range []string{"audit_leak_sentinel", "secret_cookie_value", "bearer"} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("math_telemetry leaked %q: %s", forbidden, encoded)
		}
	}
}

func TestMathEvidenceIsNotSerializedWithResult(t *testing.T) {
	result := &Result{Math: mathTestEvidence()}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "CleanResiduals") ||
		strings.Contains(string(encoded), "12") {
		t.Errorf("raw math evidence reached the audit JSON: %s", encoded)
	}
}

func TestBuildMathAuditReportEmptyEvidenceIsInert(t *testing.T) {
	report := BuildMathAuditReport(MathEvidence{})
	if report == nil {
		t.Fatal("nil report")
	}
	if report.W2Source != "inconclusive" || report.CECHStatus != "H1" {
		t.Errorf("empty evidence verdict = %s/%s", report.W2Source, report.CECHStatus)
	}
	if report.W2LocationMS != 0 || report.MahalanobisD != 0 || report.DMRGBestEnergy != 0 {
		t.Errorf("empty evidence produced nonzero metrics: %+v", report)
	}
}
