package omnislash

// MathTelemetry is the score-only cross-module audit wire type. It is defined
// in the root package (like TDASummary) so both the transport /stats handler and
// the daemon control /stats can publish the exact same shape without an import
// cycle with probe.
//
// Only scalars, counts and short category strings are stored here. Raw request
// and response bytes, headers, cookies, tokens and query values never reach
// this struct: they stay in probe.Result in memory and are never promoted.
type MathTelemetry struct {
	Route  string `json:"route"`
	Target string `json:"target,omitempty"`
	Probe  string `json:"probe,omitempty"`

	// Transport and early stopping.
	CUSUMScore             float64 `json:"cusum_score"`
	HInfBaselineMS         float64 `json:"hinf_baseline_ms"`
	AnytimeCSStoppedAtStep int     `json:"anytime_cs_stopped_at_step"`
	AnytimeCSStopped       bool    `json:"anytime_cs_stopped,omitempty"`

	// Geometry and structure.
	W2LocationMS float64 `json:"w2_location_ms"`
	W2ScaleMS    float64 `json:"w2_scale_ms"`
	W2ShapeScore float64 `json:"w2_shape_score"`
	W2Source     string  `json:"w2_source"`
	MDLDeltaBits float64 `json:"mdl_delta_bits"`
	BDMScore     float64 `json:"bdm_score"`
	JSDTokens    float64 `json:"jsd_tokens"`
	MahalanobisD float64 `json:"mahalanobis_d"`

	// Dynamics and topology.
	GrangerFStat      float64 `json:"granger_f_stat"`
	KoopmanPeriodMS   float64 `json:"koopman_period_ms"`
	TDABeta0          int     `json:"tda_beta0"`
	TDABeta1          int     `json:"tda_beta1"`
	TDAMaxPersistence float64 `json:"tda_max_persistence"`
	TDASamples        int     `json:"tda_samples,omitempty"`

	// Escalation and business logic (computed from score-only evidence even
	// when the corresponding escalation stage did not fire).
	CECHStatus          string  `json:"cech_status"`
	CECHCocycle         float64 `json:"cech_cocycle,omitempty"`
	ACLOracleScore      float64 `json:"acl_oracle_score"`
	BellCHSHS           float64 `json:"bell_chsh_s"`
	KripkeCountermodels int     `json:"kripke_countermodels"`
	LeraySerreDiff      float64 `json:"leray_serre_diff"`
	OctagonBoundsFound  int     `json:"octagon_bounds_found"`
	DMRGBestEnergy      float64 `json:"dmrg_best_energy"`

	// Provenance of the derived escalation figures. Go has no DMRG/SCM solver;
	// dmrg_best_energy is a deterministic two-site score proxy, not a claim
	// that the Python research solver ran.
	DMRGStatus string `json:"dmrg_status,omitempty"`
	Evidence   string `json:"evidence,omitempty"`

	// Meta-ML layer: exact Go mirror of the committed python GBDT and
	// Isolation Forest. With a calibrated manifest the tag is
	// (gbdt_prob >= 0.75 || iso_anomaly_score >= 0.70) && conformal_pass;
	// legacy models without a manifest keep the old location_shift
	// quarantine. No raw exchange content is stored here.
	GBDTProb        float64 `json:"gbdt_prob"`
	ISOAnomalyScore float64 `json:"iso_anomaly_score"`
	MLMetaAnomaly   bool    `json:"ml_meta_anomaly,omitempty"`
}
