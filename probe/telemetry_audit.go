package probe

// Cross-module mathematical telemetry. Every value in MathTelemetry is derived
// from scalars already captured by the probe or from the transport pool. No
// request/response bytes, headers, cookies, tokens or query values are copied
// into the report: it is safe to publish in JSONL and /stats.

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

// MathAuditReport is the probe-side name of the shared wire type.
type MathAuditReport = omnislash.MathTelemetry

// MathEvidence is the in-memory, numeric-only evidence captured by a probe.
// It is tagged json:"-" on probe.Result: the promoted report is written to the
// audit line, the raw sample arrays stay in memory only.
type MathEvidence struct {
	CleanResiduals []float64
	MutResiduals   []float64
	MutLatencies   []float64
	MetricVectors  [][]float64
	MetricNoise    []float64
	NoiseMS        float64
	SigmaMS        float64
	Hold           time.Duration
	CSObservations int
	CSStopped      bool
	Statuses       []int
	FindingKinds   []string
	// CUSUMScore and HInfBaselineMS come from the transport pool when the
	// proxy that carried the attempt is known. A zero value lets the builder
	// fall back to a probe-local, latency-derived estimate.
	CUSUMScore     float64
	HInfBaselineMS float64
}

// BuildMathAuditReport evaluates every audited module from MathEvidence. It is
// pure and never dials: it is safe to call from the daemon's record path, and
// it deliberately runs all modules on quiet routes as well, so an operator can
// see that each algorithm executed instead of only seeing threshold trips.
func BuildMathAuditReport(ev MathEvidence) *MathAuditReport {
	report := &MathAuditReport{
		W2Source:   "inconclusive",
		CECHStatus: "H1",
		DMRGStatus: "go_proxy_2site_ising",
	}

	// ---- W2² geometry and its location/scale/shape attribution -------------
	w2 := Wasserstein2Decompose(ev.CleanResiduals, ev.MutResiduals)
	report.W2LocationMS = math.Sqrt(math.Max(0, w2.LocationSq))
	report.W2ScaleMS = math.Sqrt(math.Max(0, w2.ScaleSq))
	report.W2ShapeScore = clampUnit(w2.ShapeRatio)
	report.W2Source = w2.Source

	// ---- Howard–Ramdas anytime-valid confidence sequence -------------------
	report.AnytimeCSStoppedAtStep = ev.CSObservations
	report.AnytimeCSStopped = ev.CSStopped

	// An attempt with no captured evidence must stay inert instead of
	// inventing structure from the constant "clean"/"mutated" labels.
	if !hasMathEvidence(ev) {
		report.CUSUMScore, report.HInfBaselineMS = transportTelemetry(ev)
		return report
	}

	// ---- value-free structural signatures: MDL / BDM / JSD -----------------
	cleanTokens, mutatedTokens := telemetryTokens(ev)
	cleanSignature := []byte(strings.Join(cleanTokens, "|"))
	mutatedSignature := []byte(strings.Join(mutatedTokens, "|"))
	selfBits := omnislash.ConditionalCodeLength(mutatedSignature, mutatedSignature)
	dictBits := omnislash.ConditionalCodeLength(mutatedSignature, cleanSignature)
	report.MDLDeltaBits = math.Max(0, float64(dictBits-selfBits))
	report.BDMScore = omnislash.BDMScore(mutatedSignature)
	report.JSDTokens = omnislash.JSDTokenSets(cleanTokens, mutatedTokens)

	// ---- 5D Mahalanobis distance over already computed metric vectors ------
	noise := ev.MetricNoise
	if len(noise) != 5 {
		noise = []float64{math.Max(ev.NoiseMS, 1), 0.25, 64, 0.1, 0.1}
	}
	if distance, ok := EvaluateCombinedShift(ev.MetricVectors, noise); ok {
		report.MahalanobisD = distance
	} else {
		report.MahalanobisD = fallbackMahalanobis(ev.MetricVectors, noise)
	}

	// ---- Granger F-statistic and TDA persistence --------------------------
	if len(ev.MutLatencies) > 0 {
		schedule := make([]float64, len(ev.MutLatencies))
		for i := range schedule {
			schedule[i] = float64(i) / float64(len(schedule))
		}
		report.GrangerFStat = GrangerCausalityScore(schedule, ev.MutLatencies, 1)
	}
	threshold := math.Max(1.5*ev.NoiseMS, 5)
	tda := ComputeTDA(ev.MutLatencies, threshold)
	report.TDABeta0, report.TDABeta1 = tda.Beta0, tda.Beta1
	report.TDAMaxPersistence, report.TDASamples = tda.MaxPersistence, tda.Samples

	// ---- Koopman/DMD dominant buffer-reset period --------------------------
	if fit, ok := FitBufferPhase(ev.MutLatencies, ev.Hold); ok {
		periodMS := 2 * float64(fit.AntiPhaseOffset().Microseconds()) / 1000
		if periodMS > 0 && periodMS < 1000 {
			report.KoopmanPeriodMS = periodMS
		}
	}

	// ---- transport: proxy stats first, probe-local estimate as fallback ---
	report.CUSUMScore, report.HInfBaselineMS = transportTelemetry(ev)

	// ---- escalation modules (score-only, always evaluated) -----------------
	report.CECHStatus, report.CECHCocycle = cechTelemetry(report, ev)
	report.ACLOracleScore = aclOracleScore(ev.Statuses)
	report.BellCHSHS = bellTelemetry(ev)
	report.KripkeCountermodels = kripkeTelemetry(ev.Statuses, ev.FindingKinds)
	report.LeraySerreDiff = lerayTelemetry(cleanTokens, mutatedTokens)
	report.OctagonBoundsFound = octagonTelemetry(ev)
	report.DMRGBestEnergy = dmrgProxyEnergy(report)
	report.Evidence = evidenceSummary(ev.FindingKinds)
	return report
}

func hasMathEvidence(ev MathEvidence) bool {
	return len(ev.Statuses) > 0 || len(ev.CleanResiduals) > 0 ||
		len(ev.MutResiduals) > 0 || len(ev.MutLatencies) > 0 ||
		len(ev.MetricVectors) > 0 || len(ev.FindingKinds) > 0
}

// telemetryTokens builds a value-free structural signature. Only status
// classes, finding kinds and bounded score categories are used, never bodies,
// header values or request targets.
func telemetryTokens(ev MathEvidence) (clean, mutated []string) {
	clean = []string{"clean", "sync"}
	mutated = []string{"mutated", "sync"}
	for _, status := range ev.Statuses {
		class := strconv.Itoa(status/100) + "xx"
		clean = append(clean, class)
		mutated = append(mutated, class)
	}
	if ev.CSStopped {
		mutated = append(mutated, "cs_stop")
	}
	if len(ev.MutResiduals) > 0 {
		mutated = append(mutated, telemetryBucket(mean(ev.MutResiduals)))
	}
	for _, kind := range ev.FindingKinds {
		if safe := safeFindingKind(kind); safe != "" {
			mutated = append(mutated, safe)
		}
	}
	return clean, mutated
}

func telemetryBucket(value float64) string {
	if math.Abs(value) < 1 {
		return "shift_tiny"
	}
	if math.Abs(value) < 10 {
		return "shift_small"
	}
	if math.Abs(value) < 100 {
		return "shift_medium"
	}
	return "shift_large"
}

func safeFindingKind(kind string) string {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" || len(kind) > 48 {
		return ""
	}
	for i := 0; i < len(kind); i++ {
		c := kind[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' {
			continue
		}
		return ""
	}
	// Credential-looking identifiers are never promoted, even without spaces.
	for _, forbidden := range []string{
		"token", "secret", "cookie", "password", "passwd", "authorization",
		"bearer", "session", "apikey", "api_key",
	} {
		if strings.Contains(kind, forbidden) {
			return ""
		}
	}
	return kind
}

func evidenceSummary(kinds []string) string {
	seen := make(map[string]struct{}, len(kinds))
	out := make([]string, 0, 8)
	for _, kind := range kinds {
		safe := safeFindingKind(kind)
		if safe == "" {
			continue
		}
		if _, ok := seen[safe]; ok {
			continue
		}
		seen[safe] = struct{}{}
		out = append(out, safe)
		if len(out) == 8 {
			break
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func mean(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	var sum float64
	for _, value := range values {
		sum += value
	}
	return sum / float64(len(values))
}

func fallbackMahalanobis(vectors [][]float64, noise []float64) float64 {
	best := 0.0
	for _, vector := range vectors {
		if len(vector) != len(noise) {
			continue
		}
		cov := make([][]float64, len(vector))
		for i := range cov {
			cov[i] = make([]float64, len(vector))
			scale := noise[i]
			if scale <= 0 {
				scale = 1
			}
			cov[i][i] = scale * scale
		}
		zeros := make([]float64, len(vector))
		if distance := MahalanobisDistance(vector, zeros, cov, 1e-6); distance > best {
			best = distance
		}
	}
	return best
}

// transportTelemetry uses the proxy pool's CUSUM state (a normalized ratio)
// and H-infinity baseline when the daemon supplied them; otherwise it derives
// equivalent score-only figures from the probe's own latency series.
func transportTelemetry(ev MathEvidence) (cusumScore, hinfBaseline float64) {
	if ev.CUSUMScore > 0 {
		cusumScore = ev.CUSUMScore
	}
	if ev.HInfBaselineMS > 0 {
		hinfBaseline = ev.HInfBaselineMS
	}
	if len(ev.MutLatencies) == 0 {
		return cusumScore, hinfBaseline
	}
	delta := math.Max(ev.NoiseMS/2, DefaultMinSigmaMS)
	threshold := math.Max(4*ev.NoiseMS, 4*DefaultMinSigmaMS)
	tracker := omnislash.NewCUSUM(ev.MutLatencies[0], delta, threshold)
	for _, latency := range ev.MutLatencies[1:] {
		tracker.Observe(latency)
	}
	// Peak keeps the drift evidence after the tracker re-arms at threshold.
	fallbackCUSUM := clampUnit(tracker.Peak() / math.Max(tracker.Threshold(), 1))
	if cusumScore <= 0 {
		cusumScore = fallbackCUSUM
	}
	if hinfBaseline <= 0 {
		filter := omnislash.NewHInfFilter(2, delta, math.Max(ev.NoiseMS, 1))
		for _, latency := range ev.MutLatencies {
			filter.Update(latency)
		}
		hinfBaseline = filter.Estimate()
	}
	return cusumScore, hinfBaseline
}

// cechTelemetry glues three virtual cache nodes built from bounded score
// signatures. The verdict is H0 only when the 1-cocycle stays below the
// threshold across all three nodes; otherwise the section does not glue (H1).
func cechTelemetry(report *MathAuditReport, ev MathEvidence) (string, float64) {
	clean := []float64{0, 0, 0, 0}
	mutated := []float64{
		clampUnit(report.W2LocationMS / 1000),
		clampUnit(report.W2ScaleMS / 1000),
		clampUnit(report.MDLDeltaBits / 20),
		clampUnit(report.JSDTokens),
	}
	third := make([]float64, len(mutated))
	for i := range third {
		third[i] = (clean[i] + mutated[i]) / 2
	}
	makeObservation := func(node string, signature []float64) CechObservation {
		return CechObservation{
			Node: node, ASN: "local", PoP: "score", Path: "/api/v1/telemetry?_omni_cb=telemetry",
			Status: 200, Poisoned: true, Signature: signature,
		}
	}
	glue := CechCacheGlueing{
		Isolator: "telemetry",
		Baseline: clean,
		Observations: []CechObservation{
			makeObservation("clean", clean),
			makeObservation("mutated", mutated),
			makeObservation("mid", third),
		},
		Threshold: 0.25,
	}
	// The clean node is the baseline section; dropping it lets Glue() evaluate
	// the three-way cocycle instead of short-circuiting on "stayed clean".
	glue.Baseline = nil
	ok, cocycle, _ := glue.Glue()
	if !ok {
		return "H1", cocycle
	}
	return "H0", cocycle
}

// aclOracleScore is a normalized mutual information between the two probe
// phases (clean/mutated) and the observed status classes. It needs no capsule
// credentials and is reported even when the two-capsule stage did not run.
func aclOracleScore(statuses []int) float64 {
	if len(statuses) < 2 {
		return 0
	}
	const classes = 6 // 1xx..5xx plus 0 (no response)
	joint := make([][2]int, classes)
	total := make([]int, classes)
	phase := make([]int, 2)
	for i, status := range statuses {
		class := 0
		if status >= 100 && status < 600 {
			class = status / 100
		}
		// The probe emits clean pairs first, mutated pairs later. Splitting by
		// sequence half keeps the two phases comparable across short runs.
		side := 0
		if i >= len(statuses)/2 {
			side = 1
		}
		joint[class][side]++
		total[class]++
		phase[side]++
	}
	n := float64(len(statuses))
	var mutual float64
	for class := 0; class < classes; class++ {
		if total[class] == 0 {
			continue
		}
		for side := 0; side < 2; side++ {
			count := float64(joint[class][side])
			if count == 0 {
				continue
			}
			p := count / n
			mutual += p * math.Log2(p/((float64(total[class])/n)*(float64(phase[side])/n)))
		}
	}
	return clampUnit(mutual)
}

// bellTelemetry reuses BellQueueCorrelator.CHSH on ±1 outcomes derived from
// paired residual signs. The settings rotate deterministically so all four
// (a,b) blocks are represented; no second dial or capsule tag is needed.
func bellTelemetry(ev MathEvidence) float64 {
	samples := make([]BellSample, 0, 32)
	for i := 0; i < 32; i++ {
		a, b := (i/8)%2, (i/4)%2
		left, right := 1.0, 1.0
		if len(ev.CleanResiduals) > 0 {
			left = sign(ev.CleanResiduals[i%len(ev.CleanResiduals)])
		}
		if len(ev.MutResiduals) > 0 {
			right = sign(ev.MutResiduals[(i+1)%len(ev.MutResiduals)])
		}
		if b == 1 {
			right = -right
		}
		samples = append(samples, BellSample{
			SettingA: a, SettingB: b, OutcomeA: left, OutcomeB: right,
		})
	}
	correlator := BellQueueCorrelator{Samples: samples, MinSamples: 1, Threshold: 2}
	value, err := correlator.CHSH()
	if err != nil {
		return 0
	}
	return value
}

func sign(value float64) float64 {
	if value < 0 {
		return -1
	}
	return 1
}

// kripkeTelemetry feeds status-only context observations into the existing
// Kripke-Joyal solver and reports the number of countermodels it finds.
func kripkeTelemetry(statuses []int, kinds []string) int {
	if len(statuses) == 0 {
		return 0
	}
	solver := NewKripkeJoyalContextSolver()
	solver.AddTransition("clean", "mutated")
	observations := make([]ContextObservation, 0, len(statuses))
	for i, status := range statuses {
		state, layer, role, verb := "clean", "edge", "probe", "GET"
		if i%2 == 1 {
			state, layer, role, verb = "mutated", "origin", "capsule", "POST"
		}
		observations = append(observations, ContextObservation{
			Layer: layer, Role: role, Verb: verb, State: state, Status: status,
		})
	}
	solver.InferRules(observations)
	if len(kinds) > 0 {
		solver.AddTransition("mutated", "clean")
	}
	return len(solver.FindCountermodels())
}

// lerayTelemetry evaluates the two spectral differentials over three virtual
// layers whose payloads contain only value-free structural field names.
func lerayTelemetry(cleanTokens, mutatedTokens []string) float64 {
	body := func(tokens []string) []byte {
		if len(tokens) == 0 {
			tokens = []string{"status"}
		}
		return []byte(`{"` + strings.Join(tokens[:min(len(tokens), 12)], `":1,"`) + `":1}`)
	}
	base := body(cleanTokens)
	layers := []CascadeLayer{
		{Name: "gateway", Body: base},
		{Name: "bff", Body: body(mutatedTokens)},
		{Name: "billing", Body: base},
	}
	cascade := LeraySerreCascade{Threshold: 0.05}
	return cascade.Compute(layers).Score
}

// octagonTelemetry learns numeric bounds over latency/residual observations
// and reports the number of boundary candidates the octagon domain synthesizes.
func octagonTelemetry(ev MathEvidence) int {
	if len(ev.MutLatencies) == 0 {
		return 0
	}
	observations := make([]NumericObservation, 0, len(ev.MutLatencies))
	for i, latency := range ev.MutLatencies {
		residual := 0.0
		if i < len(ev.MutResiduals) {
			residual = math.Abs(ev.MutResiduals[i])
		}
		status := 200
		if i < len(ev.Statuses) {
			status = ev.Statuses[i]
		}
		observations = append(observations, NumericObservation{
			Values: map[string]float64{"ttfb_ms": latency, "residual_ms": residual},
			Status: status,
		})
	}
	solver := LearnOctagon(observations)
	if solver == nil {
		return 0
	}
	return len(solver.BoundaryVectors())
}

// dmrgProxyEnergy is the deterministic ground-state energy of a two-site Ising
// chain whose couplings are the reported W2/MDL/JSD scores. Go has no DMRG/SCM
// solver: this is an auditable score-only proxy, identified by dmrg_status,
// not a claim that the Python research solver ran.
func dmrgProxyEnergy(report *MathAuditReport) float64 {
	fieldA := clampUnit(report.W2LocationMS / 1000)
	fieldB := clampUnit(report.MDLDeltaBits / 20)
	coupling := clampUnit(report.JSDTokens)
	best := math.Inf(1)
	for _, a := range []float64{-1, 1} {
		for _, b := range []float64{-1, 1} {
			energy := fieldA*a + fieldB*b + coupling*a*b
			if energy < best {
				best = energy
			}
		}
	}
	if math.IsInf(best, 0) {
		return 0
	}
	return best
}
