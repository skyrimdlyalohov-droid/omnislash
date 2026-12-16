package probe

import (
	"context"
	"fmt"
	"math"
	"net"
	"strings"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/obfuscation"
)

// DifferentialFuzzProbe performs paired clean/mutated measurements with
// jitter gating, Kalman-filtered TTFB residuals, and early stop on neighbor shift.
type DifferentialFuzzProbe struct {
	Mutations    []string
	TechStack    []string
	Pairs        int
	JitterMaxIQR time.Duration
	Hold         time.Duration
	Timeout      time.Duration
	MaxHeader    int64
	MaxBody      int64
	// NeighborShiftNCD threshold for clean response structural shift.
	NeighborShiftNCD float64
	// RobustAlpha is the false-alarm level of the anytime-valid sequential
	// test. Default 0.05; the variance proxy is pinned from the jitter gate
	// before any pair is observed.
	RobustAlpha float64
	// AnomalyShiftMS is the lower bound of the "real parser delay" band for
	// the Howard-Ramdas confidence sequence. Default: 4x registered jitter.
	AnomalyShiftMS float64
}

func (p *DifferentialFuzzProbe) Name() string { return "differential-fuzz" }

func (p *DifferentialFuzzProbe) Execute(ctx context.Context, target Target, conn net.Conn) (*Result, error) {
	return nil, fmt.Errorf("%w: use ExecuteMulti", ErrMultiConn)
}

func (p *DifferentialFuzzProbe) pairs() int {
	if p.Pairs > 0 {
		return p.Pairs
	}
	return 5
}

func (p *DifferentialFuzzProbe) hold() time.Duration {
	if p.Hold > 0 {
		return p.Hold
	}
	return 50 * time.Millisecond
}

func (p *DifferentialFuzzProbe) neighborNCD() float64 {
	if p.NeighborShiftNCD > 0 {
		return p.NeighborShiftNCD
	}
	return 0.6
}

func (p *DifferentialFuzzProbe) robustAlpha() float64 {
	if p.RobustAlpha > 0 && p.RobustAlpha < 1 {
		return p.RobustAlpha
	}
	return 0.05
}

// minRobustPairs keeps a short measurement from claiming a parser delay from
// one lucky proxy pair. Waiting three pairs is still an anytime-valid stopping
// time: Ville's inequality holds for any data-dependent stopping rule.
const minRobustPairs = 3

// ExecuteMulti runs jitter gate, then paired clean/mutated requests on fresh connections.
func (p *DifferentialFuzzProbe) ExecuteMulti(ctx context.Context, target Target, source ConnSource) (*Result, error) {
	if target.Addr == "" {
		return nil, fmt.Errorf("probe: target address is required")
	}
	// Seed result attribution from a probe connection.
	run := (&Runner{}).Exchange(ctx, target, source, p.Name(), p.Timeout, p.MaxHeader, p.MaxBody)
	if err := run.Open(); err != nil {
		return nil, err
	}
	e := run.Exec()
	run.Close() // fresh conn per hypothesis; this one was only for attribution
	defer run.Close()

	// Jitter gate: 5 pings through same session/source.
	jg := JitterGate{Samples: 5, Threshold: p.JitterMaxIQR}
	iqr, ok, err := jg.Probe(ctx, target, source)
	if err != nil {
		e.addFinding(Finding{Kind: "jitter_gate_error", Confidence: ConfidenceLow, Detail: err.Error()})
		// The gate failure is a transport-path failure: the pool rotation in
		// the runner must see the error so the next attempt lands on a fresh
		// exit. Swallowing it as nil produced an empty result that full-auto
		// could only read as "no response".
		return e.finish(), err
	}
	e.res.Findings = append(e.res.Findings, Finding{Kind: "jitter_iqr", Confidence: ConfidenceLow, Detail: fmt.Sprintf("iqr=%s threshold=%s", iqr, jg.threshold())})
	if !ok {
		e.addFinding(Finding{Kind: "jitter_gate_reject", Confidence: ConfidenceHigh, Detail: fmt.Sprintf("IQR %s > %s", iqr, jg.threshold())})
		return e.finish(), nil
	}

	mut := Mutator{TechStack: p.TechStack}
	mutations := p.Mutations
	if len(mutations) == 0 {
		for _, m := range mut.Mutations() {
			mutations = append(mutations, m.Name)
		}
	}

	kalman := NewKalmanFilter1D(1, 25)
	// Streaming O(1) telemetry: only a count/mean/M2 is kept per side, while the
	// bounded residual arrays feed the robust estimators. pairs is small (3-8).
	var cleanSonar, mutSonar Welford
	cleanResiduals := make([]float64, 0, p.pairs())
	mutResiduals := make([]float64, 0, p.pairs())
	// Layer-3 5D metric vectors: [dRTT_HL, shape proxy, dBytes, dMDL, JSD].
	metricVectors := make([][]float64, 0, p.pairs())
	mutLatencies := make([]float64, 0, p.pairs())
	// The variance proxy is registered *before* the pairs, from the jitter
	// gate. Learning it from the same residuals would break the e-value bound.
	sigmaMS := float64(iqr.Microseconds()) / 1000.0
	noiseMS := max(sigmaMS, DefaultMinSigmaMS)
	cs := NewAnytimeValidCS(p.robustAlpha(), 1/(2*noiseMS), noiseMS)
	anomalyMS := p.AnomalyShiftMS
	if anomalyMS <= 0 {
		anomalyMS = 4 * noiseMS
	}
	cs.ConfigureStop(anomalyMS, 1.5*noiseMS)
	var baselineCleanStatus int
	var baselineCleanBody []byte
	var baselineCleanContentType string
	var baselineCleanSet bool
	pairs := p.pairs()
	hold := p.hold()
	// The fitted anti-phase window is applied to later pairs only, so the
	// first pair keeps the historical timing and the estimator stays causal.
	phaseOffset := time.Duration(0)
	timeout := orDuration(p.Timeout, defaultTimeout)
	csStopped := false
	metricNoise := []float64{}
	var lastCleanReq, lastMutReq []byte
	var lastMutationName string
	baselineFilter := omnislash.NewHInfFilter(2,
		math.Max(sigmaMS/2, DefaultMinSigmaMS), math.Max(sigmaMS, DefaultMinSigmaMS))
	// The cross-module audit must observe quiet targets too. Capture the
	// numeric-only evidence on every return path, including early stops; the
	// score-only report is promoted by the daemon, never these sample arrays.
	defer func() {
		e.res.Math.HInfBaselineMS = baselineFilter.Estimate()
		e.res.Math.CleanResiduals = append([]float64(nil), cleanResiduals...)
		e.res.Math.MutResiduals = append([]float64(nil), mutResiduals...)
		e.res.Math.MutLatencies = append([]float64(nil), mutLatencies...)
		e.res.Math.MetricVectors = append([][]float64(nil), metricVectors...)
		e.res.Math.MetricNoise = append([]float64(nil), metricNoise...)
		e.res.Math.NoiseMS = noiseMS
		e.res.Math.SigmaMS = sigmaMS
		e.res.Math.Hold = hold
		e.res.Math.CSObservations = cs.N
		e.res.Math.CSStopped = csStopped || cs.Stop()
	}()

	for i := 0; i < pairs; i++ {
		if err := ctx.Err(); err != nil {
			return e.finish(), err
		}
		mutationName := mutations[i%len(mutations)]
		e.res.Mutation = mutationName
		cleanReq := buildCleanRequest(target)
		var (
			mutReq   []byte
			mutation Mutation
			err      error
		)
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(mutationName)), "cegis") || mutationName == "grammar_cegis" {
			if out, name, ok := maybeCEGISMutate(cleanReq, []string{mutationName}, p.TechStack); ok {
				mutReq = out
				mutation = Mutation{Name: name, Category: "grammar_cegis", Description: "CEGIS grammar-composed mutation"}
			}
		}
		if mutReq == nil {
			mutReq, mutation, err = mut.Apply(mutationName, target)
			if err != nil {
				e.addFinding(Finding{Kind: "mutation_error", Confidence: ConfidenceLow, Detail: err.Error()})
				continue
			}
		}
		lastCleanReq = append(lastCleanReq[:0], cleanReq...)
		lastMutReq = append(lastMutReq[:0], mutReq...)
		lastMutationName = mutationName

		cleanFirst := PairOrder()
		type sample struct {
			kind string
			req  []byte
			mut  Mutation
		}
		order := []sample{{kind: "clean", req: cleanReq}, {kind: "mutated", req: mutReq, mut: mutation}}
		if !cleanFirst {
			order[0], order[1] = order[1], order[0]
		}

		var cleanResp, mutResp *Response
		var cleanTTFB, mutTTFB time.Duration
		var cleanErr, mutErr error
		var cleanResid, mutResid float64
		var cleanHasResid, mutHasResid bool
		for _, s := range order {
			var (
				ttfb time.Duration
				resp *Response
				rerr error
			)
			derr := run.Do(DialPlain, func(conn net.Conn) error {
				_ = setNoDelay(conn, true)
				ttfb, resp, rerr = readTTFB(ctx, conn, s.req, hold+phaseOffset, timeout)
				return nil
			})
			if derr != nil {
				e.addFinding(Finding{Kind: "dial_error", Confidence: ConfidenceLow, Detail: derr.Error()})
				continue
			}
			if rerr != nil && resp == nil {
				e.addFinding(Finding{Kind: "read_error", Confidence: ConfidenceLow, Detail: fmt.Sprintf("%s: %v", s.kind, rerr)})
				continue
			}
			if resp != nil {
				resp.Seq = len(e.res.Responses) + 1
				e.res.Responses = append(e.res.Responses, *resp)
			}
			e.seq++
			e.res.addWrite(e.seq, s.req, time.Since(e.start), 0)
			if s.kind == "clean" {
				cleanResp, cleanTTFB, cleanErr = resp, ttfb, rerr
			} else {
				mutResp, mutTTFB, mutErr = resp, ttfb, rerr
			}
		}

		// A status 0 means the socket/proxy produced no HTTP response at all.
		// It is transport evidence (the daemon retries it and ends in
		// TRANSPORT), never a high-confidence neighbor shift: comparing an
		// absent response with a real one is what produced the false positive
		// in the 26-route run.
		if cleanResp != nil && cleanResp.Status == 0 || mutResp != nil && mutResp.Status == 0 {
			detail := fmt.Sprintf("pair %d returned an empty response: clean=%d mutated=%d",
				i+1, pairedStatus(cleanResp), pairedStatus(mutResp))
			e.addFinding(Finding{Kind: "transport_empty_response", Confidence: ConfidenceLow, Detail: detail})
			return e.finish(), fmt.Errorf("%w: %s", ErrTransportEmptyResponse, detail)
		}

		// Neighbor shift / early stop: if clean response shifts from baseline.
		if cleanResp != nil {
			if i == 0 {
				baselineCleanStatus = cleanResp.Status
				baselineCleanBody = []byte(cleanResp.Body)
				baselineCleanContentType = responseContentType(cleanResp)
				baselineCleanSet = true
			} else if baselineCleanSet {
				if parserRejected(baselineCleanStatus, cleanResp.Status) {
					e.addFinding(Finding{Kind: FindingTargetRejected, Confidence: ConfidenceLow,
						Detail: rejectionDetail("clean", baselineCleanStatus, cleanResp.Status), Response: cleanResp.Seq})
					return e.finish(), nil
				}
				shifted := cleanResp.Status != baselineCleanStatus
				if !shifted && len(baselineCleanBody) > 0 {
					// Structural tokens filter rotating CSRF/timestamp/ad values;
					// plain text and non-HTTP bodies still use the raw NCD path.
					if distance, ok := responseStructuralShift(baselineCleanBody, baselineCleanContentType, cleanResp); ok {
						shifted = distance > p.neighborNCD()
					} else {
						shifted = omnislash.NormalizedCompressionDistance(baselineCleanBody, []byte(cleanResp.Body)) > p.neighborNCD()
					}
				}
				if shifted {
					e.addFinding(Finding{Kind: "neighbor_shift", Confidence: ConfidenceHigh, Detail: fmt.Sprintf("clean response shifted at pair %d: status %d->%d", i+1, baselineCleanStatus, cleanResp.Status), Response: cleanResp.Seq})
					return e.finish(), nil
				}
			}
			warm := kalman.initialized // first observation has no residual by definition
			cleanLatency := float64(cleanTTFB.Microseconds()) / 1000.0
			baselineFilter.Update(cleanLatency)
			_, resid := kalman.Update(cleanLatency)
			cleanSonar.ObserveSigned(resid)
			if warm {
				cleanResid, cleanHasResid = resid, true
			}
		}
		if mutResp != nil {
			mutLatencies = append(mutLatencies, float64(mutTTFB.Microseconds())/1000.0)
			warm := kalman.initialized
			_, resid := kalman.Update(float64(mutTTFB.Microseconds()) / 1000.0)
			mutSonar.ObserveSigned(resid)
			if warm {
				mutResid, mutHasResid = resid, true
			}
			if cleanResp != nil && parserRejected(cleanResp.Status, mutResp.Status) {
				// A 200/301 turning into 400/501 is the parser refusing the
				// syntax, not a desync. Stop this signature before the pool is
				// consumed by more rejections.
				e.addFinding(Finding{Kind: FindingTargetRejected, Confidence: ConfidenceLow,
					Detail: rejectionDetail("mutation "+mutationName, cleanResp.Status, mutResp.Status), Response: mutResp.Seq})
				return e.finish(), nil
			}
			// Simple differential signal: status change or large TTFB residual gap.
			if cleanResp != nil && cleanResp.Status != mutResp.Status {
				detail := fmt.Sprintf("mutation=%s clean=%d mutated=%d", mutationName, cleanResp.Status, mutResp.Status)
				duplicate := false
				for _, existing := range e.res.Findings {
					if existing.Kind == "differential_status" && strings.HasPrefix(existing.Detail, "mutation="+mutationName+" ") {
						duplicate = true
						break
					}
				}
				if !duplicate {
					e.addFinding(Finding{Kind: "differential_status", Confidence: ConfidenceMedium, Detail: detail, Response: mutResp.Seq})
				}
			}
			if cleanResp != nil {
				bdmDelta := omnislash.BDMScore([]byte(mutResp.Body)) - omnislash.BDMScore([]byte(cleanResp.Body))
				if math.Abs(bdmDelta) > 0.1 {
					addFindingOnce(e.res, Finding{Kind: "bdm_complexity_shift", Confidence: ConfidenceLow,
						Detail: fmt.Sprintf("bdm_delta=%.3f mutation=%s", bdmDelta, mutationName)})
				}
			}
		}
		_ = cleanErr
		_ = mutErr
		_ = mutation
		if cleanHasResid && mutHasResid {
			cleanResiduals = append(cleanResiduals, cleanResid)
			mutResiduals = append(mutResiduals, mutResid)
			drift := mutResid - cleanResid
			if cleanResp != nil && mutResp != nil {
				cleanBody, mutBody := []byte(cleanResp.Body), []byte(mutResp.Body)
				metricVectors = append(metricVectors, []float64{
					drift,
					math.Abs(drift) / noiseMS,
					float64(len(mutBody) - len(cleanBody)),
					omnislash.StructureMDLShift(cleanBody, mutBody, responseContentType(mutResp)),
					omnislash.JSDTokens(cleanBody, mutBody),
				})
			}
			eValueStop := cs.Observe(drift)
			// Howard-Ramdas CI: at t >= 3 stop either with a positive signal
			// (the whole interval above the anomaly band) or with a clean
			// no-shift verdict (the whole interval inside the zero band).
			ciStop, signal := cs.ShouldStop(minRobustPairs)
			if ciStop || eValueStop && len(cleanResiduals) >= minRobustPairs {
				csStopped = true
				if stats, ok := EvaluateRobustTiming(cleanResiduals, mutResiduals, p.robustAlpha(), sigmaMS, baselineFilter.Estimate()); ok && (signal || stats.Stop) {
					recordRobustTiming(e, stats)
				}
				return e.finish(), nil
			}
		}
		// Koopman/DMD phase lock: once four mutated observations exist, the
		// dominant buffer-reset frequency chooses an anti-phase window for the
		// next pair's last-byte send. The window is capped to keep the probes
		// inside the jitter gate's anti-spam budget.
		if len(mutLatencies) >= 4 {
			if fit, ok := FitBufferPhase(mutLatencies, hold); ok {
				phaseOffset = fit.AntiPhaseOffset()
				if phaseOffset > 10*time.Millisecond {
					phaseOffset = 10 * time.Millisecond
				}
			}
		}
	}

	stats, robustOK := EvaluateRobustTiming(cleanResiduals, mutResiduals, p.robustAlpha(), sigmaMS, baselineFilter.Estimate())
	if robustOK {
		recordRobustTiming(e, stats)
	}
	qualified := robustOK && timingEvidenceQualified(stats)
	metricNoise = []float64{noiseMS, 0.25, 64, 0.1, 0.1}
	if distance, ok := EvaluateCombinedShift(metricVectors, metricNoise); ok && distance > 3 &&
		timingEvidenceQualified(stats) {
		qualified = true
		addFindingOnce(e.res, Finding{Kind: "combined_weak_shift", Confidence: ConfidenceMedium,
			Detail: fmt.Sprintf("mahalanobis=%.3f dims=5 loc_ms=%.3f scale_ms=%.3f shape=%.3f",
				distance, stats.W2LocationMS, stats.W2ScaleMS, stats.W2ShapeScore),
			Score: CombinedShiftScore(distance)})
		if len(lastMutReq) > 0 {
			e.res.RawPair = &RawPair{
				Clean:    string(lastCleanReq),
				Mutated:  string(lastMutReq),
				Minimal:  string(minimalDifferentialRequest(lastMutReq)),
				Mutation: lastMutationName,
			}
		}
	}
	// Layer 4 is expensive: run it only for candidates that survived Layers 2/3.
	if qualified && len(mutLatencies) >= 4 {
		summary := ComputeTDA(mutLatencies, max(1.5*noiseMS, 5))
		e.res.TDASummary = &summary
		if summary.Beta1 >= 1 {
			addFindingOnce(e.res, Finding{Kind: "tda_persistent_loop", Confidence: ConfidenceMedium,
				Detail: fmt.Sprintf("beta1=%d max_persistence=%.3f", summary.Beta1, summary.MaxPersistence)})
			sendSchedule := make([]float64, len(mutLatencies))
			for i := range sendSchedule {
				sendSchedule[i] = float64(i) / float64(len(sendSchedule))
			}
			if f := GrangerCausalityScore(sendSchedule, mutLatencies, 1); f > 5 {
				addFindingOnce(e.res, Finding{Kind: "granger_backend_dependence", Confidence: ConfidenceMedium,
					Detail: fmt.Sprintf("granger_f=%.3f", f)})
			}
		}
	}
	if fit, ok := FitBufferPhase(mutLatencies, hold); ok {
		addFindingOnce(e.res, Finding{Kind: "koopman_buffer_phase", Confidence: ConfidenceLow,
			Detail: fmt.Sprintf("omega=%.1frad/s sigma=%.1f/s anti_phase=%s rank=%d",
				fit.DominantOmega, fit.DominantSigma, fit.AntiPhaseOffset(), fit.Rank)})
	}
	if z, detail, ok := timingDesyncFinding(&cleanSonar, &mutSonar); ok {
		e.addFinding(Finding{Kind: "differential_ttfb", Confidence: ConfidenceLow, Detail: detail})
		// A jitter-gated residual gap is a timing-only desync signal. It is
		// recorded separately so the byte-level parser FSM can still win with a
		// stronger verdict, but it is never silently discarded. The medium
		// verdict is emitted only when the W2 location gate survives the same
		// Pareto/symmetric-noise rejection as the robust path.
		if math.Abs(z) >= SignalZThreshold && timingEvidenceQualified(stats) {
			e.addFinding(Finding{Kind: string(ParserTimingDesync), Confidence: ConfidenceMedium, Detail: detail})
			e.res.TimingDivergence = string(ParserTimingDesync)
		}
	}
	if len(e.res.Findings) == 0 {
		e.addFinding(Finding{Kind: "differential_no_signal", Confidence: ConfidenceLow, Detail: "no status/neighbor shift detected"})
	}
	return e.finish(), nil
}

// recordRobustTiming writes the auditable robust summary and promotes a
// sequential rejection to the weak Timing_Desync verdict. It never produces a
// confirmed finding: timing-only evidence still needs byte-level correlation.
func recordRobustTiming(e *exec, stats RobustTimingStats) {
	if e == nil || !stats.Stop {
		return
	}
	// A sequential/e-value stop alone is not sufficient: Pareto jitter can
	// stretch both tails symmetrically and cross the martingale threshold while
	// leaving W2 location at the channel baseline. Require the location gate
	// before promoting a medium timing verdict or exporting a PoC.
	if !timingEvidenceQualified(stats) {
		return
	}
	detail := stats.Format()
	addFindingOnce(e.res, Finding{Kind: "differential_ttfb_robust", Confidence: ConfidenceLow, Detail: detail})
	addFindingOnce(e.res, Finding{Kind: string(ParserTimingDesync), Confidence: ConfidenceMedium, Detail: detail})
	if stats.W2Source == "backend_tail" {
		addFindingOnce(e.res, Finding{Kind: "parser_tail_asymmetry", Confidence: ConfidenceMedium, Detail: detail})
	}
	e.res.TimingDivergence = string(ParserTimingDesync)
}

// timingDesyncFinding compares the clean and mutated Kalman residual streams.
// A pair without valid samples on either side carries no timing evidence.
func timingDesyncFinding(clean, mutated *Welford) (z float64, detail string, ok bool) {
	if clean == nil || mutated == nil || clean.Count() == 0 || mutated.Count() == 0 {
		return 0, "", false
	}
	z = (mutated.Mean() - clean.Mean()) / mutated.StdDev(DefaultMinSigmaMS)
	detail = fmt.Sprintf("clean_residual_ms=%.3f mutated_residual_ms=%.3f z=%.3f", clean.Mean(), mutated.Mean(), z)
	return z, detail, true
}

func pairedStatus(resp *Response) int {
	if resp == nil {
		return -1
	}
	return resp.Status
}

func responseContentType(resp *Response) string {
	if resp == nil {
		return ""
	}
	if values := resp.headerValues("Content-Type"); len(values) > 0 {
		return values[0]
	}
	return ""
}

// responseStructuralShift reports a structural distance only when both bodies
// have value-free tokens (HTML tags or JSON keys). A text/plain response has no
// skeleton, so callers must fall back to raw NCD instead of inventing one.
func responseStructuralShift(base []byte, baseContentType string, sample *Response) (float64, bool) {
	if sample == nil {
		return 0, false
	}
	baseProfile := omnislash.AnalyzeStructure(base, baseContentType)
	if !baseProfile.HasTokens() {
		return 0, false
	}
	sampleProfile := omnislash.AnalyzeStructure([]byte(sample.Body), responseContentType(sample))
	if !sampleProfile.HasTokens() {
		return 0, false
	}
	return omnislash.StructuralDistance(baseProfile, sampleProfile), true
}

func buildCleanRequest(target Target) []byte {
	p := AppendCacheBuster(target.RequestPath())
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\n%sUser-Agent: omnislash-probe/1\r\nAccept: */*\r\nConnection: close\r\n\r\n", p, target.HostHeader(), targetHeaderBlock(target))
	return []byte(req)
}

// minimalDifferentialRequest runs the same AST-ddmin pass the smuggle chain
// uses, but keeps the framing ambiguity that produced the shift instead of a
// generic marker. The result is what a human pastes into Caido Replay.
func minimalDifferentialRequest(raw []byte) []byte {
	ast := obfuscation.ParseRequestAST(raw)
	if len(ast.Headers) == 0 && len(ast.FramingMeta) == 0 {
		return raw
	}
	preserves := func(candidate obfuscation.RequestAST) bool {
		rendered := strings.ToLower(string(candidate.Render()))
		return strings.Contains(rendered, "transfer-encoding:") ||
			obfuscation.HasFramingConflict(candidate)
	}
	if !preserves(ast) {
		return raw
	}
	minimal := obfuscation.MinimizeASTPayload(ast, preserves).Render()
	if len(minimal) == 0 {
		return raw
	}
	return minimal
}

// Ensure interfaces.
var _ Probe = (*DifferentialFuzzProbe)(nil)
var _ MultiConnProbe = (*DifferentialFuzzProbe)(nil)
