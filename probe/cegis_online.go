package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sort"
	"strings"
	"time"

	rawhttp "github.com/projectdiscovery/rawhttp/client"
	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/obfuscation"
)

var (
	// ErrFrontendRejected means a candidate was closed or rejected by the edge
	// while the clean baseline on the same pinned session was healthy. It is a
	// target-side observation, not a dead proxy.
	ErrFrontendRejected = errors.New("probe: front-end rejected the candidate with a healthy baseline")

	errOracleInconclusive = errors.New("probe: CEGIS measurement inconclusive")
	errBaselineFailed     = errors.New("probe: CEGIS baseline unavailable")
)

const (
	defaultOracleTimeout           = 10 * time.Second
	defaultOracleVictimBudget      = 400 * time.Millisecond
	defaultOracleMaxVictimResp     = 4
	defaultOracleMaxVictimBytes    = 64 << 10
	defaultOracleMaxRequests       = 4096
	defaultOracleMaxDuration       = 10 * time.Minute
	defaultOracleMaxTransportFails = 3
	defaultOracleMaxRuleFails      = 2
)

// OnlineGrammarOracle measures one CEGIS candidate at a time against a clean
// baseline on the same pinned ConnSource. It never decides a finding from a
// bare 400/501: a front-end reject requires a matching clean-mutation control,
// and a backend observation is accepted only when the canary or an extra
// response proves the smuggled side was reached.
type OnlineGrammarOracle struct {
	Source    ConnSource
	Target    Target
	Timeout   time.Duration
	MaxHeader int64
	MaxBody   int64
	// Canary is the inner-request marker. The probe sets it when it builds the
	// smuggled request; when empty, the oracle generates one.
	Canary string

	baseline        *oracleObservation
	baselineReq     []byte
	baselineVictim  *oracleObservation
	canary          string
	canaryReflected bool
	cleanControls   map[string]*oracleObservation
	// signals stores the victim-side W2/TDA/MDL divergence for each candidate
	// payload. GrammarCEGISSynthesizer asks for the signal by candidate bytes,
	// so a stateful "last observation" would attribute a later candidate to an
	// earlier one.
	signals map[string]obfuscation.GrammarSignal

	started     time.Time
	requests    int
	consecutive int
	sameRule    map[string]int
	aborted     bool
}

type oracleObservation struct {
	status     int
	bodyHash   string
	bodyLen    int
	canarySeen bool
	body       []byte
	latency    time.Duration
}

// Oracle returns the legacy status-only view. RuleOracle is preferred by
// GrammarCEGISSynthesizer because transport counters need the rule identity.
func (o *OnlineGrammarOracle) Oracle(ctx context.Context) obfuscation.GrammarOracle {
	rule := o.RuleOracle(ctx)
	return func(candidate []byte) (int, error) {
		return rule(candidate, nil)
	}
}

// RuleOracle returns the stateful FSM. It is safe for sequential CEGIS use.
func (o *OnlineGrammarOracle) RuleOracle(ctx context.Context) obfuscation.GrammarRuleOracle {
	return func(candidate []byte, rules []obfuscation.GrammarRule) (int, error) {
		return o.observe(ctx, candidate, rules)
	}
}

func (o *OnlineGrammarOracle) observe(ctx context.Context, candidate []byte, rules []obfuscation.GrammarRule) (int, error) {
	if o == nil || o.Source == nil {
		return 0, errors.New("probe: online CEGIS oracle has no connection source")
	}
	if len(candidate) == 0 {
		return 0, errors.New("probe: online CEGIS candidate is empty")
	}
	if o.aborted {
		return 0, obfuscation.ErrCEGISAbort
	}
	if o.started.IsZero() {
		o.started = time.Now()
	}
	if time.Since(o.started) > o.maxDuration() {
		o.aborted = true
		return 0, fmt.Errorf("%w: time budget exhausted", obfuscation.ErrCEGISAbort)
	}
	if o.baseline == nil {
		if err := o.measureBaseline(ctx); err != nil {
			o.aborted = true
			return 0, fmt.Errorf("%w: %v", obfuscation.ErrCEGISAbort, err)
		}
	}
	canaryInCandidate := o.canary != "" && bytes.Contains(candidate, []byte(o.canary))
	candidateObs, victimObs, err := o.measureCandidate(ctx, candidate, !canaryInCandidate)
	if err != nil {
		return o.transportResult(rules, err)
	}
	return o.classify(ctx, rules, candidateObs, victimObs)
}

func (o *OnlineGrammarOracle) measureBaseline(ctx context.Context) error {
	req, err := o.controlRequest(false)
	if err != nil {
		return err
	}
	obs, err := o.exchange(ctx, req)
	if err != nil {
		return fmt.Errorf("%w: %v", errBaselineFailed, err)
	}
	o.baseline = obs
	o.baselineReq = append([]byte(nil), req...)
	if o.Canary != "" {
		o.canary = o.Canary
	} else {
		o.canary = "omni-" + newNonce()
	}

	canaryReq, err := o.controlRequest(true)
	if err == nil {
		if cobs, cerr := o.exchange(ctx, canaryReq); cerr == nil {
			o.canaryReflected = cobs.canarySeen
		} else {
			// Without a canary calibration, ignoring canary hits is the safe
			// choice: it can only suppress a false BACKEND_EVIDENCE.
			o.canaryReflected = true
		}
	} else {
		o.canaryReflected = true
	}
	// A clean victim response is the reference for the W2/TDA/MDL signal. It is
	// sent once, before any candidate, so a candidate can only be positive when
	// it actually changes how the next request is answered.
	if vreq, verr := o.victimRequest(false); verr == nil {
		if vobs, verr := o.exchange(ctx, vreq); verr == nil {
			o.baselineVictim = vobs
		}
	}
	return nil
}

func (o *OnlineGrammarOracle) controlRequest(withCanary bool) ([]byte, error) {
	headers := []rawhttp.Header{
		{Key: "Host", Value: o.Target.HostHeader()},
		{Key: "User-Agent", Value: "omnislash-probe/1"},
		{Key: "Accept", Value: "*/*"},
		{Key: "Connection", Value: "close"},
	}
	if withCanary && o.canary != "" {
		headers = append(headers, rawhttp.Header{Key: "X-Omni-Cegis", Value: o.canary})
	}
	return render(requestSpec{Method: "GET", Path: o.Target.RequestPath(), Headers: headers})
}

func (o *OnlineGrammarOracle) victimRequest(withCanary bool) ([]byte, error) {
	headers := []rawhttp.Header{
		{Key: "Host", Value: o.Target.HostHeader()},
		{Key: "User-Agent", Value: "omnislash-probe/1"},
		{Key: "Accept", Value: "*/*"},
		{Key: "Connection", Value: "keep-alive"},
	}
	if withCanary && o.canary != "" {
		headers = append(headers, rawhttp.Header{Key: "X-Omni-Cegis", Value: o.canary})
	}
	return render(requestSpec{Method: "GET", Path: o.Target.RequestPath(), Headers: headers})
}

func (o *OnlineGrammarOracle) measureCandidate(ctx context.Context, candidate []byte, withVictimCanary bool) (*oracleObservation, []*oracleObservation, error) {
	if err := o.charge(); err != nil {
		return nil, nil, err
	}
	conn, br, err := o.open(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()

	if err := o.write(ctx, conn, candidate); err != nil {
		return nil, nil, err
	}
	candidateObs, err := o.readOne(conn, br, o.timeout())
	if err != nil {
		return nil, nil, err
	}

	victimReq, err := o.victimRequest(withVictimCanary)
	if err != nil {
		return nil, nil, err
	}
	// First try the same connection: a front end that kept it alive may deliver
	// the smuggled response there. If it closed, retry the victim on a fresh
	// pinned connection.
	if err := o.write(ctx, conn, victimReq); err == nil {
		if victim, verr := o.readVictim(conn, br); verr == nil {
			o.recordSignal(candidate, victim)
			return candidateObs, victim, nil
		}
	}
	_ = conn.Close()

	conn2, br2, err := o.open(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer conn2.Close()
	if err := o.write(ctx, conn2, victimReq); err != nil {
		return nil, nil, err
	}
	victim, err := o.readVictim(conn2, br2)
	if err != nil {
		return nil, nil, err
	}
	o.recordSignal(candidate, victim)
	return candidateObs, victim, nil
}

func (o *OnlineGrammarOracle) classify(ctx context.Context, rules []obfuscation.GrammarRule, candidate *oracleObservation, victim []*oracleObservation) (int, error) {
	o.consecutive = 0
	canaryHit := !o.canaryReflected && candidate.canarySeen
	extra := len(victim) > 1
	for _, v := range victim {
		if !o.canaryReflected && v.canarySeen {
			canaryHit = true
		}
	}
	// Canary or an extra response means the smuggled side was reached. Never
	// turn that into a CEGIS counterexample because the status happened to be
	// 400/501.
	if canaryHit || extra {
		return 200, nil
	}
	if !isRejectStatus(candidate.status) {
		return 200, nil
	}
	if len(victim) != 1 || !o.sameBaseline(victim[0]) {
		// The victim changed: construction/backend evidence, not a front-end
		// grammar rejection.
		return 200, nil
	}

	key := oracleRuleKey(rules)
	if o.cleanControls == nil {
		o.cleanControls = make(map[string]*oracleObservation)
	}
	control, ok := o.cleanControls[key]
	if !ok {
		clean, applied := obfuscation.ApplyGrammarRules(o.baselineReq, rules)
		if !applied || len(clean) == 0 {
			return 0, errOracleInconclusive
		}
		if err := o.charge(); err != nil {
			return 0, err
		}
		cobs, err := o.exchange(ctx, clean)
		if err != nil {
			return o.transportResult(rules, err)
		}
		o.consecutive = 0
		control = cobs
		o.cleanControls[key] = cobs
	}
	if isRejectStatus(control.status) && control.status == candidate.status {
		return 400, nil // clean mutation is rejected too: front-end grammar reject
	}
	return 200, nil // clean mutation passed: backend/construction suspect
}

func (o *OnlineGrammarOracle) sameBaseline(v *oracleObservation) bool {
	if o.baseline == nil || v == nil {
		return false
	}
	return v.status == o.baseline.status &&
		v.bodyHash == o.baseline.bodyHash &&
		v.bodyLen == o.baseline.bodyLen
}

func (o *OnlineGrammarOracle) transportResult(rules []obfuscation.GrammarRule, cause error) (int, error) {
	if errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
		// Context cancellation is not target evidence.
		return 0, cause
	}
	o.consecutive++
	key := oracleRuleKey(rules)
	if o.sameRule == nil {
		o.sameRule = make(map[string]int)
	}
	o.sameRule[key]++
	if len(rules) > 0 && o.sameRule[key] >= o.maxRuleFails() && o.baseline != nil {
		return 400, nil // the edge consistently closes this class: reject it
	}
	if o.consecutive >= o.maxTransportFails() {
		o.aborted = true
		return 0, fmt.Errorf("%w: %v", obfuscation.ErrCEGISAbort, cause)
	}
	return 0, errOracleInconclusive
}

func (o *OnlineGrammarOracle) exchange(ctx context.Context, payload []byte) (*oracleObservation, error) {
	if err := o.charge(); err != nil {
		return nil, err
	}
	conn, br, err := o.open(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := o.write(ctx, conn, payload); err != nil {
		return nil, err
	}
	return o.readOne(conn, br, o.timeout())
}

func (o *OnlineGrammarOracle) open(ctx context.Context) (net.Conn, *bufio.Reader, error) {
	conn, err := o.dial(ctx)
	if err != nil {
		return nil, nil, err
	}
	return conn, bufio.NewReaderSize(conn, 16<<10), nil
}

func (o *OnlineGrammarOracle) dial(ctx context.Context) (net.Conn, error) {
	type oracleDialer interface {
		DialOracle(context.Context) (net.Conn, error)
	}
	if d, ok := o.Source.(oracleDialer); ok {
		return d.DialOracle(ctx)
	}
	type mutationAware interface {
		MutationEnabled() bool
	}
	if m, ok := o.Source.(mutationAware); ok && m.MutationEnabled() {
		return nil, errors.New("probe: online CEGIS requires DialOracle when mutation is enabled")
	}
	return o.Source.Dial(ctx)
}

func (o *OnlineGrammarOracle) write(ctx context.Context, conn net.Conn, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(o.timeout())
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetWriteDeadline(deadline)
	for len(payload) > 0 {
		n, err := conn.Write(payload)
		if n > 0 {
			payload = payload[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (o *OnlineGrammarOracle) readOne(conn net.Conn, br *bufio.Reader, budget time.Duration) (*oracleObservation, error) {
	deadline := time.Now().Add(budget)
	_ = conn.SetReadDeadline(deadline)
	start := time.Now()
	resp, err := readResponse(br, 0, o.maxHeader(), o.maxBody())
	if resp == nil {
		if err == nil {
			return nil, errOracleInconclusive
		}
		return nil, err
	}
	if err != nil && !isTimeout(err) {
		return nil, err
	}
	obs := o.observation(resp)
	obs.latency = time.Since(start)
	return obs, nil
}

func (o *OnlineGrammarOracle) readVictim(conn net.Conn, br *bufio.Reader) ([]*oracleObservation, error) {
	deadline := time.Now().Add(o.victimBudget())
	var out []*oracleObservation
	bytesRead := 0
	for len(out) < o.maxVictimResponses() && bytesRead < o.maxVictimBytes() {
		_ = conn.SetReadDeadline(deadline)
		bodyLimit := int64(o.maxVictimBytes() - bytesRead)
		if configured := o.maxBody(); configured > 0 && configured < bodyLimit {
			bodyLimit = configured
		}
		start := time.Now()
		resp, err := readResponse(br, 0, o.maxHeader(), bodyLimit)
		if resp != nil {
			obs := o.observation(resp)
			obs.latency = time.Since(start)
			out = append(out, obs)
			bytesRead += len(resp.Raw)
			if err != nil {
				break
			}
			continue
		}
		if err == nil {
			break
		}
		if isTimeout(err) {
			break
		}
		if len(out) > 0 {
			break // EOF/RST after a parsed response is a normal end of burst
		}
		return out, err
	}
	return out, nil
}

func (o *OnlineGrammarOracle) observation(resp *Response) *oracleObservation {
	body := []byte(resp.Body)
	sum := sha256.Sum256(body)
	canary := o.canary != "" && (strings.Contains(resp.Body, o.canary) || headersContain(resp.Headers, o.canary))
	// The body copy is capped: the signal only needs enough bytes for the MDL
	// comparator, not the whole response.
	limit := len(body)
	if limit > 64<<10 {
		limit = 64 << 10
	}
	return &oracleObservation{
		status:     resp.Status,
		bodyHash:   hex.EncodeToString(sum[:]),
		bodyLen:    len(body),
		canarySeen: canary,
		body:       append([]byte(nil), body[:limit]...),
	}
}

func (o *OnlineGrammarOracle) charge() error {
	o.requests++
	if o.requests > o.maxRequests() {
		o.aborted = true
		return fmt.Errorf("%w: request budget exhausted", obfuscation.ErrCEGISAbort)
	}
	return nil
}

func (o *OnlineGrammarOracle) timeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return defaultOracleTimeout
}

func (o *OnlineGrammarOracle) victimBudget() time.Duration {
	if o.Timeout > 0 && o.Timeout < defaultOracleVictimBudget {
		return o.Timeout
	}
	return defaultOracleVictimBudget
}

func (o *OnlineGrammarOracle) maxHeader() int64 {
	if o.MaxHeader > 0 {
		return o.MaxHeader
	}
	return defaultMaxHeader
}

func (o *OnlineGrammarOracle) maxBody() int64 {
	if o.MaxBody > 0 {
		return o.MaxBody
	}
	return defaultMaxBody
}

func (o *OnlineGrammarOracle) maxRequests() int           { return defaultOracleMaxRequests }
func (o *OnlineGrammarOracle) maxDuration() time.Duration { return defaultOracleMaxDuration }
func (o *OnlineGrammarOracle) maxTransportFails() int     { return defaultOracleMaxTransportFails }
func (o *OnlineGrammarOracle) maxRuleFails() int          { return defaultOracleMaxRuleFails }
func (o *OnlineGrammarOracle) maxVictimResponses() int    { return defaultOracleMaxVictimResp }
func (o *OnlineGrammarOracle) maxVictimBytes() int        { return defaultOracleMaxVictimBytes }

// recordSignal stores the victim-side W2/TDA/MDL divergence for one candidate.
// The victim request is identical for every candidate, so a changed victim is
// parser state, not the echo of a mutated request. A sub-5ms latency delta is
// not promoted to W2/TDA; local Docker jitter is larger than that.
func (o *OnlineGrammarOracle) recordSignal(candidate []byte, victim []*oracleObservation) {
	if o == nil || o.baselineVictim == nil || len(victim) == 0 || victim[0] == nil {
		return
	}
	v := victim[0]
	signal := obfuscation.GrammarSignal{}
	if len(victim) > 1 {
		// The oracle already treats an extra victim response as backend
		// evidence. Promote that same evidence to the CEGIS signal so a
		// confirmed extra response reaches ddmin instead of being reported as
		// an unconfirmed grammar.
		signal.MDL = 1.0
	}
	if len(o.baselineVictim.body) > 0 && len(v.body) > 0 {
		if mdl := omnislash.NewMDLComparator(o.baselineVictim.body).Shift(v.body); mdl > signal.MDL {
			signal.MDL = mdl
		}
	}
	if o.baselineVictim.latency > 0 && v.latency > 0 {
		baseMS := float64(o.baselineVictim.latency.Microseconds()) / 1000
		candMS := float64(v.latency.Microseconds()) / 1000
		if math.Abs(candMS-baseMS) >= 5 {
			signal.W2Sq = Wasserstein2Decompose([]float64{baseMS}, []float64{candMS}).W2Sq
			signal.TDA = ComputeTDA([]float64{baseMS, candMS}, 5).MaxPersistence
		}
	}
	if o.signals == nil {
		o.signals = make(map[string]obfuscation.GrammarSignal)
	}
	o.signals[oracleCandidateKey(candidate)] = signal
}

// SignalFor returns the stored signal for the exact candidate bytes. The
// synthesizer scores candidates after the oracle measured them, so the lookup
// is by payload and never by "most recent observation".
func (o *OnlineGrammarOracle) SignalFor(candidate []byte) obfuscation.GrammarSignal {
	if o == nil || o.signals == nil {
		return obfuscation.GrammarSignal{}
	}
	return o.signals[oracleCandidateKey(candidate)]
}

func oracleCandidateKey(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func isRejectStatus(status int) bool { return status == 400 || status == 501 }

func oracleRuleKey(rules []obfuscation.GrammarRule) string {
	if len(rules) == 0 {
		return "base"
	}
	names := make([]string, len(rules))
	for i, rule := range rules {
		names[i] = string(rule)
	}
	sort.Strings(names)
	return strings.Join(names, "|")
}

func headersContain(headers []Header, needle string) bool {
	for _, h := range headers {
		if strings.Contains(h.Value, needle) || strings.Contains(h.Key, needle) {
			return true
		}
	}
	return false
}
