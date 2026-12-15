package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net"
	"sort"
	"strings"

	rawhttp "github.com/projectdiscovery/rawhttp/client"
	"github.com/skyrimdlyalohov-droid/omnislash"
)

// GadgetMode selects how gadget discovery is triggered and confirmed.
type GadgetMode string

const (
	// GadgetChained is the default. The orchestrator invokes it only after a
	// FE_Closed_BE_Waiting desync verdict and searches for gadgets inside the
	// already established request chain.
	GadgetChained GadgetMode = "chained"
	// GadgetStandalone searches live targets directly and requires both
	// canary reflection and cache persistence on a clean control GET.
	GadgetStandalone GadgetMode = "standalone"
	// GadgetUnkeyedCache is the explicit alias of GadgetStandalone.
	GadgetUnkeyedCache GadgetMode = "unkeyed-cache"
	// GadgetHadamard uses Hadamard rows plus OMP to reconstruct single and
	// pairwise unkeyed-header factors, then falls back to binary group search
	// when the compressed measurements are not conclusive.
	GadgetHadamard GadgetMode = "hadamard"
)

// Standalone reports whether the mode probes live targets without a prior
// desync verdict and requires canary reflection.
func (m GadgetMode) Standalone() bool {
	return m == GadgetStandalone || m == GadgetUnkeyedCache || m == GadgetHadamard
}

// Valid reports whether the mode is one of the two supported discovery flows.
func (m GadgetMode) Valid() bool {
	return m == "" || m == GadgetChained || m.Standalone()
}

// DefaultGadgetHeaders is the built-in candidate set for group testing. These
// are ordinary proxy/cache headers, not scanner signatures: their values are
// fresh cryptographic canaries generated for each run.
var DefaultGadgetHeaders = []string{
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"X-Forwarded-Server",
	"X-Forwarded-For",
	"X-Forwarded-Port",
	"X-Forwarded-Path",
	"X-Real-IP",
	"X-Client-IP",
	"X-Original-URL",
	"X-Rewrite-URL",
	"X-Host",
	"Fastly-Host",
	"Forwarded",
	"Via",
	"Referer",
	"Origin",
	"Accept-Language",
}

const (
	defaultGadgetBatchSize   = 16
	defaultGadgetMaxRequests = 64
	defaultGadgetMaxAttempts = 2
	defaultGadgetThreshold   = 0.15
)

// canaryReader is a field on GadgetProbe (gadgets.go); tests replace it with a
// deterministic reader. Production always uses crypto/rand.
func (p *GadgetProbe) canary() (string, error) {
	reader := p.canaryReader
	if reader == nil {
		reader = rand.Reader
	}
	var raw [12]byte
	if _, err := io.ReadFull(reader, raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func (p *GadgetProbe) batchMode() bool { return len(p.Headers) > 0 }

func (p *GadgetProbe) batchSize() int {
	if p.BatchSize <= 0 {
		return defaultGadgetBatchSize
	}
	if p.BatchSize > 32 {
		return 32
	}
	return p.BatchSize
}

func (p *GadgetProbe) requestBudget() int {
	if p.MaxRequests <= 0 {
		return defaultGadgetMaxRequests
	}
	return p.MaxRequests
}

func (p *GadgetProbe) attempts() int {
	if p.MaxAttempts <= 0 {
		return defaultGadgetMaxAttempts
	}
	return p.MaxAttempts
}

func (p *GadgetProbe) structuralThreshold() float64 {
	if p.StructuralThreshold > 0 {
		return p.StructuralThreshold
	}
	return defaultGadgetThreshold
}

func (p *GadgetProbe) headerCandidates() ([]string, error) {
	source := p.Headers
	if len(source) == 0 {
		source = DefaultGadgetHeaders
	}
	seen := make(map[string]struct{}, len(source))
	out := make([]string, 0, len(source))
	for _, header := range source {
		header = strings.TrimSpace(header)
		if header == "" || strings.ContainsAny(header, " \t\r\n:") {
			return nil, fmt.Errorf("probe: invalid gadget header %q", header)
		}
		key := strings.ToLower(header)
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, header)
	}
	return stubbornHeaderNames(out), nil
}

// stubbornHeaderNames canonicalizes independent candidate headers so that a
// reordered but equivalent candidate set does not consume extra group tests.
// Framing/cache-control headers are stubborn barriers and keep their position.
func stubbornHeaderNames(headers []string) []string {
	filter := NewStubbornSetFilter("host", "content-length", "transfer-encoding", "cache-control", "connection")
	actions := make([]StubbornAction, 0, len(headers))
	for i, header := range headers {
		actions = append(actions, StubbornAction{Kind: "header", Key: header, Index: i})
	}
	canonical := filter.CanonicalActions(actions)
	out := make([]string, 0, len(canonical))
	for _, action := range canonical {
		out = append(out, headers[action.Index])
	}
	return out
}

// fixedConnSource lets Execute (one already dialed conn) use the same search
// implementation as ExecuteMulti. The probe never closes that conn: Runner
// owns it.
type fixedConnSource struct{ conn net.Conn }

func (s *fixedConnSource) Dial(context.Context) (net.Conn, error) {
	if s == nil || s.conn == nil {
		return nil, errors.New("probe: fixed connection source has no conn")
	}
	return s.conn, nil
}

// ExecuteMulti runs divide-and-conquer group testing. Every socket comes from
// the ConnSource, so one experiment still maps to one pinned exit IP.
func (p *GadgetProbe) ExecuteMulti(ctx context.Context, target Target, source ConnSource) (*Result, error) {
	if source == nil {
		return nil, errors.New("probe: nil conn source")
	}
	if p.batchMode() {
		return p.search(ctx, target, source, true)
	}
	run := (&Runner{}).Exchange(ctx, target, source, p.Name(), p.Timeout, p.MaxHeader, p.MaxBody)
	conn, err := run.OpenConn(DialPlain)
	if err != nil {
		return nil, err
	}
	defer run.Close()
	return p.executeSingle(ctx, target, conn)
}

// hadamardSearch runs the compressed-sensing path. A nil or ambiguous result
// returns conclusive=false so the caller can fall back to binary search.
func (p *GadgetProbe) hadamardSearch(ctx context.Context, target Target, source ConnSource, ownsConns bool) (*Result, bool, error) {
	candidates, err := p.headerCandidates()
	if err != nil {
		return nil, false, err
	}
	run := (&Runner{}).Exchange(ctx, target, source, p.Name(), p.Timeout, p.MaxHeader, p.MaxBody)
	if !ownsConns {
		run.Borrow()
	}
	if err := run.Open(); err != nil {
		return nil, false, err
	}
	e := run.Exec()
	run.Close()
	defer run.Close()
	mux := NewHadamardCacheMux(candidates)
	mux.Measurements = p.requestBudget()
	mux.Threshold = p.structuralThreshold()
	probePath := mux.IsolatePath(target.RequestPath())
	var baseline *Response
	mux.Signature = func(headers []string) ([]float64, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		requestHeaders := p.baseHeaders(target, !ownsConns)
		for _, name := range headers {
			requestHeaders = append(requestHeaders, rawhttp.Header{Key: name, Value: mux.Isolator})
		}
		resp, err := p.exchange(ctx, target, run, e, ownsConns, probePath, requestHeaders)
		if err != nil && resp == nil {
			return nil, err
		}
		if headers == nil {
			baseline = resp
		}
		return responseSignature(baseline, resp), nil
	}
	findings, err := mux.Decode()
	if err != nil {
		return e.finish(), false, nil
	}
	if len(findings) == 0 {
		return e.finish(), false, nil
	}
	for _, finding := range findings {
		names := append([]string(nil), finding.Headers...)
		e.res.UnkeyedHeaders = append(e.res.UnkeyedHeaders, names...)
		e.addFinding(Finding{
			Kind:       "unkeyed_header",
			Confidence: ConfidenceHigh,
			Detail:     fmt.Sprintf("Hadamard/OMP factor %v, delta=%.4f", names, finding.Delta),
		})
	}
	return e.finish(), true, nil
}

// responseSignature is the fixed-width vector OMP measures. It deliberately
// contains only structural values: status, header count, skeleton shift and
// token JSD. Dynamic body lengths and raw bytes never enter the mux.
func responseSignature(baseline, resp *Response) []float64 {
	if resp == nil {
		return []float64{0, 0, 0, 0, 0}
	}
	// Body length is deliberately excluded: token/timestamp lengths are
	// dynamic and would turn every row into a false measurement.
	out := []float64{float64(resp.Status), float64(len(resp.Headers)), 0, 0}
	if baseline != nil {
		out[2] = omnislash.StructuralShift([]byte(baseline.Body), []byte(resp.Body), "")
		out[3] = omnislash.JSDTokens([]byte(baseline.Body), []byte(resp.Body))
	}
	return out
}

// search is the group-testing core. A batch that changes the response is
// bisected until one header remains; negative batches are discarded. The
// Result keeps every wire write in Exchanges and every parsed response in
// Responses, so a finding can be exported verbatim through /api/caido/push.
func (p *GadgetProbe) search(ctx context.Context, target Target, source ConnSource, ownsConns bool) (*Result, error) {
	if p.Mode == GadgetHadamard && ownsConns {
		res, conclusive, err := p.hadamardSearch(ctx, target, source, ownsConns)
		if err != nil {
			return res, err
		}
		if conclusive {
			return res, nil
		}
		// Noisy or ambiguous measurements: fall through to the deterministic
		// binary group search rather than reporting a weak factor.
	}
	return p.searchBinary(ctx, target, source, ownsConns)
}

func (p *GadgetProbe) searchBinary(ctx context.Context, target Target, source ConnSource, ownsConns bool) (*Result, error) {
	if !p.Mode.Valid() {
		return nil, fmt.Errorf("probe: unknown gadget mode %q", p.Mode)
	}
	candidates, err := p.headerCandidates()
	if err != nil {
		return nil, err
	}
	run := (&Runner{}).Exchange(ctx, target, source, p.Name(), p.Timeout, p.MaxHeader, p.MaxBody)
	if !ownsConns {
		run.Borrow()
	}
	if err := run.Open(); err != nil {
		return nil, err
	}
	e := run.Exec()
	run.Close() // attribution only; the real exchanges get fresh conns
	defer run.Close()

	// In standalone mode the injected request and the control GET share one
	// cache key: a unique cache-busted path. A clean GET to the original path
	// would address a different key and could not prove persistence.
	probePath := target.RequestPath()
	if p.Mode.Standalone() {
		probePath = AppendCacheBuster(probePath)
	}

	used := 0
	baseline, err := p.exchange(ctx, target, run, e, ownsConns, probePath, p.baseHeaders(target, !ownsConns))
	used++
	if err != nil && baseline == nil {
		return e.finish(), err
	}
	if baseline == nil {
		return e.finish(), errors.New("probe: gadget search got no baseline response")
	}
	blocks := &gadgetBlockState{}
	if reason := blocks.observe(baseline); reason != "" {
		e.addFinding(Finding{Kind: "gadget_stop", Confidence: ConfidenceHigh, Detail: reason, Response: baseline.Seq})
		return e.finish(), nil
	}

	stack := [][]string{candidates}
	found := false
	for len(stack) > 0 && ctx.Err() == nil && used < p.requestBudget() {
		group := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if len(group) == 0 {
			continue
		}
		if len(group) > p.batchSize() {
			left, right := splitHeaderGroup(group)
			stack = append(stack, right, left)
			continue
		}

		resp, changed, detail, canaries, sendErr := p.testGroup(ctx, target, run, e, ownsConns, probePath, baseline, group)
		used++
		if sendErr != nil {
			e.addFinding(Finding{Kind: "gadget_request_error", Confidence: ConfidenceLow, Detail: sendErr.Error()})
			continue
		}
		if resp == nil {
			continue
		}
		if reason := blocks.observe(resp); reason != "" {
			e.addFinding(Finding{Kind: "gadget_stop", Confidence: ConfidenceHigh, Detail: reason, Response: resp.Seq})
			return e.finish(), nil
		}
		if parserRejected(baseline.Status, resp.Status) {
			// The target refused the syntax. Spending the rest of the pool on
			// this signature would only produce more rejection bytes.
			e.addFinding(Finding{Kind: FindingTargetRejected, Confidence: ConfidenceLow,
				Detail: rejectionDetail("gadget", baseline.Status, resp.Status), Response: resp.Seq})
			return e.finish(), nil
		}
		if !changed {
			continue
		}
		if len(group) == 1 {
			if p.Mode.Standalone() {
				// A changed response is not enough on a live target: an
				// intermediate hop may alter bytes without echoing our canary.
				// Only Location/body reflection confirms a gadget here.
				where := reflectionOf(resp, canaries)
				if where == "" {
					e.addFinding(Finding{
						Kind:       "gadget_reflection_missing",
						Confidence: ConfidenceLow,
						Detail:     fmt.Sprintf("header %s changed the response (%s) without reflecting the canary", group[0], detail),
						Response:   resp.Seq,
					})
					break
				}
				e.res.UnkeyedHeaders = append(e.res.UnkeyedHeaders, group[0])
				e.addFinding(Finding{
					Kind:       "gadget_reflected",
					Confidence: ConfidenceHigh,
					Detail:     fmt.Sprintf("header %s: %s", group[0], where),
					Response:   resp.Seq,
				})
				found = true
				if p.verifyCache(ctx, target, run, e, ownsConns, probePath, baseline, resp, canaries) {
					used++
				}
				break
			}
			e.res.UnkeyedHeaders = append(e.res.UnkeyedHeaders, group[0])
			e.addFinding(Finding{
				Kind:       "unkeyed_header",
				Confidence: ConfidenceHigh,
				Detail:     fmt.Sprintf("header %s changed the response: %s", group[0], detail),
				Response:   resp.Seq,
			})
			found = true
			break
		}
		left, right := splitHeaderGroup(group)
		stack = append(stack, right, left)
	}

	if !found && used >= p.requestBudget() {
		e.addFinding(Finding{Kind: "gadget_batch_unresolved", Confidence: ConfidenceLow,
			Detail: fmt.Sprintf("request budget %d exhausted before one header remained", p.requestBudget())})
	}
	if len(e.res.Findings) == 0 {
		e.addFinding(Finding{Kind: "gadget_no_signal", Confidence: ConfidenceLow, Detail: "no candidate header changed the response"})
	}
	return e.finish(), nil
}

// baseHeaders contains no scanner-specific User-Agent: only the Host and the
// connection policy needed to frame one response per request.
func (p *GadgetProbe) baseHeaders(target Target, reuse bool) []rawhttp.Header {
	connection := "close"
	if reuse {
		// Execute got one conn from the caller and must reuse it for every
		// group; ExecuteMulti owns fresh conns and keeps the one-shot framing.
		connection = "keep-alive"
	}
	return []rawhttp.Header{
		{Key: "Host", Value: target.HostHeader()},
		{Key: "Connection", Value: connection},
	}
}

func (p *GadgetProbe) requestHeaders(target Target, names []string, reuse bool) ([]rawhttp.Header, []string, error) {
	headers := p.baseHeaders(target, reuse)
	canaries := make([]string, 0, len(names))
	for _, name := range names {
		canary, err := p.canary()
		if err != nil {
			return nil, nil, fmt.Errorf("probe: canary: %w", err)
		}
		headers = append(headers, rawhttp.Header{Key: name, Value: canary})
		canaries = append(canaries, canary)
	}
	return headers, canaries, nil
}

func (p *GadgetProbe) testGroup(ctx context.Context, target Target, run *ExchangeRun, e *exec, ownsConns bool, path string, baseline *Response, names []string) (*Response, bool, string, []string, error) {
	var lastErr error
	for attempt := 0; attempt < p.attempts(); attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, false, "", nil, err
		}
		headers, canaries, err := p.requestHeaders(target, names, !ownsConns)
		if err != nil {
			return nil, false, "", nil, err
		}
		resp, err := p.exchange(ctx, target, run, e, ownsConns, path, headers)
		if err != nil && resp == nil {
			lastErr = err
			continue
		}
		if resp == nil {
			continue
		}
		changed, detail := p.responseChanged(baseline, resp, canaries)
		return resp, changed, detail, canaries, nil
	}
	return nil, false, "", nil, lastErr
}

func (p *GadgetProbe) exchange(ctx context.Context, target Target, run *ExchangeRun, e *exec, ownsConns bool, path string, headers []rawhttp.Header) (*Response, error) {
	if err := run.Reconnect(); err != nil {
		return nil, err
	}
	if ownsConns {
		defer run.Close()
	}
	payload, err := render(requestSpec{Method: "GET", Path: path, Headers: headers})
	if err != nil {
		return nil, fmt.Errorf("probe: render gadget batch: %w", err)
	}
	if err := e.write(payload); err != nil {
		return nil, err
	}
	resp, err := e.read()
	if err != nil && resp == nil {
		return nil, err
	}
	return resp, nil
}

// responseChanged looks for an unkeyed-header effect: status, Location,
// canary reflection, or a real structural shift. Dynamic values alone are
// filtered by the local skeleton comparator.
func (p *GadgetProbe) responseChanged(baseline, resp *Response, canaries []string) (bool, string) {
	if baseline == nil || resp == nil {
		return false, ""
	}
	if resp.Status != baseline.Status {
		return true, fmt.Sprintf("status %d -> %d", baseline.Status, resp.Status)
	}
	baseLocation := baseline.headerValues("Location")
	currentLocation := resp.headerValues("Location")
	if len(baseLocation) != len(currentLocation) {
		return true, fmt.Sprintf("Location headers %d -> %d", len(baseLocation), len(currentLocation))
	}
	for i := range baseLocation {
		if baseLocation[i] != currentLocation[i] {
			return true, fmt.Sprintf("Location %q -> %q", baseLocation[i], currentLocation[i])
		}
	}
	for _, header := range resp.Headers {
		for _, canary := range canaries {
			if strings.Contains(header.Key, canary) || strings.Contains(header.Value, canary) {
				return true, "canary reflected in response headers"
			}
		}
	}
	body := resp.Body + resp.Raw
	for _, canary := range canaries {
		if strings.Contains(body, canary) {
			return true, "canary reflected in response body"
		}
	}
	contentType := ""
	if values := resp.headerValues("Content-Type"); len(values) > 0 {
		contentType = values[0]
	}
	distance := omnislash.StructuralShift([]byte(baseline.Body), []byte(resp.Body), contentType)
	threshold := p.structuralThreshold()
	if distance > threshold {
		return true, fmt.Sprintf("structural shift %.3f", distance)
	}
	// MDL + JSD catch a changed token distribution/order that the set-based
	// skeleton cannot see, while ignoring rotating values (CSRF, timestamps,
	// analytics ids) in both body and volatile response headers.
	if mdl := omnislash.StructureMDLShift([]byte(baseline.Body), []byte(resp.Body), contentType); mdl > threshold {
		return true, fmt.Sprintf("structural MDL/JSD shift %.3f", mdl)
	}
	// Fixed-dictionary MDL: a newly introduced JSON key/tag is penalised
	// against the baseline model even when every volatile value rotated.
	if mdl := omnislash.NewMDLComparator([]byte(baseline.Body)).Shift([]byte(resp.Body)); mdl > threshold {
		return true, fmt.Sprintf("baseline-dictionary MDL shift %.3f", mdl)
	}
	if jsd := omnislash.JSDTokenSets(structuralHeaderNames(baseline), structuralHeaderNames(resp)); jsd > threshold {
		return true, fmt.Sprintf("response header token JSD %.3f", jsd)
	}
	return false, ""
}

// volatileResponseHeaders rotate per request and must not be counted as a
// structural change by the header-token comparator.
var volatileResponseHeaders = map[string]struct{}{
	"date": {}, "age": {}, "expires": {}, "last-modified": {}, "set-cookie": {},
	"etag": {}, "cf-ray": {}, "x-request-id": {}, "x-trace-id": {},
	"x-correlation-id": {}, "x-amzn-trace-id": {}, "x-cache": {}, "x-cache-hits": {},
}

func structuralHeaderNames(resp *Response) []string {
	if resp == nil {
		return nil
	}
	names := make([]string, 0, len(resp.Headers))
	for _, header := range resp.Headers {
		name := strings.ToLower(strings.TrimSpace(header.Key))
		if _, volatile := volatileResponseHeaders[name]; volatile || name == "" {
			continue
		}
		names = append(names, name)
	}
	return names
}

// reflectionOf reports the first location where a canary was echoed. Only
// Location and the body count as a reflecting gadget: other headers can be
// harmless intermediate hops and must not be promoted to an unkeyed finding.
func reflectionOf(resp *Response, canaries []string) string {
	if resp == nil {
		return ""
	}
	for _, header := range resp.Headers {
		if !strings.EqualFold(header.Key, "Location") {
			continue
		}
		for _, canary := range canaries {
			if strings.Contains(header.Value, canary) {
				return "canary reflected in Location header"
			}
		}
	}
	for _, canary := range canaries {
		if strings.Contains(resp.Body, canary) {
			return "canary reflected in response body"
		}
	}
	return ""
}

// sameLocation compares Location values in order; an absent Location is not
// equal to a present one.
func sameLocation(a, b *Response) bool {
	if a == nil || b == nil {
		return false
	}
	left, right := a.headerValues("Location"), b.headerValues("Location")
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// verifyCache follows a reflecting header with a clean GET on the same cache
// key. It never adds mutated headers and always dials a fresh connection when
// the caller owns conns, so a persisted poisoned entry is observed by a new
// socket rather than by the request that created it.
func (p *GadgetProbe) verifyCache(ctx context.Context, target Target, run *ExchangeRun, e *exec, ownsConns bool, path string, baseline, reflected *Response, canaries []string) bool {
	if used := len(e.res.Exchanges); used >= p.requestBudget() {
		e.addFinding(Finding{Kind: "cache_check_skipped", Confidence: ConfidenceLow,
			Detail: fmt.Sprintf("request budget %d exhausted before the clean control GET", p.requestBudget())})
		return false
	}
	control, err := p.exchange(ctx, target, run, e, ownsConns, path, p.baseHeaders(target, false))
	if err != nil && control == nil {
		e.addFinding(Finding{Kind: "cache_check_error", Confidence: ConfidenceLow, Detail: err.Error()})
		return true
	}
	if control == nil {
		return true
	}
	if parserRejected(baseline.Status, control.Status) {
		e.addFinding(Finding{Kind: FindingTargetRejected, Confidence: ConfidenceLow,
			Detail: rejectionDetail("control GET", baseline.Status, control.Status), Response: control.Seq})
		return true
	}
	where := reflectionOf(control, canaries)
	poisoned := where != "" || (!sameLocation(control, baseline) && sameLocation(control, reflected))
	if !poisoned {
		e.addFinding(Finding{Kind: "cache_check_negative", Confidence: ConfidenceLow,
			Detail: "clean control GET did not retain the reflected response", Response: control.Seq})
		return true
	}
	if where == "" {
		where = "poisoned Location persisted"
	}
	e.addFinding(Finding{
		Kind:       "cache_poisoned",
		Confidence: ConfidenceHigh,
		Detail:     where + " on clean GET " + path,
		Response:   control.Seq,
	})
	return true
}

// gadgetBlockState enforces the session STOP rules. A single 429/503 stops
// immediately; 403 needs a repeat to distinguish a block from a policy echo.
type gadgetBlockState struct{ forbidden int }

func (s *gadgetBlockState) observe(resp *Response) string {
	if resp == nil {
		return ""
	}
	switch resp.Status {
	case 429:
		return "STOP: rate limited (429)"
	case 503:
		return "STOP: service unavailable (503)"
	case 403:
		s.forbidden++
		if s.forbidden >= 2 {
			return "STOP: repeated 403"
		}
	default:
		s.forbidden = 0
	}
	return ""
}

func splitHeaderGroup(group []string) ([]string, []string) {
	half := len(group) / 2
	left := append([]string(nil), group[:half]...)
	right := append([]string(nil), group[half:]...)
	return left, right
}

var _ MultiConnProbe = (*GadgetProbe)(nil)

// Phase 1 of the escalation pipeline: compressed cache-key measurements and a
// global persistence check. Both blocks stay in this file and use injected
// response signatures, so no new service or socket owner is introduced.

// CacheSignature returns the value-free response signature for one header set.
// A nil set is the clean control. The callback owns all transport and may be a
// live cache probe or a recorded trace.
type CacheSignature func(headers []string) ([]float64, error)

// HadamardCacheMux multiplexes up to 32 header candidates through the rows of
// the Sylvester H32 matrix. A row activates the headers whose column sign is
// +1. Every generated request path carries one freshly generated 16-hex-digit
// isolator, so a poisoned entry can never be addressed by a normal user.
type HadamardCacheMux struct {
	Headers      []string
	Isolator     string
	Measurements int
	Threshold    float64
	Signature    CacheSignature
}

// HadamardFinding is one reconstructed cache-key factor: a single unkeyed
// header or a nonlinear pair that breaks a compound key (e.g. Vary).
type HadamardFinding struct {
	Headers []string
	Delta   float64
}

// NewHadamardCacheMux deduplicates the candidates, caps them at H32 and binds
// one cryptographic isolator to the whole experiment.
func NewHadamardCacheMux(headers []string) *HadamardCacheMux {
	seen := make(map[string]struct{}, len(headers))
	out := make([]string, 0, len(headers))
	for _, header := range headers {
		key := strings.ToLower(strings.TrimSpace(header))
		if key == "" {
			continue
		}
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, strings.TrimSpace(header))
		if len(out) == 32 {
			break
		}
	}
	return &HadamardCacheMux{Headers: out, Isolator: CacheBuster()}
}

// IsolatePath forces exactly one ?_omni_cb=<hex16> parameter. An existing
// parameter with that name is replaced, never appended, so a caller cannot
// accidentally retarget a previous canary.
func (m *HadamardCacheMux) IsolatePath(path string) string {
	if path == "" {
		path = "/"
	}
	isolator := m.Isolator
	if isolator == "" {
		isolator = CacheBuster()
		m.Isolator = isolator
	}
	parts := strings.SplitN(path, "?", 2)
	if len(parts) == 1 {
		return path + "?_omni_cb=" + isolator
	}
	segments := strings.Split(parts[1], "&")
	kept := segments[:0]
	for _, segment := range segments {
		if strings.HasPrefix(segment, "_omni_cb=") {
			continue
		}
		kept = append(kept, segment)
	}
	kept = append(kept, "_omni_cb="+isolator)
	return parts[0] + "?" + strings.Join(kept, "&")
}

// Rows returns the O(log N) Hadamard rows used for compressed sensing. Row 0
// is excluded: it is the all-headers control and cannot separate factors.
func (m *HadamardCacheMux) Rows() []int {
	if len(m.Headers) == 0 {
		return nil
	}
	budget := 2*bits.Len(uint(len(m.Headers)-1)) + 2
	if m.Measurements > 0 && m.Measurements < budget {
		budget = m.Measurements
	}
	if budget > 31 {
		budget = 31
	}
	rows := make([]int, 0, budget)
	for row := 1; row <= budget; row++ {
		rows = append(rows, row)
	}
	return rows
}

// Encode lists the headers active in one Hadamard row.
func (m *HadamardCacheMux) Encode(row int) []string {
	if row < 0 || row >= 32 {
		return nil
	}
	active := make([]string, 0, len(m.Headers))
	for i, header := range m.Headers {
		if hadamardSign(row, i) > 0 {
			active = append(active, header)
		}
	}
	return active
}

// BuildRequest renders one isolated smuggled request. Header bytes are edited
// in place before the header terminator; the CRLF layout and body are intact.
func (m *HadamardCacheMux) BuildRequest(base []byte, row int) []byte {
	at := bytes.Index(base, []byte("\r\n\r\n"))
	if at < 0 {
		return append([]byte(nil), base...)
	}
	lineEnd := bytes.Index(base, []byte("\r\n"))
	if lineEnd < 0 {
		return append([]byte(nil), base...)
	}
	fields := bytes.Fields(base[:lineEnd])
	if len(fields) >= 2 {
		fields[1] = []byte(m.IsolatePath(string(fields[1])))
	}
	out := make([]byte, 0, len(base)+256)
	out = append(out, fields[0]...)
	for _, field := range fields[1:] {
		out = append(out, ' ')
		out = append(out, field...)
	}
	// base[at:] is the CRLF ending the last original header followed by the
	// blank line. Rebuild that boundary exactly once around inserted headers.
	out = append(out, base[lineEnd:at]...)
	out = append(out, '\r', '\n')
	for _, header := range m.Encode(row) {
		out = append(out, header...)
		out = append(out, ':', ' ')
		out = append(out, m.Isolator...)
		out = append(out, '\r', '\n')
	}
	out = append(out, '\r', '\n')
	out = append(out, base[at+len("\r\n\r\n"):]...)
	return out
}

// Decode runs the compressed measurements and an orthogonal matching pursuit
// pass over singleton and pairwise interaction columns. Candidates are confirmed
// with a direct signature call, which resolves the H32 ambiguity where a pair
// column equals the column of its XOR partner.
func (m *HadamardCacheMux) Decode() ([]HadamardFinding, error) {
	if m == nil || m.Signature == nil || len(m.Headers) == 0 {
		return nil, errors.New("probe: cache mux needs candidates and a signature callback")
	}
	baseline, err := m.Signature(nil)
	if err != nil {
		return nil, err
	}
	rows := m.Rows()
	measurements := make([]float64, len(rows))
	for i, row := range rows {
		signature, err := m.Signature(m.Encode(row))
		if err != nil {
			return nil, err
		}
		measurements[i] = signatureDistance(signature, baseline)
	}
	threshold := m.Threshold
	if threshold <= 0 {
		threshold = defaultGadgetThreshold
	}

	type candidate struct {
		headers []string
		score   float64
	}
	collect := func(residual []float64) []candidate {
		out := make([]candidate, 0, len(m.Headers)*len(m.Headers))
		normNorm := math.Sqrt(dotFloat(residual, residual))
		add := func(headers []string, signs []float64) {
			columnNorm := math.Sqrt(dotFloat(signs, signs))
			if columnNorm == 0 || normNorm == 0 {
				return
			}
			score := math.Abs(dotFloat(residual, signs)) / (normNorm * columnNorm)
			out = append(out, candidate{headers: headers, score: score})
		}
		for j := range m.Headers {
			signs := make([]float64, len(rows))
			for r, row := range rows {
				signs[r] = hadamardSign(row, j)
			}
			add([]string{m.Headers[j]}, signs)
		}
		for i := 0; i < len(m.Headers); i++ {
			for j := i + 1; j < len(m.Headers); j++ {
				signs := make([]float64, len(rows))
				for r, row := range rows {
					signs[r] = hadamardSign(row, i) * hadamardSign(row, j)
				}
				add([]string{m.Headers[i], m.Headers[j]}, signs)
			}
		}
		sort.SliceStable(out, func(a, b int) bool { return out[a].score > out[b].score })
		return out
	}

	verified := make(map[string][]string)
	residual := append([]float64(nil), measurements...)
	for step := 0; step < 2; step++ {
		scores := collect(residual)
		if len(scores) == 0 || scores[0].score < threshold {
			break
		}
		for _, item := range scores {
			if item.score < scores[0].score*0.95 {
				break
			}
			verified[strings.Join(item.headers, "|")] = item.headers
		}
		// Subtract the leading atom from the residual: this is the matching
		// pursuit step that lets a second, weaker factor surface.
		top := scores[0]
		signs := make([]float64, len(rows))
		for r := range signs {
			signs[r] = 1
		}
		for r, row := range rows {
			for _, header := range top.headers {
				signs[r] *= hadamardSign(row, m.headerIndex(header))
			}
		}
		coefficient := dotFloat(residual, signs) / dotFloat(signs, signs)
		for i := range residual {
			residual[i] -= coefficient * signs[i]
		}
	}

	findings := make([]HadamardFinding, 0, len(verified))
	for _, headers := range verified {
		signature, err := m.Signature(headers)
		if err != nil {
			continue
		}
		delta := signatureDistance(signature, baseline)
		if delta <= threshold {
			continue // direct measurement refutes a compressed-sensing alias
		}
		findings = append(findings, HadamardFinding{Headers: headers, Delta: delta})
	}
	sort.SliceStable(findings, func(i, j int) bool { return findings[i].Delta > findings[j].Delta })
	return findings, nil
}

func (m *HadamardCacheMux) headerIndex(header string) int {
	for i, candidate := range m.Headers {
		if strings.EqualFold(candidate, header) {
			return i
		}
	}
	return -1
}

// hadamardSign is the Sylvester H32 entry H[row][col] = (-1)^popcount(row&col).
func hadamardSign(row, col int) float64 {
	if row < 0 || row >= 32 || col < 0 || col >= 32 {
		return 1
	}
	if bits.OnesCount(uint(row&col))%2 == 0 {
		return 1
	}
	return -1
}

func dotFloat(a, b []float64) float64 {
	total := 0.0
	for i := range a {
		total += a[i] * b[i]
	}
	return total
}

func signatureDistance(a, b []float64) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	total := 0.0
	for i := 0; i < n; i++ {
		left, right := 0.0, 0.0
		if i < len(a) {
			left = a[i]
		}
		if i < len(b) {
			right = b[i]
		}
		total += math.Abs(left - right)
	}
	return total / float64(n)
}

// CechObservation is one PoP/ASN's view of the same isolated cache key.
type CechObservation struct {
	Node      string
	ASN       string
	PoP       string
	Path      string
	Status    int
	Poisoned  bool
	Signature []float64
}

// CechCacheGlueing checks whether three independent nodes agree on one
// poisoned section. The Čech 1-cocycle is the vector of pairwise differences
// between local MDL signatures; a zero cocycle with every node poisoned is an
// H0 global section, i.e. a CDN-wide persistent cache entry.
type CechCacheGlueing struct {
	Isolator     string
	Baseline     []float64
	Observations []CechObservation
	Threshold    float64
}

// Glue returns the global-section verdict, the maximum coboundary norm and a
// short audit detail. It refuses to glue observations that are not addressed
// to the same cryptographic isolator.
func (c *CechCacheGlueing) Glue() (bool, float64, string) {
	if c == nil || len(c.Observations) < 3 {
		return false, math.Inf(1), "fewer than three cache nodes"
	}
	threshold := c.Threshold
	if threshold <= 0 {
		threshold = defaultGadgetThreshold
	}
	nodes := make([]string, 0, len(c.Observations))
	for _, observation := range c.Observations {
		if c.Isolator != "" && !strings.Contains(observation.Path, "_omni_cb="+c.Isolator) {
			return false, math.Inf(1), "node path is outside the isolation guard"
		}
		if !observation.Poisoned {
			return false, math.Inf(1), fmt.Sprintf("node %s did not retain the canary", observation.Node)
		}
		if len(c.Baseline) > 0 && signatureDistance(observation.Signature, c.Baseline) <= threshold {
			return false, 0, fmt.Sprintf("node %s stayed on the clean section", observation.Node)
		}
		nodes = append(nodes, fmt.Sprintf("%s/%s/%s", observation.Node, observation.ASN, observation.PoP))
	}
	// The Čech 1-cocycle is the vector of pairwise differences between local
	// sections. Only disagreement between nodes breaks the global gluing.
	cocycle := 0.0
	for i := 0; i < len(c.Observations); i++ {
		for j := i + 1; j < len(c.Observations); j++ {
			divergence := signatureDistance(c.Observations[i].Signature, c.Observations[j].Signature)
			if divergence > cocycle {
				cocycle = divergence
			}
		}
	}
	if cocycle > threshold {
		return false, cocycle, fmt.Sprintf("cocycle %.3f > %.3f across %s", cocycle, threshold, strings.Join(nodes, ", "))
	}
	return true, cocycle, fmt.Sprintf("H0 section across %s, cocycle %.3f", strings.Join(nodes, ", "), cocycle)
}
