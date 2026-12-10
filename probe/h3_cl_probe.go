package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	quic "github.com/bogdanfinn/quic-go-utls"
)

// H3CLProbe targets the H3.CL / H3.TE translation desync: a front-end forwards
// a framing header that disagrees with the DATA frame to a keep-alive HTTP/1.1
// origin, then forwards the next request (the victim) on the same upstream
// socket. The origin consumes the victim's request line as the tail of the
// candidate body, so the victim is truncated or answered with 400/404.
//
// Detection is intentionally not "the body changed". A safe origin may render
// a nonce/timestamp on every response, and a WAF may ban the whole batch with
// 403/429. The probe therefore:
//   - compares normalized skeletons, never raw body strings;
//   - runs the same parallel victim burst in the control and the attack;
//   - requires a heterogeneous shift inside the burst (some victims stay at
//     baseline while others shift), and treats a uniform block/abort as
//     target_rejected with no finding.
type H3CLProbe struct {
	Path           string
	Timeout        time.Duration
	Insecure       bool
	DeclaredLength int64
	// VictimBurst sends several valid victim streams immediately after the
	// candidate. A front-end with an upstream pool does not guarantee that one
	// victim lands on the same TCP socket as the candidate; the burst raises
	// the chance that at least one does.
	VictimBurst int
	// Vectors overrides the default H3.CL POST, H3.CL GET and H3.TE POST cases.
	Vectors []h3CLVector
}

type h3CLVector struct {
	Name   string
	Attack H3Request
	Clean  H3Request
}

func (p *H3CLProbe) Name() string { return "h3-cl" }

// ErrNoUDPProxy means the pool has TCP exits but no endpoint that passed
// RFC 1928 UDP ASSOCIATE. It is a scheduling skip, never a proxy failure.
var ErrNoUDPProxy = errors.New("probe: no UDP-capable proxy in the pool")

// Execute is rejected: H3 needs a PacketConn, not a stream. RunnerSet
// intercepts H3CLProbe and calls ExecutePacket with a pinned Session.
func (p *H3CLProbe) Execute(context.Context, Target, net.Conn) (*Result, error) {
	return nil, fmt.Errorf("%w: use ExecutePacket", ErrMultiConn)
}

const (
	h3CLVictimNonce = "omni-h3-cl-victim"
	// h3CandidateResidual is the short grace period after the victim burst.
	// A safe front-end may never answer the malformed candidate; waiting the
	// full request timeout only slows the scan down.
	h3CandidateResidual = 250 * time.Millisecond
)

func (p *H3CLProbe) ExecutePacket(ctx context.Context, target Target, dialer H3PacketDialer) (*Result, error) {
	if p == nil {
		return nil, errors.New("probe: nil h3-cl probe")
	}
	if target.Addr == "" {
		return nil, errors.New("probe: target address is required")
	}
	if dialer == nil {
		return nil, errors.New("probe: h3-cl probe needs a packet dialer")
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = h3DefaultTimeout
	}
	path := p.Path
	if path == "" {
		path = target.RequestPath()
	}
	authority := target.HostHeader()

	res := newResult(p.Name(), target, nil)
	started := time.Now()
	defer func() { res.Duration = time.Since(started) }()

	victimReq := H3Request{
		Method:    "GET",
		Authority: authority,
		Path:      path,
		Headers: []H3Header{
			{Name: "user-agent", Value: "omnislash-probe/1"},
			{Name: "accept", Value: "*/*"},
			{Name: "x-omni-h3-victim", Value: h3CLVictimNonce},
		},
	}
	burst := p.VictimBurst
	if burst <= 0 {
		burst = 4
	}
	vectors := p.Vectors
	if vectors == nil {
		vectors = p.defaultVectors(authority, path)
	}

	for _, vector := range vectors {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		run, err := p.runH3CLVector(ctx, target, dialer, authority, path, victimReq, burst, vector)
		if err != nil {
			return res, err
		}
		for _, response := range run.responses {
			res.Responses = append(res.Responses, h3ResponseRecord(len(res.Responses)+1, response))
		}
		res.Findings = append(res.Findings, run.findings...)
		res.Payloads = append(res.Payloads, run.payloads...)
		if res.RawPair == nil && run.rawPair != nil {
			res.RawPair = run.rawPair
		}
		if run.mutation != "" {
			res.Mutation = run.mutation
		}
		if run.stop {
			return res, nil
		}
	}
	return res, nil
}

type h3VectorRun struct {
	findings  []Finding
	responses []*H3Response
	payloads  []string
	rawPair   *RawPair
	mutation  string
	stop      bool
}

// runH3CLVector runs one baseline -> control burst -> attack burst sequence on
// its own QUIC connection. The control and the attack use the same parallel
// victim burst; the H3.TE control is a legal plain POST, never a forbidden
// Transfer-Encoding request.
func (p *H3CLProbe) runH3CLVector(ctx context.Context, target Target, dialer H3PacketDialer, authority, path string, victimReq H3Request, burst int, vector h3CLVector) (h3VectorRun, error) {
	var run h3VectorRun
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = h3DefaultTimeout
	}

	pc, err := dialer.ListenPacket(ctx, "udp", target.Addr)
	if err != nil {
		return run, err
	}
	defer pc.Close()
	addr, err := h3PinnedPacketAddr(pc)
	if err != nil {
		return run, fmt.Errorf("probe: h3-cl pinned address: %w", err)
	}
	tr, err := DialH3(ctx, pc, addr, authority, p.Insecure)
	if err != nil {
		run.findings = append(run.findings, Finding{
			Kind: "h3_baseline_unavailable", Confidence: ConfidenceLow,
			Detail: fmt.Sprintf("%s baseline connection failed: %v", vector.Name, err),
		})
		return run, nil
	}
	defer tr.Close()

	baseline, err := tr.Do(ctx, victimReq, timeout)
	if err != nil || baseline == nil || baseline.Status == 0 {
		run.findings = append(run.findings, Finding{
			Kind: "h3_baseline_unavailable", Confidence: ConfidenceLow,
			Detail: fmt.Sprintf("%s baseline victim failed: %v", vector.Name, err),
		})
		return run, nil
	}
	run.responses = append(run.responses, baseline)
	baselineNorm := normalizeH3Response(baseline)

	if _, err := tr.Do(ctx, vector.Clean, timeout); err != nil {
		run.findings = append(run.findings, Finding{
			Kind: "h3_control_unstable", Confidence: ConfidenceLow,
			Detail: fmt.Sprintf("%s clean candidate failed: %v", vector.Name, err),
		})
		return run, nil
	}
	controlVictims, controlErrs := p.burst(ctx, tr, victimReq, burst, timeout)
	if len(controlVictims) != burst || anyH3Error(controlErrs) || !h3BurstMatches(controlVictims, baselineNorm, baseline.Status) {
		run.findings = append(run.findings, Finding{
			Kind: "h3_control_unstable", Confidence: ConfidenceLow,
			Detail: fmt.Sprintf("%s clean burst was not stable; refusing to claim a desync", vector.Name),
		})
		return run, nil
	}

	candStream, err := tr.StartRequest(ctx, vector.Attack, timeout, false)
	if err != nil {
		run.findings = append(run.findings, Finding{
			Kind: "h3_candidate_unavailable", Confidence: ConfidenceLow,
			Detail: fmt.Sprintf("%s candidate stream failed: %v", vector.Name, err),
		})
		return run, nil
	}
	time.Sleep(25 * time.Millisecond)
	victims, victimErrs := p.burst(ctx, tr, victimReq, burst, timeout)
	residual := h3CandidateResidual
	if timeout < residual {
		residual = timeout
	}
	candResp, candErr := tr.ReadResponse(ctx, candStream, residual)
	// ReadResponse already cancels its read side; make the teardown explicit
	// so a late server response cannot stay buffered until the session closes.
	candStream.CancelRead(0x100)
	_ = candStream.Close()

	if candResp != nil {
		run.responses = append(run.responses, candResp)
	}
	for _, victim := range victims {
		if victim != nil {
			run.responses = append(run.responses, victim)
		}
	}

	outcome := classifyH3Burst(baseline, baselineNorm, victims, victimErrs, candResp, candErr)
	run.payloads = append(run.payloads, fmt.Sprintf(
		"%s candidate_status=%d candidate_error=%v stable=%d shifted=%d blocked=%d lost=%d other=%d outcome=%s",
		vector.Name, statusOf(candResp), candErr, outcome.stable, outcome.shifted, outcome.blocked, outcome.lost, outcome.other, outcome.kind))
	if outcome.stop {
		run.stop = true
		return run, nil
	}
	switch outcome.kind {
	case "desync":
		kind := "h3_cl_desync"
		if vector.Name == "h3-te-post" {
			kind = "h3_te_desync"
		}
		run.findings = append(run.findings, Finding{
			Kind: kind, Confidence: ConfidenceHigh, Score: 1,
			Detail: outcome.detail,
		})
		run.mutation = vector.Name
		run.rawPair = &RawPair{
			Clean:    renderH3ForDump(vector.Clean),
			Mutated:  renderH3ForDump(vector.Attack),
			Mutation: vector.Name,
		}
	case "victim_lost":
		run.findings = append(run.findings, Finding{
			Kind: "h3_cl_victim_lost", Confidence: ConfidenceMedium,
			Detail: outcome.detail,
		})
	}
	return run, nil
}

func (p *H3CLProbe) burst(ctx context.Context, tr *H3Transport, victimReq H3Request, n int, timeout time.Duration) ([]*H3Response, []error) {
	streams := make([]*quic.Stream, 0, n)
	for i := 0; i < n; i++ {
		stream, err := tr.StartRequest(ctx, victimReq, timeout, true)
		if err != nil {
			break
		}
		streams = append(streams, stream)
	}
	victims := make([]*H3Response, 0, len(streams))
	errs := make([]error, 0, len(streams))
	for _, stream := range streams {
		resp, err := tr.ReadResponse(ctx, stream, timeout)
		victims = append(victims, resp)
		errs = append(errs, err)
	}
	return victims, errs
}

func (p *H3CLProbe) defaultVectors(authority, path string) []h3CLVector {
	declared := p.DeclaredLength
	if declared < 8 {
		declared = 64
	}
	short := []byte("short")
	cl := func(n int64) []H3Header {
		return []H3Header{
			{Name: "user-agent", Value: "omnislash-probe/1"},
			{Name: "content-length", Value: fmt.Sprintf("%d", n)},
		}
	}
	return []h3CLVector{
		{
			Name: "h3-cl-post",
			Attack: H3Request{
				Method: "POST", Authority: authority, Path: path,
				Headers: cl(declared), Body: short,
			},
			Clean: H3Request{
				Method: "POST", Authority: authority, Path: path,
				Headers: cl(int64(len(short))), Body: short,
			},
		},
		{
			Name: "h3-cl-get",
			Attack: H3Request{
				Method: "GET", Authority: authority, Path: path,
				Headers: cl(declared), Body: short,
			},
			Clean: H3Request{
				Method: "GET", Authority: authority, Path: path,
				Headers: cl(int64(len(short))), Body: short,
			},
		},
		{
			Name: "h3-te-post",
			Attack: H3Request{
				Method: "POST", Authority: authority, Path: path,
				Headers: []H3Header{
					{Name: "user-agent", Value: "omnislash-probe/1"},
					{Name: "transfer-encoding", Value: "chunked"},
				},
				// 5-byte chunk, no terminating 0-chunk: the origin waits for
				// the next chunk and consumes the victim framing as data.
				Body: []byte("5\r\nshort\r\n"),
			},
			// Control must stay legal in HTTP/3: Transfer-Encoding is forbidden
			// there, so the control is a plain POST with the same raw body and
			// a matching Content-Length. It still exercises the same parallel
			// victim burst.
			Clean: H3Request{
				Method: "POST", Authority: authority, Path: path,
				Headers: cl(int64(len("5\r\nshort\r\n"))),
				Body:    []byte("5\r\nshort\r\n"),
			},
		},
	}
}

type h3BurstOutcome struct {
	kind                                  string // "", "desync", "victim_lost"
	stable, shifted, blocked, lost, other int
	detail                                string
	stop                                  bool
}

func classifyH3Burst(baseline *H3Response, baselineNorm string, victims []*H3Response, errs []error, cand *H3Response, candErr error) h3BurstOutcome {
	out := h3BurstOutcome{}
	total := len(victims)
	for i, victim := range victims {
		if victim == nil || (i < len(errs) && errs[i] != nil) {
			out.lost++
			continue
		}
		if h3IsWAFStatus(victim.Status) {
			out.blocked++
			continue
		}
		if victim.Status == baseline.Status {
			if normalizeH3Response(victim) == baselineNorm {
				out.stable++
			} else if h3SameMediaFamily(baseline, victim) && h3LooksTruncated(baseline, victim) {
				out.shifted++
			} else {
				// Same status with a different media family (for example a
				// 200 application/json rate-limit page) or a non-truncated
				// body change is noise, not a desync.
				out.other++
			}
			continue
		}
		if h3IsShiftStatus(victim.Status) {
			out.shifted++
			continue
		}
		out.other++
	}
	candBlocked := cand != nil && h3IsWAFStatus(cand.Status)
	allFailed := total > 0 && out.blocked+out.lost+out.other == total
	uniformShift := total > 0 && out.stable == 0 && out.shifted == total
	responseShift := cand != nil && h3BodyOrHeadersContain(cand, h3CLVictimNonce)

	// A WAF block anywhere in the batch is never a desync. Stop: a global ban
	// would poison every later control burst too.
	if candBlocked || out.blocked > 0 {
		out.kind = ""
		out.detail = "WAF block inside the burst"
		out.stop = true
		return out
	}
	// Uniform abort/shift is a front-end rejection, not a heterogeneous
	// upstream desync.
	if allFailed || uniformShift {
		out.kind = ""
		out.detail = "uniform abort/shift"
		out.stop = true
		return out
	}
	// A mix of lost and shifted victims is ambiguous without a response shift;
	// do not promote it to a desync.
	if out.lost > 0 && out.shifted > 0 && !responseShift {
		out.kind = ""
		out.detail = "mixed victim loss and shift"
		return out
	}
	if responseShift && out.stable > 0 && out.lost == 0 && out.other == 0 {
		out.kind = "desync"
		out.detail = "candidate response carried the victim body/nonce while other victims stayed at baseline"
		return out
	}
	// High confidence requires heterogeneity: some victims stayed at the
	// baseline and at least one shifted to 400/404/405/truncated. Any blocked
	// or lost victim in the same batch forbids the desync verdict.
	if out.stable > 0 && out.shifted > 0 && out.blocked == 0 && out.lost == 0 && out.other == 0 {
		out.kind = "desync"
		out.detail = fmt.Sprintf("heterogeneous victim shift: %d stable, %d shifted", out.stable, out.shifted)
		return out
	}
	if out.stable > 0 && out.lost > 0 && out.shifted == 0 && out.other == 0 {
		out.kind = "victim_lost"
		out.detail = fmt.Sprintf("heterogeneous victim loss: %d stable, %d lost", out.stable, out.lost)
	}
	return out
}

func h3BurstMatches(victims []*H3Response, baselineNorm string, baselineStatus int) bool {
	for _, victim := range victims {
		if victim == nil || victim.Status != baselineStatus || normalizeH3Response(victim) != baselineNorm {
			return false
		}
	}
	return true
}

func anyH3Error(errs []error) bool {
	for _, err := range errs {
		if err != nil {
			return true
		}
	}
	return false
}
