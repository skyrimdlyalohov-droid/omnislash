package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// H3Mutation is one frame-level deviation from a clean request.
type H3Mutation struct {
	Name        string
	Pseudo      []H3Header
	Headers     []H3Header
	Body        []byte
	OmitHeaders bool
}

// H3DifferentialProbe sends baseline -> candidate -> victim on one QUIC
// connection. A candidate is never a finding on its own: only a canary or a
// response that crosses streams proves the frame layer desynchronized. QPACK is
// static-only (SETTINGS_QPACK_MAX_TABLE_CAPACITY=0).
type H3DifferentialProbe struct {
	Path     string
	Timeout  time.Duration
	Insecure bool
	MaxCases int
	Cases    []H3Mutation
}

func (p *H3DifferentialProbe) Name() string { return "h3-differential" }

var defaultH3Mutations = []H3Mutation{
	{
		Name:    "duplicate-content-length",
		Headers: []H3Header{{Name: "content-length", Value: "0"}, {Name: "content-length", Value: "6"}},
		Body:    []byte("ABCDEF"),
	},
	{
		Name:    "transfer-encoding-chunked",
		Headers: []H3Header{{Name: "transfer-encoding", Value: "chunked"}},
		Body:    []byte("0\r\n\r\n"),
	},
	{
		Name:    "connection-header",
		Headers: []H3Header{{Name: "connection", Value: "keep-alive"}},
	},
	{
		Name:   "duplicate-path",
		Pseudo: []H3Header{{Name: ":path", Value: "/h3-shadow"}},
	},
	{
		Name:        "data-before-headers",
		OmitHeaders: true,
		Body:        []byte("OMNI-H3-DATA-FIRST"),
	},
	{
		Name:    "crlf-in-header-value",
		Headers: []H3Header{{Name: "x-omni-inject", Value: "a\r\nx-omni-split: 1"}},
	},
	{
		// Framing-validation case only. It closes the stream and waits for the
		// candidate response, so it cannot see the classic H3.CL translation
		// desync; use H3CLProbe for that scenario.
		Name:    "content-length-longer-than-body",
		Headers: []H3Header{{Name: "content-length", Value: "64"}},
		Body:    []byte("short"),
	},
}

// ExecutePacket runs the probe through a scoped PacketConn. The caller owns the
// datagram transport (Session/Dialer.ListenPacket), so this never opens a raw
// UDP socket of its own.
func (p *H3DifferentialProbe) ExecutePacket(ctx context.Context, target Target, dialer H3PacketDialer) (*Result, error) {
	if p == nil {
		return nil, errors.New("probe: nil h3 probe")
	}
	if target.Addr == "" {
		return nil, errors.New("probe: target address is required")
	}
	if dialer == nil {
		return nil, errors.New("probe: h3 probe needs a packet dialer")
	}
	addr, err := net.ResolveUDPAddr("udp", target.Addr)
	if err != nil {
		return nil, fmt.Errorf("probe: h3 target address: %w", err)
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = h3DefaultTimeout
	}

	res := newResult(p.Name(), target, nil)
	started := time.Now()
	defer func() { res.Duration = time.Since(started) }()

	path := p.Path
	if path == "" {
		path = target.RequestPath()
	}
	authority := target.HostHeader()
	baselineReq := H3Request{
		Method:    "GET",
		Authority: authority,
		Path:      path,
		Headers:   []H3Header{{Name: "user-agent", Value: "omnislash-probe/1"}, {Name: "accept", Value: "*/*"}},
	}

	type link struct {
		pc net.PacketConn
		tr *H3Transport
	}
	var current *link
	closeLink := func(l *link) {
		if l == nil {
			return
		}
		_ = l.tr.Close()
		_ = l.pc.Close()
	}
	defer func() { closeLink(current) }()

	openLink := func() (*link, *H3Response, error) {
		pc, err := dialer.ListenPacket(ctx, "udp", target.Addr)
		if err != nil {
			return nil, nil, err
		}
		tr, err := DialH3(ctx, pc, addr, target.HostHeader(), p.Insecure)
		if err != nil {
			_ = pc.Close()
			return nil, nil, err
		}
		baseline, err := tr.Do(ctx, baselineReq, timeout)
		if err != nil {
			_ = tr.Close()
			_ = pc.Close()
			return nil, nil, err
		}
		return &link{pc: pc, tr: tr}, baseline, nil
	}

	var baseline *H3Response
	current, baseline, err = openLink()
	if err != nil {
		return res, fmt.Errorf("probe: h3 baseline unavailable: %w", err)
	}
	if baseline.Status == 0 || baseline.Status >= 500 {
		res.Findings = append(res.Findings, Finding{
			Kind: "h3_baseline_unhealthy", Confidence: ConfidenceLow,
			Detail: fmt.Sprintf("baseline status %d; candidate comparison skipped", baseline.Status),
		})
		return res, nil
	}
	res.Responses = append(res.Responses, h3ResponseRecord(1, baseline))

	cases := p.Cases
	if cases == nil {
		cases = defaultH3Mutations
	}
	if p.MaxCases > 0 && len(cases) > p.MaxCases {
		cases = cases[:p.MaxCases]
	}

	for _, mutation := range cases {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if current == nil {
			l, _, err := openLink()
			if err != nil {
				res.Payloads = append(res.Payloads, fmt.Sprintf("case=%s reconnect_error=%v", mutation.Name, err))
				break
			}
			current = l
		}

		candidateCanary := "omni-h3-c-" + newNonce()
		victimNonce := "omni-h3-v-" + newNonce()
		candReq := H3Request{
			Method:      "GET",
			Authority:   authority,
			Path:        path,
			Pseudo:      mutation.Pseudo,
			Headers:     append(append([]H3Header(nil), baselineReq.Headers...), mutation.Headers...),
			Body:        mutation.Body,
			OmitHeaders: mutation.OmitHeaders,
		}
		// The canary lives only in the candidate request. If the victim
		// response ever carries it, frames crossed a stream boundary.
		candReq.Headers = append(candReq.Headers, H3Header{Name: "x-omni-h3-candidate", Value: candidateCanary})

		candResp, candErr := current.tr.Do(ctx, candReq, timeout)
		if candResp != nil {
			res.Responses = append(res.Responses, h3ResponseRecord(len(res.Responses)+1, candResp))
		}
		res.Payloads = append(res.Payloads, fmt.Sprintf("case=%s candidate_frames=%d candidate_status=%d candidate_error=%v",
			mutation.Name, len(framesOf(candResp)), statusOf(candResp), candErr))

		victimReq := H3Request{
			Method:    "GET",
			Authority: authority,
			Path:      path,
			Headers: []H3Header{
				{Name: "user-agent", Value: "omnislash-probe/1"},
				{Name: "accept", Value: "*/*"},
				{Name: "x-omni-h3-victim", Value: victimNonce},
			},
		}
		victim, victimErr := current.tr.Do(ctx, victimReq, timeout)
		if victim != nil {
			res.Responses = append(res.Responses, h3ResponseRecord(len(res.Responses)+1, victim))
		}
		res.Payloads = append(res.Payloads, fmt.Sprintf("case=%s victim_frames=%d victim_status=%d victim_error=%v",
			mutation.Name, len(framesOf(victim)), statusOf(victim), victimErr))

		if candErr != nil || victimErr != nil {
			// A frame-order violation can tear down the whole QUIC connection.
			// Reconnect before the next case so each mutation is measured on a
			// healthy baseline; a reset alone is never a finding.
			closeLink(current)
			current = nil
			continue
		}

		leaked := h3BodyOrHeadersContain(victim, candidateCanary)
		crossed := h3BodyOrHeadersContain(candResp, victimNonce)
		extra := (candResp != nil && candResp.HeaderBlocks > 1) || (victim != nil && victim.HeaderBlocks > 1)
		if leaked || crossed || extra {
			detail := fmt.Sprintf("case=%q candidate_canary_leaked=%t victim_nonce_crossed=%t extra_headers=%t", mutation.Name, leaked, crossed, extra)
			res.Findings = append(res.Findings, Finding{
				Kind: "h3_frame_desync", Confidence: ConfidenceHigh, Detail: detail, Score: 1,
			})
			res.Mutation = mutation.Name
			res.RawPair = &RawPair{
				Clean:    renderH3ForDump(baselineReq),
				Mutated:  renderH3ForDump(candReq),
				Mutation: mutation.Name,
			}
			continue
		}
		if statusOf(candResp) >= 400 && statusOf(candResp) <= 501 {
			res.Findings = append(res.Findings, Finding{
				Kind: FindingTargetRejected, Confidence: ConfidenceLow,
				Detail: fmt.Sprintf("case=%q candidate status %d with a clean victim; front-end rejection", mutation.Name, statusOf(candResp)),
			})
		}
	}
	return res, nil
}

func framesOf(r *H3Response) []H3Frame {
	if r == nil {
		return nil
	}
	return r.Frames
}

func statusOf(r *H3Response) int {
	if r == nil {
		return 0
	}
	return r.Status
}

func h3BodyOrHeadersContain(r *H3Response, needle string) bool {
	if r == nil || needle == "" {
		return false
	}
	if strings.Contains(string(r.Body), needle) {
		return true
	}
	for _, h := range r.Headers {
		if strings.Contains(h.Value, needle) {
			return true
		}
	}
	return false
}

func h3ResponseRecord(seq int, r *H3Response) Response {
	if r == nil {
		return Response{Seq: seq}
	}
	return Response{
		Seq:     seq,
		Status:  r.Status,
		Body:    string(r.Body),
		Framing: "h3",
		Raw:     fmt.Sprintf("h3 frames=%d headers=%d body=%d", len(r.Frames), r.HeaderBlocks, len(r.Body)),
	}
}

// renderH3ForDump is a compact human-readable request rendering for RawPair.
func renderH3ForDump(req H3Request) string {
	var b strings.Builder
	method := req.Method
	if method == "" {
		method = "GET"
	}
	scheme := req.Scheme
	if scheme == "" {
		scheme = "https"
	}
	fmt.Fprintf(&b, "%s %s %s\r\n:authority: %s\r\n", method, req.Path, scheme, req.Authority)
	for _, h := range req.Pseudo {
		fmt.Fprintf(&b, "%s: %s\r\n", h.Name, h.Value)
	}
	for _, h := range req.Headers {
		fmt.Fprintf(&b, "%s: %s\r\n", h.Name, h.Value)
	}
	b.WriteString(fmt.Sprintf("\r\nbody[%d]", len(req.Body)))
	return b.String()
}
