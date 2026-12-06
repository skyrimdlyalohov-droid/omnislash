package probe

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// H2CSmuggleProbe tests h2c smuggling (Upgrade: h2c and prior-knowledge).
// It never dials directly: all connections come from the pinned ConnSource.
type H2CSmuggleProbe struct {
	// Mode: "upgrade", "prior-knowledge", or "both" (default "upgrade").
	Mode string
	// TunnelPath is the :path requested over the smuggled h2c tunnel.
	TunnelPath string
	// ControlPath is requested as a normal HTTP/1.1 control on a fresh conn.
	ControlPath string
	Authority   string
	// SuccessContains confirms tunnel reachability (marker differential).
	SuccessContains string

	Timeout time.Duration
	Idle    time.Duration
	MaxBody int64
}

func (p *H2CSmuggleProbe) Name() string { return "h2c-smuggle" }

func (p *H2CSmuggleProbe) Execute(ctx context.Context, target Target, conn net.Conn) (*Result, error) {
	return nil, fmt.Errorf("%w: use ExecuteMulti", ErrMultiConn)
}

func (p *H2CSmuggleProbe) mode() string {
	m := strings.ToLower(strings.TrimSpace(p.Mode))
	if m == "" {
		return "upgrade"
	}
	return m
}

func (p *H2CSmuggleProbe) timeout() time.Duration { return orDuration(p.Timeout, 10*time.Second) }
func (p *H2CSmuggleProbe) idle() time.Duration    { return orDuration(p.Idle, 1500*time.Millisecond) }

func (p *H2CSmuggleProbe) ExecuteMulti(ctx context.Context, target Target, source ConnSource) (*Result, error) {
	if target.Addr == "" || source == nil {
		return nil, fmt.Errorf("probe: h2c-smuggle needs target and conn source")
	}
	conn0, err := source.Dial(ctx)
	if err != nil {
		return nil, err
	}
	e := newExec(ctx, p.Name(), target, conn0, p.timeout(), defaultMaxHeader, orInt64(p.MaxBody, defaultMaxBody))
	_ = conn0.Close()

	mode := p.mode()
	tunnelPath := p.TunnelPath
	if tunnelPath == "" {
		tunnelPath = target.RequestPath()
	}
	controlPath := p.ControlPath
	if controlPath == "" {
		controlPath = target.RequestPath()
	}
	authority := p.Authority
	if authority == "" {
		authority = target.HostHeader()
	}

	// Control (normal HTTP/1.1) on fresh pinned conn.
	ctrlStatus, ctrlBody, ctrlErr := p.http11Control(ctx, source, target, controlPath)
	if ctrlErr == nil {
		e.addFinding(Finding{Kind: "h2c_control", Confidence: ConfidenceLow,
			Detail: fmt.Sprintf("control status=%d len=%d path=%s", ctrlStatus, len(ctrlBody), controlPath)})
	}

	runUpgrade := mode == "upgrade" || mode == "both"
	runPrior := mode == "prior-knowledge" || mode == "both" || mode == "prior_knowledge"

	if runUpgrade {
		if err := p.runUpgrade(ctx, source, e, target, authority, tunnelPath, ctrlStatus, ctrlBody); err != nil {
			e.addFinding(Finding{Kind: "h2c_upgrade_error", Confidence: ConfidenceLow, Detail: err.Error()})
		}
	}
	if runPrior {
		if err := p.runPriorKnowledge(ctx, source, e, target, authority, tunnelPath, ctrlStatus, ctrlBody); err != nil {
			e.addFinding(Finding{Kind: "h2c_prior_knowledge_error", Confidence: ConfidenceLow, Detail: err.Error()})
		}
	}

	if len(e.res.Findings) == 0 {
		e.addFinding(Finding{Kind: "h2c_unconfirmed", Confidence: ConfidenceLow, Detail: "no h2c tunnel confirmation"})
	}
	e.res.Mutation = "h2c/" + mode
	e.res.ParserDivergence = string(ParserSyncOK)
	for _, f := range e.res.Findings {
		if f.Kind == "h2c_tunnel_confirmed" {
			e.res.ParserDivergence = string(ParserFEClosedBEWaiting)
			break
		}
	}
	return e.finish(), nil
}

func (p *H2CSmuggleProbe) http11Control(ctx context.Context, source ConnSource, target Target, path string) (int, []byte, error) {
	conn, err := source.Dial(ctx)
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()
	ex := newExec(ctx, p.Name()+"/control", target, conn, p.timeout(), defaultMaxHeader, orInt64(p.MaxBody, defaultMaxBody))
	req := []byte(fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: omnislash-probe/1\r\nAccept: */*\r\nConnection: close\r\n\r\n", path, target.HostHeader()))
	if err := ex.write(req); err != nil {
		return 0, nil, err
	}
	resp, err := ex.read()
	if err != nil {
		return 0, nil, err
	}
	if resp == nil {
		return 0, nil, fmt.Errorf("no response")
	}
	return resp.Status, []byte(resp.Body), nil
}

func (p *H2CSmuggleProbe) runUpgrade(ctx context.Context, source ConnSource, e *exec, target Target, authority, tunnelPath string, ctrlStatus int, ctrlBody []byte) error {
	conn, err := source.Dial(ctx)
	if err != nil {
		return err
	}
	e.attach(conn)
	// Fail closed on TLS-wrapped conn for h2c upgrade path (cleartext h2c).
	if _, ok := connectionState(conn); ok {
		_ = conn.Close()
		e.conn = nil
		return fmt.Errorf("h2c upgrade requires cleartext conn (got TLS)")
	}
	settings := base64.RawURLEncoding.EncodeToString([]byte{0})
	req := strings.Join([]string{
		"GET " + target.RequestPath() + " HTTP/1.1",
		"Host: " + target.HostHeader(),
		"User-Agent: omnislash-probe/1",
		"Connection: Upgrade, HTTP2-Settings",
		"Upgrade: h2c",
		"HTTP2-Settings: " + settings,
		"Accept: */*",
		"", "",
	}, "\r\n")
	if err := e.write([]byte(req)); err != nil {
		_ = conn.Close()
		e.conn = nil
		return err
	}
	resp, err := e.read()
	if err != nil && !isTimeout(err) {
		_ = conn.Close()
		e.conn = nil
		return err
	}
	if resp == nil || resp.Status != 101 {
		status := 0
		if resp != nil {
			status = resp.Status
		}
		e.addFinding(Finding{Kind: "h2c_upgrade_rejected", Confidence: ConfidenceLow,
			Detail: fmt.Sprintf("upgrade not accepted, status=%d", status)})
		_ = conn.Close()
		e.conn = nil
		return nil
	}
	e.addFinding(Finding{Kind: "h2c_upgrade_101", Confidence: ConfidenceMedium, Detail: "received 101 Switching Protocols for h2c", Response: resp.Seq})

	// After 101: send HTTP/2 preface + SETTINGS + tunneled request.
	status, body, hdrs, h2err := p.sendH2Tunnel(ctx, conn, e, authority, tunnelPath)
	_ = conn.Close()
	e.conn = nil
	if h2err != nil {
		return h2err
	}
	e.res.Responses = append(e.res.Responses, Response{Seq: len(e.res.Responses) + 1, Version: "HTTP/2", Status: status, Headers: hdrs, Body: string(body), Framing: "h2"})
	p.confirm(e, "h2c_upgrade", status, body, ctrlStatus, ctrlBody)
	return nil
}

func (p *H2CSmuggleProbe) runPriorKnowledge(ctx context.Context, source ConnSource, e *exec, target Target, authority, tunnelPath string, ctrlStatus int, ctrlBody []byte) error {
	conn, err := source.Dial(ctx)
	if err != nil {
		return err
	}
	e.attach(conn)
	// Prior-knowledge h2c is cleartext; if TLS is negotiated, do not pretend.
	if _, ok := connectionState(conn); ok {
		_ = conn.Close()
		e.conn = nil
		return fmt.Errorf("h2c prior-knowledge requires cleartext conn (got TLS)")
	}
	status, body, hdrs, h2err := p.sendH2Tunnel(ctx, conn, e, authority, tunnelPath)
	_ = conn.Close()
	e.conn = nil
	if h2err != nil {
		return h2err
	}
	e.res.Responses = append(e.res.Responses, Response{Seq: len(e.res.Responses) + 1, Version: "HTTP/2", Status: status, Headers: hdrs, Body: string(body), Framing: "h2"})
	p.confirm(e, "h2c_prior_knowledge", status, body, ctrlStatus, ctrlBody)
	return nil
}

func (p *H2CSmuggleProbe) sendH2Tunnel(ctx context.Context, conn net.Conn, e *exec, authority, path string) (int, []byte, []Header, error) {
	_ = ctx
	var out bytes.Buffer
	out.WriteString(http2.ClientPreface)
	fr := http2.NewFramer(&out, nil)
	if err := fr.WriteSettings(); err != nil {
		return 0, nil, nil, fmt.Errorf("h2c settings: %w", err)
	}
	// HEADERS for stream 1
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for _, f := range []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "http"},
		{Name: ":authority", Value: authority},
		{Name: ":path", Value: path},
		{Name: "user-agent", Value: "omnislash-probe/1"},
		{Name: "accept", Value: "*/*"},
	} {
		if err := enc.WriteField(f); err != nil {
			return 0, nil, nil, err
		}
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: hb.Bytes(), EndHeaders: true, EndStream: true}); err != nil {
		return 0, nil, nil, fmt.Errorf("h2c headers: %w", err)
	}
	if err := e.write(out.Bytes()); err != nil {
		return 0, nil, nil, err
	}

	// Read frames (best-effort) until END_STREAM on stream 1 or timeout.
	rf := http2.NewFramer(conn, conn)
	rf.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	_ = conn.SetReadDeadline(time.Now().Add(p.idle()))
	status := 0
	var body []byte
	var hdrs []Header
	for {
		_ = conn.SetReadDeadline(time.Now().Add(p.idle()))
		f, err := rf.ReadFrame()
		if err != nil {
			if status != 0 {
				return status, body, hdrs, nil
			}
			return 0, nil, nil, err
		}
		switch v := f.(type) {
		case *http2.MetaHeadersFrame:
			for _, hf := range v.Fields {
				if hf.Name == ":status" {
					fmt.Sscanf(hf.Value, "%d", &status)
				} else {
					hdrs = append(hdrs, Header{Key: hf.Name, Value: hf.Value})
				}
			}
			if v.StreamEnded() {
				return status, body, hdrs, nil
			}
		case *http2.DataFrame:
			body = append(body, v.Data()...)
			if v.StreamEnded() {
				return status, body, hdrs, nil
			}
		case *http2.SettingsFrame:
			if !v.IsAck() {
				ack := http2.NewFramer(conn, conn)
				_ = ack.WriteSettingsAck()
			}
		case *http2.GoAwayFrame:
			return status, body, hdrs, fmt.Errorf("goaway: %v", v.ErrCode)
		}
	}
}

func (p *H2CSmuggleProbe) confirm(e *exec, kind string, status int, body []byte, ctrlStatus int, ctrlBody []byte) {
	marker := strings.TrimSpace(p.SuccessContains)
	if marker != "" && containsMarker(body, marker) {
		// Confirm only when control did not already show marker (differential).
		if len(ctrlBody) == 0 || !containsMarker(ctrlBody, marker) {
			e.addFinding(Finding{Kind: "h2c_tunnel_confirmed", Confidence: ConfidenceHigh,
				Detail: fmt.Sprintf("%s: marker %q observed on tunneled path (control status=%d)", kind, marker, ctrlStatus)})
			e.res.RawPair = &RawPair{Clean: string(ctrlBody), Mutated: string(body), Minimal: string(body), Mutation: kind}
			return
		}
	}
	// Differential status/route evidence (lower confidence).
	if status > 0 && ctrlStatus > 0 && status != ctrlStatus {
		e.addFinding(Finding{Kind: "h2c_route_differential", Confidence: ConfidenceMedium,
			Detail: fmt.Sprintf("%s: tunneled status=%d control status=%d", kind, status, ctrlStatus)})
		return
	}
	e.addFinding(Finding{Kind: "h2c_tunnel_observed", Confidence: ConfidenceLow,
		Detail: fmt.Sprintf("%s: got h2 response status=%d (no marker differential)", kind, status)})
}

var _ Probe = (*H2CSmuggleProbe)(nil)
var _ MultiConnProbe = (*H2CSmuggleProbe)(nil)
