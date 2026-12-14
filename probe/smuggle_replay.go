package probe

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"time"
)

// SmuggleReplayProbe re-executes a previously observed smuggling exchange with
// the exact carrier and victim bytes. It is the marker-free replay path: it
// never relies on a success_contains marker and never fabricates a verdict.
type SmuggleReplayProbe struct {
	Carrier  []byte
	Victim   []byte
	SameConn bool
	Attempts int
	Idle     time.Duration
	Timeout  time.Duration

	// ExpectExtra confirms a parser differential: a second non-1xx response on
	// the poison connection.
	ExpectExtra bool
	// ExpectVictimShift confirms cross-user impact: the victim response differs
	// from a baseline victim twice.
	ExpectVictimShift bool

	SuccessContains string
	MaxHeader       int64
	MaxBody         int64
}

func (p *SmuggleReplayProbe) Name() string { return "smuggling/replay" }

func (p *SmuggleReplayProbe) Execute(ctx context.Context, target Target, conn net.Conn) (*Result, error) {
	return nil, fmt.Errorf("%w: use ExecuteMulti", ErrMultiConn)
}

func (p *SmuggleReplayProbe) ExecuteMulti(ctx context.Context, target Target, source ConnSource) (*Result, error) {
	if len(p.Carrier) == 0 {
		return nil, fmt.Errorf("probe: replay carrier is empty")
	}
	attempts := p.Attempts
	if attempts <= 0 {
		attempts = 1
	}
	idle := orDuration(p.Idle, 100*time.Millisecond)
	helper := &SmuggleChainProbe{
		VictimMethod:    "POST",
		VictimPath:      "/",
		SuccessContains: p.SuccessContains,
		Timeout:         p.Timeout,
		MaxHeader:       p.MaxHeader,
		MaxBody:         p.MaxBody,
	}
	var baseline *Response
	if p.ExpectVictimShift && len(p.Victim) > 0 {
		// One clean victim on a fresh connection is the replay baseline. A
		// failed baseline is a transport result, not a confirmation.
		var err error
		baseline, err = helper.readVictim(ctx, source, target, bytes.Clone(p.Victim))
		if err != nil {
			return nil, fmt.Errorf("probe: replay baseline: %w", err)
		}
	}
	conn, err := source.Dial(ctx)
	if err != nil {
		return nil, fmt.Errorf("probe: replay dial: %w", err)
	}
	e := newExec(ctx, p.Name(), target, conn, p.Timeout, p.MaxHeader, p.MaxBody)
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()
	shiftHits := 0
	for attempt := 1; attempt <= attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return e.finish(), err
		}
		if attempt > 1 {
			if conn != nil {
				_ = conn.Close()
			}
			conn, err = source.Dial(ctx)
			if err != nil {
				return e.finish(), fmt.Errorf("probe: replay dial (attempt %d): %w", attempt, err)
			}
			e.attach(conn)
		}
		if err := e.write(p.Carrier); err != nil {
			return e.finish(), fmt.Errorf("probe: replay carrier write: %w", err)
		}
		probeResp, readErr := e.read()
		if readErr != nil && !isTimeout(readErr) && probeResp == nil {
			return e.finish(), fmt.Errorf("probe: replay carrier read: %w", readErr)
		}
		extras := e.readUntilIdle(idle)
		if p.ExpectExtra {
			if extra := firstExtraResponse(extras); extra != nil {
				e.addFinding(Finding{Kind: "replay_confirmed", Confidence: ConfidenceHigh,
					Detail:   fmt.Sprintf("replay produced a second non-1xx response on the poison connection (status=%d)", extra.Status),
					Response: extra.Seq})
				return e.finish(), nil
			}
		}
		if p.SuccessContains != "" {
			for _, r := range append([]*Response{probeResp}, extras...) {
				if r != nil && helper.markerIn(r) {
					e.addFinding(Finding{Kind: "replay_confirmed", Confidence: ConfidenceHigh,
						Detail: fmt.Sprintf("replay marker %q observed", p.SuccessContains), Response: r.Seq})
					return e.finish(), nil
				}
			}
		}
		if p.ExpectVictimShift && len(p.Victim) > 0 {
			if !p.SameConn {
				if conn != nil {
					_ = conn.Close()
				}
				conn, err = source.Dial(ctx)
				if err != nil {
					return e.finish(), fmt.Errorf("probe: replay victim dial: %w", err)
				}
				e.attach(conn)
			}
			if err := e.write(p.Victim); err != nil {
				return e.finish(), fmt.Errorf("probe: replay victim write: %w", err)
			}
			after := e.readUntilIdle(idle)
			if confirmed, detail, response := helper.shiftOracle(baseline, after, probeResp); confirmed {
				shiftHits++
				if shiftHits >= 2 {
					e.addFinding(Finding{Kind: "replay_confirmed", Confidence: ConfidenceHigh,
						Detail: "replay reproduced victim shift twice: " + detail, Response: response})
					return e.finish(), nil
				}
			}
		}
		// In same-connection mode the backend may deliver both responses after
		// the victim write; keep the flag explicit for callers that mix modes.
		if p.ExpectExtra && len(extras) == 0 && probeResp != nil && len(e.res.Responses) > 1 {
			addFindingOnce(e.res, Finding{Kind: "replay_confirmed", Confidence: ConfidenceHigh,
				Detail: "replay produced multiple final responses on one request", Response: probeResp.Seq})
			return e.finish(), nil
		}
	}
	e.addFinding(Finding{Kind: "raw_replay_unconfirmed", Confidence: ConfidenceLow,
		Detail: "replay did not reproduce the original evidence"})
	return e.finish(), nil
}
