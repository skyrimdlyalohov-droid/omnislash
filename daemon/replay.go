package daemon

import (
	"context"
	"encoding/base64"
	"strings"

	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

// replayVerdict re-executes the exact evidence with a marker-aware raw replay
// when a marker exists, and with the multi-connection smuggle replay otherwise.
// ReplayPassed is set only when the replay reproduces the same evidence.
func (d *Daemon) replayVerdict(ctx context.Context, j *JobConfig, res *probe.Result) {
	if d == nil || j == nil || res == nil || res.Verdict == nil {
		return
	}
	v := res.Verdict
	if !v.PoCAllowed || len(v.Carrier) == 0 {
		return
	}
	target, err := j.target()
	if err != nil {
		return
	}
	if marker := strings.TrimSpace(j.SuccessContains); marker != "" {
		replay := &probe.RawReplayProbe{
			RawPayloadB64:   base64.StdEncoding.EncodeToString(v.Carrier),
			SuccessContains: marker,
			Timeout:         j.Timeout.Std(),
		}
		replayed, err := d.exec.Run(ctx, target, replay, j.tlsMode())
		if err == nil && replayed != nil {
			for _, f := range replayed.Findings {
				if f.Kind == "universal_key_confirmed" && f.Confidence == probe.ConfidenceHigh {
					v.ReplayPassed = true
					return
				}
			}
		}
		return
	}
	// Marker-free replay of the same wire evidence. A parser differential needs
	// the extra poison response; cross-user needs the victim shift. Never use
	// the extra response as proof of victim impact.
	expectExtra := v.Kind == "parser_differential" || hasEvidence(v, "smuggled_response_observed")
	expectVictim := v.Kind == "request_smuggling" || v.ObjectiveMet
	if !expectExtra && !expectVictim {
		return
	}
	if expectVictim && len(v.Victim) == 0 {
		return
	}
	replay := &probe.SmuggleReplayProbe{
		Carrier:           v.Carrier,
		Victim:            v.Victim,
		SameConn:          false,
		Attempts:          2,
		Idle:              j.Idle.Std(),
		Timeout:           j.Timeout.Std(),
		ExpectExtra:       expectExtra && !expectVictim,
		ExpectVictimShift: expectVictim,
	}
	replayed, err := d.exec.Run(ctx, target, replay, j.tlsMode())
	if err != nil || replayed == nil {
		if d.log != nil {
			d.log.Warn("verdict replay failed", "job", j.Name, "error", err)
		}
		return
	}
	for _, f := range replayed.Findings {
		if f.Kind == "replay_confirmed" && f.Confidence == probe.ConfidenceHigh {
			v.ReplayPassed = true
			return
		}
	}
}

func hasEvidence(v *probe.Verdict, kind string) bool {
	if v == nil {
		return false
	}
	for _, e := range v.Evidence {
		if e.Kind == kind {
			return true
		}
	}
	return false
}
