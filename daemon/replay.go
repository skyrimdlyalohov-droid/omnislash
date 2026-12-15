package daemon

import (
	"context"
	"encoding/base64"
	"strings"

	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

// replayVerdict re-executes the confirmed evidence with the replay path that
// matches the verdict type. ReplayPassed is set only when the replay
// reproduces the same high-confidence finding kind; a parser differential is
// never replayed as cross-user impact and a typed finding never rides the
// raw smudge path. Priors are never consulted here: the exact bytes or the
// declared probe plan are replayed and the wire evidence decides.
func (d *Daemon) replayVerdict(ctx context.Context, j *JobConfig, res *probe.Result) {
	if d == nil || j == nil || res == nil || res.Verdict == nil {
		return
	}
	v := res.Verdict
	if !v.PoCAllowed || len(v.Carrier) == 0 || v.FindingKind == "" {
		return
	}
	target, err := j.target()
	if err != nil {
		return
	}
	marker := strings.TrimSpace(j.SuccessContains)

	// Raw universal-key replay is the only marker replay path. It is selected
	// by the confirmed finding kind, not by the mere presence of a job marker
	// on an H2 or business-logic job.
	if v.FindingKind == "universal_key_confirmed" && marker != "" {
		replay := &probe.RawReplayProbe{
			RawPayloadB64:   base64.StdEncoding.EncodeToString(v.Carrier),
			SuccessContains: marker,
			Timeout:         j.Timeout.Std(),
		}
		for run := 0; run < 2; run++ {
			if err := ctx.Err(); err != nil {
				return
			}
			replayed, err := d.exec.Run(ctx, target, replay, j.tlsMode())
			if err != nil || replayed == nil || !hasHighFindingKind(replayed, "universal_key_confirmed") {
				if d.log != nil {
					d.log.Warn("marker replay missed", "job", j.Name, "run", run+1, "error", err)
				}
				return
			}
		}
		v.ReplayPassed = true
		return
	}

	// H1 smuggling/parser-differential evidence is replayed byte-for-byte with
	// the same carrier and victim bytes. A parser differential needs the extra
	// poison response; cross-user needs the victim shift twice. A marker never
	// substitutes for the exact structural effect on this path.
	if replayUsesExactSmuggle(j, v) {
		expectExtra := v.Kind == "parser_differential" || v.FindingKind == "smuggled_response_observed"
		expectVictim := !expectExtra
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
			ExpectExtra:       expectExtra,
			ExpectVictimShift: expectVictim,
			ConfirmKind:       v.FindingKind,
		}
		replayed, err := d.exec.Run(ctx, target, replay, j.tlsMode())
		if err != nil || replayed == nil {
			if d.log != nil {
				d.log.Warn("verdict replay failed", "job", j.Name, "error", err)
			}
			return
		}
		if hasHighFindingKind(replayed, v.FindingKind) {
			v.ReplayPassed = true
		}
		return
	}

	// Cache/H2/race/IDOR/bizlogic: replay the exact declared plan twice and
	// require the same type-specific finding kind in both runs (2/2).
	d.replayTyped(ctx, target, j, v)
}

// replayUsesExactSmuggle reports whether the verdict belongs to the byte-exact
// carrier+victim H1 smuggling replay path. Selection is by verdict/finding
// type, not by the originating probe name: a desync confirmed by
// differential-fuzz is still an H1 smuggling finding and must be replayed with
// the same bytes.
func replayUsesExactSmuggle(j *JobConfig, v *probe.Verdict) bool {
	if v == nil || j == nil {
		return false
	}
	if v.Kind == "parser_differential" || v.FindingKind == "smuggled_response_observed" {
		return true
	}
	switch v.FindingKind {
	case "smuggle_confirmed", "desync_confirmed",
		"upgrade_desync_confirmed", "pause_desync_confirmed",
		"internal_acl_bypass", "bell_queue_coupling":
		return true
	}
	return false
}

// replayTyped re-runs the declared probe plan twice with the same target and
// TLS mode, without learning. Each run must confirm the same verdict kind and
// the same high-confidence finding kind; any miss leaves ReplayPassed=false.
func (d *Daemon) replayTyped(ctx context.Context, target probe.Target, j *JobConfig, v *probe.Verdict) {
	// A two-capsule business-logic finding is derived from both identity jobs.
	// Replay both capsules into a detached scratch state so the daemon's live
	// capsule accumulation is neither consulted nor mutated.
	if d.cfg.BizLogic.Enabled && capsuleForJob(j.Name) != "" && isBizLogicFinding(v.FindingKind) {
		d.replayBizLogicTyped(ctx, j, v)
		return
	}
	replayJob := *j
	replayJob.Attempts = 1
	replayJob.CEGIS = false
	for run := 0; run < 2; run++ {
		if err := ctx.Err(); err != nil {
			return
		}
		p, err := buildProbe(&replayJob)
		if err != nil {
			return
		}
		replayed, err := d.exec.Run(ctx, target, p, replayJob.tlsMode())
		if err != nil || replayed == nil {
			if d.log != nil {
				d.log.Warn("typed replay failed", "job", j.Name, "run", run+1, "error", err)
			}
			return
		}
		rv := probe.RefreshVerdict(replayed).Verdict
		if rv == nil || !rv.ObjectiveMet || rv.Kind != v.Kind {
			return
		}
		if !hasHighFindingKind(replayed, v.FindingKind) {
			return
		}
	}
	v.ReplayPassed = true
}

func isBizLogicFinding(kind string) bool {
	switch kind {
	case "bola", "bfla", "blind_403":
		return true
	}
	return false
}

// replayBizLogicTyped re-runs both configured capsule jobs twice in a fresh
// observation state. Each round must reproduce the same high-confidence
// business-logic finding kind and objective verdict. No live daemon state is
// read or written.
func (d *Daemon) replayBizLogicTyped(ctx context.Context, j *JobConfig, v *probe.Verdict) {
	if d == nil || j == nil || v == nil {
		return
	}
	jobs := make([]*JobConfig, 0, 2)
	seen := make(map[string]bool, 2)
	for i := range d.cfg.Jobs {
		candidate := &d.cfg.Jobs[i]
		id := capsuleForJob(candidate.Name)
		if id == "" || !candidate.IsEnabled() || seen[id] {
			continue
		}
		copied := *candidate
		if candidate.Name == j.Name {
			copied = *j
		}
		copied.Attempts = 1
		copied.CEGIS = false
		jobs = append(jobs, &copied)
		seen[id] = true
	}
	if len(jobs) < 2 {
		return
	}
	for run := 0; run < 2; run++ {
		if err := ctx.Err(); err != nil {
			return
		}
		scratch := &Daemon{
			cfg:          d.cfg,
			ui:           d.ui,
			log:          d.log,
			now:          d.now,
			bizExchanges: make(map[string][]probe.CapsuleExchange, 2),
		}
		matched := false
		for _, job := range jobs {
			target, err := job.target()
			if err != nil {
				return
			}
			p, err := buildProbe(job)
			if err != nil {
				return
			}
			replayed, err := d.exec.Run(ctx, target, p, job.tlsMode())
			if err != nil || replayed == nil {
				if d.log != nil {
					d.log.Warn("bizlogic replay failed", "job", job.Name, "run", run+1, "error", err)
				}
				return
			}
			scratch.observeBizLogic(job, replayed)
			if !hasHighFindingKind(replayed, v.FindingKind) {
				continue
			}
			rv := probe.RefreshVerdict(replayed).Verdict
			if rv != nil && rv.ObjectiveMet && rv.Kind == v.Kind {
				matched = true
			}
		}
		if !matched {
			return
		}
	}
	v.ReplayPassed = true
}

func hasHighFindingKind(res *probe.Result, kind string) bool {
	if res == nil || kind == "" {
		return false
	}
	for _, f := range res.Findings {
		if f.Kind == kind && f.Confidence == probe.ConfidenceHigh {
			return true
		}
	}
	return false
}
