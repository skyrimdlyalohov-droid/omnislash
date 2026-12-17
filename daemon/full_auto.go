package daemon

// full_auto.go implements the opt-in -full-auto pipeline:
//
//	recon (GET) -> DeceptionFilter/NCD -> Scope.CheckTarget
//	  -> self-learning TLS/mutation choice
//	  -> differential-fuzz + smuggling with GET carriers
//	  -> STOP at AWAITING_HUMAN_VERIFICATION
//
// The pipeline owns no second transport and no second learning table. It uses
// the daemon's Executor, the transport pool's Scope and the existing
// Orchestrator/ExperienceStore, so every decision is auditable and every
// request still travels through one pinned proxy session.
//
// Safety rules that are enforced here, not merely documented:
//   - scope must be enabled, allow_private must be false and allow_direct false;
//   - RFC1918/loopback/link-local literals are refused before a dial;
//   - a honeypot/tarpit response bans the host for the session;
//   - the global probe interval is one second by default;
//   - 429/503 (and 403 by default) stop the target for five minutes;
//   - a confirmed FE_Closed_BE_Waiting/desync_confirmed parks the FSM at
//     AWAITING_HUMAN_VERIFICATION and saves the PoC as raw + base64;
//   - /pay and /admin are refused unless --force-impact is present;
//   - ImpactValidator is never called without --force-impact.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

var (
	// ErrFullAutoDisabled means the pipeline was called without enabling it.
	ErrFullAutoDisabled = errors.New("daemon: full-auto is not enabled")
	// ErrFullAutoScope means the scope is disabled, allows private addresses,
	// allows direct egress or has an empty allowlist. The pipeline never
	// degrades to an unchecked mode.
	ErrFullAutoScope = errors.New("daemon: full-auto requires an enabled, non-private scope")
	// ErrFullAutoCooldown means a WAF/rate-limit status paused the target.
	ErrFullAutoCooldown = errors.New("daemon: full-auto target is cooling down")
	// ErrFullAutoHoneypot means the deception filter flagged the target.
	ErrFullAutoHoneypot = errors.New("daemon: full-auto target is a honeypot/tarpit")
	// ErrFullAutoImpact means an escalation path was requested without the
	// manual --force-impact flag.
	ErrFullAutoImpact = errors.New("daemon: full-auto impact path requires --force-impact")
	// ErrFullAutoTransport means the upstream path failed before the target
	// produced a usable response. It is never treated as a WAF/honeypot refusal.
	ErrFullAutoTransport = errors.New("daemon: full-auto transport failure")
)

// ImpactValidator is the optional escalation check. The safe pipeline calls it
// only when ForceImpact is true; a confirmed finding is otherwise parked for a
// human and no impact request is sent.
type ImpactValidator interface {
	Validate(ctx context.Context, finding probe.Finding, poc []byte) error
}

// FullAutoScope is the fail-closed scope contract used by the pipeline.
// *omnislash.Scope implements it.
type FullAutoScope interface {
	Enabled() bool
	CheckTarget(ctx context.Context, target string) (string, error)
}

// FullAutoResult is one target's verdict. A finding never implies escalation:
// State is AWAITING_HUMAN_VERIFICATION until an operator reviews the PoC.
type FullAutoResult struct {
	Target   string            `json:"target"`
	Host     string            `json:"host"`
	Path     string            `json:"path,omitempty"`
	State    OrchestratorState `json:"orchestrator_state"`
	Phase    OrchestratorPhase `json:"fsm_phase,omitempty"`
	Finding  *probe.Finding    `json:"finding,omitempty"`
	POCB64   string            `json:"poc_b64,omitempty"`
	POCRaw   string            `json:"poc_raw,omitempty"`
	POCHex   string            `json:"poc_hex,omitempty"`
	POCPath  string            `json:"poc_path,omitempty"`
	Attempts int               `json:"attempts"`
	Reason   string            `json:"reason,omitempty"`
	Error    string            `json:"error,omitempty"`
	// Evidence keeps every high/medium finding and the byte-exact exchanges
	// that produced it, so a PAT-less run can still be imported into Caido by
	// hand. PoC fields above remain the canonical single-exchange artifact.
	Evidence []FullAutoEvidence `json:"evidence,omitempty"`
}

// FullAutoEvidence is one significant observation with its raw wire bytes.
type FullAutoEvidence struct {
	Probe     string           `json:"probe"`
	Finding   probe.Finding    `json:"finding"`
	Statuses  []int            `json:"statuses,omitempty"`
	Exchanges []probe.Exchange `json:"raw_exchange,omitempty"`
	// RawPair is the clean/mutated/minimal triple for a multivariate shift.
	// It is the artifact a human pastes into Caido Replay.
	RawPair *probe.RawPair `json:"raw_pair,omitempty"`
}

// FullAutoEvent is one JSONL line per safe-pipeline action. The
// "orchestrator_state" field is part of the audit contract and is present even
// when the daemon has no other audit writer configured.
type FullAutoEvent struct {
	Time              time.Time          `json:"time"`
	Target            string             `json:"target"`
	Host              string             `json:"host"`
	Path              string             `json:"path,omitempty"`
	OrchestratorState OrchestratorState  `json:"orchestrator_state"`
	FSMPhase          OrchestratorPhase  `json:"fsm_phase,omitempty"`
	Probe             string             `json:"probe,omitempty"`
	Attempt           int                `json:"attempt,omitempty"`
	TLS               string             `json:"tls,omitempty"`
	Mutation          string             `json:"mutation,omitempty"`
	MutationMode      probe.MutationMode `json:"mutation_mode,omitempty"`
	Statuses          []int              `json:"statuses,omitempty"`
	Outcome           string             `json:"outcome,omitempty"`
	Reason            string             `json:"reason,omitempty"`
	ForceImpact       bool               `json:"force_impact"`
	POCB64            string             `json:"poc_b64,omitempty"`
	POCRaw            string             `json:"poc_raw,omitempty"`
	POCHex            string             `json:"poc_hex,omitempty"`
	POCPath           string             `json:"poc_path,omitempty"`
}

type fullAutoRuntime struct {
	cfg     FullAutoConfig
	filter  *omnislash.DeceptionFilter
	limiter *fullAutoLimiter
	scope   FullAutoScope

	cooldownMu sync.Mutex
	cooldowns  map[string]time.Time

	blockMu sync.Mutex
	blocks  map[string]int
}

type fullAutoLimiter struct {
	mu       sync.Mutex
	next     time.Time
	interval time.Duration
}

func newFullAutoLimiter(interval time.Duration) *fullAutoLimiter {
	return &fullAutoLimiter{interval: interval}
}

// wait reserves the next global slot. The reservation is taken before the
// sleep so concurrent pipelines cannot bunch up at the same instant.
func (l *fullAutoLimiter) wait(ctx context.Context) error {
	if l == nil || l.interval <= 0 {
		return nil
	}
	l.mu.Lock()
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	wait := l.next.Sub(now)
	l.next = l.next.Add(l.interval)
	l.mu.Unlock()
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// ensureFullAuto lazily builds the runtime from the daemon config. It is
// deliberately fail-closed: no scope, no pipeline.
func (d *Daemon) ensureFullAuto() (*fullAutoRuntime, error) {
	d.fullAutoMu.Lock()
	defer d.fullAutoMu.Unlock()
	if d.fullAuto != nil {
		return d.fullAuto, nil
	}
	cfg := d.cfg.FullAuto.withDefaults()
	scope := d.fullAutoScope
	if scope == nil {
		scope = d.ui.Scope
	}
	if scope == nil {
		return nil, fmt.Errorf("%w: no scope attached", ErrFullAutoScope)
	}
	dcfg := omnislash.DeceptionConfig{
		Enabled:         true,
		BaselineSamples: cfg.BaselineSamples,
		Action:          "mark",
		TargetBanTTL:    cfg.WAFCooldown,
	}
	if d.ui.Config != nil {
		dcfg = d.ui.Config.Safety.Deception
	}
	// Full-auto always runs the deception filter. An operator may tune it, but
	// may not silently disable the honeypot/tarpit gate.
	dcfg.Enabled = true
	if dcfg.Action == "" {
		dcfg.Action = "mark"
	}
	if dcfg.BaselineSamples <= 0 {
		dcfg.BaselineSamples = cfg.BaselineSamples
	}
	if dcfg.TargetBanTTL <= 0 {
		dcfg.TargetBanTTL = cfg.WAFCooldown
	}
	rt := &fullAutoRuntime{
		cfg:       cfg,
		filter:    omnislash.NewDeceptionFilter(dcfg, d.log),
		limiter:   newFullAutoLimiter(cfg.RateLimit.Std()),
		scope:     scope,
		cooldowns: make(map[string]time.Time),
		blocks:    make(map[string]int),
	}
	d.fullAuto = rt
	return rt, nil
}

// ExecuteSafePipeline runs one target through the safety-gated pipeline. It is
// safe to call directly from an embedder; -full-auto calls it through
// RunFullAuto for every declared target.
func (d *Daemon) ExecuteSafePipeline(ctx context.Context, target Target) (FullAutoResult, error) {
	if d == nil {
		return FullAutoResult{}, errors.New("daemon: nil receiver")
	}
	cfg := d.cfg.FullAuto.withDefaults()
	if !cfg.Enabled {
		return FullAutoResult{}, ErrFullAutoDisabled
	}
	if d.ui.Config == nil {
		return FullAutoResult{}, fmt.Errorf("%w: transport config is required", ErrFullAutoScope)
	}
	if d.ui.Config.Scope.AllowPrivate {
		return FullAutoResult{}, fmt.Errorf("%w: allow_private must be false", ErrFullAutoScope)
	}
	if d.ui.Config.AllowDirect {
		return FullAutoResult{}, fmt.Errorf("%w: allow_direct must be false", ErrFullAutoScope)
	}
	if len(d.ui.Config.Scope.AllowHosts) == 0 {
		return FullAutoResult{}, fmt.Errorf("%w: scope.allow_hosts is empty", ErrFullAutoScope)
	}
	if d.orchestrator == nil {
		d.EnableOrchestrator()
	}
	if d.orchestrator == nil {
		return FullAutoResult{}, errors.New("daemon: full-auto requires an orchestrator")
	}
	rt, err := d.ensureFullAuto()
	if err != nil {
		return FullAutoResult{}, err
	}
	if !rt.scope.Enabled() {
		return FullAutoResult{}, fmt.Errorf("%w: scope.enabled is false", ErrFullAutoScope)
	}
	host := fullAutoHost(target)
	if host == "" {
		return FullAutoResult{}, errors.New("daemon: full-auto target host is required")
	}
	if fullAutoPrivateLiteral(host) {
		return FullAutoResult{
			Target: target.Addr,
			Host:   host,
			State:  StateBlocked,
			Reason: "private/loopback/link-local literal",
		}, fmt.Errorf("%w: %s is a private address", ErrFullAutoScope, host)
	}
	checked, err := rt.scope.CheckTarget(ctx, target.Addr)
	if err != nil {
		return FullAutoResult{Target: target.Addr, Host: host, State: StateBlocked}, fmt.Errorf("%w: %v", ErrFullAutoScope, err)
	}
	target.Addr = checked
	run := &fullAutoRun{d: d, rt: rt, cfg: cfg, target: target, host: host}
	mutations, err := run.allowedMutations()
	if err != nil {
		run.writeEvent(FullAutoEvent{
			Time: d.now(), Target: target.Addr, Host: host,
			OrchestratorState: StateBlocked,
			Reason:            err.Error(),
		})
		return run.result(StateBlocked, err.Error()), err
	}
	run.mutations = mutations

	if decision, banned := rt.filter.TargetBanned(host); banned {
		run.writeEvent(FullAutoEvent{
			Time: d.now(), Target: target.Addr, Host: host,
			OrchestratorState: StateBlocked,
			Reason:            "target banned for this session: " + decision.Reason,
		})
		return run.result(StateBlocked, "target banned: "+decision.Reason),
			fmt.Errorf("%w: %s", ErrFullAutoHoneypot, decision.Reason)
	}

	if until, cooling := rt.cooling(host, d.now()); cooling {
		run.writeEvent(FullAutoEvent{
			Time: d.now(), Target: target.Addr, Host: host,
			OrchestratorState: StateCooldown,
			Reason:            fmt.Sprintf("target cooling down until %s", until.Format(time.RFC3339)),
		})
		return run.result(StateCooldown, "target cooling down"), fmt.Errorf("%w: until %s", ErrFullAutoCooldown, until.Format(time.RFC3339))
	}
	if cfg.impactPath(target.Path) && !cfg.ForceImpact {
		run.writeEvent(FullAutoEvent{
			Time: d.now(), Target: target.Addr, Host: host,
			OrchestratorState: StateBlocked,
			Reason:            "impact path blocked without --force-impact: " + target.Path,
			ForceImpact:       cfg.ForceImpact,
		})
		return run.result(StateBlocked, "impact path blocked"), fmt.Errorf("%w: %s", ErrFullAutoImpact, target.Path)
	}

	profile := run.profile("differential-fuzz", "")
	if err := d.orchestrator.StartRecon(profile); err != nil {
		run.writeEvent(FullAutoEvent{
			Time: d.now(), Target: target.Addr, Host: host,
			OrchestratorState: StateBlocked,
			Reason:            "recon refused: " + err.Error(),
		})
		return run.result(StateBlocked, "recon refused"), err
	}
	run.writeEvent(FullAutoEvent{
		Time: d.now(), Target: target.Addr, Host: host,
		OrchestratorState: StateRecon,
		FSMPhase:          d.orchestrator.Phase(),
		Probe:             "recon",
		Reason:            "scope checked; starting GET recon",
	})

	if err := run.recon(ctx); err != nil {
		state := StateBlocked
		switch {
		case errors.Is(err, ErrFullAutoCooldown):
			state = StateCooldown
		case errors.Is(err, ErrFullAutoTransport):
			state = StateTransport
		}
		out := run.result(state, err.Error())
		out.Error = err.Error()
		return out, err
	}

	ncd := 0.0
	if len(run.samples) >= 2 {
		ncd = omnislash.NormalizedCompressionDistance(run.samples[0], run.samples[1])
	}
	if err := d.orchestrator.Calibrate(ncd, false); err != nil {
		out := run.result(StateBlocked, "baseline refused: "+err.Error())
		out.Error = err.Error()
		return out, err
	}
	if run.baselineSet {
		d.orchestrator.SetBaseline(run.baseline, run.baselineStatus)
	}
	run.writeEvent(FullAutoEvent{
		Time: d.now(), Target: target.Addr, Host: host,
		OrchestratorState: StateBaseline,
		FSMPhase:          d.orchestrator.Phase(),
		Probe:             "recon",
		Reason:            fmt.Sprintf("NCD baseline calibrated (ncd=%.3f)", ncd),
	})

	out, err := run.attack(ctx)
	if err != nil {
		out.Error = err.Error()
	}
	return out, err
}

// RunFullAuto executes the safe pipeline for every configured target. It stops
// the whole run as soon as one target reaches AWAITING_HUMAN_VERIFICATION; a
// per-target scope/honeypot/cooldown stop does not abort the other targets.
func (d *Daemon) RunFullAuto(ctx context.Context) ([]FullAutoResult, error) {
	if d == nil {
		return nil, errors.New("daemon: nil receiver")
	}
	if !d.cfg.FullAuto.Enabled {
		return nil, ErrFullAutoDisabled
	}
	targets := d.fullAutoTargets()
	if len(targets) == 0 {
		return nil, errors.New("daemon: full-auto has no targets")
	}
	out := make([]FullAutoResult, 0, len(targets))
	for _, target := range targets {
		tctx := ctx
		cancel := func() {}
		if d.cfg.FullAuto.TargetTimeout > 0 {
			tctx, cancel = context.WithTimeout(ctx, d.cfg.FullAuto.TargetTimeout.Std())
		}
		res, err := d.ExecuteSafePipeline(tctx, target)
		cancel()
		if err != nil {
			if res.Target == "" {
				res.Target = target.Addr
			}
			if res.State == "" {
				res.State = StateBlocked
			}
			res.Error = err.Error()
			d.log.Warn("full-auto target stopped", "target", target.Addr, "state", res.State, "error", err)
		}
		out = append(out, res)
		if res.State == StateAwaitingHumanVerification && !d.cfg.FullAuto.withDefaults().ContinueAfterFinding {
			break
		}
	}
	return out, nil
}

type fullAutoRun struct {
	d      *Daemon
	rt     *fullAutoRuntime
	cfg    FullAutoConfig
	target Target
	host   string

	mutations      []string
	samples        [][]byte
	baseline       []byte
	baselineStatus int
	baselineSet    bool
	attempts       int
	observed       []FullAutoEvidence
}

// collectEvidence keeps high/medium observations with a bounded copy of their
// raw exchanges. Low-confidence diagnostics stay in the audit log only.
func (run *fullAutoRun) collectEvidence(probeName string, res *probe.Result) {
	if res == nil {
		return
	}
	significant := make([]probe.Finding, 0, len(res.Findings))
	for _, f := range res.Findings {
		switch f.Confidence {
		case probe.ConfidenceHigh, probe.ConfidenceMedium:
			significant = append(significant, f)
		}
	}
	if len(significant) == 0 {
		return
	}
	exchanges := make([]probe.Exchange, 0, len(res.Exchanges))
	for _, ex := range res.Exchanges[:min(len(res.Exchanges), 16)] {
		raw := run.d.redactText(ex.Raw)
		if len(raw) > 4000 {
			raw = raw[:4000]
		}
		exchanges = append(exchanges, probe.Exchange{Seq: ex.Seq, At: ex.At, Raw: raw, Bytes: ex.Bytes})
	}
	var pair *probe.RawPair
	if res.RawPair != nil {
		copied := probe.RawPair{
			Clean:    run.d.redactText(res.RawPair.Clean),
			Mutated:  run.d.redactText(res.RawPair.Mutated),
			Minimal:  run.d.redactText(res.RawPair.Minimal),
			Mutation: res.RawPair.Mutation,
		}
		copied.Clean = truncateEvidence(copied.Clean, 8000)
		copied.Mutated = truncateEvidence(copied.Mutated, 8000)
		copied.Minimal = truncateEvidence(copied.Minimal, 8000)
		pair = &copied
	}
	statuses := make([]int, 0, len(res.Responses))
	for _, response := range res.Responses {
		statuses = append(statuses, response.Status)
	}
	for _, f := range significant {
		f.Detail = run.d.redactText(f.Detail)
		run.observed = append(run.observed, FullAutoEvidence{
			Probe: probeName, Finding: f, Statuses: statuses,
			Exchanges: append([]probe.Exchange(nil), exchanges...),
			RawPair:   pair,
		})
	}
}

func truncateEvidence(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	return text[:limit]
}

func (run *fullAutoRun) profile(probeName, variant string) TargetProfile {
	return TargetProfile{
		Host:               run.host,
		Addr:               run.target.Addr,
		Probe:              probeName,
		Variant:            variant,
		TechStack:          append([]string(nil), run.cfg.TechStack...),
		Endpoints:          append([]string(nil), run.cfg.Endpoints...),
		TLSCandidates:      append([]string(nil), run.cfg.TLSCandidates...),
		MutationCandidates: append([]string(nil), run.mutations...),
	}
}

// getOnlyMutation reports whether the mutation's wire bytes use GET. The two
// historical framing mutations (cl_te_duplicate, te_obfuscation) emit POST and
// are therefore excluded unless the endpoint is explicitly listed in
// safe_post_paths.
func getOnlyMutation(name string) bool {
	switch strings.TrimSpace(name) {
	case "chunk_extensions", "boundary_shift",
		"ctl_nul", "ctl_tab", "ctl_vtab", "ctl_ff", "ctl_del",
		"unpaired_cr", "unpaired_lf", "space_before_colon",
		"te_tab", "te_xchunked", "cl_leading_zero", "case_mixing",
		"te_space_before_colon", "te_value_tab", "te_double", "cl_te_smuggle":
		return true
	default:
		return false
	}
}

// allowedMutations is the per-target fail-closed filter. A config that lists
// only POST-only mutations on a read-only endpoint stops before recon instead
// of silently changing state.
func (run *fullAutoRun) allowedMutations() ([]string, error) {
	postAllowed := run.cfg.safePOST(run.target.Path)
	out := make([]string, 0, len(run.cfg.MutationCandidates))
	for _, raw := range run.cfg.MutationCandidates {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		if getOnlyMutation(name) || postAllowed {
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: no GET-only mutation candidate for %s (POST carriers require safe_post_paths)", ErrFullAutoScope, run.target.Path)
	}
	return out, nil
}

// recon performs the GET-only discovery pass. It calibrates the deception
// baseline, checks every endpoint through DeceptionFilter and keeps the first
// clean body as the NCD reference for the orchestrator.
func (run *fullAutoRun) recon(ctx context.Context) error {
	if run.rt.filter != nil && run.rt.filter.Enabled() {
		if _, err := run.rt.filter.EnsureBaseline(ctx, "https://"+run.host, "/", run.deceptionRequest); err != nil {
			return fmt.Errorf("deception baseline: %w", err)
		}
		if d, ok := run.rt.filter.IsFlagged(run.host, "/"); ok {
			run.rt.filter.BanTarget(run.host, "/", d.Reason, d.Kind, run.cfg.WAFCooldown.Std())
			run.writeEvent(FullAutoEvent{
				Time: run.d.now(), Target: run.target.Addr, Host: run.host,
				OrchestratorState: StateBlocked,
				Probe:             "recon",
				Reason:            "honeypot/tarpit baseline: " + d.Reason,
			})
			return fmt.Errorf("%w: %s", ErrFullAutoHoneypot, d.Reason)
		}
	}
	// The route's own path goes first: it becomes the NCD baseline and is the
	// path every later stage attacks. Global endpoints are additional recon
	// probes, never a replacement for the route path.
	paths := make([]string, 0, len(run.cfg.Endpoints)+1)
	seenPaths := make(map[string]bool, len(run.cfg.Endpoints)+1)
	addPath := func(p string) {
		if p == "" {
			p = "/"
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if seenPaths[p] {
			return
		}
		seenPaths[p] = true
		paths = append(paths, p)
	}
	addPath(run.target.Path)
	for _, endpoint := range run.cfg.Endpoints {
		addPath(endpoint)
	}
	for _, path := range paths {
		if run.cfg.impactPath(path) && !run.cfg.ForceImpact {
			run.writeEvent(FullAutoEvent{
				Time: run.d.now(), Target: run.target.Addr, Host: run.host,
				OrchestratorState: StateBlocked,
				Probe:             "recon",
				Reason:            "impact path blocked without --force-impact: " + path,
				ForceImpact:       run.cfg.ForceImpact,
			})
			continue
		}
		for sample := 0; sample < run.cfg.BaselineSamples; sample++ {
			t := run.target
			t.Path = path
			job := run.reconJob(t, path)
			res, err := run.runOnceReliable(ctx, job, "fullauto/recon")
			run.collectEvidence("recon/"+path, res)
			run.writeEvent(run.eventFor(StateRecon, "recon", AttackAction{}, res, err))
			if err != nil {
				// Symmetric with probe(): any target status already observed
				// (WAF cooldown, block statuses) wins over a transport-class
				// error, so a rate-limited target still cools down instead of
				// being retried.
				if res != nil {
					for _, response := range res.Responses {
						if serr := run.checkStatus(response.Status); serr != nil {
							return fmt.Errorf("recon %s: %w", path, serr)
						}
					}
				}
				return fmt.Errorf("recon %s: %w", path, err)
			}
			status, body, contentType, latency, err := fullAutoLastResponse(res)
			if err != nil {
				return fmt.Errorf("recon %s: %w", path, err)
			}
			if err := run.checkStatus(status); err != nil {
				return err
			}
			if run.rt.filter != nil && run.rt.filter.Enabled() {
				decision, ferr := run.rt.filter.InspectResponseWithContentType(run.host, path, status, body, contentType, latency)
				if ferr != nil {
					return fmt.Errorf("deception check %s: %w", path, ferr)
				}
				if decision.Flagged {
					run.rt.filter.BanTarget(run.host, path, decision.Reason, decision.Kind, run.cfg.WAFCooldown.Std())
					run.writeEvent(FullAutoEvent{
						Time: run.d.now(), Target: run.target.Addr, Host: run.host,
						OrchestratorState: StateBlocked,
						Probe:             "recon",
						Reason:            "honeypot/tarpit: " + decision.Reason,
					})
					return fmt.Errorf("%w: %s", ErrFullAutoHoneypot, decision.Reason)
				}
			}
			if sample == 0 {
				run.baseline = append([]byte(nil), body...)
				run.baselineStatus = status
				run.baselineSet = true
			}
			run.samples = append(run.samples, append([]byte(nil), body...))
		}
	}
	return nil
}

// attack runs differential-fuzz first and smuggling only while no confirmed
// finding exists. Every probe is recorded through the daemon's normal
// recordAttempt path so the audit, learning table and orchestrator all agree.
func (run *fullAutoRun) attack(ctx context.Context) (FullAutoResult, error) {
	profile := run.profile("differential-fuzz", "")
	action, err := run.d.orchestrator.GetBestAction(profile)
	if err != nil {
		return run.result(StateBlocked, "orchestrator refused differential-fuzz: "+err.Error()), err
	}
	fuzz := run.job("differential-fuzz", action)
	res, err := run.probe(ctx, "differential-fuzz", fuzz, action)
	// A transport-only fuzz failure says nothing about the target: the stage
	// can only run if the transport path delivers responses. When recon
	// already proved the target answers (baselineSet), do not stop the whole
	// pipeline here — continue to the gadget/smuggle stages, which go through
	// the same pool rotation and may land on a healthy exit. Non-transport
	// errors (WAF/cooldown/honeypot/scope/impact) still stop immediately.
	fuzzTransport := false
	if err != nil {
		if !run.baselineSet || !fullAutoTransportError(err) {
			return run.result(run.stateForError(err), err.Error()), err
		}
		fuzzTransport = true
		if run.d.log != nil {
			run.d.log.Warn("full-auto differential-fuzz transport failure; continuing to smuggled stages",
				"target", run.target.Addr, "error", err)
		}
	}

	// Independent discovery: a target that only answers 301 or caches a
	// reflected header never reaches a desync verdict. Standalone mode must
	// therefore run before any chained gadget stage is considered.
	if run.cfg.gadgetMode().Standalone() {
		if gres, gerr := run.gadgetStage(ctx, run.cfg.gadgetMode(), action); gerr == nil {
			if finding, ok := confirmedGadgetFinding(gres); ok {
				return run.finishFinding(ctx, finding, gres, action)
			}
		} else if run.d.log != nil {
			run.d.log.Warn("full-auto standalone gadget stage stopped", "target", run.target.Addr, "error", gerr)
		}
	}
	if !fuzzTransport {
		if finding, ok := fullAutoFinding(res); ok {
			// A confirmed desync unlocks the chained stage: the candidate headers
			// are tested inside the already established request chain before the
			// pipeline parks at AWAITING_HUMAN_VERIFICATION.
			if run.cfg.gadgetAfterDesync() {
				if gres, gerr := run.gadgetStage(ctx, probe.GadgetChained, action); gerr == nil {
					if gadgetFinding, ok := confirmedGadgetFinding(gres); ok {
						return run.finishFinding(ctx, gadgetFinding, gres, action)
					}
				} else if run.d.log != nil {
					run.d.log.Warn("full-auto chained gadget stage stopped", "target", run.target.Addr, "error", gerr)
				}
			}
			return run.finishFinding(ctx, finding, res, action)
		}
	}

	ranClean := !fuzzTransport
	var (
		lastTransportErr  error
		transportVariants int
	)
	for _, variant := range run.cfg.SmuggleVariants {
		profile = run.profile("smuggle", variant)
		action, err = run.d.orchestrator.GetBestAction(profile)
		if err != nil {
			return run.result(StateBlocked, "orchestrator refused smuggle: "+err.Error()), err
		}
		smuggle := run.job("smuggle", action)
		res, err = run.probe(ctx, "smuggle", smuggle, action)
		if err != nil {
			if fullAutoTransportError(err) {
				// One variant's transport failure is not a target verdict:
				// the runner already exhausted the pool rotation for it. Try
				// the remaining variants before declaring the stage failed.
				lastTransportErr = err
				transportVariants++
				if run.d.log != nil {
					run.d.log.Warn("full-auto smuggle variant transport failure; continuing",
						"target", run.target.Addr, "variant", variant, "error", err)
				}
				continue
			}
			return run.result(run.stateForError(err), err.Error()), err
		}
		ranClean = true
		if finding, ok := fullAutoFinding(res); ok {
			if run.cfg.gadgetAfterDesync() {
				if gres, gerr := run.gadgetStage(ctx, probe.GadgetChained, action); gerr == nil {
					if gadgetFinding, ok := confirmedGadgetFinding(gres); ok {
						return run.finishFinding(ctx, gadgetFinding, gres, action)
					}
				} else if run.d.log != nil {
					run.d.log.Warn("full-auto chained gadget stage stopped", "target", run.target.Addr, "error", gerr)
				}
			}
			return run.finishFinding(ctx, finding, res, action)
		}
	}
	if !ranClean && lastTransportErr != nil {
		return run.result(StateTransport, lastTransportErr.Error()),
			fmt.Errorf("%w: all smuggle variants transport-failed: %v", ErrFullAutoTransport, lastTransportErr)
	}
	reason := "no confirmed desync"
	if transportVariants > 0 {
		reason = fmt.Sprintf("no confirmed desync (%d smuggle variant(s) transport-failed)", transportVariants)
	}
	return run.result(StateFeedback, reason), nil
}

// gadgetStage runs one binary-search gadget job through the same pinned
// session and audit path as every other safe-pipeline probe.
func (run *fullAutoRun) gadgetStage(ctx context.Context, mode probe.GadgetMode, action AttackAction) (*probe.Result, error) {
	job := run.job("gadget", action)
	job.GadgetMode = string(mode)
	return run.probe(ctx, "gadget", job, action)
}

// confirmedGadgetFinding prefers a verified cache entry over a plain
// reflection, then the older high-confidence unkeyed-header verdict. Low and
// medium findings are diagnostic only and never park the pipeline.
func confirmedGadgetFinding(res *probe.Result) (probe.Finding, bool) {
	if res == nil {
		return probe.Finding{}, false
	}
	for _, kind := range []string{"cache_poisoned", "gadget_reflected", "unkeyed_header"} {
		for _, f := range res.Findings {
			if f.Kind == kind && f.Confidence == probe.ConfidenceHigh {
				return f, true
			}
		}
	}
	return probe.Finding{}, false
}

func (run *fullAutoRun) probe(ctx context.Context, name string, job *JobConfig, action AttackAction) (*probe.Result, error) {
	res, err := run.runOnceReliable(ctx, job, name)
	run.collectEvidence(name, res)
	run.writeEvent(run.eventFor(StateAttack, name, action, res, err))
	if err != nil {
		// Even when the probe failed mid-flight, any target status already
		// observed (WAF cooldown and block statuses) must still apply: the
		// target's own response is feedback that wins over a transport-class
		// error, otherwise a rate-limited target would be retried instead of
		// cooled down.
		if res != nil {
			for _, response := range res.Responses {
				if serr := run.checkStatus(response.Status); serr != nil {
					return res, serr
				}
			}
		}
		return res, err
	}
	if res == nil || len(res.Responses) == 0 {
		return res, fmt.Errorf("full-auto: %s returned no response", name)
	}
	for _, response := range res.Responses {
		if serr := run.checkStatus(response.Status); serr != nil {
			return res, serr
		}
	}
	return res, nil
}

func (run *fullAutoRun) finishFinding(ctx context.Context, finding probe.Finding, res *probe.Result, action AttackAction) (FullAutoResult, error) {
	poc := fullAutoPOC(res, action.Probe)
	// The PoC file stays byte-exact (0600, local) so Replay reproduces the
	// finding. Everything that enters JSONL or a returned struct is redacted.
	redactedPOC := run.d.redactBytes(poc)
	pocB64 := base64.StdEncoding.EncodeToString(redactedPOC)
	pocPath, pocErr := run.d.writeFullAutoPOC(run.host, poc)
	run.d.orchestrator.AwaitHumanVerification(run.host, "confirmed "+finding.Kind+"; waiting for human verification", finding)

	ev := run.eventFor(StateAwaitingHumanVerification, action.Probe, action, res, nil)
	ev.Reason = "confirmed " + finding.Kind + "; impact validation is blocked until a human reviews the PoC"
	ev.POCB64 = pocB64
	ev.POCPath = pocPath
	if utf8.Valid(redactedPOC) {
		ev.POCRaw = string(redactedPOC)
	} else {
		ev.POCHex = hex.EncodeToString(redactedPOC)
	}
	if pocErr != nil {
		ev.Reason += "; poc write failed: " + pocErr.Error()
	}
	run.writeEvent(ev)

	out := run.result(StateAwaitingHumanVerification, ev.Reason)
	out.Finding = &finding
	out.POCB64 = pocB64
	out.POCPath = pocPath
	out.POCRaw = ev.POCRaw
	out.POCHex = ev.POCHex

	// The only path to impact validation is the explicit manual flag. Without
	// it, the pipeline returns here even when a validator is installed.
	if run.cfg.ForceImpact {
		if run.d.impact == nil {
			out.Reason += "; impact validator is not configured"
		} else if verr := run.d.impact.Validate(ctx, finding, poc); verr != nil {
			out.Reason += "; impact validator: " + verr.Error()
		}
	}
	return out, nil
}

// fuzzProbe keeps the tuned full-auto differential probe fields in one place
// for callers and tests. Production execution goes through daemon.execute,
// which builds the same probe from the full-auto JobConfig.
func (run *fullAutoRun) fuzzProbe(action AttackAction) *probe.DifferentialFuzzProbe {
	return &probe.DifferentialFuzzProbe{
		Mutations:    []string{action.Mutation},
		TechStack:    append([]string(nil), run.cfg.TechStack...),
		Pairs:        run.cfg.Pairs,
		JitterMaxIQR: run.cfg.JitterMaxIQR.Std(),
		Timeout:      run.cfg.Timeout.Std(),
	}
}

func (run *fullAutoRun) runOnce(ctx context.Context, job *JobConfig) (*probe.Result, error) {
	if err := run.rt.limiter.wait(ctx); err != nil {
		return nil, err
	}
	out := run.d.execute(ctx, job)
	return out.Result, out.Err
}

// fullAutoTransportError separates upstream/path failures from target
// decisions. Only the former are retried: WAF status cooldowns, honeypot bans,
// scope and impact refusals must keep stopping the pipeline immediately, and a
// cancelled context is never retried either.
func fullAutoTransportError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrFullAutoTransport) || errors.Is(err, probe.ErrTransportEmptyResponse) {
		return true
	}
	// An exhausted pool (every proxy disabled/cooling/excluded) is a transport
	// failure, not a target verdict: it matches the contract already used by
	// IsProxyTransportError in proxy_error.go. ErrPoolClosed is deliberately
	// NOT here: a closed pool is an operator action, not a path failure.
	if errors.Is(err, omnislash.ErrNoProxyAvailable) {
		return true
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, ErrFullAutoScope) ||
		errors.Is(err, ErrFullAutoCooldown) || errors.Is(err, ErrFullAutoHoneypot) ||
		errors.Is(err, ErrFullAutoImpact) {
		return false
	}
	// Narrow the proxy classifier for full-auto. ErrPoolClosed stays out (an
	// operator action, see above) even though the runner wraps it as
	// "probe: create session: %w", which the classifier would otherwise match
	// via its "create session" marker. A missing sniper is not a path failure
	// either. A proxy banned by the target's HTTP status (403/429/503) is
	// target feedback: it must keep flowing through checkStatus/cooldown
	// instead of being laundered into a transport verdict; the proxy's own
	// 407 (authentication) is transport and is parsed below.
	if errors.Is(err, omnislash.ErrPoolClosed) || errors.Is(err, omnislash.ErrNoSniper) {
		return false
	}
	msg := strings.ToLower(err.Error())
	// "banned with HTTP %d" carries the exit's own ban status, not the
	// target's. 407 (Proxy Authentication Required) is proxy feedback — a
	// transport failure; 403/429/503 are the target's reply and must keep
	// flowing through checkStatus/cooldown as target feedback. Parse the
	// status token instead of matching "407" anywhere in the message so a
	// proxy label containing "407" cannot flip the classification.
	if i := strings.Index(msg, "banned with http "); i >= 0 {
		code := 0
		fmt.Sscanf(msg[i:], "banned with http %d", &code)
		return code == 407
	}
	// Proxy-side path failures (socks5 CONNECT rejected by ruleset, dial proxy
	// errors, create-session failures, exhausted rotation) are transport, not
	// a target verdict. The runner already uses the same contract
	// (proxy_error.go IsProxyTransportError); full-auto must agree, otherwise
	// an ACL-rejecting proxy turns into a false BLOCKED verdict.
	if omnislash.IsProxyTransportError(err) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	for _, needle := range []string{
		"i/o timeout", "context deadline exceeded", "connection refused",
		"connection reset", "broken pipe", "unexpected eof", "eof",
		"connect status", "no response", "empty response", "dial tcp",
		"tls handshake", "proxy connect failed",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

// runOnceReliable retries transport failures through the shared proxy pool.
// Every retry still goes through runOnce, so scope, pacing, TLS pinning and
// the audit path are unchanged; only a different pooled node may be selected.
func (run *fullAutoRun) runOnceReliable(ctx context.Context, job *JobConfig, label string) (*probe.Result, error) {
	retries := run.cfg.TransportRetries
	if retries < 0 {
		retries = 0
	}
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 100 * time.Millisecond):
			}
		}
		run.attempts++
		res, err := run.runOnce(ctx, job)
		if err == nil && res != nil && len(res.Responses) > 0 {
			return res, nil
		}
		if err == nil {
			err = fmt.Errorf("full-auto: %s returned no response", label)
		}
		lastErr = err
		if !fullAutoTransportError(err) {
			return res, err
		}
		// The production RunnerSet already rotates through a fresh healthy
		// proxy for a proxy-only transport failure. Retrying it here as well
		// multiplied the total attempt count (full_auto retries x Runner
		// retries) without changing the exit that failed. The same holds for
		// any transport-class failure (empty responses, dial timeouts): the
		// runner owns rotation, full-auto must not stack a second loop that
		// re-picks the same exhausted exits.
		if _, ok := run.d.exec.(transportRetrier); ok && fullAutoTransportError(err) {
			// Keep the fail-closed contract of probe/multi.go: transport
			// exhaustion must be observable as ErrFullAutoTransport so
			// stateForError reports StateTransport, never StateBlocked.
			return res, fmt.Errorf("%w: %v", ErrFullAutoTransport, err)
		}
		if run.d.log != nil && attempt < retries {
			run.d.log.Warn("full-auto transport failure, retrying on pooled proxy",
				"probe", label, "attempt", attempt+1, "error", err)
		}
	}
	return nil, fmt.Errorf("%w: %s failed after %d attempts: %v",
		ErrFullAutoTransport, label, retries+1, lastErr)
}

// job describes one full-auto probe for daemon.execute. The action was already
// chosen by the full-auto orchestrator, so skipLearning prevents execute from
// taking a second ranking/action decision.
func (run *fullAutoRun) job(name string, action AttackAction) *JobConfig {
	j := &JobConfig{
		Name: "full-auto/" + name,
		Target: TargetConfig{
			Addr:         run.target.Addr,
			Host:         run.target.Host,
			Path:         run.target.Path,
			Headers:      append([]probe.Header(nil), run.target.Headers...),
			SafePOSTBody: run.target.SafePOSTBody,
		},
		Path:         run.target.Path,
		Probe:        name,
		TLS:          run.cfg.TLS,
		Variant:      action.Variant,
		Method:       "GET",
		Attempts:     1,
		Timeout:      run.cfg.Timeout,
		Idle:         run.cfg.Idle,
		TechStack:    append([]string(nil), run.cfg.TechStack...),
		Pairs:        run.cfg.Pairs,
		JitterMaxIQR: run.cfg.JitterMaxIQR,
		skipLearning: true,
		auditAttempt: action.Attempt,
	}
	if name == "differential-fuzz" {
		j.Mutations = []string{action.Mutation}
	}
	if name == "gadget" {
		j.GadgetMode = string(run.cfg.gadgetMode())
		j.GadgetHeaders = append([]string(nil), run.cfg.GadgetHeaders...)
		j.GadgetBatchSize = run.cfg.GadgetBatchSize
		j.GadgetMaxRequests = run.cfg.GadgetMaxRequests
	}
	autoPush := run.cfg.AutoCaidoPush
	j.AutoCaidoPush = &autoPush
	return j
}

// reconJob describes one GET-only recon sample for daemon.execute.
func (run *fullAutoRun) reconJob(target Target, path string) *JobConfig {
	if path == "" {
		path = "/"
	}
	return &JobConfig{
		Name: "full-auto/recon",
		Target: TargetConfig{
			Addr:         target.Addr,
			Host:         target.Host,
			Path:         path,
			Headers:      append([]probe.Header(nil), target.Headers...),
			SafePOSTBody: target.SafePOSTBody,
		},
		Path:         path,
		Probe:        "fullauto/recon",
		TLS:          run.cfg.TLS,
		Method:       "GET",
		Attempts:     1,
		Timeout:      run.cfg.Timeout,
		Idle:         run.cfg.Idle,
		skipLearning: true,
	}
}

func (run *fullAutoRun) checkStatus(status int) error {
	for _, stop := range run.cfg.StopStatuses {
		if status == stop {
			return run.cooldown(status)
		}
	}
	for _, block := range run.cfg.BlockStatuses {
		if status != block {
			continue
		}
		run.rt.blockMu.Lock()
		run.rt.blocks[run.host]++
		count := run.rt.blocks[run.host]
		run.rt.blockMu.Unlock()
		if count >= run.cfg.BlockThreshold {
			return run.cooldown(status)
		}
	}
	return nil
}

func (run *fullAutoRun) cooldown(status int) error {
	until := run.d.now().Add(run.cfg.WAFCooldown.Std())
	run.rt.cooldownMu.Lock()
	run.rt.cooldowns[run.host] = until
	run.rt.cooldownMu.Unlock()
	run.writeEvent(FullAutoEvent{
		Time: run.d.now(), Target: run.target.Addr, Host: run.host,
		OrchestratorState: StateCooldown,
		Probe:             "waf",
		Statuses:          []int{status},
		Reason:            fmt.Sprintf("status %d; target paused until %s", status, until.Format(time.RFC3339)),
		ForceImpact:       run.cfg.ForceImpact,
	})
	return fmt.Errorf("%w: status %d until %s", ErrFullAutoCooldown, status, until.Format(time.RFC3339))
}

func (run *fullAutoRun) stateForError(err error) OrchestratorState {
	switch {
	case errors.Is(err, ErrFullAutoCooldown):
		return StateCooldown
	case errors.Is(err, ErrFullAutoTransport):
		return StateTransport
	case errors.Is(err, ErrFullAutoHoneypot):
		return StateBlocked
	default:
		return StateBlocked
	}
}

func (run *fullAutoRun) result(state OrchestratorState, reason string) FullAutoResult {
	phase := OrchestratorPhase("")
	if run.d.orchestrator != nil {
		phase = run.d.orchestrator.Phase()
	}
	return FullAutoResult{
		Target:   run.target.Addr,
		Host:     run.host,
		Path:     run.target.Path,
		State:    state,
		Phase:    phase,
		Attempts: run.attempts,
		Reason:   reason,
		Evidence: append([]FullAutoEvidence(nil), run.observed...),
	}
}

func (run *fullAutoRun) eventFor(state OrchestratorState, probeName string, action AttackAction, res *probe.Result, err error) FullAutoEvent {
	ev := FullAutoEvent{
		Time:              run.d.now(),
		Target:            run.target.Addr,
		Host:              run.host,
		Path:              run.target.Path,
		OrchestratorState: state,
		Probe:             probeName,
		Attempt:           run.attempts,
		TLS:               action.TLSFingerprint,
		Mutation:          action.Mutation,
		MutationMode:      action.MutationMode,
		ForceImpact:       run.cfg.ForceImpact,
	}
	if run.d.orchestrator != nil {
		ev.FSMPhase = run.d.orchestrator.Phase()
	}
	if res != nil {
		for _, response := range res.Responses {
			ev.Statuses = append(ev.Statuses, response.Status)
		}
		ev.Outcome = string(classifyOutcome(res, err))
	}
	if err != nil {
		ev.Reason = err.Error()
	}
	return ev
}

func (run *fullAutoRun) writeEvent(ev FullAutoEvent) {
	if run.d.log != nil {
		run.d.log.Info("full-auto",
			"orchestrator_state", string(ev.OrchestratorState),
			"host", ev.Host, "probe", ev.Probe, "reason", ev.Reason,
			"statuses", ev.Statuses)
	}
	if run.d.audit == nil {
		return
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	run.d.auditMu.Lock()
	_, _ = run.d.audit.Write(append(line, '\n'))
	run.d.auditMu.Unlock()
}

// deceptionRequest adapts the byte-exact recon probe to the DeceptionFilter's
// baseline callback. Only loopback analysis happens here; no request bypasses
// the pinned session.
func (run *fullAutoRun) deceptionRequest(ctx context.Context, rawURL string) (*http.Response, time.Duration, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, 0, err
	}
	t := run.target
	t.Path = u.RequestURI()
	if t.Path == "" {
		t.Path = "/"
	}
	job := run.reconJob(t, t.Path)
	res, err := run.runOnceReliable(ctx, job, "fullauto/recon")
	run.writeEvent(run.eventFor(StateRecon, "deception-baseline", AttackAction{}, res, err))
	if err != nil {
		// Same symmetry contract as recon() and probe(): any target status
		// already observed (WAF cooldown, block statuses) wins over a
		// transport-class error, so a rate-limited target still cools down
		// instead of being retried or reported as TRANSPORT.
		if res != nil {
			for _, response := range res.Responses {
				if serr := run.checkStatus(response.Status); serr != nil {
					return nil, 0, serr
				}
			}
		}
		return nil, 0, err
	}
	if res == nil || len(res.Responses) == 0 {
		return nil, 0, errors.New("deception baseline: no response")
	}
	r := res.Responses[len(res.Responses)-1]
	if err := run.checkStatus(r.Status); err != nil {
		return nil, 0, err
	}
	header := make(http.Header, len(r.Headers))
	for _, h := range r.Headers {
		header.Add(h.Key, h.Value)
	}
	return &http.Response{
		StatusCode: r.Status,
		Status:     fmt.Sprintf("%d %s", r.Status, r.Reason),
		Header:     header,
		Body:       io.NopCloser(strings.NewReader(r.Body)),
		Request:    &http.Request{URL: u},
	}, res.Duration, nil
}

func (rt *fullAutoRuntime) cooling(host string, now time.Time) (time.Time, bool) {
	rt.cooldownMu.Lock()
	defer rt.cooldownMu.Unlock()
	until, ok := rt.cooldowns[host]
	if !ok {
		return time.Time{}, false
	}
	if !now.Before(until) {
		delete(rt.cooldowns, host)
		return time.Time{}, false
	}
	return until, true
}

func (d *Daemon) fullAutoTargets() []Target {
	cfg := d.cfg.FullAuto.withDefaults()
	seen := make(map[string]bool)
	var out []Target
	add := func(t Target) {
		key := t.Addr + "|" + t.Host + "|" + t.Path
		if t.Addr == "" || seen[key] {
			return
		}
		seen[key] = true
		if cfg.safePOST(t.Path) {
			t.SafePOSTBody = cfg.SafePOSTBody
		}
		out = append(out, t)
	}
	for _, route := range cfg.Routes {
		addr := strings.TrimSpace(route.Addr)
		if addr == "" {
			continue
		}
		host := strings.TrimSpace(route.Host)
		if host == "" {
			host = addr
			if h, _, err := net.SplitHostPort(addr); err == nil {
				host = h
			}
		}
		path := strings.TrimSpace(route.Path)
		if path == "" {
			path = "/"
		} else if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		add(Target{Addr: addr, Host: host, Path: path, Headers: append([]probe.Header(nil), route.Headers...)})
	}
	if len(out) > 0 {
		return out
	}
	for _, raw := range cfg.Targets {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		t := Target{Addr: raw, Host: raw, Path: "/"}
		if host, _, err := net.SplitHostPort(raw); err == nil {
			t.Host = host
		}
		add(t)
	}
	if len(out) > 0 {
		return out
	}
	for i := range d.cfg.Jobs {
		j := &d.cfg.Jobs[i]
		if !j.IsEnabled() {
			continue
		}
		path := j.Target.Path
		if path == "" {
			path = "/"
		}
		add(Target{Addr: j.Target.Addr, Host: j.Target.Host, Path: path, Headers: append([]probe.Header(nil), j.Target.Headers...)})
	}
	return out
}

func (d *Daemon) writeFullAutoPOC(host string, raw []byte) (string, error) {
	if len(raw) == 0 {
		return "", errors.New("empty PoC")
	}
	dir := d.cfg.FullAuto.withDefaults().PoCDir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s-%d.http", sanitizeFullAutoName(host), d.now().UnixNano())
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func sanitizeFullAutoName(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	var b strings.Builder
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "target"
	}
	return b.String()
}

func fullAutoHost(t Target) string {
	h := strings.TrimSpace(t.Host)
	if h == "" {
		h = t.Addr
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}

func fullAutoPrivateLiteral(host string) bool {
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

func fullAutoFinding(res *probe.Result) (probe.Finding, bool) {
	if res == nil {
		return probe.Finding{}, false
	}
	fault := probe.ClassifyParserFault(res, probe.ParserState(res.ParserDivergence), nil)
	if fault.EdgeReject {
		if fault.WAF {
			return probe.Finding{Kind: "waf_blocked", Confidence: probe.ConfidenceHigh, Detail: "edge WAF rejected smuggle with Connection: close; not a desync"}, false
		}
		return probe.Finding{Kind: "engine_fault", Confidence: probe.ConfidenceMedium, Detail: "edge rejected smuggle with Connection: close; false-positive desync signal"}, false
	}
	if fault.Desync {
		// FE closed / BE waiting is only a confirmed desync when the victim
		// stage actually produced evidence. Without it the runner already
		// downgraded the exchange to desync_signal (medium); synthesizing a
		// high finding here would bypass that gate and park a false PoC at
		// AWAITING_HUMAN_VERIFICATION.
		if !probe.HasVictimStageEvidence(res) {
			return probe.Finding{}, false
		}
		for _, f := range res.Findings {
			if f.Kind == "desync_confirmed" && f.Confidence == probe.ConfidenceHigh {
				return f, true
			}
		}
		return probe.Finding{}, false
	}
	for _, f := range res.Findings {
		switch f.Kind {
		case "desync_confirmed":
			// A downgraded (medium) desync finding is a lead, not a confirmed
			// reproduction: it must not park the pipeline at human
			// verification.
			if f.Confidence == probe.ConfidenceHigh && probe.HasVictimStageEvidence(res) {
				return f, true
			}
		case "upgrade_desync_confirmed":
			// Same contract as desync_confirmed: only a high-confidence
			// finding may park the pipeline at human verification. A medium
			// one is a lead and must not stop the scan for a later
			// high-confidence finding (continue, not return false).
			if f.Confidence == probe.ConfidenceHigh && probe.HasVictimStageEvidence(res) {
				return f, true
			}
		}
	}
	return probe.Finding{}, false
}

func fullAutoPOC(res *probe.Result, probeName string) []byte {
	if res == nil {
		return nil
	}
	if probeName == "differential-fuzz" {
		for i := len(res.Exchanges) - 1; i >= 0; i-- {
			if strings.Contains(res.Exchanges[i].Raw, "Transfer-Encoding") {
				return []byte(res.Exchanges[i].Raw)
			}
		}
		if n := len(res.Exchanges); n > 0 {
			return []byte(res.Exchanges[n-1].Raw)
		}
		if n := len(res.Payloads); n > 0 {
			return []byte(res.Payloads[n-1])
		}
		return nil
	}
	if n := len(res.Exchanges); n > 0 {
		return []byte(res.Exchanges[0].Raw)
	}
	if n := len(res.Payloads); n > 0 {
		return []byte(res.Payloads[0])
	}
	return nil
}

func fullAutoLastResponse(res *probe.Result) (int, []byte, string, time.Duration, error) {
	if res == nil || len(res.Responses) == 0 {
		return 0, nil, "", 0, errors.New("no response")
	}
	r := res.Responses[len(res.Responses)-1]
	contentType := ""
	for _, h := range r.Headers {
		if strings.EqualFold(h.Key, "Content-Type") {
			contentType = h.Value
			break
		}
	}
	return r.Status, []byte(r.Body), contentType, res.Duration, nil
}

// fullAutoReconProbe is a minimal, byte-exact GET. It exists so recon never
// depends on net/http and never changes state on the target.
type fullAutoReconProbe struct {
	Path    string
	Timeout time.Duration
	MaxBody int64
}

func (p *fullAutoReconProbe) Name() string { return "fullauto/recon" }

func (p *fullAutoReconProbe) Execute(ctx context.Context, target probe.Target, conn net.Conn) (*probe.Result, error) {
	path := p.Path
	if path == "" {
		path = "/"
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	raw := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\n%sUser-Agent: omnislash-fullauto/1\r\nAccept: */*\r\nConnection: close\r\n\r\n", path, target.HostHeader(), target.HeaderBlock())
	start := time.Now()
	if _, err := conn.Write([]byte(raw)); err != nil {
		return nil, err
	}
	maxBody := p.MaxBody
	if maxBody <= 0 {
		maxBody = 1 << 20
	}
	var buf bytes.Buffer
	chunk := make([]byte, 32<<10)
	for int64(buf.Len()) < maxBody+64<<10 {
		n, err := conn.Read(chunk)
		if n > 0 {
			buf.Write(chunk[:n])
		}
		if err != nil {
			break
		}
	}
	if buf.Len() == 0 {
		return nil, errors.New("recon: empty response")
	}
	response := parseFullAutoResponse(buf.Bytes())
	return &probe.Result{
		Probe:     p.Name(),
		Target:    target.Addr,
		StartedAt: start,
		Duration:  time.Since(start),
		Exchanges: []probe.Exchange{{
			Seq: 1, At: 0, Raw: raw, Bytes: len(raw),
		}},
		Responses: []probe.Response{response},
	}, nil
}

func parseFullAutoResponse(raw []byte) probe.Response {
	resp := probe.Response{Raw: string(raw), Framing: "raw"}
	head, body, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok {
		resp.Body = string(raw)
		return resp
	}
	lines := bytes.Split(head, []byte("\r\n"))
	if len(lines) > 0 {
		parts := bytes.SplitN(lines[0], []byte(" "), 3)
		if len(parts) >= 2 {
			resp.Version = string(parts[0])
			resp.Status, _ = strconv.Atoi(string(parts[1]))
			if len(parts) == 3 {
				resp.Reason = string(parts[2])
			}
		}
	}
	for _, line := range lines[1:] {
		key, value, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		resp.Headers = append(resp.Headers, probe.Header{
			Key:   string(key),
			Value: strings.TrimSpace(string(value)),
		})
	}
	resp.Body = string(body)
	return resp
}
