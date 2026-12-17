package daemon

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	rawhttp "github.com/projectdiscovery/rawhttp/client"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

// Executor runs one probe with the transport chosen by tlsMode ("none", "h1",
// "h2"). The production implementation is a set of probe.Runner values sharing
// one dialer; tests can substitute a fake.
type Executor interface {
	Run(ctx context.Context, target probe.Target, p probe.Probe, tlsMode string) (*probe.Result, error)
}

// transportRetrier is implemented by an Executor that already rotates and
// retries proxy-only transport failures internally. Full-auto consults it so
// one failure cannot be multiplied by two stacked retry loops.
type transportRetrier interface {
	RetriesTransport() bool
}

// proxyWaiter is implemented by the production RunnerSet. It lets the daemon
// wait for the health checker instead of failing when every exit is cooling
// down. Test executors may omit it.
type proxyWaiter interface {
	WaitForProxy(ctx context.Context) error
}

// targetCooler is implemented by the production RunnerSet. It pauses only the
// target that produced a block burst; other jobs keep scanning.
type targetCooler interface {
	TargetCooling(host string) (time.Time, bool)
}

// crossExitConfirmer re-runs a high-confidence probe on a different SniperTier
// exit. Test executors may omit it; a missing sniper is not a failure.
type crossExitConfirmer interface {
	Confirm(ctx context.Context, target probe.Target, p probe.Probe, tlsMode, primaryLabel string) (*probe.Result, error)
}

// JobState is the runtime view of one job.
type JobState struct {
	Name        string    `json:"name"`
	Runs        int       `json:"runs"`
	Successes   int       `json:"successes"`
	Running     bool      `json:"running"`
	Done        bool      `json:"done"`
	LastRun     time.Time `json:"last_run,omitempty"`
	LastSuccess bool      `json:"last_success"`
	LastError   string    `json:"last_error,omitempty"`
	NextRun     time.Time `json:"next_run,omitempty"`
}

// Outcome is the result of one scheduled execution (all attempts included).
// ErrAuditUnavailable means the evidence writer rejected a record. The daemon
// stops the job instead of continuing a scan whose findings cannot be audited.
var ErrAuditUnavailable = errors.New("daemon: audit write failed")

type Outcome struct {
	Job     string        `json:"job"`
	Success bool          `json:"success"`
	Result  *probe.Result `json:"result,omitempty"`
	Err     error         `json:"-"`
}

// Daemon schedules probe jobs until the context is cancelled or a job succeeds
// with ExitOnSuccess set.
type Daemon struct {
	cfg   Config
	exec  Executor
	log   *slog.Logger
	audit io.Writer
	now   func() time.Time

	mu       sync.Mutex
	states   map[string]*JobState
	auditMu  sync.Mutex
	auditErr error
	learning *ExperienceStore
	// latestTDA is the most recent topological x-ray, exposed on /stats only.
	tdaMu     sync.Mutex
	latestTDA *omnislash.TDASummary
	// bizExchanges keeps a bounded tail of captured exchanges per capsule so
	// the two-capsule algebra can be evaluated without a second dial.
	bizMu        sync.Mutex
	bizExchanges map[string][]probe.CapsuleExchange
	// unkeyedHeaders carries header names proven by a gadget search to the
	// follow-up cache-poison job for the same host. Only names, never values.
	unkeyedMu      sync.Mutex
	unkeyedHeaders map[string][]string
	// latestBizLogic is the last score-only two-capsule audit, exposed on the
	// daemon's /stats beside the topological x-ray.
	latestBizLogic *BizLogicAudit
	// mathMu guards the score-only cross-module audit and the hot-reloaded
	// meta-ML forests: latestMath is the last report and mathRoutes keeps one
	// report per tested route for the stderr table and /stats. No raw traffic
	// is stored here.
	mathMu     sync.Mutex
	metaML     *probe.MetaML
	latestMath *omnislash.MathTelemetry
	mathRoutes map[string]*omnislash.MathTelemetry
	// online is the streaming feedback loop and its hot-reload state. It is
	// nil when cfg.OnlineLearning is false.
	online *onlineRuntime
	// orchestrator is an opt-in top-level FSM. When set, it owns learning
	// feedback for parsed attempts; job order and success semantics stay intact.
	orchestrator *Orchestrator

	// observations counts real attempts and drives exponential epsilon decay.
	observations atomic.Int64
	// rollFn and shuffleFn are injectable so exploration can be tested without
	// depending on the global random source.
	rollFn    func() float64
	shuffleFn func(n int, swap func(i, j int))
	// dnsCache and lookupIP back the best-effort startup prefetch. lookupIP is
	// injectable so the parallel warm-up can be tested offline.
	dnsMu    sync.Mutex
	dnsCache map[string]dnsCacheEntry
	lookupIP func(context.Context, string, string) ([]net.IP, error)

	slots  chan struct{}
	wg     sync.WaitGroup
	cancel context.CancelFunc
	exit   atomic.Bool

	// ui carries the optional transport/scope context used by the embedded
	// dashboard registered on the control server.
	ui omnislash.UIOptions
	// redirect is built from ui by SetUI. It resolves root redirect stubs to
	// the real application path before the byte-exact probes run.
	redirect *redirectResolver

	// fullAuto is the safety-gated -full-auto runtime. Nil until enabled.
	fullAutoMu    sync.Mutex
	fullAuto      *fullAutoRuntime
	fullAutoScope FullAutoScope
	// impact is the optional ImpactValidator. The safe pipeline calls it only
	// when --force-impact was supplied; a finding never escalates on its own.
	impact ImpactValidator

	// caidoPushMu guards the successful auto-push tabs shown in the final
	// full-auto summary. It is deliberately independent of the job mutex: a
	// push may happen while another attempt is being recorded.
	caidoPushMu sync.Mutex
	caidoPushes []CaidoPushEvent
}

// CaidoPushes returns a snapshot of the Replay tabs successfully exported by
// auto-push during this daemon's lifetime.
func (d *Daemon) CaidoPushes() []CaidoPushEvent {
	if d == nil {
		return nil
	}
	d.caidoPushMu.Lock()
	defer d.caidoPushMu.Unlock()
	if len(d.caidoPushes) == 0 {
		return nil
	}
	return append([]CaidoPushEvent(nil), d.caidoPushes...)
}

// New validates cfg and prepares the scheduler. audit may be nil.
func New(cfg *Config, exec Executor, logger *slog.Logger, audit io.Writer) (*Daemon, error) {
	if cfg == nil {
		return nil, errors.New("daemon: nil config")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if exec == nil {
		return nil, errors.New("daemon: executor is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	conc := cfg.Concurrency
	if conc <= 0 {
		conc = 1
	}
	d := &Daemon{
		cfg:            *cfg,
		exec:           exec,
		log:            logger,
		audit:          audit,
		now:            time.Now,
		slots:          make(chan struct{}, conc),
		states:         make(map[string]*JobState, len(cfg.Jobs)),
		bizExchanges:   make(map[string][]probe.CapsuleExchange, 2),
		unkeyedHeaders: make(map[string][]string),
		mathRoutes:     make(map[string]*omnislash.MathTelemetry, len(cfg.Jobs)),
		learning:       NewExperienceStore(""),
		rollFn:         rand.Float64,
		shuffleFn:      rand.Shuffle,
		dnsCache:       make(map[string]dnsCacheEntry),
		lookupIP:       net.DefaultResolver.LookupIP,
	}
	if cfg.IsLearningEnabled() {
		d.learning = NewExperienceStore(cfg.LogFile)
		if err := d.learning.Load(); err != nil {
			logger.Warn("experience load failed", "path", cfg.LogFile, "error", err)
		}
		sources := append([]string(nil), cfg.LearningSources...)
		if err := d.learning.LoadFiles(sources); err != nil {
			logger.Warn("experience sources load failed", "sources", sources, "error", err)
		}
		logger.Info("experience loaded", "own_log", cfg.LogFile, "sources", sources, "cells", len(d.learning.Summary()))
	}
	for i := range cfg.Jobs {
		j := &cfg.Jobs[i]
		d.states[j.Name] = &JobState{Name: j.Name}
	}
	if cfg.IsOnlineLearningEnabled() {
		d.online = newOnlineRuntime(d, cfg)
	}
	if err := d.reloadMetaML(metaMLWeightsPath(cfg)); err != nil {
		logger.Warn("meta-ML weights load failed; using neutral scores", "error", err)
	}
	return d, nil
}

// Learn adds curated playbook priors to the same ranking table as audit
// records. It is a no-op when learning is disabled. Seeds keep their own
// counters and provenance, so /experience never mistakes them for observations.
func (d *Daemon) Learn(seeds []ExperienceSeed) {
	if d == nil || d.learning == nil || !d.cfg.IsLearningEnabled() {
		return
	}
	d.learning.Seed(seeds)
}

// LatestTDA returns the most recent Layer-4 summary, safe for /stats callbacks.
func (d *Daemon) LatestTDA() *omnislash.TDASummary {
	if d == nil {
		return nil
	}
	d.tdaMu.Lock()
	defer d.tdaMu.Unlock()
	return d.latestTDA
}

// LatestBizLogic returns the last score-only two-capsule audit for /stats.
func (d *Daemon) LatestBizLogic() *BizLogicAudit {
	if d == nil {
		return nil
	}
	d.bizMu.Lock()
	defer d.bizMu.Unlock()
	return d.latestBizLogic
}

// LatestMath returns the last score-only cross-module telemetry report.
func (d *Daemon) LatestMath() *omnislash.MathTelemetry {
	if d == nil {
		return nil
	}
	d.mathMu.Lock()
	defer d.mathMu.Unlock()
	return d.latestMath
}

// LatestMathRoutes returns a snapshot of the per-route telemetry, safe for
// /stats and the final stderr table.
func (d *Daemon) LatestMathRoutes() map[string]*omnislash.MathTelemetry {
	if d == nil {
		return nil
	}
	d.mathMu.Lock()
	defer d.mathMu.Unlock()
	if len(d.mathRoutes) == 0 {
		return nil
	}
	out := make(map[string]*omnislash.MathTelemetry, len(d.mathRoutes))
	for route, report := range d.mathRoutes {
		out[route] = report
	}
	return out
}

// SetUI supplies the transport context used by the embedded control UI. It is
// optional: without it the dashboard still serves legacy status endpoints but
// reports unavailable actions honestly.
func (d *Daemon) SetUI(opts omnislash.UIOptions) {
	if d != nil {
		d.ui = opts
		d.redirect = nil
		if opts.Pool != nil && opts.Config != nil {
			dialer := omnislash.NewDialer(opts.Pool, d.log)
			transport := omnislash.NewRotatingTransport(opts.Pool, dialer, opts.Config.HTTP, d.log)
			timeout := opts.Config.HTTP.Timeout.Std()
			if timeout <= 0 {
				timeout = 5 * time.Second
			}
			client := &http.Client{
				Transport: transport,
				Timeout:   timeout,
				// Redirects are resolved one hop at a time so every Location
				// can be scope-checked before it is dialed.
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			}
			scope := opts.Scope
			if scope == nil {
				scope = opts.Pool.Scope()
			}
			d.redirect = newRedirectResolver(client, scope, opts.Config.Scope.AllowHosts, d.log)
		}
		d.configureMutation()
		if d.orchestrator != nil {
			d.orchestrator.SetCaidoPush(opts.CaidoPush)
		}
	}
}

// SetOrchestrator installs the top-level FSM. It is opt-in: without it the
// daemon keeps its existing per-attempt ranking and audit behavior verbatim.
func (d *Daemon) SetOrchestrator(o *Orchestrator) {
	if d != nil {
		d.orchestrator = o
		if o != nil {
			o.SetCaidoPush(d.ui.CaidoPush)
		}
	}
}

// EnableOrchestrator installs the top-level FSM with the daemon's existing
// experience store, online beta priors and transport pool. It stays explicit so
// legacy deployments keep their audit format verbatim; omnislashd exposes it
// as -orchestrator. No second learning table or socket is created here.
func (d *Daemon) EnableOrchestrator() *Orchestrator {
	if d == nil {
		return nil
	}
	provider := &ExperienceProvider{Store: d.learning, Online: d.online, Pool: d.ui.Pool}
	o := NewOrchestrator(provider, d.audit)
	d.SetOrchestrator(o)
	return o
}

// EnableFullAuto turns on the safe pipeline and guarantees that the
// self-learning FSM is attached. The flag is opt-in; without it the daemon's
// existing per-job behavior is unchanged.
func (d *Daemon) EnableFullAuto() error {
	if d == nil {
		return errors.New("daemon: nil receiver")
	}
	d.cfg.FullAuto.Enabled = true
	if d.orchestrator == nil {
		d.EnableOrchestrator()
	}
	if d.orchestrator == nil {
		return errors.New("daemon: full-auto requires an orchestrator")
	}
	// The differential-fuzz probe builds its own GET-only mutation inside the
	// probe. The runner-level pass would rewrite recon and smuggling bytes, so
	// full-auto removes it by default: every non-fuzz request stays byte-exact.
	// An explicit active-research config that names mutation modes opts back
	// in; that is the only way rare framing rotations reach a full-auto run.
	if setter, ok := d.exec.(interface {
		SetMutationPolicy(*probe.MutationPolicy) error
	}); ok {
		if d.ui.Config != nil && d.ui.Config.Probe.MutationEnabled && len(d.ui.Config.Probe.MutationModes) > 0 {
			d.configureMutation()
		} else if err := setter.SetMutationPolicy(nil); err != nil {
			return fmt.Errorf("daemon: full-auto cannot disable runner mutation: %w", err)
		}
	}
	return nil
}

// SetImpactValidator installs the optional impact check. It is invoked only
// when full_auto.force_impact is true; a confirmed finding is otherwise parked
// at AWAITING_HUMAN_VERIFICATION and no escalation request is sent.
func (d *Daemon) SetImpactValidator(v ImpactValidator) {
	if d != nil {
		d.impact = v
	}
}

// SetFullAutoScope overrides the scope used by the safe pipeline. Production
// uses the transport pool's scope; tests and embedders can supply a fake.
func (d *Daemon) SetFullAutoScope(s FullAutoScope) {
	if d != nil {
		d.fullAutoScope = s
	}
}

// configureMutation is the daemon-side integration point: the transport config
// decides whether the mutation pass is on, and the already-loaded Scope is the
// only guard allowed to authorize it. A missing scope disables mutations
// instead of letting raw bytes reach an unreviewed target.
func (d *Daemon) configureMutation() {
	if d == nil {
		return
	}
	setter, ok := d.exec.(interface {
		SetMutationPolicy(*probe.MutationPolicy) error
	})
	if !ok {
		return
	}
	policy := (*probe.MutationPolicy)(nil)
	if d.ui.Config != nil && d.ui.Scope != nil && d.ui.Config.Probe.MutationEnabled {
		modes, err := configuredMutationModes(d.ui.Config.Probe.MutationModes)
		if err != nil {
			if d.log != nil {
				d.log.Warn("mutation modes refused", "error", err)
			}
			return // fail closed: an unknown mode must not reach the wire
		}
		policy = &probe.MutationPolicy{
			Enabled: true,
			Scope:   d.ui.Scope,
			Mode:    probe.MutationMode(d.ui.Config.Probe.MutationMode),
			Modes:   modes,
			Seed:    1, // stable across restarts: evidence stays reproducible
		}
	}
	if err := setter.SetMutationPolicy(policy); err != nil && d.log != nil {
		d.log.Warn("mutation policy refused", "error", err)
	}
}

// configuredMutationModes maps the opt-in names from the transport config to
// mutation modes. Unknown names are an error rather than a silent fallback to
// auto rotation, so a typo in an active-research config cannot broaden scope.
func configuredMutationModes(names []string) ([]probe.MutationMode, error) {
	if len(names) == 0 {
		return nil, nil
	}
	modes := make([]probe.MutationMode, 0, len(names))
	for _, name := range names {
		mode := mutationModeOf(name)
		if mode == probe.MutationAuto {
			return nil, fmt.Errorf("unknown mutation mode %q", name)
		}
		modes = append(modes, mode)
	}
	return modes, nil
}

// Run schedules jobs until ctx is cancelled or exit_on_success fires. A
// cancelled context is a clean shutdown, not an error.
func (d *Daemon) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	d.cancel = cancel
	defer cancel()

	if d.online != nil {
		d.online.start(ctx)
		if err := d.online.reload(true); err != nil {
			d.log.Warn("online state reload failed", "error", err)
		}
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			ticker := time.NewTicker(500 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := d.online.reload(false); err != nil {
						d.log.Warn("online state reload failed", "error", err)
					}
				}
			}
		}()
	}
	if d.cfg.ControlAddr != "" {
		d.serveControl(ctx)
	}

	poll := d.cfg.PollInterval.Std()
	if poll <= 0 {
		poll = 2 * time.Second
	}
	d.schedule(ctx)
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			d.wg.Wait()
			return nil
		case <-ticker.C:
			d.schedule(ctx)
			if d.exit.Load() {
				d.wg.Wait()
				return nil
			}
		}
	}
}

// RunOnce executes every enabled job once, sequentially. It is the CI mode and
// the lab reproduction mode; interval and exit_on_success are ignored.
func (d *Daemon) RunOnce(ctx context.Context) []Outcome {
	out := make([]Outcome, 0, len(d.cfg.Jobs))
	for i := range d.cfg.Jobs {
		j := d.cfg.Jobs[i]
		if !j.IsEnabled() {
			continue
		}
		out = append(out, d.execute(ctx, &j))
		// The streaming loop is normally driven by Run's ticker. One-shot
		// campaigns have no long-lived process, so consume the audit batch
		// after every job: the next job sees the freshly written Beta/MPS
		// priors, and the adaptive loop still learns within the campaign.
		d.runOnlineBatch(ctx)
	}
	return out
}

// runOnlineBatch performs one bounded online_loop.py pass and hot-reloads the
// weights. It is a no-op when online learning is disabled. One-shot campaigns
// must name an explicit weights/offset pair: without it the runtime would fall
// back to the production state/learned_weights.json and a CI run would rewrite
// the gate-checked weights file.
func (d *Daemon) runOnlineBatch(ctx context.Context) {
	if d == nil || d.online == nil || ctx == nil || ctx.Err() != nil {
		return
	}
	if d.cfg.OnlinePaths.WeightsPath == "" || d.cfg.OnlinePaths.OffsetPath == "" {
		return
	}
	d.online.runOnce(ctx)
}

// RunJob executes one named job once. It is used by the command line -job flag.
func (d *Daemon) RunJob(ctx context.Context, name string) (Outcome, error) {
	for i := range d.cfg.Jobs {
		j := &d.cfg.Jobs[i]
		if j.Name != name {
			continue
		}
		out := d.execute(ctx, j)
		d.runOnlineBatch(ctx)
		return out, nil
	}
	return Outcome{}, fmt.Errorf("daemon: unknown job %q", name)
}

// RunJobPrefix executes every configured job whose name starts with prefix, in
// declaration order and strictly one at a time. It is the -job-prefix batch mode
// used for a family of single-thread probes (wcd-, h2bin-, ...). An explicit
// prefix invocation honours the operator's selection even when a job is marked
// disabled in the scheduler; -once remains the path that respects Enabled.
func (d *Daemon) RunJobPrefix(ctx context.Context, prefix string) ([]Outcome, error) {
	if strings.TrimSpace(prefix) == "" {
		return nil, errors.New("daemon: job prefix is empty")
	}
	out := make([]Outcome, 0, len(d.cfg.Jobs))
	for i := range d.cfg.Jobs {
		j := &d.cfg.Jobs[i]
		if !strings.HasPrefix(j.Name, prefix) {
			continue
		}
		out = append(out, d.execute(ctx, j))
		d.runOnlineBatch(ctx)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("daemon: no jobs match prefix %q", prefix)
	}
	return out, nil
}

// RunAdHoc executes one dashboard-originated probe on a scope-checked target.
// It records the attempt in the same JSONL audit as scheduled jobs so the
// finding journal and Caido export see it.
func (d *Daemon) RunAdHoc(ctx context.Context, req omnislash.UIRunRequest) (omnislash.UIRunResult, error) {
	if d == nil {
		return omnislash.UIRunResult{}, errors.New("daemon: nil receiver")
	}
	// The HTTP handler already applies this gate; repeat it here so any other
	// caller of RunAdHoc cannot bypass the fail-closed scope contract.
	if d.ui.Scope == nil || !d.ui.Scope.Enabled() {
		return omnislash.UIRunResult{}, errors.New("daemon: scope is disabled: quick run denied (fail-closed)")
	}
	if d.ui.Config == nil || len(d.ui.Config.Scope.AllowHosts) == 0 {
		return omnislash.UIRunResult{}, errors.New("daemon: scope.allow_hosts is empty: quick run denied (fail-closed)")
	}
	if host := uiQuickHost(req); !uiRunHostAllowed(host, d.ui.Config.Scope.AllowHosts) {
		return omnislash.UIRunResult{}, fmt.Errorf("daemon: target host %q is not in scope.allow_hosts", host)
	}
	checked, err := d.ui.Scope.CheckTarget(ctx, req.Target)
	if err != nil {
		return omnislash.UIRunResult{}, err
	}
	req.Target = checked
	job, err := uiQuickJob(req)
	if err != nil {
		return omnislash.UIRunResult{}, err
	}
	p, err := buildProbe(&job)
	if err != nil {
		return omnislash.UIRunResult{}, err
	}
	target, err := job.target()
	if err != nil {
		return omnislash.UIRunResult{}, err
	}
	res, err := d.exec.Run(ctx, target, p, job.tlsMode())
	success := jobSucceeded(&job, res, err)
	d.record(&job, 1, res, err, success)
	return uiQuickResult(req, res, err, success), nil
}

func uiQuickJob(req omnislash.UIRunRequest) (JobConfig, error) {
	job := JobConfig{
		Name:     "ui-quick-run",
		Attempts: 1,
		Timeout:  omnislash.Duration(10 * time.Second),
		Path:     req.Path,
		Target: TargetConfig{
			Addr: req.Target,
			Host: uiQuickHost(req),
			Path: req.Path,
		},
	}
	switch req.Probe {
	case "adaptive":
		job.Probe = "differential-fuzz"
		job.Pairs = 3
	case "smuggle-chain":
		job.Probe = "smuggle-chain"
		job.Variant = string(probe.VariantCLTE)
		job.VictimMethod = "GET"
		job.VictimPath = req.Path
	case "h2-cl":
		job.Probe = "h2-cl"
		job.TLS = "h2"
		job.Method = "GET"
		job.Path = req.Path
		job.VictimMethod = "GET"
		job.VictimPath = req.Path
	case "raw-replay":
		return job, errors.New("daemon: raw-replay quick run needs a payload; use a configured job")
	default:
		return job, fmt.Errorf("daemon: unsupported quick-run probe %q", req.Probe)
	}
	return job, nil
}

func uiQuickHost(req omnislash.UIRunRequest) string {
	original := strings.TrimSpace(req.Original)
	if original != "" {
		if host, _, err := net.SplitHostPort(original); err == nil {
			return host
		}
		if !strings.Contains(original, "://") {
			return strings.Trim(original, "[]")
		}
	}
	if host, _, err := net.SplitHostPort(req.Target); err == nil {
		return strings.Trim(host, "[]")
	}
	return req.Target
}

func uiRunHostAllowed(host string, rules []string) bool {
	host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if host == "" {
		return false
	}
	for _, rule := range rules {
		rule = strings.ToLower(strings.Trim(strings.TrimSpace(rule), "[]"))
		if rule == host {
			return true
		}
		if strings.HasPrefix(rule, "*.") && strings.HasSuffix(host, rule[1:]) {
			return true
		}
	}
	return false
}

func uiQuickResult(req omnislash.UIRunRequest, res *probe.Result, runErr error, success bool) omnislash.UIRunResult {
	out := omnislash.UIRunResult{
		Job:     "ui-quick-run",
		Probe:   req.Probe,
		Target:  req.Target,
		Success: success,
	}
	if runErr != nil {
		out.Error = runErr.Error()
		out.Message = "quick run failed"
	} else if success {
		out.Message = "quick run reached its goal"
	} else {
		out.Message = "quick run completed without a confirmed goal"
	}
	if res != nil {
		for _, finding := range res.Findings {
			out.Findings = append(out.Findings, finding.Kind+" ("+finding.Confidence+")")
		}
		for _, response := range res.Responses {
			out.Statuses = append(out.Statuses, response.Status)
		}
		if len(out.Findings) > 0 && runErr == nil && !success {
			out.Message = "quick run completed with findings"
		}
	}
	return out
}

// Status returns a copy of every job state.
func (d *Daemon) Status() []JobState {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]JobState, 0, len(d.states))
	for i := range d.cfg.Jobs {
		if st, ok := d.states[d.cfg.Jobs[i].Name]; ok {
			out = append(out, *st)
		}
	}
	return out
}

func (d *Daemon) schedule(ctx context.Context) {
	now := d.now()
	type due struct {
		job JobConfig
	}
	var batch []due
	d.mu.Lock()
	for i := range d.cfg.Jobs {
		j := &d.cfg.Jobs[i]
		if !j.IsEnabled() {
			continue
		}
		st := d.states[j.Name]
		if st.Running || st.Done {
			continue
		}
		if !st.NextRun.IsZero() && now.Before(st.NextRun) {
			continue
		}
		st.Running = true
		batch = append(batch, due{job: *j})
	}
	d.mu.Unlock()

	for _, b := range batch {
		d.wg.Add(1)
		go func(j JobConfig) {
			defer d.wg.Done()
			select {
			case d.slots <- struct{}{}:
				defer func() { <-d.slots }()
			case <-ctx.Done():
				d.finish(j.Name, Outcome{Job: j.Name, Err: ctx.Err()}, false)
				return
			}
			out := d.execute(ctx, &j)
			d.finish(j.Name, out, out.Success)
		}(b.job)
	}
}

func (d *Daemon) finish(name string, out Outcome, success bool) {
	j := d.job(name)
	d.mu.Lock()
	st := d.states[name]
	st.Running = false
	st.LastRun = d.now()
	st.LastSuccess = success
	st.Runs++
	if success {
		st.Successes++
		st.LastError = ""
	} else if out.Err != nil {
		st.LastError = out.Err.Error()
	}
	if success && j != nil && j.UntilSuccess {
		st.Done = true
	}
	interval := 30 * time.Second
	if j != nil {
		interval = j.interval()
	}
	st.NextRun = d.now().Add(interval)
	d.mu.Unlock()

	if success && d.cfg.ExitOnSuccess {
		d.exit.Store(true)
		if d.cancel != nil {
			d.cancel()
		}
	}
}

func (d *Daemon) job(name string) *JobConfig {
	for i := range d.cfg.Jobs {
		if d.cfg.Jobs[i].Name == name {
			return &d.cfg.Jobs[i]
		}
	}
	return nil
}

// resolveProbeTarget walks a short 301/302 chain before the byte-exact probes
// so a root redirect stub does not receive every diagnostic request. A blocked
// or unsettled chain leaves the operator's target untouched.
func (d *Daemon) resolveProbeTarget(ctx context.Context, j *JobConfig, target Target) Target {
	if d == nil || d.redirect == nil || target.Addr == "" {
		return target
	}
	host := target.Host
	if host == "" {
		host = hostFromAddr(target.Addr)
	}
	scheme := "https"
	if j.tlsMode() == "none" {
		scheme = "http"
	}
	path := target.Path
	if path == "" {
		path = "/"
	}
	start := &url.URL{Scheme: scheme, Host: host, Path: path}
	settled := d.redirect.Resolve(ctx, start)
	if settled == nil || settled.Path == "" || settled.Path == path {
		return target
	}
	out := target
	out.Path = settled.Path
	if d.log != nil {
		d.log.Debug("redirect target resolved", "job", j.Name, "from", path, "to", out.Path)
	}
	return out
}

func (d *Daemon) execute(ctx context.Context, j *JobConfig) Outcome {
	target, err := j.target()
	if err != nil {
		return Outcome{Job: j.Name, Err: err}
	}
	target = d.resolveProbeTarget(ctx, j, target)
	host := target.Host
	if host == "" {
		host = hostFromAddr(target.Addr)
	}
	attempts := j.attempts()
	var last *probe.Result
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return Outcome{Job: j.Name, Result: last, Err: err}
		}
		// Graceful degradation: an empty or fully cooling pool is a wait for
		// the health checker, not a reason to stop the daemon or drop the
		// in-memory experience store.
		if waiter, ok := d.exec.(proxyWaiter); ok {
			if err := waiter.WaitForProxy(ctx); err != nil {
				return Outcome{Job: j.Name, Result: last, Err: err}
			}
		}
		// A target-wide block burst pauses only this host. The loop re-checks
		// because another concurrent job may have tripped it while we waited.
		if cooler, ok := d.exec.(targetCooler); ok {
			for {
				until, cooling := cooler.TargetCooling(host)
				if !cooling {
					break
				}
				wait := until.Sub(d.now())
				if wait <= 0 {
					break
				}
				d.log.Info("target cooling down", "job", j.Name, "host", host, "wait", wait)
				if err := sleepCtx(ctx, wait); err != nil {
					return Outcome{Job: j.Name, Result: last, Err: err}
				}
			}
		}
		// One epsilon decision for the whole attempt: all ranking stages either
		// explore or exploit. It is taken before any probe bytes are written.
		var roll explorationRoll
		if !j.skipLearning {
			roll = d.exploration()
		}
		// Learning changes the *attempt*, not the declared job: the original
		// config stays as the operator wrote it, while each attempt uses the
		// currently best-ranked variant or mutation.
		attemptJob := d.applyLearningWithRoll(j, roll)
		attemptJob.planAudit = planAuditFor(j, &attemptJob, roll)
		d.inheritUnkeyedHeaders(&attemptJob, host)
		d.inheritMPSCoupleWeights(&attemptJob)
		p, err := buildProbe(&attemptJob)
		if err != nil {
			d.recordAttempt(&attemptJob, attemptJob.recordedAttempt(attempt), nil, err, false, roll, nil)
			return Outcome{Job: j.Name, Result: last, Err: err}
		}
		res, err := d.exec.Run(ctx, target, p, attemptJob.tlsMode())
		d.rememberUnkeyedHeaders(host, res)
		res = d.confirmCrossExit(ctx, &attemptJob, target, res, err)
		// Promote FSM parser evidence before observation/replay so the audit
		// verdict, PoC and success gate all evaluate the same findings.
		parserDivergence, engineFault := promoteParserEvidence(res, err)
		// Observe math/bizlogic and refresh the Judge verdict before replay and
		// the success gate, so a late bizlogic finding can still be replayed.
		obs := d.prepareAttempt(&attemptJob, res)
		if obs != nil {
			obs.parserDivergence = parserDivergence
			obs.engineFault = engineFault
			obs.parserSet = true
		}
		d.replayVerdict(ctx, &attemptJob, res)
		success := jobSucceeded(&attemptJob, res, err)
		d.recordAttempt(&attemptJob, attemptJob.recordedAttempt(attempt), res, err, success, roll, obs)
		if auditErr := d.auditFailure(); auditErr != nil {
			return Outcome{Job: j.Name, Result: res, Err: auditErr}
		}
		d.maybeExportPoC(&attemptJob, res)
		d.maybeAutoPushCaido(ctx, &attemptJob, res)
		last, lastErr = res, err
		if errors.Is(err, probe.ErrNoUDPProxy) {
			break
		}
		if success {
			d.log.Info("job succeeded", "job", j.Name, "attempt", attempt)
			return Outcome{Job: j.Name, Success: true, Result: res}
		}
		if attempt < attempts {
			if err := sleepCtx(ctx, j.retryDelay()); err != nil {
				return Outcome{Job: j.Name, Result: last, Err: err}
			}
		}
	}
	d.log.Warn("job finished without success", "job", j.Name, "attempts", attempts, "error", lastErr)
	return Outcome{Job: j.Name, Result: last, Err: lastErr}
}

func clonePairWeights(in map[string]float64) map[string]float64 {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]float64, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

// inheritMPSCoupleWeights seeds a smuggle-chain job from the offline MPS
// prior. An explicit job-level map always wins; absent weights keep the
// grammar synthesizer's built-in fallback.
func (d *Daemon) inheritMPSCoupleWeights(j *JobConfig) {
	if d == nil || j == nil || j.Probe != "smuggle-chain" || len(j.MPSPairWeights) > 0 || d.online == nil {
		return
	}
	if weights := d.online.mpsPairWeights(); len(weights) > 0 {
		j.MPSPairWeights = weights
	}
}

// rememberUnkeyedHeaders stores the header names a gadget search proved to be
// unkeyed. Header values are never stored; the follow-up poisoner generates
// fresh markers.
func (d *Daemon) rememberUnkeyedHeaders(host string, res *probe.Result) {
	if d == nil || res == nil || len(res.UnkeyedHeaders) == 0 {
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return
	}
	d.unkeyedMu.Lock()
	defer d.unkeyedMu.Unlock()
	if d.unkeyedHeaders == nil {
		d.unkeyedHeaders = make(map[string][]string)
	}
	current := d.unkeyedHeaders[host]
	seen := make(map[string]struct{}, len(current))
	for _, name := range current {
		seen[strings.ToLower(name)] = struct{}{}
	}
	for _, name := range res.UnkeyedHeaders {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, ok := seen[strings.ToLower(name)]; ok {
			continue
		}
		if len(current) >= 32 {
			break
		}
		seen[strings.ToLower(name)] = struct{}{}
		current = append(current, name)
	}
	d.unkeyedHeaders[host] = current
}

// inheritUnkeyedHeaders seeds a cache-poison job with the gadget findings for
// the same host unless the operator already supplied an explicit list.
func (d *Daemon) inheritUnkeyedHeaders(j *JobConfig, host string) {
	if d == nil || j == nil || j.Probe != "cache-poison" || len(j.PoisonHeaders) > 0 {
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return
	}
	d.unkeyedMu.Lock()
	headers := append([]string(nil), d.unkeyedHeaders[host]...)
	d.unkeyedMu.Unlock()
	if len(headers) > 0 {
		j.PoisonHeaders = headers
	}
}

// confirmCrossExit re-runs a high-confidence finding on a different SniperTier
// exit. A missing sniper reserve is skipped, never treated as a failed probe.
// Only a successful second run that lacks the finding downgrades the verdict;
// a transport error on the confirmer proves nothing about the target.
func (d *Daemon) confirmCrossExit(ctx context.Context, j *JobConfig, target probe.Target, res *probe.Result, runErr error) *probe.Result {
	if d == nil || res == nil {
		return res
	}
	if runErr != nil {
		// The primary run failed mid-flight (e.g. the victim-stage dial error
		// on the smuggle probe), so no second exit can be used. A high finding
		// that was never cross-exit confirmed must not stay high: mark it
		// medium and record the skip explicitly instead of silently keeping a
		// confidence the evidence does not support.
		if hasHighFinding(res) {
			for i := range res.Findings {
				if res.Findings[i].Confidence == probe.ConfidenceHigh {
					res.Findings[i].Confidence = probe.ConfidenceMedium
				}
			}
			res.Findings = append(res.Findings, probe.Finding{
				Kind:       "cross_exit_unconfirmed",
				Confidence: probe.ConfidenceLow,
				Detail:     "run error prevented cross-exit confirmation; high findings marked unconfirmed",
			})
			d.log.Warn("cross-exit confirmation skipped: run error; high findings marked unconfirmed", "job", j.Name, "error", runErr)
		}
		return res
	}
	if !hasHighFinding(res) {
		return res
	}
	confirmer, ok := d.exec.(crossExitConfirmer)
	if !ok {
		return res
	}
	primary := res.Attribution.Proxy
	if primary == "" {
		// Without a primary label the second run cannot be guaranteed to use
		// a different exit, so it would not be a cross-exit confirmation.
		return res
	}
	// Rebuild the probe: the first run may have mutated probe state. One
	// attempt is enough for a confirmation and keeps the second exit cheap.
	confirmJob := *j
	confirmJob.Attempts = 1
	confirmJob.CEGIS = false
	confirmationProbe, err := buildProbe(&confirmJob)
	if err != nil {
		return res
	}
	cres, err := confirmer.Confirm(ctx, target, confirmationProbe, j.tlsMode(), primary)
	if err != nil {
		if errors.Is(err, omnislash.ErrNoSniper) {
			d.log.Debug("cross-exit confirmation skipped: no sniper reserve", "job", j.Name)
			return res
		}
		d.log.Warn("cross-exit confirmation failed; keeping the primary verdict", "job", j.Name, "error", err)
		return res
	}
	confirmed := highFindingKinds(cres)
	downgraded := false
	for i := range res.Findings {
		if res.Findings[i].Confidence != probe.ConfidenceHigh {
			continue
		}
		if _, ok := confirmed[res.Findings[i].Kind]; ok {
			continue
		}
		res.Findings[i].Confidence = probe.ConfidenceMedium
		downgraded = true
	}
	if downgraded {
		res.Findings = append(res.Findings, probe.Finding{
			Kind:       "cross_exit_unconfirmed",
			Confidence: probe.ConfidenceLow,
			Detail:     "high-confidence finding did not reproduce on a second SniperTier exit",
		})
		d.log.Warn("cross-exit confirmation did not reproduce every finding", "job", j.Name)
	} else {
		d.log.Info("cross-exit confirmation reproduced the finding", "job", j.Name)
	}
	return res
}

func hasHighFinding(res *probe.Result) bool {
	if res == nil {
		return false
	}
	for _, f := range res.Findings {
		if f.Confidence == probe.ConfidenceHigh {
			return true
		}
	}
	return false
}

func highFindingKinds(res *probe.Result) map[string]struct{} {
	kinds := make(map[string]struct{})
	if res == nil {
		return kinds
	}
	for _, f := range res.Findings {
		if f.Confidence == probe.ConfidenceHigh {
			kinds[f.Kind] = struct{}{}
		}
	}
	return kinds
}

// explorationRoll is decided once per attempt. Both ranking stages consume the
// same decision: either all of them explore, or all of them exploit. Taking an
// independent roll per stage would produce a ~22.5% exploration rate with
// epsilon=0.12 instead of the configured 10-15%.
type explorationRoll struct {
	explore bool
	epsilon float64
}

func (d *Daemon) epsilon() float64 {
	if d == nil || !d.cfg.IsLearningEnabled() {
		return 0
	}
	return d.cfg.LearningPolicy.epsilonAt(d.observations.Load())
}

func (d *Daemon) exploration() explorationRoll {
	epsilon := d.epsilon()
	if d == nil || d.rollFn == nil || epsilon <= 0 {
		return explorationRoll{}
	}
	return explorationRoll{explore: d.rollFn() < epsilon, epsilon: epsilon}
}

func (d *Daemon) exploreStrings(candidates []string) []string {
	out := append([]string(nil), candidates...)
	if d == nil || d.shuffleFn == nil || len(out) < 2 {
		return out
	}
	d.shuffleFn(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

func (d *Daemon) exploreInts(candidates []int) []int {
	out := append([]int(nil), candidates...)
	if d == nil || d.shuffleFn == nil || len(out) < 2 {
		return out
	}
	d.shuffleFn(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// applyLearning returns a per-attempt copy with learned choices applied and no
// exploration. Tests and one-shot UI runs use the deterministic path.
func (d *Daemon) applyLearning(j *JobConfig) JobConfig {
	return d.applyLearningWithRoll(j, explorationRoll{})
}

// applyLearningWithRoll applies the single exploration decision to every
// ranking stage. The stored config is never mutated, so a human can always
// reproduce the exact declared experiment from the JSON file.
func (d *Daemon) applyLearningWithRoll(j *JobConfig, roll explorationRoll) JobConfig {
	c := *j
	if c.skipLearning {
		return c
	}
	if d == nil || d.learning == nil || !d.cfg.IsLearningEnabled() {
		return c
	}
	host := c.Target.Host
	if host == "" {
		host = hostFromAddr(c.Target.Addr)
	}
	tech := ""
	if len(c.TechStack) > 0 {
		tech = probe.TechStackHash(c.TechStack)
	}
	base := ExperienceKey{
		Host:      host,
		TLS:       c.tlsMode(),
		Probe:     c.Probe,
		TechStack: tech,
	}

	// Exploration bypasses every prior in every ranking stage. It is a single
	// decision for the whole attempt, so the effective rate stays at epsilon.
	if roll.explore {
		if len(c.DeclaredLengths) > 1 {
			c.DeclaredLengths = d.exploreInts(c.DeclaredLengths)
		}
		if c.Probe == "differential-fuzz" {
			candidates := c.Mutations
			if len(candidates) == 0 {
				mutator := probe.Mutator{TechStack: c.TechStack}
				for _, m := range mutator.Mutations() {
					candidates = append(candidates, m.Name)
				}
			}
			c.Mutations = d.exploreStrings(candidates)
		}
		if c.Variant == "auto" {
			var candidates []string
			switch c.Probe {
			case "smuggle":
				candidates = []string{string(probe.VariantCLTE), string(probe.VariantTECL), string(probe.VariantTETE)}
				if c.tlsMode() == "h2" {
					candidates = append(candidates, string(probe.VariantH2Downgrade))
				}
			case "smuggle-chain":
				candidates = []string{string(probe.VariantCLTE), string(probe.VariantTECL), string(probe.VariantTETE)}
			}
			if len(candidates) > 0 {
				c.Variant = d.exploreStrings(candidates)[0]
			}
		}
		if d.orchestrator != nil {
			// No GetBestAction ran for this roll: without clearing, record()
			// would attribute the result to the previous job's action.
			d.orchestrator.ClearLastAction()
		}
		return c
	}

	// The streaming loop hot-reloads weights between attempts. Its priors only
	// reorder declared candidates; they never invent a probe or a verdict.
	if d.online != nil && len(c.DeclaredLengths) > 1 {
		c.DeclaredLengths = d.online.rankCL(c.DeclaredLengths, host, tech)
	}

	if c.Probe == "differential-fuzz" {
		candidates := c.Mutations
		if len(candidates) == 0 {
			mutator := probe.Mutator{TechStack: c.TechStack}
			for _, m := range mutator.Mutations() {
				candidates = append(candidates, m.Name)
			}
		}
		c.Mutations = d.learning.RankMutations(base, candidates)
		if d.online != nil {
			c.Mutations = d.online.rank("mutation", c.Mutations, host, tech, c.Target.Addr)
		}
	}

	if c.Variant == "auto" {
		var candidates []string
		switch c.Probe {
		case "smuggle":
			candidates = []string{string(probe.VariantCLTE), string(probe.VariantTECL), string(probe.VariantTETE)}
			if c.tlsMode() == "h2" {
				candidates = append(candidates, string(probe.VariantH2Downgrade))
			}
		case "smuggle-chain":
			candidates = []string{string(probe.VariantCLTE), string(probe.VariantTECL), string(probe.VariantTETE)}
		}
		if len(candidates) > 0 {
			ranked := d.learning.Rank(base, candidates)
			if d.online != nil {
				// Preserve the daemon's own experience order and let online
				// priors refine it, not replace it.
				ranked = d.online.rank("variant", ranked, host, tech, c.Target.Addr)
			}
			c.Variant = ranked[0]
		}
	}
	// Opt-in top-level FSM: the final mutation is the brain's best declared
	// candidate. TLS fingerprints are pinned per Session by the transport, so
	// the chosen fingerprint is audited but the job's TLS mode is not rewritten.
	if !roll.explore && d.orchestrator != nil {
		var fingerprints []string
		if d.ui.Config != nil {
			fingerprints = d.ui.Config.TLSFingerprints
		}
		if action, err := d.orchestrator.GetBestAction(orchestratorProfile(&c, fingerprints)); err == nil && action.Mutation != "" {
			c.Mutations = []string{action.Mutation}
		}
	}
	return c
}

// learningMeta extracts the stable training label from an attempt. Full
// evidence remains in Result, which is also written to the audit line.
func learningMeta(j *JobConfig, res *probe.Result) LearningMeta {
	host := j.Target.Host
	if host == "" {
		host = hostFromAddr(j.Target.Addr)
	}
	tech := ""
	if len(j.TechStack) > 0 {
		tech = probe.TechStackHash(j.TechStack)
	}
	meta := LearningMeta{Host: host, Variant: j.Variant, TechStack: tech}
	if res != nil {
		meta.Mutation = res.Mutation
		for _, f := range res.Findings {
			if f.Confidence == probe.ConfidenceHigh || f.Confidence == probe.ConfidenceMedium {
				meta.Finding = f.Kind
				break
			}
		}
	}
	return meta
}

// jobSucceeded decides whether one probe run met the declared goal. Success is
// the replay-gated verdict from verdictReplayed (ObjectiveMet && ReplayPassed)
// after AttachVerdict projects the findings. A marker in a response or a probe
// that completed without a replayed objective never counts as success.
func jobSucceeded(j *JobConfig, res *probe.Result, err error) bool {
	if err != nil || res == nil {
		return false
	}
	probe.AttachVerdict(res)
	if res.Verdict == nil {
		return false
	}
	// Success is the campaign objective plus a byte-exact replay. Evidence-only
	// findings (parser_differential, engine_fault, target_rejected) never pass.
	return verdictReplayed(res)
}

// verdictReplayed is the single success/feedback predicate for the whole
// daemon: objective met and replay passed. The Python feedback loop mirrors
// this gate when it labels an audit record.
func verdictReplayed(res *probe.Result) bool {
	return res != nil && res.Verdict != nil && res.Verdict.ObjectiveMet && res.Verdict.ReplayPassed
}

// CaidoPushEvent is one successfully exported Replay tab. The daemon keeps a
// short in-memory list so the operator-facing full-auto summary can show what
// actually reached Caido without parsing the audit log again.
type CaidoPushEvent struct {
	Time time.Time `json:"time"`
	Host string    `json:"host"`
	Path string    `json:"path"`
	Kind string    `json:"kind"`
	Tab  string    `json:"tab"`
}

// CaidoReplayTab is the single source of truth for Replay tab names. The Python
// bridge uses the same form when it creates the Caido session.
func CaidoReplayTab(host, path, kind string) string {
	h := strings.TrimSpace(host)
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		h = parsed
	}
	h = strings.TrimSuffix(strings.TrimSpace(h), ".")
	if h == "" {
		h = "target"
	}
	p := strings.TrimSpace(path)
	if p == "" {
		p = "/"
	} else if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	k := strings.TrimSpace(kind)
	if k == "" {
		k = "finding"
	}
	return fmt.Sprintf("[OMNISLASH] %s%s - %s", h, p, k)
}

// PlanAudit explains why one attempt ran the plan it ran. It is the audit
// record for the "plan selection is observable" requirement: the probe owner
// stays daemon.execute, while priors/exploration/orchestrator can only change
// the selected plan and must leave a reason in the JSONL line.
type PlanAudit struct {
	Probe   string   `json:"probe"`
	Variant string   `json:"variant,omitempty"`
	TLS     string   `json:"tls"`
	Reason  string   `json:"reason"`
	Explore bool     `json:"explore,omitempty"`
	Changed []string `json:"changed,omitempty"`
}

// planAuditFor compares the declared job with the per-attempt copy and names
// the single reason that selected the effective plan.
func planAuditFor(declared, chosen *JobConfig, roll explorationRoll) *PlanAudit {
	if declared == nil || chosen == nil {
		return nil
	}
	pa := &PlanAudit{
		Probe:   chosen.Probe,
		Variant: chosen.Variant,
		TLS:     chosen.tlsMode(),
		Explore: roll.explore,
	}
	if declared.Variant != chosen.Variant {
		pa.Changed = append(pa.Changed, "variant")
	}
	if !equalStrings(declared.Mutations, chosen.Mutations) {
		pa.Changed = append(pa.Changed, "mutations")
	}
	if !equalInts(declared.DeclaredLengths, chosen.DeclaredLengths) {
		pa.Changed = append(pa.Changed, "declared_lengths")
	}
	switch {
	case chosen.skipLearning:
		pa.Reason = "orchestrator"
	case roll.explore:
		pa.Reason = "exploration"
	case len(pa.Changed) > 0:
		pa.Reason = "priors"
	default:
		pa.Reason = "declared"
	}
	return pa
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Record is one JSONL audit line.
type Record struct {
	Time        time.Time         `json:"time"`
	Job         string            `json:"job"`
	Attempt     int               `json:"attempt"`
	Target      string            `json:"target"`
	Host        string            `json:"host,omitempty"`
	Path        string            `json:"path,omitempty"`
	ReplayTab   string            `json:"replay_tab,omitempty"`
	Probe       string            `json:"probe"`
	TLS         string            `json:"tls"`
	Success     bool              `json:"success"`
	Error       string            `json:"error,omitempty"`
	DurationMS  float64           `json:"duration_ms,omitempty"`
	Attribution probe.Attribution `json:"attribution"`
	Findings    []probe.Finding   `json:"findings,omitempty"`
	Statuses    []int             `json:"statuses,omitempty"`
	Learning    LearningMeta      `json:"learning,omitempty"`
	PlanAudit   *PlanAudit        `json:"plan_audit,omitempty"`
	// DeceptionUncertain is true when a mandatory semantic/NCD check could not
	// run. Such a record is an engine fault, never a clean target response.
	DeceptionUncertain bool `json:"deception_uncertain,omitempty"`
	// Outcome separates proxy failures from real target responses. It is the
	// only field the learning loop may use to decide whether to train.
	Outcome string `json:"outcome,omitempty"`
	Explore bool   `json:"explore,omitempty"`
	// ParserDivergence is the FSM verdict for this attempt. It is promoted from
	// Result so an audit reader does not have to descend into the raw exchange.
	ParserDivergence string        `json:"parser_divergence"`
	Result           *probe.Result `json:"result,omitempty"`
	// TDASummary is promoted from Result for Python audit readers.
	TDASummary *omnislash.TDASummary `json:"tda_summary,omitempty"`
	// BizLogic carries scores only; raw requests and capsule credentials stay
	// in the in-memory Result and are never written to the audit line.
	BizLogic *BizLogicAudit `json:"bizlogic,omitempty"`
	// MathTelemetry is the compact score-only audit of every math module for
	// this route. Raw samples stay in Result in memory and are never promoted.
	MathTelemetry *omnislash.MathTelemetry `json:"math_telemetry,omitempty"`
}

func (d *Daemon) auditFailure() error {
	if d == nil {
		return nil
	}
	d.auditMu.Lock()
	defer d.auditMu.Unlock()
	if d.auditErr == nil {
		return nil
	}
	return fmt.Errorf("%w: %v", ErrAuditUnavailable, d.auditErr)
}

func (j *JobConfig) recordedAttempt(loop int) int {
	if j != nil && j.auditAttempt > 0 {
		return j.auditAttempt
	}
	return loop
}

func (d *Daemon) record(j *JobConfig, attempt int, res *probe.Result, err error, success bool) {
	d.recordAttempt(j, attempt, res, err, success, explorationRoll{}, nil)
}

// attemptObservations carries the score-only observations computed before
// replay so recordAttempt does not run them a second time.
type attemptObservations struct {
	math             *omnislash.MathTelemetry
	biz              *BizLogicAudit
	parserDivergence string
	engineFault      bool
	parserSet        bool
}

// promoteParserEvidence is idempotent: it mirrors the timing divergence into
// res.ParserDivergence and appends the FSM-derived finding once. execute calls
// it before replay/success; recordAttempt calls it for callers that bypass
// execute.
func promoteParserEvidence(res *probe.Result, err error) (string, bool) {
	if res == nil {
		return "", false
	}
	divergence := res.ParserDivergence
	if res.TimingDivergence == string(probe.ParserTimingDesync) &&
		(divergence == "" || divergence == string(probe.ParserSyncOK)) {
		divergence = res.TimingDivergence
		res.ParserDivergence = divergence
	}
	fault := probe.ClassifyParserFault(res, probe.ParserState(divergence), err)
	if fault.State == probe.ParserFEClosedBEWaiting {
		if fault.EdgeReject {
			kind := "engine_fault"
			detail := "edge rejected smuggle with Connection: close; false-positive desync signal"
			confidence := probe.ConfidenceMedium
			if fault.WAF {
				kind = "waf_blocked"
				detail = "edge WAF rejected smuggle (e.g. Server: kittenx) with Connection: close; not a desync"
				confidence = probe.ConfidenceHigh
			}
			if !containsFindingKind(res, kind) {
				res.Findings = append(res.Findings, probe.Finding{Kind: kind, Confidence: confidence, Detail: detail, Response: fault.EdgeSeq})
			}
		} else if fault.Desync && probe.HasVictimStageEvidence(res) &&
			!containsFindingKind(res, "desync_confirmed") && !containsFindingKind(res, "desync_signal") {
			res.Findings = append(res.Findings, probe.Finding{
				Kind:       "desync_confirmed",
				Confidence: probe.ConfidenceHigh,
				Detail:     "FSM classified the exchange as frontend closed / backend waiting",
			})
		}
	}
	return divergence, fault.State == probe.ParserEngineFault
}

func containsFindingKind(res *probe.Result, kind string) bool {
	if res == nil {
		return false
	}
	for _, f := range res.Findings {
		if f.Kind == kind {
			return true
		}
	}
	return false
}

// prepareAttempt runs math and business-logic observation and refreshes the
// Judge verdict. execute calls it before replay/success; recordAttempt calls
// it for UI/test paths that bypass execute.
func (d *Daemon) prepareAttempt(j *JobConfig, res *probe.Result) *attemptObservations {
	if d == nil || res == nil {
		return nil
	}
	obs := &attemptObservations{}
	obs.math = d.observeMath(j, res)
	obs.biz = d.observeBizLogic(j, res)
	probe.RefreshVerdict(res)
	return obs
}

func (d *Daemon) recordAttempt(j *JobConfig, attempt int, res *probe.Result, err error, success bool, roll explorationRoll, obs *attemptObservations) {
	label := classifyOutcome(res, err)
	// A broken exit is evidence about the proxy, never about the technique.
	// It is written to the audit line but must not reach learning (FSM sonar,
	// reward deltas, Python online loop or learned_weights.json).
	proxyFailure := label == OutcomeProxyFailed || omnislash.IsProxyTransportError(err) ||
		(res != nil && len(res.Responses) == 0 && err != nil)
	if proxyFailure {
		success = false
	}
	rec := Record{
		Time:      d.now(),
		Job:       j.Name,
		Attempt:   attempt,
		Target:    j.Target.Addr,
		Probe:     j.Probe,
		TLS:       j.tlsMode(),
		Success:   success,
		Learning:  learningMeta(j, res),
		PlanAudit: j.planAudit,
		Outcome:   string(label),
		Explore:   roll.explore,
	}
	if err != nil {
		rec.Error = err.Error()
		if errors.Is(err, omnislash.ErrDeceptionUncertain) {
			rec.DeceptionUncertain = true
		}
	}
	if res != nil {
		rec.DurationMS = float64(res.Duration.Microseconds()) / 1000
		rec.Attribution = res.Attribution
		// A registered FSM verdict must never be lost between the runner and
		// the audit line, even when the result came from a test executor.
		var parserDivergence string
		var engineFault bool
		if obs != nil && obs.parserSet {
			parserDivergence, engineFault = obs.parserDivergence, obs.engineFault
		} else {
			parserDivergence, engineFault = promoteParserEvidence(res, err)
		}
		rec.ParserDivergence = parserDivergence
		if engineFault {
			rec.Outcome = string(OutcomeEngineFault)
		}
		// Score the attempt before the finding slice is copied into the audit
		// record: a promoted meta-ML finding belongs in both the JSONL and the
		// PoC gate of this same attempt. execute already ran this before
		// replay; other callers (UI, tests) run it here.
		if obs == nil {
			obs = d.prepareAttempt(j, res)
		}
		if obs != nil {
			rec.MathTelemetry = obs.math
			rec.BizLogic = obs.biz
		}
		rec.Findings = res.Findings
		// Project findings into the single Verdict contract after the
		// math/bizlogic layers appended their findings, so the audit and the
		// success gate see the same complete result.
		probe.RefreshVerdict(res)
		// The audit line is the only copy that leaves the process. Redact
		// capsule credentials here; the in-memory Result keeps the real bytes
		// for solvers, PoC files and the explicit local Caido push.
		rec.Result = d.redactResult(res)
		if res.TDASummary != nil {
			rec.TDASummary = res.TDASummary
			d.tdaMu.Lock()
			d.latestTDA = res.TDASummary
			d.tdaMu.Unlock()
		}
		for _, r := range res.Responses {
			rec.Statuses = append(rec.Statuses, r.Status)
		}
	}
	// The orchestrator's sonar sees the same result the audit log records. No
	// extra dial happens here: latency, NCD and entropy are derived from bytes
	// already captured by the probe.
	if !proxyFailure && d.orchestrator != nil {
		d.orchestrator.ObserveResult(res)
	}
	if d.audit != nil {
		line, marshalErr := json.Marshal(rec)
		if marshalErr == nil {
			d.auditMu.Lock()
			if _, writeErr := d.audit.Write(append(line, '\n')); writeErr != nil {
				d.auditErr = writeErr
				if d.log != nil {
					d.log.Error("audit write failed; failing the job closed", "error", writeErr)
				}
			}
			d.auditMu.Unlock()
		}
	}
	fedBack := false
	objective := verdictReplayed(res)
	if !proxyFailure && d.orchestrator != nil {
		state, ok := parserStateOf(rec.ParserDivergence)
		if !ok && rec.Outcome == string(OutcomeEngineFault) {
			state, ok = probe.ParserEngineFault, true
		}
		if !ok {
			// No registered parser verdict still completes an FSM branch.
			// SyncOK carries the scalar status/NCD/Z evidence into RewardFor,
			// so a 400 reject or a quiet redirect cannot be dropped silently.
			state, ok = probe.ParserSyncOK, true
		}
		// Positive FSM rewards are reserved for a replayed objective. A parser
		// differential or a timing lead stays evidence, not a confirmed anomaly.
		if !objective && (state == probe.ParserFEClosedBEWaiting || state == probe.ParserTimingDesync) {
			state = probe.ParserSyncOK
		}
		action := d.orchestrator.LastAction()
		if ok && action.TLSFingerprint != "" && action.Mutation != "" {
			if action.Proxy == "" && res != nil {
				action.Proxy = res.Attribution.Proxy
			}
			// The FSM owns this attempt's feedback, so the shared store is
			// observed exactly once through its provider.
			if err := d.orchestrator.RecordOutcome(action, state); err != nil && d.log != nil {
				d.log.Warn("orchestrator feedback failed", "error", err)
			}
			fedBack = true
		}
	}
	if !proxyFailure && !fedBack && d.learning != nil && d.cfg.IsLearningEnabled() {
		d.learning.Observe(rec)
	}
	// Decay is driven by observed attempts, not by wall clock: a quiet lab does
	// not keep exploring forever and a busy one settles faster. Proxy failures
	// are excluded so a dead public pool cannot rewrite learned weights.
	if !proxyFailure {
		d.observations.Add(1)
	}
	if d.log != nil {
		d.log.Debug("probe outcome", "job", j.Name, "attempt", attempt,
			"outcome", string(label), "trainable", label.Trainable(), "explore", roll.explore)
	}
}

// autoPushConfirmedKinds mirrors the dashboard's confirmed set. Only a
// high-confidence byte-level verdict is exported automatically; diagnostic
// findings stay in the audit log for manual review.
var autoPushConfirmedKinds = map[string]bool{
	"smuggle_confirmed":        true,
	"cache_poisoned":           true,
	"gadget_reflected":         true,
	"unkeyed_header":           true,
	"desync_confirmed":         true,
	"h2_tunnel_confirmed":      true,
	"race_confirmed":           true,
	"universal_key_confirmed":  true,
	"upgrade_desync_confirmed": true,
	"neighbor_shift":           true,
	"bell_queue_coupling":      true,
	"bola":                     true,
	"bfla":                     true,
	"blind_403":                true,
}

// autoPushConfirmedKind accepts every high-confidence gadget_* verdict, not
// only the historical gadget_reflected name: gadget_stop, cache gadgets and
// future gadget probes are the same class of confirmed finding.
func autoPushConfirmedKind(kind string) bool {
	k := strings.ToLower(strings.TrimSpace(kind))
	return autoPushConfirmedKinds[k] || strings.HasPrefix(k, "gadget_")
}

// maybeAutoPushCaido forwards the confirmed finding and its raw Exchange to the
// existing /api/caido/push client. It is a job-level opt-in so lab runs keep
// their current silent behaviour.
func (d *Daemon) maybeAutoPushCaido(ctx context.Context, j *JobConfig, res *probe.Result) {
	if d == nil || j == nil || res == nil || j.AutoCaidoPush == nil || !*j.AutoCaidoPush {
		return
	}
	push := d.ui.CaidoPush
	if push == nil {
		if d.log != nil {
			d.log.Warn("caido auto-push requested but no Caido client is configured", "job", j.Name)
		}
		return
	}
	findings := make([]probe.Finding, 0, len(res.Findings))
	for _, f := range res.Findings {
		if !autoPushConfirmedKind(f.Kind) || f.Confidence != probe.ConfidenceHigh {
			continue
		}
		if strings.Contains(strings.ToLower(f.Detail), "unverified") {
			continue
		}
		findings = append(findings, f)
	}
	if len(findings) == 0 {
		return
	}
	statuses := make([]int, 0, len(res.Responses))
	for _, r := range res.Responses {
		statuses = append(statuses, r.Status)
	}
	host := strings.TrimSpace(j.Target.Host)
	if host == "" {
		host = j.Target.Addr
	}
	path := strings.TrimSpace(j.Target.Path)
	if path == "" {
		path = "/"
	}
	// A record can carry several confirmed findings. Pin the tab name only for
	// the single-finding case; otherwise the bridge derives one tab per kind.
	replayTab := ""
	if len(findings) == 1 {
		replayTab = CaidoReplayTab(host, path, findings[0].Kind)
	}
	line, err := json.Marshal(Record{
		Time:      d.now(),
		Job:       j.Name,
		Target:    j.Target.Addr,
		Host:      host,
		Path:      path,
		ReplayTab: replayTab,
		Probe:     j.Probe,
		TLS:       j.tlsMode(),
		Success:   true,
		Findings:  findings,
		Statuses:  statuses,
		Outcome:   string(OutcomeTargetResponse),
		Result:    res,
	})
	if err != nil {
		if d.log != nil {
			d.log.Warn("caido auto-push record failed", "job", j.Name, "error", err)
		}
		return
	}
	caidoURL, err := omnislash.CaidoPushURL(os.Getenv("CAIDO_URL"))
	if err != nil {
		if d.log != nil {
			d.log.Warn("caido auto-push URL refused", "error", err)
		}
		return
	}
	pushCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	pushed, err := push(pushCtx, []json.RawMessage{line}, caidoURL, os.Getenv("CAIDO_PAT"))
	if err != nil {
		if d.log != nil {
			d.log.Warn("caido auto-push failed", "job", j.Name, "error", err)
		}
		return
	}
	if d.log != nil {
		d.log.Info("caido auto-push", "job", j.Name, "pushed", pushed, "findings", len(findings))
	}
	if pushed <= 0 {
		return
	}
	d.caidoPushMu.Lock()
	for _, f := range findings {
		d.caidoPushes = append(d.caidoPushes, CaidoPushEvent{
			Time: d.now(),
			Host: host,
			Path: path,
			Kind: f.Kind,
			Tab:  CaidoReplayTab(host, path, f.Kind),
		})
	}
	if len(d.caidoPushes) > 200 {
		d.caidoPushes = append([]CaidoPushEvent(nil), d.caidoPushes[len(d.caidoPushes)-200:]...)
	}
	d.caidoPushMu.Unlock()
}

func buildProbe(j *JobConfig) (probe.Probe, error) {
	timeout := j.Timeout.Std()
	idle := j.Idle.Std()
	switch j.Probe {
	case "fullauto/recon":
		path := j.Path
		if path == "" {
			path = j.Target.Path
		}
		if path == "" {
			path = "/"
		}
		return &fullAutoReconProbe{
			Path:    path,
			Timeout: timeout,
		}, nil
	case "smuggle-chain":
		return &probe.SmuggleChainProbe{
			Variant:            probe.SmuggleVariant(j.Variant),
			CarrierMethod:      j.Method,
			RawCarrierB64:      j.RawPayloadB64,
			RawCarrierHex:      j.RawPayloadHex,
			VictimMethod:       j.VictimMethod,
			VictimPath:         j.VictimPath,
			SmuggledMethod:     j.SmuggledMethod,
			SmuggledPath:       j.SmuggledPath,
			SmuggledHost:       j.SmuggledHost,
			SmuggledBody:       j.SmuggledBody,
			SuccessContains:    j.SuccessContains,
			OnlineCEGIS:        j.CEGIS,
			CEGISMaxCandidates: j.CEGISMaxCandidates,
			CEGISOrder:         j.CEGISOrder,
			MPSPairWeights:     clonePairWeights(j.MPSPairWeights),
			Attempts:           j.probeIterations(),
			SplitWrites:        j.SplitWrites,
			DesyncPivot:        j.DesyncPivot,
			BufferPhaseOmega:   j.BufferPhaseOmega,
			Timeout:            timeout,
			Idle:               idle,
		}, nil
	case "smuggle":
		variant := probe.SmuggleVariant(j.Variant)
		if variant == "" {
			variant = probe.VariantCLTE
		}
		return &probe.SmugglingProbe{Variant: variant, Method: j.Method, Timeout: timeout, Idle: idle, BaselinePath: j.Path}, nil
	case "race":
		return &probe.RaceProbe{
			Count:     j.Count,
			Method:    j.Method,
			Path:      j.Path,
			Timeout:   timeout,
			Idle:      idle,
			SingleUse: j.SingleUse,
		}, nil
	case "h2race":
		return &probe.H2RaceProbe{
			Count:     j.Count,
			Method:    j.Method,
			Path:      j.Path,
			Timeout:   timeout,
			Idle:      idle,
			SingleUse: j.SingleUse,
		}, nil
	case "h2-cl":
		var body []byte
		if j.Body != "" {
			body = []byte(j.Body)
		}
		return &probe.H2CLProbe{
			DeclaredLength:       j.DeclaredLength,
			DeclaredLengths:      j.DeclaredLengths,
			Body:                 body,
			Method:               j.Method,
			Path:                 j.Path,
			Authority:            j.Authority,
			Scheme:               j.Scheme,
			SmuggledMethod:       j.SmuggledMethod,
			SmuggledPath:         j.SmuggledPath,
			SmuggledHost:         j.SmuggledHost,
			SmuggledBody:         j.SmuggledBody,
			SmuggledPrefix:       j.SmuggledPrefix,
			VictimMethod:         j.VictimMethod,
			VictimPath:           j.VictimPath,
			SameConnectionVictim: j.SameConnectionVictim,
			SkipVictim:           j.SkipVictim,
			HoldAfterPoison:      j.HoldAfterPoison.Std(),
			ReadExtraStream:      j.ReadExtraStream,
			SuccessContains:      j.SuccessContains,
			Attempts:             j.attempts(),
			RetryDelay:           j.RetryDelay.Std(),
			VictimDelay:          j.VictimDelay.Std(),
			Timeout:              timeout,
			Idle:                 idle,
		}, nil
	case "h3-cl":
		return &probe.H3CLProbe{
			Path:           j.Path,
			Timeout:        timeout,
			Insecure:       j.H3Insecure,
			DeclaredLength: int64(j.DeclaredLength),
			VictimBurst:    j.VictimBurst,
		}, nil
	case "h2-tunnel":
		return &probe.H2TunnelProbe{
			PoisonPath:   j.PoisonPath,
			GadgetPath:   j.GadgetPath,
			Host:         j.Host,
			TunnelHost:   j.TunnelHost,
			PaddingPaths: j.PaddingPaths,
			Marker:       j.SuccessContains,
			Timeout:      timeout,
			Idle:         idle,
		}, nil
	case "differential-fuzz":
		pairs := j.Pairs
		if pairs <= 0 {
			pairs = j.Iterations
		}
		if pairs <= 0 {
			pairs = 5
		}
		jitter := j.JitterMaxIQR.Std()
		if jitter <= 0 {
			jitter = 25 * time.Millisecond
		}
		hold := j.Hold.Std()
		if hold <= 0 {
			hold = 50 * time.Millisecond
		}
		ncd := j.NeighborShiftNCD
		if ncd <= 0 {
			ncd = 0.6
		}
		return &probe.DifferentialFuzzProbe{
			Mutations:        j.Mutations,
			TechStack:        j.TechStack,
			Pairs:            pairs,
			JitterMaxIQR:     jitter,
			Hold:             hold,
			Timeout:          timeout,
			NeighborShiftNCD: ncd,
			RobustAlpha:      j.RobustAlpha,
			AnomalyShiftMS:   j.AnomalyShiftMS,
		}, nil
	case "gadget":
		headers := append([]string(nil), j.GadgetHeaders...)
		if len(headers) == 0 {
			headers = append([]string(nil), probe.DefaultGadgetHeaders...)
		}
		maxRequests := j.GadgetMaxRequests
		if maxRequests <= 0 {
			maxRequests = j.Iterations
		}
		return &probe.GadgetProbe{
			Mode:                probe.GadgetMode(j.GadgetMode),
			Headers:             headers,
			BatchSize:           j.GadgetBatchSize,
			MaxRequests:         maxRequests,
			MaxAttempts:         j.GadgetMaxAttempts,
			StructuralThreshold: j.GadgetThreshold,
			Timeout:             timeout,
			Idle:                idle,
		}, nil
	case "raw-replay":
		return &probe.RawReplayProbe{
			RawPayloadB64:   j.RawPayloadB64,
			RawPayloadHex:   j.RawPayloadHex,
			SuccessContains: j.SuccessContains,
			Timeout:         timeout,
		}, nil
	case "upgrade-desync":
		return &probe.UpgradeDesyncProbe{
			UpgradeType:     j.UpgradeType,
			Path:            j.Path,
			SuccessContains: j.SuccessContains,
			Timeout:         timeout,
		}, nil
	case "cache-poison":
		headers := make([]rawhttp.Header, 0, len(j.PoisonHeaders))
		for _, name := range j.PoisonHeaders {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			headers = append(headers, rawhttp.Header{Key: name})
		}
		return &probe.CachePoisonProbe{
			Path:          j.Path,
			PoisonHeaders: headers,
			Timeout:       timeout,
			Idle:          idle,
		}, nil
	case "wcd-path-delimiter":
		return &probe.WCDPathDelimiterProbe{
			Delimiters:  append([]string(nil), j.WCDDelimiters...),
			Verify:      j.WCDVerify,
			Threshold:   j.WCDThreshold,
			MaxRequests: j.Count,
			OOB:         j.OOB,
			Timeout:     timeout,
		}, nil
	case "error-schema-miner":
		return &probe.SchemaMinerProbe{
			Seeds:       append([]string(nil), j.SchemaSeeds...),
			Method:      j.Method,
			MaxFields:   j.SchemaMaxFields,
			MaxRequests: j.SchemaMaxRequests,
			OOB:         j.OOB,
			Timeout:     timeout,
		}, nil
	case "idor-entropy-diff":
		return &probe.IDOREntropyProbe{
			ObjectID:   j.IDORObjectID,
			MassFields: append([]string(nil), j.IDORMassFields...),
			AllowWrite: j.IDORAllowWrite,
			OOB:        j.OOB,
			Method:     j.Method,
			Body:       j.Body,
			MaxPairs:   j.IDORMaxPairs,
			Threshold:  j.IDORThreshold,
			Timeout:    timeout,
		}, nil
	case "h2-binary-smuggle":
		return &probe.H2BinarySmuggleProbe{
			Modes:           append([]string(nil), j.H2BinaryModes...),
			Authority:       j.Authority,
			Path:            j.Path,
			Scheme:          j.Scheme,
			DeclaredLength:  j.DeclaredLength,
			SmuggledBody:    j.SmuggledBody,
			PseudoTarget:    j.H2BinaryPseudoTarget,
			Tag:             j.H2BinaryTag,
			OOB:             j.OOB,
			SuccessContains: j.SuccessContains,
			Attempts:        j.attempts(),
			Timeout:         timeout,
			Idle:            idle,
		}, nil
	case "pause-desync", "desync-pause":
		return &probe.PauseDesyncProbe{
			Mode:            probe.PauseMode(j.Variant),
			Method:          j.Method,
			Path:            j.Path,
			Hold:            j.Hold.Std(),
			Pairs:           j.Pairs,
			Attempts:        j.attempts(),
			Timeout:         timeout,
			Idle:            idle,
			SuccessContains: j.SuccessContains,
			JitterMaxIQR:    j.JitterMaxIQR.Std(),
			RobustAlpha:     j.RobustAlpha,
			AnomalyShiftMS:  j.AnomalyShiftMS,
			TechStack:       append([]string(nil), j.TechStack...),
			Mutations:       append([]string(nil), j.Mutations...),
		}, nil
	case "h2c-smuggle", "h2c_smuggle":
		return &probe.H2CSmuggleProbe{
			Mode:            j.Variant,
			TunnelPath:      j.SmuggledPath,
			ControlPath:     j.Path,
			Authority:       j.Authority,
			SuccessContains: j.SuccessContains,
			Timeout:         timeout,
			Idle:            idle,
		}, nil
	case "h2-flow-desync", "h2_flow_desync":
		return &probe.H2FlowDesyncProbe{
			Mode:            j.Variant,
			Authority:       j.Authority,
			Path:            j.Path,
			Hold:            j.Hold.Std(),
			Attempts:        j.attempts(),
			Timeout:         timeout,
			Idle:            idle,
			RobustAlpha:     j.RobustAlpha,
			AnomalyShiftMS:  j.AnomalyShiftMS,
			SuccessContains: j.SuccessContains,
		}, nil
	default:
		return nil, fmt.Errorf("daemon: unsupported probe %q", j.Probe)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (d *Daemon) serveControl(ctx context.Context) {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"jobs": d.Status()})
	})
	mux.HandleFunc("/experience", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if d.learning == nil {
			_ = enc.Encode(map[string]any{"enabled": false, "cells": []ExperienceStat{}})
			return
		}
		_ = enc.Encode(map[string]any{"enabled": d.cfg.IsLearningEnabled(), "cells": d.learning.Summary()})
	})
	// /stats is the evidence-oriented view for the dashboard: job states plus
	// the latest topological and two-capsule summaries. The transport gateway
	// keeps its own /stats for pool counters.
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		payload := map[string]any{
			"generated_at": d.now(),
			"jobs":         d.Status(),
		}
		if tda := d.LatestTDA(); tda != nil {
			payload["tda_summary"] = tda
		}
		if biz := d.LatestBizLogic(); biz != nil {
			payload["bizlogic"] = biz
		}
		if mathReport := d.LatestMath(); mathReport != nil {
			payload["math_telemetry"] = mathReport
		}
		if routes := d.LatestMathRoutes(); len(routes) > 0 {
			payload["math_routes"] = routes
		}
		_ = enc.Encode(payload)
	})

	// The dashboard shares this control server; legacy JSON routes above stay
	// byte-compatible with existing health checks and lab scripts.
	ui := d.ui
	if len(ui.AuditPaths) == 0 && d.cfg.LogFile != "" {
		ui.AuditPaths = []string{d.cfg.LogFile}
	}
	ui.Status = func() any { return map[string]any{"jobs": d.Status()} }
	ui.Experience = func() any {
		if d.learning == nil {
			return map[string]any{"enabled": false, "cells": []ExperienceStat{}}
		}
		return map[string]any{"enabled": d.cfg.IsLearningEnabled(), "cells": d.learning.Summary()}
	}
	ui.Run = d.RunAdHoc
	if d.online != nil {
		ui.OnlineOptions = d.online.opts
		ui.OnlineStatus = d.online.snapshot
		ui.OnlineToggle = d.online.toggle
		ui.OnlineFeedback = d.online.feedback
	}
	omnislash.RegisterUI(mux, ui)

	srv := &http.Server{Addr: d.cfg.ControlAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			d.log.Error("control server stopped", "addr", d.cfg.ControlAddr, "error", err)
		}
	}()
	d.log.Info("control server listening", "addr", d.cfg.ControlAddr)
}

// RunnerSet is the production Executor: one probe.Runner per TLS mode, all
// sharing a single omnislash Dialer and therefore one pool.
type RunnerSet struct {
	None   *probe.Runner
	H1     *probe.Runner
	H2     *probe.Runner
	dialer *omnislash.Dialer

	warmMu sync.Mutex
	warmer *omnislash.TunnelWarmer
}

// NewRunnerSet builds the three runners from one dialer.
func NewRunnerSet(d *omnislash.Dialer) *RunnerSet {
	return &RunnerSet{None: probe.NewRunner(d), H1: probe.NewRunner(d), H2: probe.NewRunner(d), dialer: d}
}

// RetriesTransport marks the production executor as the owner of transport
// retries. Runner already rotates to a fresh healthy proxy on proxy-only
// failures; full-auto must not stack a second retry loop on top of it.
func (s *RunnerSet) RetriesTransport() bool { return s != nil }

// WaitForProxy implements the daemon's graceful-degradation hook.
func (s *RunnerSet) WaitForProxy(ctx context.Context) error {
	if s == nil || s.dialer == nil {
		return nil
	}
	return s.dialer.WaitForProxy(ctx)
}

// TargetCooling implements the daemon's per-target pause hook.
func (s *RunnerSet) TargetCooling(host string) (time.Time, bool) {
	if s == nil || s.dialer == nil {
		return time.Time{}, false
	}
	return s.dialer.TargetCooling(host)
}

// EnableTunnelWarmer opts TLS runners into a shared tunnel reserve for one
// active target. addr must be host:port and sni must be the original hostname;
// keeping them separate is what makes resolve_locally safe. The warmer is
// stopped by cancelling ctx and its sockets are closed by CloseTunnelWarmer.
func (s *RunnerSet) EnableTunnelWarmer(ctx context.Context, addr, sni string, tlsCfg *tls.Config) error {
	if s == nil || s.dialer == nil || s.H1 == nil || s.H2 == nil {
		return errors.New("daemon: runner set has no TLS runners")
	}
	s.warmMu.Lock()
	defer s.warmMu.Unlock()
	if s.warmer == nil {
		s.warmer = omnislash.NewTunnelWarmer(s.dialer, 0, 0)
	}
	s.warmer.SetTLSConfig(tlsCfg)
	s.H1.Warmer = s.warmer
	s.H2.Warmer = s.warmer
	s.warmer.Start(ctx, addr, sni)
	return nil
}

// CloseTunnelWarmer releases every warmed socket. Calling it is safe even when
// warming was never enabled.
func (s *RunnerSet) CloseTunnelWarmer() {
	if s == nil {
		return
	}
	s.warmMu.Lock()
	w := s.warmer
	s.warmer = nil
	s.warmMu.Unlock()
	if w != nil {
		w.Close()
	}
}

// SetLimits applies the transport config's probe section to every TLS mode.
// The fixed race deadline is passed separately and is never derived from a
// per-job timeout.
func (s *RunnerSet) SetLimits(cfg omnislash.ProbeConfig) {
	if s == nil {
		return
	}
	for _, r := range []*probe.Runner{s.None, s.H1, s.H2} {
		if r != nil {
			r.SetLimits(cfg.MaxResponseBytes, cfg.ReadTimeout.Std(), cfg.RaceReadTimeout.Std())
		}
	}
}

// SetMutationPolicy applies the same scoped policy to every TLS mode. A policy
// without a scope guard is rejected by Runner, so all three modes fail closed.
func (s *RunnerSet) SetMutationPolicy(p *probe.MutationPolicy) error {
	if s == nil {
		return errors.New("daemon: nil runner set")
	}
	var errs []error
	for _, r := range []*probe.Runner{s.None, s.H1, s.H2} {
		if r != nil {
			errs = append(errs, r.SetMutationPolicy(p))
		}
	}
	return errors.Join(errs...)
}

// Run implements Executor.
func (s *RunnerSet) runH3(ctx context.Context, target probe.Target, p *probe.H3CLProbe) (*probe.Result, error) {
	if s == nil || s.dialer == nil {
		return nil, errors.New("daemon: no dialer for h3")
	}
	if !s.dialer.SupportsUDP() {
		return nil, probe.ErrNoUDPProxy
	}
	session, err := s.dialer.NewUDPSession(2 * time.Minute)
	if err != nil {
		if errors.Is(err, omnislash.ErrNoUDPProxy) {
			return nil, probe.ErrNoUDPProxy
		}
		return nil, err
	}
	defer session.Close()
	pr := session.Proxy()
	if pr == nil || !pr.SupportsUDP() {
		return nil, probe.ErrNoUDPProxy
	}
	res, err := p.ExecutePacket(ctx, target, session)
	if res != nil {
		probe.RecordTargetSafety(s.dialer, target, pr, res)
		exitIP := pr.EgressIP()
		res.Attribution = probe.Attribution{Proxy: pr.Label(), ExitIP: exitIP, Verified: exitIP != ""}
	}
	return res, err
}

// Confirm re-runs a probe on a different SniperTier exit. It is called only
// for high-confidence findings, so a missing sniper reserve never changes a
// normal attempt. ErrNoSniper means "cannot confirm on a second exit", not a
// proxy failure.
func (s *RunnerSet) Confirm(ctx context.Context, target probe.Target, p probe.Probe, tlsMode, primaryLabel string) (*probe.Result, error) {
	if s == nil || s.dialer == nil || p == nil {
		return nil, errors.New("daemon: no cross-exit confirmer")
	}
	var exclude []*omnislash.Proxy
	if pr, ok := s.dialer.ProxyByLabel(primaryLabel); ok {
		exclude = append(exclude, pr)
	}
	if hp, ok := p.(*probe.H3CLProbe); ok {
		session, err := s.dialer.NewSniperUDPSessionExcluding(2*time.Minute, exclude)
		if err != nil {
			return nil, err
		}
		defer session.Close()
		pr := session.Proxy()
		if pr == nil || !pr.SupportsUDP() {
			return nil, omnislash.ErrNoSniper
		}
		res, err := hp.ExecutePacket(ctx, target, session)
		if res != nil {
			probe.RecordTargetSafety(s.dialer, target, pr, res)
			exitIP := pr.EgressIP()
			res.Attribution = probe.Attribution{Proxy: pr.Label(), ExitIP: exitIP, Verified: exitIP != ""}
		}
		return res, err
	}
	r := s.runnerFor(tlsMode)
	if r == nil {
		return nil, errors.New("daemon: no runner for tls mode")
	}
	clone := *r
	clone.SniperOnly = true
	clone.ProxyRetries = -1
	return clone.Run(ctx, target, p)
}

func (s *RunnerSet) runnerFor(tlsMode string) *probe.Runner {
	switch tlsMode {
	case "none":
		return s.None
	case "h2":
		return s.H2
	default:
		return s.H1
	}
}

func (s *RunnerSet) Run(ctx context.Context, target probe.Target, p probe.Probe, tlsMode string) (*probe.Result, error) {
	if hp, ok := p.(*probe.H3CLProbe); ok {
		return s.runH3(ctx, target, hp)
	}
	switch tlsMode {
	case "none":
		return s.None.Run(ctx, target, p)
	case "h2":
		return s.H2.Run(ctx, target, p)
	default:
		return s.H1.Run(ctx, target, p)
	}
}
