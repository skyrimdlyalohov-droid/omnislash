// Command omnislashd runs probe jobs as a daemon.
//
// It loads an omnislash transport config, a scheduler config and, for every
// attempt, executes one probe through a pinned session. The daemon never dials
// a target itself: the probes own the request bytes, omnislash owns the socket.
//
//	omnislashd -config examples/daemon/daemon.json
//	omnislashd -config examples/daemon/daemon.json -once
//	omnislashd -config examples/daemon/daemon.json -job lab-clte-gpost
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/daemon"
	"github.com/skyrimdlyalohov-droid/omnislash/playbook"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

var version = "0.1.0"

// notifyContext is the signal-aware context constructor used by run(). Tests
// override it to exercise the shutdown path without sending OS signals.
var notifyContext = signal.NotifyContext

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// options is the parsed command line. It is a plain struct so flag parsing and
// validation can be exercised without spawning the daemon.
type options struct {
	configPath    string
	once          bool
	jobName       string
	jobPrefix     string
	logLevel      string
	versionOut    bool
	onlineFlag    string
	orchestrator  bool
	fullAuto      bool
	forceImpact   bool
	playbookPaths []string
}

// parseOptions binds a fresh FlagSet to opts so tests can call it repeatedly
// without touching the global flag.CommandLine.
func parseOptions(args []string) (*options, error) {
	opts := &options{}
	fs := flag.NewFlagSet("omnislashd", flag.ContinueOnError)
	fs.StringVar(&opts.configPath, "config", "", "daemon config file")
	fs.BoolVar(&opts.once, "once", false, "run every job once and exit")
	fs.StringVar(&opts.jobName, "job", "", "run only this job once and exit")
	fs.StringVar(&opts.jobPrefix, "job-prefix", "", "run all jobs whose names start with this prefix, sequentially, then exit")
	fs.StringVar(&opts.logLevel, "log-level", "info", "debug|info|warn|error")
	fs.BoolVar(&opts.versionOut, "version", false, "print version")
	fs.StringVar(&opts.onlineFlag, "online-learning", "", "override config online_learning (true|false)")
	fs.BoolVar(&opts.orchestrator, "orchestrator", false, "enable the top-level Go FSM / Thompson orchestrator")
	fs.BoolVar(&opts.fullAuto, "full-auto", false, "run the safety-gated recon -> learn -> controlled attack pipeline")
	fs.BoolVar(&opts.forceImpact, "force-impact", false, "allow full-auto escalation to impact paths such as /pay or /admin")
	fs.Func("playbook", "curated playbook case JSON; seeds experience with a provenance-tagged prior (repeatable)", func(path string) error {
		opts.playbookPaths = append(opts.playbookPaths, path)
		return nil
	})
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return opts, nil
}

// validate enforces the mutually exclusive run modes before any socket opens.
func (o *options) validate() error {
	if o.configPath == "" {
		return errors.New("omnislashd: -config is required")
	}
	if o.fullAuto && (o.jobName != "" || o.once || o.jobPrefix != "") {
		return errors.New("omnislashd: -full-auto cannot be combined with -job, -job-prefix or -once")
	}
	oneShot := 0
	for _, set := range []bool{o.jobName != "", o.jobPrefix != "", o.once} {
		if set {
			oneShot++
		}
	}
	if oneShot > 1 {
		return errors.New("omnislashd: choose exactly one of -job, -job-prefix or -once")
	}
	if o.forceImpact && !o.fullAuto {
		return errors.New("omnislashd: -force-impact requires -full-auto")
	}
	return nil
}

// applyOnlineFlag overrides cfg.OnlineLearning from -online-learning. A value
// that is not a bool is rejected rather than silently ignored.
func applyOnlineFlag(cfg *daemon.Config, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	enabled, err := strconv.ParseBool(value)
	if err != nil {
		return fmt.Errorf("omnislashd: invalid -online-learning value %q: %w", value, err)
	}
	cfg.OnlineLearning = &enabled
	return nil
}

func run() error {
	opts, err := parseOptions(os.Args[1:])
	if err != nil {
		return err
	}
	if opts.versionOut {
		fmt.Println("omnislashd", version)
		return nil
	}
	if err := opts.validate(); err != nil {
		return err
	}

	logger := newLogger(opts.logLevel)
	ctx, stop := notifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := daemon.LoadConfig(opts.configPath)
	if err != nil {
		return err
	}
	if opts.fullAuto {
		cfg.FullAuto.Enabled = true
	}
	if opts.forceImpact {
		cfg.FullAuto.ForceImpact = true
	}
	if err := applyOnlineFlag(cfg, opts.onlineFlag); err != nil {
		return err
	}
	transport, err := omnislash.LoadConfig(cfg.OmnislashConfig)
	if err != nil {
		return fmt.Errorf("omnislashd: transport config: %w", err)
	}
	var proxies []*omnislash.Proxy
	if cfg.Proxies != "" {
		proxies, err = omnislash.LoadProxyFile(cfg.Proxies, transport.DefaultScheme)
		if err != nil {
			return fmt.Errorf("omnislashd: proxies: %w", err)
		}
	}
	// A file is external input. In strict tier the daemon runs the same
	// validation/admission funnel as the scraper before any probe can use it.
	if len(proxies) > 0 && transport.TrustTier == omnislash.TrustTierStrict {
		validation := transport.Scraper.Validation
		if !validation.Enabled {
			return errors.New("omnislashd: strict tier refuses file-loaded proxies without scraper.validation")
		}
		validator, err := omnislash.NewValidatorForTier(validation, transport.TrustTier, logger)
		if err != nil {
			return fmt.Errorf("omnislashd: validator: %w", err)
		}
		logger.Info("admitting file-loaded proxies",
			"candidates", len(proxies), "concurrency", validation.Concurrency)
		accepted, rejected := validator.ValidateBatch(
			ctx, proxies,
			validation.Concurrency, validation.Timeout.Std(), logger,
		)
		logger.Info("file proxy admission finished", "accepted", len(accepted), "rejected", rejected)
		proxies = accepted
		if len(proxies) == 0 && !transport.AllowDirect {
			return omnislash.ErrNoProxies
		}
	}
	pool, err := omnislash.NewPool(transport, proxies, logger)
	if err != nil {
		return fmt.Errorf("omnislashd: pool: %w", err)
	}
	dialer := omnislash.NewDialer(pool, logger)
	runners := daemon.NewRunnerSet(dialer)
	runners.SetLimits(transport.Probe)
	runners.H1.TLS = &tls.Config{NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12, InsecureSkipVerify: transport.HTTP.TLSSkipVerify}
	runners.H2.TLS = &tls.Config{NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12, InsecureSkipVerify: transport.HTTP.TLSSkipVerify}

	audit, closeAudit, err := openAudit(cfg.LogFile)
	if err != nil {
		return err
	}
	defer closeAudit()

	d, err := daemon.New(cfg, runners, logger, audit)
	if err != nil {
		return err
	}
	ui := omnislash.UIOptions{
		Config:        transport,
		Pool:          pool,
		Scope:         pool.Scope(),
		ConfigPath:    cfg.OmnislashConfig,
		TDASummary:    d.LatestTDA,
		MathTelemetry: d.LatestMath,
		MathRoutes:    d.LatestMathRoutes,
		ModelStatus:   d.ModelStatus,
	}
	ui.CaidoPush = omnislash.NewCaidoPushClient(ui)
	if cfg.LogFile != "" {
		ui.AuditPaths = []string{cfg.LogFile}
	}
	d.SetUI(ui)
	if opts.orchestrator {
		d.EnableOrchestrator()
		logger.Info("top-level orchestrator enabled", "beta_source", cfg.OnlinePaths.WeightsPath)
	}
	for _, path := range opts.playbookPaths {
		caseFile, err := playbook.Load(path)
		if err != nil {
			return err
		}
		d.Learn(caseFile.Seeds())
		logger.Info("playbook loaded", "path", path, "id", caseFile.ID, "provenance", caseFile.Provenance.Kind)
	}

	// Resolve the run's unique hosts before the first job gets a context. A
	// cold resolver used to consume the probe's own timeout and cancel four
	// routes before any bytes were written. SOCKS5-only pools skip this step:
	// their proxy resolves names remotely.
	prefetch := d.PrefetchDNS(ctx, transport, proxies, ui.Scope)
	logger.Info("DNS prefetch finished", "hosts", prefetch.Hosts, "warmed", prefetch.Warmed,
		"failed", len(prefetch.Failed), "skipped", prefetch.Skipped)

	// Warm the exit pool before any heavy probe. Without this sweep a stale
	// proxy file turns the first gadget/differential job into an i/o timeout
	// instead of a target response, and the run never reaches the targets.
	if transport.Health.Enabled {
		checker, err := omnislash.NewHealthChecker(pool, dialer, logger)
		if err != nil {
			return err
		}
		if transport.Health.StartupCheck {
			sctx := ctx
			cancel := func() {}
			if wait := transport.Health.StartupWait.Std(); wait > 0 {
				sctx, cancel = context.WithTimeout(ctx, wait)
			}
			summary := checker.CheckAll(sctx)
			cancel()
			logger.Info("startup proxy check finished",
				"checked", summary.Checked, "healthy", summary.Healthy, "failed", summary.Failed,
				"duration", summary.FinishedAt.Sub(summary.StartedAt).Round(time.Millisecond))
			if len(proxies) > 0 && summary.Healthy == 0 {
				return errors.New("omnislashd: no healthy proxies after startup check; refresh the pool before the active run")
			}
		}
		go checker.RunPeriodic(ctx)
	}

	if transport.Safety.Deception.Enabled && transport.Safety.Deception.SemanticService {
		semantic, err := omnislash.StartSemanticService(ctx, transport.Safety.Deception.SemanticAddr, ".", logger)
		if err != nil {
			if transport.Safety.Deception.SemanticRequired {
				pool.Audit().Log(omnislash.AuditEvent{
					Kind:               "deception",
					Reason:             "deception_uncertain",
					DeceptionUncertain: true,
				})
				return fmt.Errorf("semantic skeleton service is required: %w", err)
			}
			logger.Warn("semantic skeleton service did not start; NCD will use raw samples", "error", err)
		} else {
			defer semantic.Close()
			logger.Info("semantic skeleton service started", "addr", transport.Safety.Deception.SemanticAddr)
		}
	}

	if opts.fullAuto {
		if err := d.EnableFullAuto(); err != nil {
			return err
		}
		results, err := d.RunFullAuto(ctx)
		emitFullAuto(results, d.CaidoPushes(), d.LatestMath(), d.LatestMathRoutes())
		if err != nil {
			return err
		}
		return nil
	}

	if opts.jobPrefix != "" {
		outcomes, err := d.RunJobPrefix(ctx, opts.jobPrefix)
		if err != nil {
			return err
		}
		emit(outcomes, d.LatestMath(), d.LatestMathRoutes())
		fmt.Fprint(os.Stderr, formatJobPrefixSummary(outcomes))
		for _, out := range outcomes {
			if !out.Success {
				return fmt.Errorf("job %s did not reach its goal", out.Job)
			}
		}
		return nil
	}

	if opts.jobName != "" || opts.once {
		var outcomes []daemon.Outcome
		if opts.jobName != "" {
			out, err := d.RunJob(ctx, opts.jobName)
			if err != nil {
				return err
			}
			outcomes = []daemon.Outcome{out}
		} else {
			outcomes = d.RunOnce(ctx)
		}
		emit(outcomes, d.LatestMath(), d.LatestMathRoutes())
		for _, out := range outcomes {
			if !out.Success {
				return fmt.Errorf("job %s did not reach its goal", out.Job)
			}
		}
		return nil
	}

	logger.Info("daemon starting", "version", version, "jobs", len(cfg.Jobs), "control", cfg.ControlAddr)
	return d.Run(ctx)
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		l = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

func openAudit(path string) (*os.File, func(), error) {
	if path == "" {
		return nil, func() {}, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, nil, fmt.Errorf("omnislashd: open audit log: %w", err)
	}
	return f, func() { _ = f.Close() }, nil
}

// emit prints a compact view of every outcome. The full evidence is in the
// audit log; this is the operator-facing summary.
func emit(outcomes []daemon.Outcome, mathReport *omnislash.MathTelemetry,
	mathRoutes map[string]*omnislash.MathTelemetry) {
	type view struct {
		Job         string            `json:"job"`
		Success     bool              `json:"success"`
		Error       string            `json:"error,omitempty"`
		DurationMS  float64           `json:"duration_ms,omitempty"`
		Attribution probe.Attribution `json:"attribution"`
		Findings    []probe.Finding   `json:"findings,omitempty"`
		Statuses    []int             `json:"statuses,omitempty"`
		Exchanges   int               `json:"writes,omitempty"`
		Responses   int               `json:"responses,omitempty"`
	}
	out := make([]view, 0, len(outcomes))
	for _, o := range outcomes {
		v := view{Job: o.Job, Success: o.Success}
		if o.Err != nil {
			v.Error = o.Err.Error()
		}
		if r := o.Result; r != nil {
			v.DurationMS = float64(r.Duration.Microseconds()) / 1000
			v.Attribution = r.Attribution
			v.Findings = r.Findings
			v.Exchanges = len(r.Exchanges)
			v.Responses = len(r.Responses)
			for _, resp := range r.Responses {
				v.Statuses = append(v.Statuses, resp.Status)
			}
		}
		out = append(out, v)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
	fmt.Fprint(os.Stderr, formatMathAuditSummary(mathReport, mathRoutes))
}

// emitFullAuto prints the machine-readable verdicts on stdout and a compact,
// significant-events-only table on stderr. A result in
// AWAITING_HUMAN_VERIFICATION is a stop condition, not an escalation.
func emitFullAuto(results []daemon.FullAutoResult, pushes []daemon.CaidoPushEvent,
	mathReport *omnislash.MathTelemetry, mathRoutes map[string]*omnislash.MathTelemetry) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(results)
	fmt.Fprint(os.Stderr, formatFullAutoSummary(results, pushes, os.Getenv("CAIDO_PAT") != ""))
	fmt.Fprint(os.Stderr, formatMathAuditSummary(mathReport, mathRoutes))
}
