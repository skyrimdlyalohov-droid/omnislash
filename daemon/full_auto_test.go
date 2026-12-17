package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

type fullAutoExec struct {
	mu                sync.Mutex
	names             []string
	reconStatus       int
	reconErr          error
	reconErrAfter     int
	reconCalls        int
	fuzzClean         bool
	gadgetFinding     *probe.Finding
	transportFailures int
	fuzzFailures      int
	smuggleFailures   int
}

type fullAutoTestTimeout struct{}

func (fullAutoTestTimeout) Error() string   { return "read tcp 127.0.0.1:443: i/o timeout" }
func (fullAutoTestTimeout) Timeout() bool   { return true }
func (fullAutoTestTimeout) Temporary() bool { return true }

func (f *fullAutoExec) Run(_ context.Context, target probe.Target, p probe.Probe, _ string) (*probe.Result, error) {
	f.mu.Lock()
	f.names = append(f.names, p.Name())
	if p.Name() == "fullauto/recon" {
		f.reconCalls++
	}
	if f.transportFailures > 0 {
		f.transportFailures--
		f.mu.Unlock()
		return nil, fullAutoTestTimeout{}
	}
	if p.Name() == "differential-fuzz" && f.fuzzFailures > 0 {
		f.fuzzFailures--
		f.mu.Unlock()
		return nil, fullAutoTestTimeout{}
	}
	if strings.HasPrefix(p.Name(), "smuggl") && f.smuggleFailures > 0 {
		f.smuggleFailures--
		f.mu.Unlock()
		return nil, fullAutoTestTimeout{}
	}
	f.mu.Unlock()
	if strings.HasPrefix(p.Name(), "gadget/") && f.gadgetFinding != nil {
		return &probe.Result{
			Probe:     p.Name(),
			Target:    target.Addr,
			Duration:  5 * time.Millisecond,
			Findings:  []probe.Finding{*f.gadgetFinding},
			Responses: []probe.Response{{Seq: 1, Status: 301, Body: "ok"}},
			Exchanges: []probe.Exchange{{Seq: 1, Raw: "GET / HTTP/1.1\r\nHost: " + target.HostHeader() + "\r\n\r\n"}},
		}, nil
	}
	switch p.Name() {
	case "fullauto/recon":
		f.mu.Lock()
		after := f.reconErrAfter
		n := f.reconCalls
		f.mu.Unlock()
		// reconErrAfter lets a test pass the forced deception baseline
		// (reconCalls <= reconErrAfter succeed cleanly) and fail only once
		// the recon loop itself runs, so the D gate in recon() — not the
		// one in deceptionRequest — is exercised.
		fail := f.reconErr != nil && n > after
		status := f.reconStatus
		if f.reconErr != nil && !fail {
			status = 200
		}
		if status == 0 {
			status = 200
		}
		body := "ok"
		raw := fmt.Sprintf("HTTP/1.1 %d OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n%s", status, len(body), body)
		res := &probe.Result{
			Probe:     p.Name(),
			Target:    target.Addr,
			Duration:  5 * time.Millisecond,
			Responses: []probe.Response{{Seq: 1, Status: status, Body: body, Raw: raw, Framing: "content-length", Headers: []probe.Header{{Key: "Content-Type", Value: "text/html"}}}},
			Exchanges: []probe.Exchange{{Seq: 1, Raw: "GET " + target.RequestPath() + " HTTP/1.1\r\nHost: " + target.HostHeader() + "\r\n\r\n"}},
		}
		if fail {
			return res, f.reconErr
		}
		return res, nil
	case "differential-fuzz":
		raw := "GET /?x=1 HTTP/1.1\r\nHost: lab.test\r\nTransfer-Encoding: chunked\r\n\r\n1;omnislash=1\r\nX\r\n0\r\n\r\n"
		res := &probe.Result{
			Probe:     p.Name(),
			Target:    target.Addr,
			Duration:  5 * time.Millisecond,
			Responses: []probe.Response{{Seq: 1, Status: 200, Body: "ok", Raw: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"}},
			Exchanges: []probe.Exchange{{Seq: 1, Raw: raw}},
		}
		if !f.fuzzClean {
			res.ParserDivergence = string(probe.FEClosedBEWaiting)
			// Victim-stage evidence is mandatory for a confirmed desync
			// (arbiter ruling): fullAutoFinding must see it before parking the
			// pipeline at AWAITING_HUMAN_VERIFICATION.
			res.Findings = []probe.Finding{
				{Kind: "canary_echo", Confidence: probe.ConfidenceHigh, Detail: "a response carried the smuggled request marker"},
				{Kind: "desync_confirmed", Confidence: probe.ConfidenceHigh, Detail: "test finding"},
			}
		}
		return res, nil
	case "smuggle", "smuggle/cl.te", "smuggling/cl.te":
		return &probe.Result{
			Probe:     p.Name(),
			Target:    target.Addr,
			Duration:  5 * time.Millisecond,
			Responses: []probe.Response{{Seq: 1, Status: 200, Body: "ok", Raw: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"}},
			Exchanges: []probe.Exchange{{Seq: 1, Raw: "GET / HTTP/1.1\r\nHost: " + target.HostHeader() + "\r\n\r\n"}},
		}, nil
	default:
		return nil, fmt.Errorf("unexpected probe %s", p.Name())
	}
}

func (f *fullAutoExec) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.names...)
}

type fullAutoTestScope struct{ enabled bool }

func (s fullAutoTestScope) Enabled() bool { return s.enabled }

func (s fullAutoTestScope) CheckTarget(_ context.Context, target string) (string, error) {
	return target, nil
}

type countingImpact struct{ calls int }

func (c *countingImpact) Validate(context.Context, probe.Finding, []byte) error {
	c.calls++
	return nil
}

func fullAutoTestConfig(t *testing.T, exec Executor) (*Daemon, *bytes.Buffer, *countingImpact) {
	t.Helper()
	cfg := testConfig(testJob())
	cfg.FullAuto = FullAutoConfig{
		Enabled:            true,
		Endpoints:          []string{"/"},
		TLS:                "h1",
		Pairs:              1,
		BaselineSamples:    2,
		RateLimit:          omnislash.Duration(-1), // test only: no pacing
		WAFCooldown:        omnislash.Duration(5 * time.Minute),
		StopStatuses:       []int{429, 503},
		BlockStatuses:      []int{403},
		BlockThreshold:     1,
		ImpactPaths:        []string{"/pay", "/admin"},
		PoCDir:             t.TempDir(),
		Timeout:            omnislash.Duration(time.Second),
		Idle:               omnislash.Duration(10 * time.Millisecond),
		MutationCandidates: []string{"chunk_extensions", "boundary_shift"},
		SmuggleVariants:    []string{string(probe.VariantCLTE)},
	}
	audit := &bytes.Buffer{}
	d, err := New(cfg, exec, nil, audit)
	if err != nil {
		t.Fatal(err)
	}
	d.SetUI(omnislash.UIOptions{Config: &omnislash.Config{
		Scope: omnislash.ScopeConfig{
			Enabled:      true,
			AllowHosts:   []string{"lab.test"},
			AllowPrivate: false,
		},
		AllowDirect: false,
	}})
	d.SetFullAutoScope(fullAutoTestScope{enabled: true})
	impact := &countingImpact{}
	d.SetImpactValidator(impact)
	return d, audit, impact
}

// TestFullAutoStopsOnFindingAndAwaitsHumanVerification is the safety contract:
// a confirmed desync ends the pipeline, the PoC is persisted, and no impact
// validator runs until a human supplies --force-impact.
func TestFullAutoStopsOnFindingAndAwaitsHumanVerification(t *testing.T) {
	exec := &fullAutoExec{}
	d, audit, impact := fullAutoTestConfig(t, exec)

	res, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"})
	if err != nil {
		t.Fatalf("pipeline error: %v", err)
	}
	if res.State != StateAwaitingHumanVerification {
		t.Fatalf("state = %s, want %s", res.State, StateAwaitingHumanVerification)
	}
	if res.Finding == nil || res.Finding.Kind != "desync_confirmed" {
		t.Fatalf("finding = %+v, want desync_confirmed", res.Finding)
	}
	if res.POCB64 == "" || res.POCRaw == "" || res.POCPath == "" {
		t.Fatalf("PoC not persisted: b64=%q raw=%q path=%q", res.POCB64, res.POCRaw, res.POCPath)
	}
	if impact.calls != 0 {
		t.Fatalf("impact validator calls = %d, want 0 without --force-impact", impact.calls)
	}
	if got := d.orchestrator.State(); got != StateAwaitingHumanVerification {
		t.Fatalf("orchestrator state = %s, want %s", got, StateAwaitingHumanVerification)
	}
	if got := d.orchestrator.Phase(); got == PhaseConfirmed {
		t.Fatalf("FSM phase = %s; a finding must not be auto-confirmed", got)
	}

	calls := exec.calls()
	want := []string{"fullauto/recon", "fullauto/recon", "fullauto/recon", "fullauto/recon", "differential-fuzz", "gadget/binary-search"}
	if strings.Join(calls, ",") != strings.Join(want, ",") {
		t.Fatalf("probe calls = %v, want %v (two baseline GETs, two endpoint GETs, differential-fuzz, then the chained gadget stage; smuggling must not run after a finding)", calls, want)
	}

	lines := strings.Split(strings.TrimSpace(audit.String()), "\n")
	var found bool
	for _, line := range lines {
		if !strings.Contains(line, `"orchestrator_state":"AWAITING_HUMAN_VERIFICATION"`) {
			continue
		}
		if !strings.Contains(line, `"poc_b64"`) {
			// The orchestrator also emits its own AWAITING transition; the
			// full-auto event is the one that carries the saved PoC.
			continue
		}
		found = true
		var ev FullAutoEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("bad full-auto JSONL: %v", err)
		}
		if ev.POCB64 == "" || ev.POCRaw == "" || ev.POCPath == "" {
			t.Fatalf("AWAITING event lost the PoC: %+v", ev)
		}
	}
	if !found {
		t.Fatalf("audit has no AWAITING_HUMAN_VERIFICATION line:\n%s", audit.String())
	}
}

// TestFullAutoStandaloneGadgetStageRunsBeforeDesync proves mode B is reachable
// on a live target that never produced a parser divergence.
func TestFullAutoStandaloneGadgetStageRunsBeforeDesync(t *testing.T) {
	exec := &fullAutoExec{
		fuzzClean: true,
		gadgetFinding: &probe.Finding{
			Kind:       "cache_poisoned",
			Confidence: probe.ConfidenceHigh,
			Detail:     "canary retained on clean GET",
		},
	}
	d, _, _ := fullAutoTestConfig(t, exec)
	d.cfg.FullAuto.GadgetMode = "standalone"
	d.cfg.FullAuto.GadgetHeaders = []string{"X-Original-URL"}

	res, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	if res.State != StateAwaitingHumanVerification || res.Finding == nil || res.Finding.Kind != "cache_poisoned" {
		t.Fatalf("result = %+v, want a confirmed cache gadget", res)
	}
	calls := exec.calls()
	joined := strings.Join(calls, ",")
	if !strings.Contains(joined, "gadget/unkeyed-cache") {
		t.Fatalf("standalone gadget stage was skipped: %v", calls)
	}
	if strings.Contains(joined, "smuggle") {
		t.Fatalf("smuggling ran after a confirmed gadget: %v", calls)
	}
}

func TestFullAutoRefusesPrivateLiteralBeforeDial(t *testing.T) {
	exec := &fullAutoExec{}
	d, _, _ := fullAutoTestConfig(t, exec)

	res, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "10.0.0.1:443", Host: "10.0.0.1", Path: "/"})
	if err == nil || !strings.Contains(err.Error(), "private address") {
		t.Fatalf("error = %v, want private-address refusal", err)
	}
	if res.State != StateBlocked {
		t.Fatalf("state = %s, want %s", res.State, StateBlocked)
	}
	if calls := exec.calls(); len(calls) != 0 {
		t.Fatalf("private target reached the executor: %v", calls)
	}
}

func TestFullAutoCooldownStopsAndSkipsNextRun(t *testing.T) {
	exec := &fullAutoExec{reconStatus: 429}
	d, audit, _ := fullAutoTestConfig(t, exec)

	res, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"})
	if err == nil || !strings.Contains(err.Error(), "cooling") {
		t.Fatalf("error = %v, want WAF cooldown", err)
	}
	if res.State != StateCooldown {
		t.Fatalf("state = %s, want %s", res.State, StateCooldown)
	}
	first := exec.calls()
	if len(first) != 1 {
		t.Fatalf("probe calls = %v, want one recon GET", first)
	}
	if !strings.Contains(audit.String(), `"orchestrator_state":"COOLDOWN"`) {
		t.Fatalf("audit has no COOLDOWN line:\n%s", audit.String())
	}

	if _, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"}); err == nil {
		t.Fatal("second run during cooldown returned nil error")
	}
	if calls := exec.calls(); len(calls) != len(first) {
		t.Fatalf("cooldown sent another probe: %v", calls)
	}
}

func TestFullAutoImpactPathRequiresForceFlag(t *testing.T) {
	exec := &fullAutoExec{}
	d, _, _ := fullAutoTestConfig(t, exec)

	res, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "lab.test:443", Host: "lab.test", Path: "/admin"})
	if err == nil || !strings.Contains(err.Error(), "force-impact") {
		t.Fatalf("error = %v, want impact refusal", err)
	}
	if res.State != StateBlocked {
		t.Fatalf("state = %s, want %s", res.State, StateBlocked)
	}
	if calls := exec.calls(); len(calls) != 0 {
		t.Fatalf("impact path reached the executor: %v", calls)
	}
}

// TestFullAutoRejectsPOSTOnlyMutationOutsideSafePaths is the mutation
// counterpart of the impact gate: a POST-emitting mutation may only run on an
// endpoint explicitly listed in safe_post_paths. Otherwise the pipeline stops
// before recon and no request is sent.
func TestFullAutoRejectsPOSTOnlyMutationOutsideSafePaths(t *testing.T) {
	exec := &fullAutoExec{}
	d, _, _ := fullAutoTestConfig(t, exec)
	d.cfg.FullAuto.MutationCandidates = []string{"cl_te_duplicate"}

	res, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"})
	if err == nil || !strings.Contains(err.Error(), "GET-only") {
		t.Fatalf("error = %v, want GET-only refusal", err)
	}
	if res.State != StateBlocked {
		t.Fatalf("state = %s, want %s", res.State, StateBlocked)
	}
	if calls := exec.calls(); len(calls) != 0 {
		t.Fatalf("POST-only mutation reached the executor: %v", calls)
	}
}

// TestFullAutoRefusesSessionBannedTarget proves a honeypot/tarpit ban from an
// earlier target is enforced before any new request, not only after recon.
func TestFullAutoRefusesSessionBannedTarget(t *testing.T) {
	exec := &fullAutoExec{}
	d, _, _ := fullAutoTestConfig(t, exec)
	rt, err := d.ensureFullAuto()
	if err != nil {
		t.Fatal(err)
	}
	rt.filter.BanTarget("lab.test", "/", "tarpit template", omnislash.DeceptionTarpit, time.Minute)

	res, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"})
	if err == nil || !strings.Contains(err.Error(), "tarpit") {
		t.Fatalf("error = %v, want session-ban refusal", err)
	}
	if res.State != StateBlocked {
		t.Fatalf("state = %s, want %s", res.State, StateBlocked)
	}
	if calls := exec.calls(); len(calls) != 0 {
		t.Fatalf("banned target reached the executor: %v", calls)
	}
}

// TestFullAutoRefusesDisabledScope proves the pipeline never degrades to an
// unchecked mode when scope.enabled is false.
func TestFullAutoRefusesDisabledScope(t *testing.T) {
	exec := &fullAutoExec{}
	d, _, _ := fullAutoTestConfig(t, exec)
	d.SetFullAutoScope(fullAutoTestScope{enabled: false})

	_, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"})
	if err == nil || !strings.Contains(err.Error(), "scope.enabled") {
		t.Fatalf("error = %v, want disabled-scope refusal", err)
	}
	if calls := exec.calls(); len(calls) != 0 {
		t.Fatalf("disabled scope reached the executor: %v", calls)
	}
}

func TestFullAutoTransportErrorClassification(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"net timeout", fullAutoTestTimeout{}, true},
		{"no response", errors.New("full-auto: differential-fuzz returned no response"), true},
		{"empty response", errors.New("recon: empty response"), true},
		{"connect timeout", errors.New("read CONNECT status: i/o timeout"), true},
		{"cancelled", context.Canceled, false},
		{"honeypot", fmt.Errorf("%w: tarpit", ErrFullAutoHoneypot), false},
		{"cooldown", fmt.Errorf("%w: status 429", ErrFullAutoCooldown), false},
		{"scope", ErrFullAutoScope, false},
		{"impact", ErrFullAutoImpact, false},
		{"pool exhausted", fmt.Errorf("probe: create session: %w (3 total, 1 excluded, 3 matched)", omnislash.ErrNoProxyAvailable), true},
		{"pool closed", fmt.Errorf("%w", omnislash.ErrPoolClosed), false},
		{"pool closed wrapped", fmt.Errorf("probe: create session: %w", omnislash.ErrPoolClosed), false},
		{"no sniper", omnislash.ErrNoSniper, false},
		{"banned by target status", fmt.Errorf("omnislash: all attempts failed: %w", errors.New("socks5://10.0.0.1:1080: banned with HTTP 429")), false},
		{"banned with HTTP 407", fmt.Errorf("omnislash: all attempts failed: %w", errors.New("socks5://10.0.0.2:1080: banned with HTTP 407")), true},
		{"banned with HTTP 429", fmt.Errorf("omnislash: all attempts failed: %w", errors.New("socks5://10.0.0.3:1080: banned with HTTP 429")), false},
		{"proxy label containing 407 with 503 status", errors.New("socks5://10.0.0.407:1080: banned with HTTP 503"), false},
		{"socks5 ruleset", fmt.Errorf("probe: dial for victim: probe: dial www.avito.ru:443: socks5://89.19.215.51:7687: socks5 CONNECT rejected: connection not allowed by ruleset"), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := fullAutoTransportError(tc.err); got != tc.want {
				t.Fatalf("fullAutoTransportError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestFullAutoFindingRequiresVictimEvidence locks the arbiter ruling: a plain
// FE_Closed_BE_Waiting exchange without victim-stage evidence must not be
// promoted to a confirmed desync and parked at AWAITING_HUMAN_VERIFICATION.
func TestFullAutoFindingRequiresVictimEvidence(t *testing.T) {
	base := probe.Result{
		ParserDivergence: string(probe.ParserFEClosedBEWaiting),
		Responses: []probe.Response{
			{Seq: 1, Status: 302},
			{Seq: 2, Status: 400, Headers: []probe.Header{{Key: "Connection", Value: "keep-alive"}}},
		},
	}

	signalOnly := base
	signalOnly.Findings = []probe.Finding{{Kind: "desync_signal", Confidence: probe.ConfidenceMedium}}
	if finding, ok := fullAutoFinding(&signalOnly); ok {
		t.Fatalf("fullAutoFinding = (%+v, true), want no finding for signal-only exchange", finding)
	}

	mediumConfirmed := base
	mediumConfirmed.Findings = []probe.Finding{
		{Kind: "canary_echo", Confidence: probe.ConfidenceHigh},
		{Kind: "desync_confirmed", Confidence: probe.ConfidenceMedium},
	}
	if finding, ok := fullAutoFinding(&mediumConfirmed); ok {
		t.Fatalf("fullAutoFinding = (%+v, true), want no finding for medium desync_confirmed", finding)
	}

	confirmed := base
	confirmed.Findings = []probe.Finding{
		{Kind: "canary_echo", Confidence: probe.ConfidenceHigh},
		{Kind: "desync_confirmed", Confidence: probe.ConfidenceHigh},
	}
	finding, ok := fullAutoFinding(&confirmed)
	if !ok || finding.Kind != "desync_confirmed" || finding.Confidence != probe.ConfidenceHigh {
		t.Fatalf("fullAutoFinding = (%+v, %v), want high desync_confirmed", finding, ok)
	}
}

// TestFullAutoUpgradeDesyncRequiresHighConfidence locks the arbiter ruling:
// upgrade_desync_confirmed follows the same confidence gate as
// desync_confirmed. A medium lead must not park the pipeline at
// AWAITING_HUMAN_VERIFICATION, and the scan keeps looking for a later
// high-confidence finding (continue, not return false).
func TestFullAutoUpgradeDesyncRequiresHighConfidence(t *testing.T) {
	base := probe.Result{
		Responses: []probe.Response{
			{Seq: 1, Status: 200, Headers: []probe.Header{{Key: "Content-Length", Value: "2"}}},
		},
	}

	mediumUpgrade := base
	mediumUpgrade.Findings = []probe.Finding{
		{Kind: "upgrade_desync_confirmed", Confidence: probe.ConfidenceMedium, Detail: "downgraded mid-flight"},
	}
	if finding, ok := fullAutoFinding(&mediumUpgrade); ok {
		t.Fatalf("fullAutoFinding = (%+v, true), want no finding for medium upgrade_desync_confirmed", finding)
	}

	// A later high-confidence finding must still win: the gate continues,
	// it does not bail out of the loop.
	leadThenHigh := base
	leadThenHigh.Findings = []probe.Finding{
		{Kind: "upgrade_desync_confirmed", Confidence: probe.ConfidenceMedium, Detail: "lead"},
		{Kind: "upgrade_desync_confirmed", Confidence: probe.ConfidenceHigh, Detail: "confirmed"},
		{Kind: "extra_response", Confidence: probe.ConfidenceHigh, Detail: "victim evidence"},
	}
	finding, ok := fullAutoFinding(&leadThenHigh)
	if !ok || finding.Kind != "upgrade_desync_confirmed" || finding.Confidence != probe.ConfidenceHigh {
		t.Fatalf("fullAutoFinding = (%+v, %v), want the high upgrade_desync_confirmed", finding, ok)
	}

	// High confidence without victim evidence must NOT park the pipeline:
	// FP class "high without victim" returns no finding (continue, not return false).
	highNoVictim := base
	highNoVictim.Findings = []probe.Finding{
		{Kind: "upgrade_desync_confirmed", Confidence: probe.ConfidenceHigh, Detail: "confirmed, no victim"},
	}
	if finding, ok := fullAutoFinding(&highNoVictim); ok {
		t.Fatalf("fullAutoFinding = (%+v, true), want no finding for high upgrade_desync_confirmed without victim evidence", finding)
	}

	// Same for desync_confirmed: high without victim → no finding.
	highDesyncNoVictim := base
	highDesyncNoVictim.Findings = []probe.Finding{
		{Kind: "desync_confirmed", Confidence: probe.ConfidenceHigh, Detail: "confirmed, no victim"},
	}
	if finding, ok := fullAutoFinding(&highDesyncNoVictim); ok {
		t.Fatalf("fullAutoFinding = (%+v, true), want no finding for high desync_confirmed without victim evidence", finding)
	}
}

func TestFullAutoTransportRetriesDefault(t *testing.T) {
	if got := (FullAutoConfig{}).withDefaults().TransportRetries; got != 2 {
		t.Fatalf("default transport_retries = %d, want 2", got)
	}
}

// TestFullAutoTransportFailureRetriesOnPooledProxy proves a timeout on one
// pooled path is retried instead of stopping the target as BLOCKED.
func TestFullAutoTransportFailureRetriesOnPooledProxy(t *testing.T) {
	exec := &fullAutoExec{transportFailures: 2}
	d, audit, _ := fullAutoTestConfig(t, exec)
	d.cfg.FullAuto.TransportRetries = 2

	res, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	if res.State != StateAwaitingHumanVerification {
		t.Fatalf("state = %s, want %s (reason %q)", res.State, StateAwaitingHumanVerification, res.Reason)
	}
	if res.Attempts < 5 {
		t.Fatalf("attempts = %d, want at least 5 (two recon retries)", res.Attempts)
	}
	if calls := exec.calls(); len(calls) < 4 {
		t.Fatalf("probe calls = %v, want recon retries plus attack", calls)
	}
	if strings.Contains(audit.String(), `"orchestrator_state":"TRANSPORT"`) {
		t.Fatalf("successful retry was recorded as transport exhaustion:\n%s", audit.String())
	}
}

// TestFullAutoTransportExhaustionIsNotBlocked keeps the fail-closed contract:
// after all retries the target is stopped with a transport verdict, never as
// a honeypot/WAF refusal and never with an impact path.
func TestFullAutoTransportExhaustionIsNotBlocked(t *testing.T) {
	exec := &fullAutoExec{transportFailures: 100}
	d, audit, impact := fullAutoTestConfig(t, exec)
	d.cfg.FullAuto.TransportRetries = 1

	res, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"})
	if err == nil || !errors.Is(err, ErrFullAutoTransport) {
		t.Fatalf("error = %v, want ErrFullAutoTransport", err)
	}
	if res.State != StateTransport {
		t.Fatalf("state = %s, want %s", res.State, StateTransport)
	}
	if calls := exec.calls(); len(calls) != 2 {
		t.Fatalf("probe calls = %v, want one attempt plus one retry", calls)
	}
	if impact.calls != 0 {
		t.Fatalf("transport failure reached the impact validator: %d calls", impact.calls)
	}
	if strings.Contains(audit.String(), `"orchestrator_state":"BLOCKED"`) {
		t.Fatalf("transport failure was recorded as BLOCKED:\n%s", audit.String())
	}
}

// reconTransportRetryingExec mirrors the production RunnerSet: it already
// rotates and retries proxy-only transport failures internally, so full-auto
// must not stack a second retry loop on top.
type reconTransportRetryingExec struct {
	*fullAutoExec
}

func (*reconTransportRetryingExec) RetriesTransport() bool { return true }

// TestFullAutoReconStatusWinsOverTransportError locks the arbiter symmetry
// ruling: when recon fails mid-flight with a transport error but a target
// status was already observed (here a 429), the target's own feedback wins.
// The run ends in cooldown instead of retrying or reporting TRANSPORT.
func TestFullAutoReconStatusWinsOverTransportError(t *testing.T) {
	exec := &reconTransportRetryingExec{fullAutoExec: &fullAutoExec{reconStatus: 429, reconErr: fullAutoTestTimeout{}}}
	d, _, _ := fullAutoTestConfig(t, exec)

	res, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"})
	if err == nil || !strings.Contains(err.Error(), "status 429") {
		t.Fatalf("error = %v, want WAF cooldown from the observed 429", err)
	}
	if strings.Contains(err.Error(), "i/o timeout") {
		t.Fatalf("transport error leaked through the recon gate: %v", err)
	}
	if res.State != StateCooldown {
		t.Fatalf("state = %s, want %s", res.State, StateCooldown)
	}
}

// TestFullAutoReconLoopStatusWinsOverTransportError covers the D gate in the
// recon loop itself: the forced deception baseline passes (reconErrAfter=2
// keeps the two baseline samples clean), then the first recon-loop GET
// observes 429 together with a transport error and the cooldown wins.
func TestFullAutoReconLoopStatusWinsOverTransportError(t *testing.T) {
	exec := &reconTransportRetryingExec{fullAutoExec: &fullAutoExec{reconStatus: 429, reconErr: fullAutoTestTimeout{}, reconErrAfter: 2}}
	d, _, _ := fullAutoTestConfig(t, exec)

	res, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"})
	if err == nil || !strings.HasPrefix(err.Error(), "recon /:") || !strings.Contains(err.Error(), "status 429") {
		t.Fatalf("error = %v, want cooldown from the recon-loop 429", err)
	}
	if strings.Contains(err.Error(), "i/o timeout") {
		t.Fatalf("transport error leaked through the recon gate: %v", err)
	}
	if res.State != StateCooldown {
		t.Fatalf("state = %s, want %s", res.State, StateCooldown)
	}
}

// TestFullAutoFuzzTransportFailureContinuesToSmuggle proves a transport-only
// differential-fuzz failure does not stop the target when recon already got a
// response: the smuggle stage still runs and a clean run reports feedback.
func TestFullAutoFuzzTransportFailureContinuesToSmuggle(t *testing.T) {
	exec := &fullAutoExec{fuzzClean: true, fuzzFailures: 3}
	d, audit, _ := fullAutoTestConfig(t, exec)

	res, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	if res.State != StateFeedback {
		t.Fatalf("state = %s, want %s (reason %q)", res.State, StateFeedback, res.Reason)
	}
	smuggleRan := false
	for _, c := range exec.calls() {
		if strings.HasPrefix(c, "smuggl") {
			smuggleRan = true
		}
	}
	if !smuggleRan {
		t.Fatalf("smuggle stage never ran after fuzz transport failure: calls=%v", exec.calls())
	}
	if strings.Contains(audit.String(), `"orchestrator_state":"BLOCKED"`) {
		t.Fatalf("fuzz transport failure was recorded as BLOCKED:\n%s", audit.String())
	}
}

// TestFullAutoAllTransportFailuresEndInTransport keeps the fail-closed state
// contract when the fuzz stage AND every smuggle variant hit transport errors:
// the target ends in TRANSPORT with ErrFullAutoTransport, never BLOCKED.
func TestFullAutoAllTransportFailuresEndInTransport(t *testing.T) {
	exec := &fullAutoExec{fuzzClean: true, fuzzFailures: 3, smuggleFailures: 99}
	d, _, _ := fullAutoTestConfig(t, exec)

	res, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"})
	if err == nil || !errors.Is(err, ErrFullAutoTransport) {
		t.Fatalf("error = %v, want ErrFullAutoTransport", err)
	}
	if res.State != StateTransport {
		t.Fatalf("state = %s, want %s", res.State, StateTransport)
	}
}

// TestFullAutoStateForErrorClassification documents the error-wrapping
// contract behind the state labels: raw "no response" errors are BLOCKED
// (legacy default), ErrFullAutoTransport is TRANSPORT.
func TestFullAutoStateForErrorClassification(t *testing.T) {
	run := &fullAutoRun{}
	if got := run.stateForError(errors.New("full-auto: differential-fuzz returned no response")); got != StateBlocked {
		t.Fatalf("raw no-response error state = %s, want %s", got, StateBlocked)
	}
	if got := run.stateForError(fmt.Errorf("%w: %v", ErrFullAutoTransport, errors.New("x"))); got != StateTransport {
		t.Fatalf("wrapped transport error state = %s, want %s", got, StateTransport)
	}
	if got := run.stateForError(fmt.Errorf("%w: status 429", ErrFullAutoCooldown)); got != StateCooldown {
		t.Fatalf("cooldown error state = %s, want %s", got, StateCooldown)
	}
}

func TestFullAutoRoutesKeepTheirPaths(t *testing.T) {
	d, _, _ := fullAutoTestConfig(t, &fullAutoExec{})
	d.cfg.FullAuto.Targets = []string{"legacy.lab.test:443"}
	d.cfg.FullAuto.Routes = []FullAutoRoute{
		{Addr: "lab.test:443", Path: "/api/v1"},
		{Addr: "lab.test:443", Host: "lab.test", Path: "graphql"},
		{Addr: "lab.test:443", Path: "/api/v1"}, // dedup
	}
	got := d.fullAutoTargets()
	want := []Target{
		{Addr: "lab.test:443", Host: "lab.test", Path: "/api/v1"},
		{Addr: "lab.test:443", Host: "lab.test", Path: "/graphql"},
	}
	if len(got) != len(want) {
		t.Fatalf("targets = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].Addr != want[i].Addr || got[i].Host != want[i].Host ||
			got[i].Path != want[i].Path || len(got[i].Headers) != 0 {
			t.Fatalf("targets[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestFocusedDaemonConfigIsValid(t *testing.T) {
	path := "../runs/active/daemon.focused.json"
	if _, err := os.Stat(path); err != nil {
		t.Skip("focused config is a local runtime artifact (runs/ is gitignored)")
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("focused config is invalid: %v", err)
	}
	if cfg.ControlAddr != "127.0.0.1:7781" || filepath.Base(cfg.LogFile) != "active-focused.jsonl" {
		t.Fatalf("wrong control plane: addr=%q log=%q", cfg.ControlAddr, cfg.LogFile)
	}
	if cfg.FullAuto.Pairs != 8 || cfg.FullAuto.BaselineSamples != 3 {
		t.Fatalf("wrong sample budget: pairs=%d baseline=%d", cfg.FullAuto.Pairs, cfg.FullAuto.BaselineSamples)
	}
	if !cfg.FullAuto.safePOST("/graphql") || cfg.FullAuto.SafePOSTBody != `{"query":"{__typename}"}` {
		t.Fatalf("safe POST profile missing: %+v", cfg.FullAuto)
	}
	if len(cfg.FullAuto.Routes) != 3 {
		t.Fatalf("focused config has %d routes, want 3", len(cfg.FullAuto.Routes))
	}
}

func TestFullAutoSafePOSTBodyOnlyOnAllowedPath(t *testing.T) {
	d, _, _ := fullAutoTestConfig(t, &fullAutoExec{})
	d.cfg.FullAuto.Routes = []FullAutoRoute{
		{Addr: "lab.test:443", Path: "/graphql"},
		{Addr: "lab.test:443", Path: "/v1/"},
	}
	d.cfg.FullAuto.SafePOSTPaths = []string{"/graphql"}
	d.cfg.FullAuto.SafePOSTBody = `{"query":"{__typename}"}`
	got := d.fullAutoTargets()
	if len(got) != 2 {
		t.Fatalf("targets = %+v", got)
	}
	if got[0].SafePOSTBody != `{"query":"{__typename}"}` {
		t.Fatalf("safe POST body missing on /graphql: %+v", got[0])
	}
	if got[1].SafePOSTBody != "" {
		t.Fatalf("safe POST body leaked to /v1/: %+v", got[1])
	}
}

// TestFullAutoRoutePathIsReconAndAudited proves an API path is not silently
// replaced by "/" during the baseline pass.
func TestFullAutoRoutePathIsReconAndAudited(t *testing.T) {
	exec := &fullAutoExec{}
	d, audit, _ := fullAutoTestConfig(t, exec)
	d.cfg.FullAuto.Routes = []FullAutoRoute{{Addr: "lab.test:443", Path: "/api/v1"}}

	res, err := d.ExecuteSafePipeline(context.Background(), Target{Addr: "lab.test:443", Host: "lab.test", Path: "/api/v1"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Path != "/api/v1" {
		t.Fatalf("result path = %q, want /api/v1", res.Path)
	}
	if !strings.Contains(audit.String(), `"path":"/api/v1"`) {
		t.Fatalf("route path missing from audit:\n%s", audit.String())
	}
	if !strings.Contains(strings.Join(exec.calls(), ","), "fullauto/recon") {
		t.Fatalf("recon was not run: %v", exec.calls())
	}
}

// TestFullAutoContinuesAcrossRoutes keeps the human-verification stop for each
// finding but does not abandon the remaining authorized API routes.
func TestFullAutoContinuesAcrossRoutes(t *testing.T) {
	d, _, impact := fullAutoTestConfig(t, &fullAutoExec{})
	d.cfg.FullAuto.Routes = []FullAutoRoute{
		{Addr: "lab.test:443", Path: "/api/v1"},
		{Addr: "lab.test:443", Path: "/graphql"},
	}
	d.cfg.FullAuto.ContinueAfterFinding = true

	results, err := d.RunFullAuto(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %+v, want one verdict per route", results)
	}
	for _, res := range results {
		if res.State != StateAwaitingHumanVerification {
			t.Fatalf("state = %s, want %s (reason %q)", res.State, StateAwaitingHumanVerification, res.Reason)
		}
		if res.Finding == nil || res.Finding.Confidence != probe.ConfidenceHigh {
			t.Fatalf("finding = %+v, want confirmed high finding", res.Finding)
		}
	}
	if impact.calls != 0 {
		t.Fatalf("finding reached impact validator without force-impact: %d", impact.calls)
	}
}
