package main

import (
	"strings"
	"testing"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/daemon"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

func TestFormatFullAutoSummaryOnlySignificantEvents(t *testing.T) {
	results := []daemon.FullAutoResult{
		{
			Target: "mt.avito.ru:443", Host: "mt.avito.ru", Path: "/api/v1",
			State: daemon.StateAwaitingHumanVerification,
			Finding: &probe.Finding{
				Kind: "cache_poisoned", Confidence: probe.ConfidenceHigh,
				Detail: "status 200 -> 301; canary retained on clean GET",
			},
		},
		{Target: "pro32.avito.ru:443", Host: "pro32.avito.ru", Path: "/graphql", State: daemon.StateFeedback, Reason: "no confirmed desync"},
	}
	pushes := []daemon.CaidoPushEvent{
		{Time: time.Now(), Host: "mt.avito.ru", Path: "/api/v1", Kind: "cache_poisoned", Tab: "[OMNISLASH] mt.avito.ru/api/v1 - cache_poisoned"},
	}
	got := formatFullAutoSummary(results, pushes, true)
	for _, want := range []string{
		"mt.avito.ru:443/api/v1",
		"cache_poisoned (high)",
		"200 -> 301",
		"[OMNISLASH] mt.avito.ru/api/v1 - cache_poisoned",
		"caido_tabs=1",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("summary missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "pro32.avito.ru:443/graphql") {
		t.Fatalf("clean target must not appear in the summary:\n%s", got)
	}
	if strings.Contains(got, "transport failure") || strings.Contains(got, "retrying") {
		t.Fatalf("transport retries leaked into the summary:\n%s", got)
	}
}

func TestFormatFullAutoSummaryMediumFindingAndOrphanTab(t *testing.T) {
	results := []daemon.FullAutoResult{{
		Target: "legacy.test:443", Host: "legacy.test", Path: "/v1/auth",
		State:   daemon.StateAwaitingHumanVerification,
		Finding: &probe.Finding{Kind: "gadget_stop", Confidence: probe.ConfidenceMedium},
	}}
	pushes := []daemon.CaidoPushEvent{{Host: "other.test", Path: "/go/", Kind: "desync_confirmed", Tab: "[OMNISLASH] other.test/go/ - desync_confirmed"}}
	got := formatFullAutoSummary(results, pushes, true)
	if !strings.Contains(got, "gadget_stop (medium)") || !strings.Contains(got, "[OMNISLASH] other.test/go/ - desync_confirmed") {
		t.Fatalf("summary dropped medium finding or push-only tab:\n%s", got)
	}
}

func TestFormatFullAutoSummarySeparatesEngineFault(t *testing.T) {
	results := []daemon.FullAutoResult{{
		Target: "mt.avito.ru:443", Host: "mt.avito.ru", Path: "/v1/",
		State: daemon.StateFeedback,
		Evidence: []daemon.FullAutoEvidence{
			{Probe: "recon", Finding: probe.Finding{Kind: "engine_fault", Confidence: probe.ConfidenceHigh, Detail: "FSM classified the exchange as a local correctness failure"}, Statuses: []int{200}},
			{Probe: "differential-fuzz", Finding: probe.Finding{Kind: "Timing_Desync", Confidence: probe.ConfidenceMedium, Detail: "z=-5.837"}, Statuses: []int{200}},
		},
	}}
	got := formatFullAutoSummary(results, nil, false)
	if strings.Contains(got, "engine_fault (high)") {
		t.Fatalf("engine_fault leaked into the target candidate table:\n%s", got)
	}
	if !strings.Contains(got, "INTERNAL DIAGNOSTICS (not target signals): engine_fault=1") {
		t.Fatalf("internal diagnostics section missing:\n%s", got)
	}
	if !strings.Contains(got, "Timing_Desync (medium)") {
		t.Fatalf("real target signal was dropped:\n%s", got)
	}
	if !strings.Contains(got, "findings=1") {
		t.Fatalf("engine_fault was counted as a finding:\n%s", got)
	}
}

func TestFormatFullAutoSummaryEmpty(t *testing.T) {
	got := formatFullAutoSummary(nil, nil, false)
	if !strings.Contains(got, "no high/medium findings") || !strings.Contains(got, "transport retries filtered") {
		t.Fatalf("empty summary = %q", got)
	}
}

// TestFormatFullAutoSummaryRawExchangeWithoutPAT covers the manual-import path:
// high/medium evidence must carry byte-exact raw exchanges even when no PAT was
// available to create Caido Replay tabs.
func TestFormatFullAutoSummaryRawExchangeWithoutPAT(t *testing.T) {
	results := []daemon.FullAutoResult{{
		Target: "mt.avito.ru:443", Host: "mt.avito.ru", Path: "/graphql",
		State: daemon.StateAwaitingHumanVerification,
		Evidence: []daemon.FullAutoEvidence{{
			Probe:    "differential-fuzz",
			Finding:  probe.Finding{Kind: "gadget_stop", Confidence: probe.ConfidenceMedium},
			Statuses: []int{200, 403},
			Exchanges: []probe.Exchange{
				{Seq: 1, Raw: "GET /graphql HTTP/1.1\r\nHost: mt.avito.ru\r\n\r\n"},
				{Seq: 2, Raw: "HTTP/1.1 403 Forbidden\r\n\r\n"},
			},
		}},
	}}
	got := formatFullAutoSummary(results, nil, false)
	for _, want := range []string{
		"CAIDO_PAT unset",
		"gadget_stop (medium)",
		`raw="GET /graphql HTTP/1.1\r\nHost: mt.avito.ru\r\n\r\n"`,
		`raw="HTTP/1.1 403 Forbidden\r\n\r\n"`,
		"[OMNISLASH] mt.avito.ru/graphql - gadget_stop",
		"raw_exchanges=2",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("summary missing %q:\n%s", want, got)
		}
	}
}

func TestFormatMathAuditSummaryListsEveryRoute(t *testing.T) {
	routes := map[string]*omnislash.MathTelemetry{
		"127.0.0.1/api/v1/orders": {
			Route: "127.0.0.1/api/v1/orders", W2Source: "location_shift",
			AnytimeCSStoppedAtStep: 5, CECHStatus: "H1", TDABeta0: 1,
			GBDTProb: 0.910864, ISOAnomalyScore: 0.722322, MLMetaAnomaly: true,
		},
		"127.0.0.1/internal/bridge": {
			Route: "127.0.0.1/internal/bridge", W2Source: "backend_tail",
		},
	}
	got := formatMathAuditSummary(routes["127.0.0.1/api/v1/orders"], routes)
	for _, want := range []string{
		"MATH & ALGORITHMIC TELEMETRY SUMMARY",
		"127.0.0.1/api/v1/orders",
		"127.0.0.1/internal/bridge",
		"location_shift", "backend_tail", "H1",
		"W2 loc/scale/shape/source", "MDL/BDM/JSD", "CECH/CHSH", "DMRG", "CUSUM/HINF",
		"GBDT/ISO/ML", "0.911/0.722/true",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("math summary missing %q:\n%s", want, got)
		}
	}
	if strings.Index(got, "127.0.0.1/api/v1/orders") > strings.Index(got, "127.0.0.1/internal/bridge") {
		t.Errorf("routes are not sorted:\n%s", got)
	}
	if empty := formatMathAuditSummary(nil, nil); !strings.Contains(empty, "no routes audited") {
		t.Errorf("empty summary = %q", empty)
	}
}
