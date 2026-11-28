package main

import (
	"strings"
	"testing"
	"time"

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
	got := formatFullAutoSummary(results, pushes)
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
	got := formatFullAutoSummary(results, pushes)
	if !strings.Contains(got, "gadget_stop (medium)") || !strings.Contains(got, "[OMNISLASH] other.test/go/ - desync_confirmed") {
		t.Fatalf("summary dropped medium finding or push-only tab:\n%s", got)
	}
}

func TestFormatFullAutoSummaryEmpty(t *testing.T) {
	got := formatFullAutoSummary(nil, nil)
	if !strings.Contains(got, "no high/medium findings") || !strings.Contains(got, "transport retries filtered") {
		t.Fatalf("empty summary = %q", got)
	}
}
