package main

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/skyrimdlyalohov-droid/omnislash/daemon"
)

// formatFullAutoSummary renders only significant events: confirmed high/medium
// findings, status/cache shifts carried in their detail, and the Replay tabs
// that actually reached Caido. Transport retries, clean endpoints and routine
// probe chatter stay in the audit log and are not repeated here.
func formatFullAutoSummary(results []daemon.FullAutoResult, pushes []daemon.CaidoPushEvent) string {
	type row struct {
		target string
		state  string
		signal string
		tab    string
	}
	tabs := make(map[string][]string, len(pushes))
	seenTab := make(map[string]bool, len(pushes))
	for _, p := range pushes {
		key := p.Host + "|" + p.Path
		if seenTab[p.Tab] {
			continue
		}
		seenTab[p.Tab] = true
		tabs[key] = append(tabs[key], p.Tab)
	}

	rows := make([]row, 0, len(results))
	covered := make(map[string]bool, len(pushes))
	findings := 0
	for _, r := range results {
		if r.Finding == nil || !significantConfidence(r.Finding.Confidence) {
			continue
		}
		key := r.Host + "|" + r.Path
		for _, tab := range tabs[key] {
			covered[tab] = true
		}
		signal := r.Finding.Kind + " (" + strings.ToLower(r.Finding.Confidence) + ")"
		if detail := strings.TrimSpace(r.Finding.Detail); detail != "" {
			signal += " — " + clipSummary(detail, 72)
		}
		target := r.Target
		if p := r.Path; p != "" && p != "/" {
			target += p
		}
		tab := strings.Join(tabs[key], ", ")
		if tab == "" {
			tab = "-"
		}
		rows = append(rows, row{target: target, state: string(r.State), signal: signal, tab: tab})
		findings++
	}
	// A push can originate from a job that is not in the final result list
	// (for example a standalone gadget stage on a route that later stopped).
	// Show those tabs too so the operator can find every Caido session.
	for _, p := range pushes {
		if covered[p.Tab] {
			continue
		}
		covered[p.Tab] = true
		target := p.Host
		if p.Path != "" && p.Path != "/" {
			target += p.Path
		}
		rows = append(rows, row{target: target, state: "-", signal: p.Kind + " (caido tab only)", tab: p.Tab})
	}

	var b strings.Builder
	b.WriteString("=== FULL-AUTO SUMMARY (significant events only) ===\n")
	if len(rows) == 0 {
		b.WriteString("no high/medium findings, no Caido tabs; transport retries filtered out\n")
		return b.String()
	}
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "TARGET\tSTATE\tSIGNIFICANT\tCAIDO REPLAY TAB")
	for _, r := range rows {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", r.target, r.state, r.signal, r.tab)
	}
	_ = w.Flush()
	fmt.Fprintf(&b, "\ntargets=%d findings=%d caido_tabs=%d (transport retries omitted)\n", len(results), findings, len(pushes))
	return b.String()
}

func significantConfidence(level string) bool {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "high", "medium":
		return true
	default:
		return false
	}
}

func clipSummary(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= max {
		return s
	}
	return s[:max-1] + "…"
}
