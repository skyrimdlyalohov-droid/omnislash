package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/daemon"
)

// formatFullAutoSummary renders only significant events: confirmed high/medium
// findings, status/cache shifts carried in their detail, the Replay tabs that
// actually reached Caido, and the byte-exact exchanges needed for manual import
// when no PAT was available. Transport retries and clean endpoints stay in the
// audit log and are not repeated here.
func formatFullAutoSummary(results []daemon.FullAutoResult, pushes []daemon.CaidoPushEvent, patSet bool) string {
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
	rawLines := make([]string, 0, len(results))
	covered := make(map[string]bool, len(pushes))
	seenSignal := make(map[string]bool, len(results))
	internal := make(map[string]int)
	findings := 0

	addSignal := func(r daemon.FullAutoResult, f daemon.FullAutoEvidence) {
		key := r.Target + "|" + r.Path + "|" + f.Finding.Kind + "|" + f.Finding.Confidence
		if seenSignal[key] {
			return
		}
		seenSignal[key] = true
		for _, tab := range tabs[r.Host+"|"+r.Path] {
			covered[tab] = true
		}
		target := r.Target
		if p := r.Path; p != "" && p != "/" {
			target += p
		}
		signal := f.Finding.Kind + " (" + strings.ToLower(f.Finding.Confidence) + ")"
		if detail := strings.TrimSpace(f.Finding.Detail); detail != "" {
			signal += " — " + clipSummary(detail, 72)
		}
		tab := strings.Join(tabs[r.Host+"|"+r.Path], ", ")
		if tab == "" {
			tab = "-"
		}
		rows = append(rows, row{target: target, state: string(r.State), signal: signal, tab: tab})
		findings++
	}

	for _, r := range results {
		if r.Finding != nil && significantConfidence(r.Finding.Confidence) {
			if isInternalDiagnostic(r.Finding.Kind) {
				internal[r.Finding.Kind]++
			} else {
				addSignal(r, daemon.FullAutoEvidence{Finding: *r.Finding})
			}
		}
		for _, ev := range r.Evidence {
			if !significantConfidence(ev.Finding.Confidence) {
				continue
			}
			if isInternalDiagnostic(ev.Finding.Kind) {
				internal[ev.Finding.Kind]++
				continue
			}
			addSignal(r, ev)
			tab := daemon.CaidoReplayTab(r.Host, r.Path, ev.Finding.Kind)
			statuses := fmt.Sprintf("%v", ev.Statuses)
			if len(ev.Exchanges) == 0 {
				rawLines = append(rawLines, fmt.Sprintf(
					"RAW_EXCHANGE target=%s path=%s probe=%s kind=%s conf=%s tab=%s statuses=%s raw=<none>",
					r.Target, r.Path, ev.Probe, ev.Finding.Kind, strings.ToLower(ev.Finding.Confidence), strconv.Quote(tab), statuses))
				continue
			}
			for _, ex := range ev.Exchanges {
				rawLines = append(rawLines, fmt.Sprintf(
					"RAW_EXCHANGE target=%s path=%s probe=%s kind=%s conf=%s tab=%s statuses=%s raw=%s",
					r.Target, r.Path, ev.Probe, ev.Finding.Kind, strings.ToLower(ev.Finding.Confidence), strconv.Quote(tab), statuses, strconv.Quote(ex.Raw)))
			}
		}
	}
	// A push can originate from a job that is not in the final result list
	// (for example a standalone gadget stage on a route that later stopped).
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
	if !patSet {
		b.WriteString("CAIDO_PAT unset: no Replay tabs created; raw exchanges below are for manual import\n")
	}
	if len(rows) == 0 && len(rawLines) == 0 {
		b.WriteString("no high/medium findings, no Caido tabs; transport retries filtered out\n")
		writeInternalDiagnostics(&b, internal)
		return b.String()
	}
	if len(rows) > 0 {
		w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "TARGET\tSTATE\tSIGNIFICANT\tCAIDO REPLAY TAB")
		for _, r := range rows {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", r.target, r.state, r.signal, r.tab)
		}
		_ = w.Flush()
	}
	if len(rawLines) > 0 {
		b.WriteString("\nRAW EXCHANGES (byte-exact, import into Caido Replay manually):\n")
		for _, line := range rawLines {
			b.WriteString(line + "\n")
		}
	}
	writeInternalDiagnostics(&b, internal)
	fmt.Fprintf(&b, "\ntargets=%d findings=%d raw_exchanges=%d caido_tabs=%d (transport retries omitted)\n",
		len(results), findings, len(rawLines), len(pushes))
	return b.String()
}

// formatJobPrefixSummary renders the operator-facing table for a -job-prefix
// series. Every selected job gets exactly one row; the machine-readable audit
// remains on stdout through emit.
func formatJobPrefixSummary(outcomes []daemon.Outcome) string {
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "JOB\tRESULT\tFINDINGS\tSTATUSES\tDURATION\tERROR")
	for _, o := range outcomes {
		result := "no-goal"
		if o.Success {
			result = "ok"
		}
		findings := "-"
		statuses := "-"
		duration := "-"
		errText := "-"
		if r := o.Result; r != nil {
			if len(r.Findings) > 0 {
				parts := make([]string, 0, len(r.Findings))
				for _, f := range r.Findings {
					parts = append(parts, f.Kind+" ("+f.Confidence+")")
				}
				findings = strings.Join(parts, ", ")
			}
			if len(r.Responses) > 0 {
				parts := make([]string, 0, len(r.Responses))
				for _, resp := range r.Responses {
					parts = append(parts, strconv.Itoa(resp.Status))
				}
				statuses = strings.Join(parts, ",")
			}
			duration = (time.Duration(r.Duration) / time.Millisecond).String()
		}
		if o.Err != nil {
			errText = clipSummary(o.Err.Error(), 64)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", o.Job, result, clipSummary(findings, 72), clipSummary(statuses, 48), duration, errText)
	}
	_ = w.Flush()
	fmt.Fprintf(&b, "jobs=%d succeeded=%d\n", len(outcomes), countSucceeded(outcomes))
	return b.String()
}

func countSucceeded(outcomes []daemon.Outcome) int {
	n := 0
	for _, o := range outcomes {
		if o.Success {
			n++
		}
	}
	return n
}

// formatMathAuditSummary renders the score-only telemetry of every tested
// route. It prints the numeric verdict of each audited module even on quiet
// targets, so an operator can distinguish "module ran and found nothing" from
// "module never ran". Only scalar fields are read; no raw traffic is available
// here and none is printed.
func formatMathAuditSummary(latest *omnislash.MathTelemetry,
	routes map[string]*omnislash.MathTelemetry) string {
	var b strings.Builder
	b.WriteString("=== MATH & ALGORITHMIC TELEMETRY SUMMARY ===\n")
	if len(routes) == 0 && latest != nil {
		routes = map[string]*omnislash.MathTelemetry{latest.Route: latest}
	}
	if len(routes) == 0 {
		b.WriteString("no routes audited\n")
		return b.String()
	}
	keys := make([]string, 0, len(routes))
	for route := range routes {
		keys = append(keys, route)
	}
	sort.Strings(keys)
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ROUTE\tW2 loc/scale/shape/source\tCS step/stop\tMDL/BDM/JSD\tMAHAL\tTDA b0/b1/pers\tGRANGER\tKOOPMAN ms\tCECH/CHSH\tKRIPKE/LERAY/OCT\tDMRG\tCUSUM/HINF\tGBDT/ISO/ML")
	for _, key := range keys {
		r := routes[key]
		if r == nil {
			continue
		}
		fmt.Fprintf(w, "%s\t%.3f/%.3f/%.3f/%s\t%d/%t\t%.3f/%.3f/%.3f\t%.3f\t%d/%d/%.3f\t%.3f\t%.3f\t%s/%.3f\t%d/%.3f/%d\t%.3f\t%.3f/%.3f\t%.3f/%.3f/%t\n",
			clipSummary(key, 40),
			r.W2LocationMS, r.W2ScaleMS, r.W2ShapeScore, r.W2Source,
			r.AnytimeCSStoppedAtStep, r.AnytimeCSStopped,
			r.MDLDeltaBits, r.BDMScore, r.JSDTokens,
			r.MahalanobisD,
			r.TDABeta0, r.TDABeta1, r.TDAMaxPersistence,
			r.GrangerFStat,
			r.KoopmanPeriodMS,
			r.CECHStatus, r.BellCHSHS,
			r.KripkeCountermodels, r.LeraySerreDiff, r.OctagonBoundsFound,
			r.DMRGBestEnergy,
			r.CUSUMScore, r.HInfBaselineMS,
			r.GBDTProb, r.ISOAnomalyScore, r.MLMetaAnomaly)
	}
	_ = w.Flush()
	return b.String()
}

// isInternalDiagnostic separates local engine/FSM failures from target
// anomalies. They keep their evidence in the machine-readable JSON but must
// not appear as security candidates in the stderr summary.
func isInternalDiagnostic(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "engine_fault":
		return true
	default:
		return false
	}
}

func writeInternalDiagnostics(b *strings.Builder, internal map[string]int) {
	if len(internal) == 0 {
		return
	}
	kinds := make([]string, 0, len(internal))
	for kind := range internal {
		kinds = append(kinds, kind)
	}
	sort.Strings(kinds)
	parts := make([]string, 0, len(kinds))
	for _, kind := range kinds {
		parts = append(parts, fmt.Sprintf("%s=%d", kind, internal[kind]))
	}
	fmt.Fprintf(b, "\nINTERNAL DIAGNOSTICS (not target signals): %s\n", strings.Join(parts, ", "))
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
