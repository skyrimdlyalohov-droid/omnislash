package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

// poCFinding is a significant finding plus the normalized score used by the
// evidence gate. The score is kept next to the finding so the exported header
// always explains why the file was written.
type poCFinding struct {
	finding probe.Finding
	score   float64
}

// maybeExportPoC writes one redacted, byte-exact .http file per attempt that
// carries a significant finding. The export is best effort: a filesystem error
// is logged, never turned into a target verdict.
func (d *Daemon) maybeExportPoC(j *JobConfig, res *probe.Result) {
	if d == nil || j == nil || res == nil {
		return
	}
	if d.cfg.pocDir() == "" {
		return
	}
	probe.AttachVerdict(res)
	if res.Verdict == nil {
		return
	}
	findings := significantPoCFindings(res)
	if !res.Verdict.PoCAllowed && !conformalMetaMLOnly(findings) {
		return
	}
	// Fail-closed scope check: block PoC export for targets outside the configured scope.
	if j.Target.Host != "" && d.ui.Scope != nil && d.ui.Scope.Enabled() {
		// Check target host against configured allow_hosts (fail-closed).
		if !uiRunHostAllowed(j.Target.Host, d.ui.Config.Scope.AllowHosts) {
			if d.log != nil {
				d.log.Info("PoC export blocked by scope", "job", j.Name, "host", j.Target.Host)
			}
			return
		}
	}
	if len(findings) == 0 {
		confidence := res.Verdict.Confidence
		if confidence == "" {
			confidence = probe.ConfidenceHigh
		}
		findings = []poCFinding{{
			finding: probe.Finding{
				Kind:       res.Verdict.Kind,
				Confidence: confidence,
				Detail:     "verdict: " + res.Verdict.Kind,
			},
			score: 1,
		}}
	}
	raw := res.Verdict.Carrier
	if len(raw) == 0 {
		raw = probe.PoCRequest(res)
	}
	if len(raw) == 0 {
		if d.log != nil {
			d.log.Warn("PoC export skipped: no exact request bytes", "job", j.Name)
		}
		return
	}
	stamp := pocTimestamp(d.now())
	body := renderPoC(d, j.Name, res, findings, raw, stamp)
	path, err := d.writePoC(j.Name, stamp, body)
	if err != nil {
		if d.log != nil {
			d.log.Warn("PoC export failed", "job", j.Name, "error", err)
		}
		return
	}
	if d.log != nil {
		d.log.Info("PoC exported", "job", j.Name, "path", path, "findings", len(findings))
	}
}

// poCStructuralKinds are confirmed byte/status/topology verdicts. A high
// verdict from this set is allowed to make a same-result combined_weak_shift
// exportable; a medium timing-only verdict is never enough by itself.
var poCStructuralKinds = map[string]bool{
	"desync_confirmed":              true,
	"wcd_cache_poisoned":            true,
	"cache_poisoned":                true,
	"idor_entropy_shift":            true,
	"mass_assignment_entropy_shift": true,
	"smuggle_confirmed":             true,
	"smuggled_response_observed":    true,
	"h2_cl_confirmed":               true,
	"h2_binary_smuggle_confirmed":   true,
	"h2_flow_confirmed":             true,
	"h2c_tunnel_confirmed":          true,
	"h2_tunnel_confirmed":           true,
	"pause_desync_confirmed":        true,
	"h3_cl_desync":                  true,
	"h3_te_desync":                  true,
	"bell_queue_coupling":           true,
	"bola":                          true,
	"bfla":                          true,
	"blind_403":                     true,
	"race_confirmed":                true,
	"race_success":                  true,
	"universal_key_confirmed":       true,
	"upgrade_desync_confirmed":      true,
	"internal_acl_bypass":           true,
}

func hasStructuralPoCContext(res *probe.Result) bool {
	if res == nil {
		return false
	}
	for _, f := range res.Findings {
		if f.Confidence == probe.ConfidenceHigh && poCStructuralKinds[f.Kind] {
			return true
		}
	}
	return false
}

func hasConformalPoCContext(res *probe.Result) bool {
	if res == nil {
		return false
	}
	for _, f := range res.Findings {
		if f.Kind != "ml_meta_anomaly" {
			continue
		}
		if strings.Contains(strings.ToLower(f.Detail), "conformal=true") {
			return true
		}
	}
	return false
}

// conformalMetaMLOnly reports whether the exportable findings are exactly the
// meta-ML anomaly that already passed the score >= 0.5 and conformal
// calibration gate in significantPoCFindings. The statistical_anomaly verdict
// keeps PoCAllowed=false so evidence-only findings stay out of replay and
// objective accounting, while a conformal anomaly is still worth exporting.
func conformalMetaMLOnly(findings []poCFinding) bool {
	if len(findings) == 0 {
		return false
	}
	for _, item := range findings {
		if item.finding.Kind != "ml_meta_anomaly" {
			return false
		}
	}
	return true
}

// desyncSmuggleKinds are confirmed findings whose high verdict can only be
// trusted when the victim stage actually produced evidence. Without it a
// plain 400 with Connection: keep-alive escalates to high (FP class
// "high without victim") and must not export a byte-exact PoC.
var desyncSmuggleKinds = map[string]bool{
	"desync_confirmed":            true,
	"upgrade_desync_confirmed":    true,
	"smuggle_confirmed":           true,
	"h2_cl_confirmed":             true,
	"h2_binary_smuggle_confirmed": true,
	"h2_flow_confirmed":           true,
	"h2c_tunnel_confirmed":        true,
	"h2_tunnel_confirmed":         true,
	"pause_desync_confirmed":      true,
	"h3_cl_desync":                true,
	"h3_te_desync":                true,
}

// significantPoCFindings implements the export gate. Score-derived findings
// (combined_weak_shift and ml_meta_anomaly) are exported only at score >= 0.5
// and only with a corroborating context:
//   - combined_weak_shift needs a high structural/status verdict in the same
//     result (a medium timing-only verdict is not enough);
//   - ml_meta_anomaly needs conformal=true from the Mondrian calibration;
//   - Timing_Desync, parser_tail_asymmetry and other pure medium timing kinds
//     never export a .http PoC by themselves.
func significantPoCFindings(res *probe.Result) []poCFinding {
	if res == nil {
		return nil
	}
	structural := hasStructuralPoCContext(res)
	conformal := hasConformalPoCContext(res)
	out := make([]poCFinding, 0, len(res.Findings))
	for _, f := range res.Findings {
		score := poCFindingScore(f)
		switch f.Kind {
		case "desync_confirmed", "wcd_cache_poisoned", "cache_poisoned", "idor_entropy_shift",
			"mass_assignment_entropy_shift",
			"smuggle_confirmed", "smuggled_response_observed", "h2_cl_confirmed",
			"h2_binary_smuggle_confirmed", "h2_flow_confirmed", "h2c_tunnel_confirmed",
			"h2_tunnel_confirmed", "pause_desync_confirmed",
			"h3_cl_desync", "h3_te_desync",
			"bell_queue_coupling", "bola", "bfla", "blind_403",
			"race_confirmed", "race_success", "universal_key_confirmed", "upgrade_desync_confirmed",
			"internal_acl_bypass":
			// Confirmed structural/status verdicts always carry their own
			// confidence; no score gate applies. Every confirmed kind in
			// this branch follows the "PoC only for confirmed findings"
			// invariant (arbiter round 2, B): a non-high finding is a
			// downgraded lead and must never be listed in a byte-exact
			// PoC, even when a high finding from the same result opens
			// the export. The evidence-only smuggled_response_observed is
			// deliberately exempt: its medium form is a real parser
			// differential whose shape keeps PoCAllowed=true.
			if f.Kind != "smuggled_response_observed" && f.Confidence != probe.ConfidenceHigh {
				continue
			}
			// Desync/smuggling confirmed kinds additionally require victim-stage
			// evidence: high without victim is the FP class "high without victim"
			// and must not write a byte-exact PoC.
			if desyncSmuggleKinds[f.Kind] && !probe.HasVictimStageEvidence(res) {
				continue
			}
		case "combined_weak_shift":
			if score < 0.5 || !(structural || conformal) {
				continue
			}
		case "ml_meta_anomaly":
			if score < 0.5 || !conformal {
				continue
			}
		case "Timing_Desync", "parser_tail_asymmetry":
			// Pure medium timing evidence is a lead, not a byte-exact PoC.
			continue
		default:
			continue
		}
		out = append(out, poCFinding{finding: f, score: score})
	}
	return out
}

// poCFindingScore reads the normalized score from the finding, falling back to
// a legacy score= or mahalanobis= detail so evidence recorded before the Score
// field existed is not silently dropped.
func poCFindingScore(f probe.Finding) float64 {
	if f.Score > 0 {
		return f.Score
	}
	for _, field := range strings.Fields(f.Detail) {
		if value, ok := strings.CutPrefix(field, "score="); ok {
			if score, err := strconv.ParseFloat(value, 64); err == nil {
				return score
			}
		}
		if value, ok := strings.CutPrefix(field, "mahalanobis="); ok {
			if distance, err := strconv.ParseFloat(value, 64); err == nil {
				return probe.CombinedShiftScore(distance)
			}
		}
	}
	return 0
}

func renderPoC(d *Daemon, job string, res *probe.Result, findings []poCFinding,
	raw []byte, stamp string) []byte {
	var b bytes.Buffer
	baseline, mutated := pocStatuses(res)
	b.WriteString("# omnislash byte-exact PoC\n")
	fmt.Fprintf(&b, "# job=%s probe=%s time=%s\n", poCComment(job), poCComment(res.Probe), stamp)
	fmt.Fprintf(&b, "# baseline_status=%s mutated_status=%s\n", baseline, mutated)
	pair := res.RawPair
	if pair != nil && strings.TrimSpace(pair.Minimal) != "" {
		b.WriteString("# request=AST-ddmin minimal\n")
	} else {
		b.WriteString("# request=exact socket bytes\n")
	}
	for _, item := range findings {
		f := item.finding
		fmt.Fprintf(&b, "# finding=%s confidence=%s score=%.3f\n",
			poCComment(f.Kind), poCComment(f.Confidence), item.score)
		detail := d.redactText(poCOneLine(f.Detail))
		if detail == "" {
			detail = "-"
		}
		fmt.Fprintf(&b, "# detail=%s\n", detail)
		fmt.Fprintf(&b, "# shift=%s\n", d.redactText(poCShiftExplanation(f.Kind)))
	}
	// Comment headers end with a newline; the request bytes that follow are
	// written verbatim. Redaction replaces secret substrings in the export copy
	// only, so no capsule token or cookie reaches the file.
	b.Write(d.redactBytes(raw))
	return b.Bytes()
}

func pocStatuses(res *probe.Result) (string, string) {
	if res == nil || len(res.Responses) == 0 {
		return "-", "-"
	}
	return strconv.Itoa(res.Responses[0].Status),
		strconv.Itoa(res.Responses[len(res.Responses)-1].Status)
}

func poCShiftExplanation(kind string) string {
	switch kind {
	case "desync_confirmed":
		return "frontend/backend framing disagreement: clean and mutated requests desynchronize the parser"
	case "smuggled_response_observed":
		return "backend processed an embedded request on the poison connection; this is self-smuggling/parser-differential evidence, not a cross-user victim shift"
	case "wcd_cache_poisoned":
		return "cache isolator retained the mutated response on a later clean request"
	case "idor_entropy_shift":
		return "cross-account response entropy shifted beyond the authorized baseline"
	case "combined_weak_shift":
		return "multivariate metric vector crossed the 0.5 evidence threshold"
	case "ml_meta_anomaly":
		return "GBDT/Isolation Forest crossed the meta-ML anomaly threshold on score-only math telemetry"
	default:
		return "significant response shift"
	}
}

func poCOneLine(text string) string {
	text = strings.ReplaceAll(text, "\r", " ")
	text = strings.ReplaceAll(text, "\n", " ")
	return strings.TrimSpace(text)
}

func poCComment(text string) string {
	text = poCOneLine(text)
	if text == "" {
		return "-"
	}
	return text
}

func (d *Daemon) writePoC(job, stamp string, body []byte) (string, error) {
	dir := d.cfg.pocDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	base := poCFileToken(job) + "_" + stamp
	for i := 1; i <= 1000; i++ {
		name := base + ".http"
		if i > 1 {
			name = base + "_" + strconv.Itoa(i) + ".http"
		}
		path := filepath.Join(dir, name)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, writeErr := f.Write(body)
		closeErr := f.Close()
		if writeErr != nil {
			return "", writeErr
		}
		if closeErr != nil {
			return "", closeErr
		}
		return path, nil
	}
	return "", errors.New("daemon: PoC file name collision")
}

func poCFileToken(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "job"
	}
	return b.String()
}

// pocTimestamp is kept separate from the file name so tests and operators can
// compare formats without depending on the wall clock.
func pocTimestamp(t time.Time) string {
	return t.UTC().Format("20060102T150405.000000000Z")
}
