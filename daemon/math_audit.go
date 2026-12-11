package daemon

import (
	"fmt"
	"math"
	"path/filepath"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

const defaultMetaMLWeightsPath = "state/learned_weights.json"

// metaMLWeightsPath picks the same learned-weights document the python online
// loop writes. A config that has no explicit path still loads the committed
// forests so one-shot and full-auto modes are scored too.
func metaMLWeightsPath(cfg *Config) string {
	if cfg == nil {
		return defaultMetaMLWeightsPath
	}
	path := cfg.OnlinePaths.WeightsPath
	if path == "" {
		path = defaultMetaMLWeightsPath
		if workDir := cfg.OnlinePaths.WorkDir; workDir != "" && !filepath.IsAbs(path) {
			path = filepath.Join(workDir, path)
		}
	}
	return path
}

// reloadMetaML swaps in a freshly trained forest pair. It never fails the
// daemon: the python trainer may not have written a file yet.
func (d *Daemon) reloadMetaML(path string) error {
	if d == nil {
		return nil
	}
	model, err := probe.NewMetaML(path)
	if err != nil {
		return err
	}
	d.mathMu.Lock()
	d.metaML = model
	d.mathMu.Unlock()
	if d.log != nil {
		status := model.Status()
		fields := []any{"status", string(status), "path", path}
		if manifest := model.Manifest(); manifest != nil {
			fields = append(fields, "model_id", manifest.ModelID,
				"gbdt_trees", manifest.GBDTTrees, "iso_trees", manifest.ISOTrees)
		}
		if status == probe.ModelStatusLoaded {
			d.log.Info("meta-ML model loaded", fields...)
		} else {
			d.log.Warn("meta-ML model is neutral", fields...)
		}
	}
	return nil
}

// ModelStatus is the score-only manifest/health view exposed on /stats.
func (d *Daemon) ModelStatus() any {
	if d == nil {
		return map[string]any{"status": string(probe.ModelStatusNeutralMissing)}
	}
	return d.metaModel().Summary()
}

func (d *Daemon) metaModel() *probe.MetaML {
	if d == nil {
		return nil
	}
	d.mathMu.Lock()
	defer d.mathMu.Unlock()
	return d.metaML
}

// observeMath promotes the probe's numeric-only evidence into a score-only
// MathTelemetry report. It never reads raw exchanges or response bodies and
// never opens a socket: every module is evaluated by probe.BuildMathAuditReport
// from scalars already captured by the probe and the transport pool.
func (d *Daemon) observeMath(j *JobConfig, res *probe.Result) *omnislash.MathTelemetry {
	if d == nil || j == nil || res == nil {
		return nil
	}
	host := j.Target.Host
	if host == "" {
		host = j.Target.Addr
	}
	path := j.Target.Path
	if path == "" {
		path = "/"
	}
	route := host + path
	evidence := res.Math
	for _, response := range res.Responses {
		evidence.Statuses = append(evidence.Statuses, response.Status)
	}
	for _, finding := range res.Findings {
		evidence.FindingKinds = append(evidence.FindingKinds, finding.Kind)
	}
	if evidence.CUSUMScore == 0 && evidence.HInfBaselineMS == 0 {
		evidence.CUSUMScore, evidence.HInfBaselineMS = d.mathTransportTelemetry(res.Attribution.Proxy)
	}
	report := probe.BuildMathAuditReport(evidence)
	report.Route = route
	report.Target = j.Target.Addr
	report.Probe = j.Probe

	scores := d.metaModel().Run(report)
	report.GBDTProb = scores.GBDTProb
	report.ISOAnomalyScore = scores.ISOAnomaly
	report.MLMetaAnomaly = scores.IsAnomaly
	if scores.IsAnomaly {
		upsertMetaMLFinding(res, report, scores)
	}

	d.mathMu.Lock()
	d.latestMath = report
	if d.mathRoutes == nil {
		d.mathRoutes = make(map[string]*omnislash.MathTelemetry)
	}
	d.mathRoutes[route] = report
	d.mathMu.Unlock()
	return report
}

// upsertMetaMLFinding promotes a meta-ML tag into the in-memory result before
// the audit record and PoC gate are built. It carries scores and the short W2
// category only: no request, response or capsule content is ever promoted.
func upsertMetaMLFinding(res *probe.Result, report *omnislash.MathTelemetry,
	scores *probe.MetaMLResult) {
	if res == nil || report == nil || scores == nil || !scores.IsAnomaly {
		return
	}
	score := math.Max(scores.GBDTProb, scores.ISOAnomaly)
	confidence := probe.ConfidenceMedium
	if score >= 0.9 {
		confidence = probe.ConfidenceHigh
	}
	detail := fmt.Sprintf("gbdt=%.6f iso=%.6f w2_source=%s",
		scores.GBDTProb, scores.ISOAnomaly, report.W2Source)
	if scores.ConformalAlpha > 0 {
		detail += fmt.Sprintf(" conformal=%t alpha=%.2f threshold=%.6f",
			scores.ConformalPass, scores.ConformalAlpha, scores.ConformalThreshold)
	}
	finding := probe.Finding{
		Kind:       "ml_meta_anomaly",
		Confidence: confidence,
		Detail:     detail,
		Score:      score,
	}
	for i := range res.Findings {
		if res.Findings[i].Kind == "ml_meta_anomaly" {
			res.Findings[i] = finding
			return
		}
	}
	res.Findings = append(res.Findings, finding)
}

// mathTransportTelemetry reads the score-only CUSUM ratio and H-infinity
// baseline from the proxy that carried the attempt. When the exit is direct or
// the label is unknown it falls back to the busiest available proxy; a nil pool
// leaves both fields zero so the probe-local estimate is used instead.
func (d *Daemon) mathTransportTelemetry(proxyLabel string) (cusumScore, hinfBaseline float64) {
	if d == nil || d.ui.Pool == nil {
		return 0, 0
	}
	stats := d.ui.Pool.Stats()
	var selected *omnislash.ProxyStats
	for i := range stats.Proxies {
		candidate := &stats.Proxies[i]
		if proxyLabel != "" && candidate.Proxy == proxyLabel {
			selected = candidate
			break
		}
		if selected == nil || candidate.Uses > selected.Uses {
			selected = candidate
		}
	}
	if selected == nil {
		return 0, 0
	}
	if selected.CUSUMThreshold > 0 {
		cusumScore = selected.CUSUMValue / selected.CUSUMThreshold
	}
	if math.IsNaN(cusumScore) || cusumScore < 0 {
		cusumScore = 0
	}
	if cusumScore > 1 {
		cusumScore = 1
	}
	hinfBaseline = selected.HInfBaselineMS
	if math.IsNaN(hinfBaseline) || hinfBaseline < 0 {
		hinfBaseline = 0
	}
	return cusumScore, hinfBaseline
}
