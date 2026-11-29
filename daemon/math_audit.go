package daemon

import (
	"math"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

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

	d.mathMu.Lock()
	d.latestMath = report
	if d.mathRoutes == nil {
		d.mathRoutes = make(map[string]*omnislash.MathTelemetry)
	}
	d.mathRoutes[route] = report
	d.mathMu.Unlock()
	return report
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
