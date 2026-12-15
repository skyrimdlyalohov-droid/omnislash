package probe

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"

	rawhttp "github.com/projectdiscovery/rawhttp/client"
)

// PathConfusionProbe compares the canonical GET for a route with equivalent
// path spellings (double slash, dot-segment, trailing slash, matrix suffix)
// that a front-end and a back-end may normalise differently. All carriers are
// read-only GETs with a cache buster, so the probe cannot poison a shared cache.
//
// The comparator is deliberately structural: status/Location/canary first,
// then MDL + JS divergence on the value-free skeleton and on stable header
// names. Rotating CSRF tokens and timestamps therefore cannot manufacture a
// route boundary, while a genuinely different handler/response queue can.
type PathConfusionProbe struct {
	// Paths are explicit variant request paths. When empty, four deterministic
	// variants are derived from the target path.
	Paths     []string
	Headers   []string // extra gadget header names, each carrying a random canary
	Timeout   time.Duration
	Idle      time.Duration
	MaxHeader int64
	MaxBody   int64
	Threshold float64
}

func (p *PathConfusionProbe) Name() string { return "path-confusion" }

func (p *PathConfusionProbe) Execute(ctx context.Context, target Target, conn net.Conn) (*Result, error) {
	return nil, fmt.Errorf("%w: use ExecuteMulti", ErrMultiConn)
}

func (p *PathConfusionProbe) threshold() float64 {
	if p.Threshold > 0 {
		return p.Threshold
	}
	return defaultGadgetThreshold
}

// pathVariants returns normalisation-equivalent spellings of path. It never
// emits an absolute URL or a path outside the supplied one.
func pathVariants(path string) []string {
	if path == "" || path == "/" {
		return []string{"//", "/./", "/?omnislash_norm=1"}
	}
	out := []string{"//" + strings.TrimPrefix(path, "/"), "/./" + strings.TrimPrefix(path, "/")}
	if strings.HasSuffix(path, "/") {
		out = append(out, strings.TrimSuffix(path, "/"))
	} else {
		out = append(out, path+"/")
	}
	out = append(out, path+";omnislash=1")
	return out
}

func (p *PathConfusionProbe) request(target Target, run *ExchangeRun, e *exec, path string, extra []rawhttp.Header) (*Response, error) {
	if err := run.Reconnect(); err != nil {
		return nil, err
	}
	defer run.Close()
	headers := []rawhttp.Header{
		{Key: "Host", Value: target.HostHeader()},
		{Key: "User-Agent", Value: "omnislash-probe/1"},
		{Key: "Accept", Value: "*/*"},
		{Key: "Connection", Value: "close"},
	}
	if len(extra) > 0 {
		headers = append(headers, extra...)
	}
	payload, err := render(requestSpec{Method: "GET", Path: AppendCacheBuster(path), Headers: headers})
	if err != nil {
		return nil, fmt.Errorf("probe: render path-confusion request: %w", err)
	}
	if err := e.write(payload); err != nil {
		return nil, err
	}
	resp, err := e.read()
	if err != nil && resp == nil {
		return nil, err
	}
	return resp, nil
}

// ExecuteMulti runs one baseline GET and one GET per variant on fresh conns.
func (p *PathConfusionProbe) ExecuteMulti(ctx context.Context, target Target, source ConnSource) (*Result, error) {
	if target.Addr == "" {
		return nil, fmt.Errorf("probe: target address is required")
	}
	run := (&Runner{}).Exchange(ctx, target, source, p.Name(), p.Timeout, p.MaxHeader, p.MaxBody)
	if err := run.Open(); err != nil {
		return nil, err
	}
	e := run.Exec()
	run.Close() // seed socket was only for attribution; requests get fresh conns
	defer run.Close()

	basePath := target.RequestPath()
	baseline, err := p.request(target, run, e, basePath, nil)
	if err != nil || baseline == nil || baseline.Status == 0 {
		e.addFinding(Finding{Kind: "path_confusion_baseline_error", Confidence: ConfidenceLow,
			Detail: fmt.Sprintf("baseline unavailable: %v", err)})
		return e.finish(), nil
	}
	contentType := ""
	if values := baseline.headerValues("Content-Type"); len(values) > 0 {
		contentType = values[0]
	}
	variants := p.Paths
	if len(variants) == 0 {
		variants = pathVariants(basePath)
	}
	for _, variant := range variants {
		if err := ctx.Err(); err != nil {
			return e.finish(), err
		}
		extra := make([]rawhttp.Header, 0, len(p.Headers))
		canaries := make([]string, 0, len(p.Headers))
		for _, name := range p.Headers {
			canary := "omnislash-" + newNonce() + ".invalid"
			extra = append(extra, rawhttp.Header{Key: name, Value: canary})
			canaries = append(canaries, canary)
		}
		resp, err := p.request(target, run, e, variant, extra)
		if err != nil || resp == nil || resp.Status == 0 {
			continue // transport artifact, not a route-boundary signal
		}
		detail, changed := pathResponseChanged(baseline, resp, contentType, canaries, p.threshold())
		if changed {
			e.addFinding(Finding{Kind: "path_confusion", Confidence: ConfidenceMedium,
				Detail: fmt.Sprintf("path %q: %s", variant, detail), Response: resp.Seq})
			return e.finish(), nil
		}
	}
	if len(e.res.Findings) == 0 {
		e.addFinding(Finding{Kind: "path_confusion_no_signal", Confidence: ConfidenceLow,
			Detail: "all normalisation variants produced the canonical response"})
	}
	return e.finish(), nil
}

func pathResponseChanged(base, resp *Response, contentType string, canaries []string, threshold float64) (string, bool) {
	if base.Status != resp.Status {
		return fmt.Sprintf("status %d -> %d", base.Status, resp.Status), true
	}
	baseLocation, currentLocation := base.headerValues("Location"), resp.headerValues("Location")
	if len(baseLocation) != len(currentLocation) {
		return fmt.Sprintf("Location headers %d -> %d", len(baseLocation), len(currentLocation)), true
	}
	for i := range baseLocation {
		if baseLocation[i] != currentLocation[i] {
			return fmt.Sprintf("Location %q -> %q", baseLocation[i], currentLocation[i]), true
		}
	}
	body := resp.Body + resp.Raw
	for _, canary := range canaries {
		if strings.Contains(body, canary) {
			return "canary reflected by normalised path", true
		}
		for _, h := range resp.Headers {
			if strings.Contains(h.Key, canary) || strings.Contains(h.Value, canary) {
				return "canary reflected by normalised path", true
			}
		}
	}
	if distance := omnislash.StructureMDLShift([]byte(base.Body), []byte(resp.Body), contentType); distance > threshold {
		return fmt.Sprintf("structural MDL/JSD shift %.3f", distance), true
	}
	if mdl := omnislash.NewMDLComparator([]byte(base.Body)).Shift([]byte(resp.Body)); mdl > threshold {
		return fmt.Sprintf("baseline-dictionary MDL shift %.3f", mdl), true
	}
	if jsd := omnislash.JSDTokenSets(structuralHeaderNames(base), structuralHeaderNames(resp)); jsd > threshold {
		return fmt.Sprintf("response header token JSD %.3f", jsd), true
	}
	return "", false
}

var _ Probe = (*PathConfusionProbe)(nil)
var _ MultiConnProbe = (*PathConfusionProbe)(nil)
