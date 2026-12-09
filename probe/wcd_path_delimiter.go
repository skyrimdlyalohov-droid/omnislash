package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	rawhttp "github.com/projectdiscovery/rawhttp/client"
	"github.com/skyrimdlyalohov-droid/omnislash"
)

// WCDPathDelimiterProbe tests whether a path suffix/delimiter makes a front-end
// treat an authenticated route as a static object while the back-end still
// returns private data. Each run has one cache-buster, so the experiment cannot
// poison a shared cache key. A final anonymous GET on the same URL proves that
// the private representation persisted.
type WCDPathDelimiterProbe struct {
	// Delimiters are appended to the canonical path. Empty uses the built-in
	// static-extension / matrix / encoded-delimiter set.
	Delimiters []string
	// Paths overrides target.RequestPath().
	Paths []string

	// Verify defaults to true. Set it to false explicitly to skip the clean GET.
	Verify *bool
	// OOB injects the OMNI_OOB_HOST collision headers into each request.
	OOB         bool
	MaxRequests int
	Threshold   float64
	Timeout     time.Duration
	MaxHeader   int64
	MaxBody     int64
}

var defaultWCDDelimiters = []string{
	"/nonexistent.css",
	"%2f..%2ftest.js",
	";.ico",
	"%0a.css",
	"%23.js",
	";omnislash=1",
	".css",
}

func (p *WCDPathDelimiterProbe) Name() string { return "wcd-path-delimiter" }

func (p *WCDPathDelimiterProbe) Execute(ctx context.Context, target Target, conn net.Conn) (*Result, error) {
	return nil, fmt.Errorf("%w: use ExecuteMulti", ErrMultiConn)
}

func (p *WCDPathDelimiterProbe) threshold() float64 {
	if p.Threshold > 0 {
		return p.Threshold
	}
	return defaultGadgetThreshold
}

func (p *WCDPathDelimiterProbe) verify() bool {
	return p.Verify == nil || *p.Verify
}

// pathDelimiterVariants returns normalisation-equivalent spellings that stay
// inside the supplied canonical path. Encoded delimiters are emitted verbatim:
// decoding them is the front-end's job, and the raw bytes are replayable.
func pathDelimiterVariants(path string, delimiters []string) []string {
	if path == "" || path == "/" {
		path = "/"
	}
	if len(delimiters) == 0 {
		delimiters = defaultWCDDelimiters
	}
	out := make([]string, 0, len(delimiters))
	for _, suffix := range delimiters {
		variant := path
		if strings.HasPrefix(suffix, "%") || strings.HasPrefix(suffix, ";") || strings.HasPrefix(suffix, ".") {
			variant = strings.TrimSuffix(path, "/") + suffix
		} else {
			variant = strings.TrimSuffix(path, "/") + suffix
		}
		if variant != path && !strings.Contains(variant, "://") {
			out = append(out, variant)
		}
	}
	return out
}

// wcdStaticDelimiter reports whether the variant looks like a static asset
// path. A delimiter that only normalizes an API path is not WCD evidence.
func wcdStaticDelimiter(path string) bool {
	lower := strings.ToLower(path)
	for _, ext := range []string{
		".css", ".js", ".ico", ".jpg", ".jpeg", ".png", ".gif", ".svg",
		".woff", ".woff2", ".map", ".json",
	} {
		if strings.Contains(lower, ext) {
			return true
		}
	}
	return false
}

// wcdIsolatePath attaches one stable cache buster to every request in the run.
func wcdIsolatePath(path, cb string) string {
	if cb == "" || strings.Contains(path, "_omni_cb=") {
		return path
	}
	return appendQuery(path, "_omni_cb="+cb)
}

// headers builds the byte-exact request block shared by the wire write and the
// replayable RawPair. It deliberately uses baseProbeHeaders: an origin that
// rejects requests without User-Agent closes the socket before any status line,
// which used to be recorded as wcd_baseline_error: EOF.
func (p *WCDPathDelimiterProbe) headers(target Target, path string, anonymous bool, canary string) []rawhttp.Header {
	headers := baseProbeHeaders(target)
	if !anonymous {
		headers = appendTargetHeaders(headers, target)
		if p.OOB {
			headers = append(headers, OOBHeaders(target, path, "wcd", "")...)
		}
	}
	if canary != "" {
		headers = append(headers, rawhttp.Header{Key: "X-Omni-WCD", Value: canary})
	}
	return headers
}

func isWCDTransportRetry(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return isProxyTransportCause(err)
}

func (p *WCDPathDelimiterProbe) request(ctx context.Context, target Target, source ConnSource, e *exec, path string, anonymous bool, canary string) (*Response, error) {
	payload, err := render(requestSpec{Method: "GET", Path: path, Headers: p.headers(target, path, anonymous, canary)})
	if err != nil {
		return nil, fmt.Errorf("probe: render wcd request: %w", err)
	}
	var lastErr error
	for attempt := 0; attempt <= maxProxyRotations; attempt++ {
		conn, err := source.Dial(ctx)
		if err != nil {
			return nil, err
		}
		e.attach(conn)
		if err := e.write(payload); err != nil {
			_ = conn.Close()
			lastErr = err
			if ctx.Err() != nil || !isWCDTransportRetry(err) || attempt == maxProxyRotations {
				return nil, err
			}
			if rot, ok := source.(proxyRotator); ok {
				rot.RecordFailure(err)
				_ = rot.Rotate(ctx, err)
			}
			continue
		}
		resp, readErr := e.read()
		_ = conn.Close()
		if readErr != nil && resp == nil {
			lastErr = readErr
			if ctx.Err() != nil || !isWCDTransportRetry(readErr) || attempt == maxProxyRotations {
				return nil, readErr
			}
			if rot, ok := source.(proxyRotator); ok {
				rot.RecordFailure(readErr)
				_ = rot.Rotate(ctx, readErr)
			}
			continue
		}
		return resp, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("probe: wcd request failed")
}

// wcdCacheEvidence compares the cache signals the task cares about. Age alone
// is not treated as a finding, but it is reported when another signal shifted.
func wcdCacheEvidence(base, resp *Response) (string, bool) {
	names := []string{"CF-Cache-Status", "X-Cache", "Age", "Cache-Control"}
	var parts []string
	changed := false
	for _, name := range names {
		a, b := strings.Join(base.headerValues(name), ","), strings.Join(resp.headerValues(name), ",")
		if a == b {
			continue
		}
		changed = true
		if name != "Age" || len(parts) > 0 {
			parts = append(parts, fmt.Sprintf("%s %q -> %q", name, a, b))
		}
	}
	return strings.Join(parts, "; "), changed
}

func cachePolicyChanged(base, resp *Response) bool {
	for _, name := range []string{"CF-Cache-Status", "X-Cache", "Cache-Control"} {
		if strings.Join(base.headerValues(name), ",") != strings.Join(resp.headerValues(name), ",") {
			return true
		}
	}
	return false
}

func cacheHit(resp *Response) bool {
	for _, name := range []string{"CF-Cache-Status", "X-Cache"} {
		for _, value := range resp.headerValues(name) {
			if strings.Contains(strings.ToUpper(value), "HIT") {
				return true
			}
		}
	}
	return false
}

// wcdResponseChanged combines the structural comparator with cache-header
// evidence. A status/Location change or canary reflection is enough on its own;
// otherwise MDL/JSD must shift and the cache headers must disagree.
func wcdResponseChanged(base, resp *Response, contentType string, canaries []string, threshold float64) (string, bool) {
	detail, changed := pathResponseChanged(base, resp, contentType, canaries, threshold)
	cacheDetail, cacheChanged := wcdCacheEvidence(base, resp)
	if !changed {
		if !cacheChanged {
			return "", false
		}
		// A private route served with public cache headers is WCD evidence even
		// before the private bytes change. Age alone never creates a finding.
		if cachePolicyChanged(base, resp) {
			return "cache policy changed on a path delimiter; " + cacheDetail, true
		}
		if shift := omnislash.StructureMDLShift([]byte(base.Body), []byte(resp.Body), contentType); shift > threshold {
			return fmt.Sprintf("structural MDL/JSD shift %.3f; %s", shift, cacheDetail), true
		}
		if jsd := omnislash.JSDTokens([]byte(base.Body), []byte(resp.Body)); jsd > threshold {
			return fmt.Sprintf("token JSD %.3f; %s", jsd, cacheDetail), true
		}
		return "", false
	}
	if cacheChanged && cacheDetail != "" {
		detail += "; " + cacheDetail
	}
	return detail, true
}

func (p *WCDPathDelimiterProbe) budget() int {
	if p.MaxRequests > 0 {
		return p.MaxRequests
	}
	return 16
}

func (p *WCDPathDelimiterProbe) ExecuteMulti(ctx context.Context, target Target, source ConnSource) (*Result, error) {
	if source == nil || target.Addr == "" {
		return nil, fmt.Errorf("probe: wcd probe needs a target and conn source")
	}
	conn, err := source.Dial(ctx)
	if err != nil {
		return nil, err
	}
	e := newExec(ctx, p.Name(), target, conn, p.Timeout, p.MaxHeader, p.MaxBody)
	_ = conn.Close()

	cb := CacheBuster()
	paths := p.Paths
	if len(paths) == 0 {
		paths = []string{target.RequestPath()}
	}
	path := paths[0]
	isolated := wcdIsolatePath(path, cb)
	baselineReq := p.render(target, isolated, false, "")
	canary := "omnislash-" + newNonce() + ".invalid"
	blocked := gadgetBlockState{}

	for _, variantPath := range pathDelimiterVariants(path, p.Delimiters) {
		if len(e.res.Exchanges) >= p.budget() {
			e.addFinding(Finding{Kind: "wcd_budget_exhausted", Confidence: ConfidenceLow,
				Detail: fmt.Sprintf("request budget %d reached before cache verification", p.budget())})
			return e.finish(), nil
		}
		variantIsolated := wcdIsolatePath(variantPath, cb)
		variantReq := p.render(target, variantIsolated, false, canary)
		baseline, err := p.request(ctx, target, source, e, isolated, false, "")
		if err != nil && baseline == nil {
			e.addFinding(Finding{Kind: "wcd_baseline_error", Confidence: ConfidenceLow, Detail: err.Error()})
			return e.finish(), nil
		}
		variant, err := p.request(ctx, target, source, e, variantIsolated, false, canary)
		if err != nil && variant == nil {
			continue
		}
		if reason := blocked.observe(variant); reason != "" {
			e.addFinding(Finding{Kind: "wcd_stop", Confidence: ConfidenceLow, Detail: reason, Response: variant.Seq})
			return e.finish(), nil
		}
		// WCD evidence requires private content to be served with 200 on a
		// static-looking path AND a cache-context change. Redirects (301/302/
		// 307/308), 404s and other errors are ordinary path normalization, not
		// cache deception.
		if baseline == nil || baseline.Status != 200 || variant.Status != 200 {
			continue
		}
		if !wcdStaticDelimiter(variantPath) {
			continue
		}
		cacheDetail, cacheChanged := wcdCacheEvidence(baseline, variant)
		if !cacheChanged && !cachePolicyChanged(baseline, variant) {
			continue
		}
		ct := responseContentType(variant)
		detail, changed := wcdResponseChanged(baseline, variant, ct, []string{canary}, p.threshold())
		if !changed {
			continue
		}
		if cacheDetail != "" {
			detail += "; " + cacheDetail
		}
		e.addFinding(Finding{Kind: "wcd_path_delimiter", Confidence: ConfidenceMedium,
			Detail: fmt.Sprintf("path %q: %s", variantPath, detail), Response: variant.Seq})
		e.res.RawPair = &RawPair{Clean: string(baselineReq), Mutated: string(variantReq), Minimal: string(variantReq), Mutation: "wcd-path-delimiter"}

		if p.verify() && len(e.res.Exchanges) < p.budget() {
			controlReq := p.render(target, variantIsolated, true, "")
			control, controlErr := p.request(ctx, target, source, e, variantIsolated, true, "")
			if control == nil {
				if controlErr != nil {
					e.addFinding(Finding{Kind: "wcd_cache_check_error", Confidence: ConfidenceLow, Detail: controlErr.Error()})
				}
				return e.finish(), nil
			}
			cacheDetail, _ := wcdCacheEvidence(baseline, control)
			reflected := reflectionOf(control, []string{canary})
			persisted := reflected != "" || (cacheHit(control) &&
				omnislash.StructureMDLShift([]byte(baseline.Body), []byte(control.Body), ct) <= p.threshold())
			if persisted {
				where := reflected
				if where == "" {
					where = "private representation persisted on the anonymous GET"
				}
				if cacheDetail != "" {
					where += "; " + cacheDetail
				}
				e.addFinding(Finding{Kind: "wcd_cache_poisoned", Confidence: ConfidenceHigh,
					Detail: where + " on clean GET " + variantIsolated, Response: control.Seq})
				e.res.RawPair.Minimal = string(controlReq)
				e.res.RawPair.Mutation = "wcd-path-delimiter:verified"
			} else {
				e.addFinding(Finding{Kind: "wcd_cache_check_negative", Confidence: ConfidenceLow,
					Detail: "anonymous GET did not retain the private representation", Response: control.Seq})
			}
			return e.finish(), nil
		}
		return e.finish(), nil
	}
	if len(e.res.Findings) == 0 {
		e.addFinding(Finding{Kind: "wcd_no_signal", Confidence: ConfidenceLow,
			Detail: "no path delimiter changed the authenticated response"})
	}
	return e.finish(), nil
}

func (p *WCDPathDelimiterProbe) render(target Target, path string, anonymous bool, canary string) []byte {
	raw, err := render(requestSpec{Method: "GET", Path: path, Headers: p.headers(target, path, anonymous, canary)})
	if err != nil {
		return []byte("GET " + path + " HTTP/1.1\r\nHost: " + target.HostHeader() + "\r\n\r\n")
	}
	return raw
}

var _ Probe = (*WCDPathDelimiterProbe)(nil)
var _ MultiConnProbe = (*WCDPathDelimiterProbe)(nil)
