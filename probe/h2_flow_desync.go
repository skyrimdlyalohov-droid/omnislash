package probe

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/skyrimdlyalohov-droid/omnislash/obfuscation"
)

// H2FlowDesyncProbe manipulates H2 flow-control/windows to detect desync/stall
// behavior. It uses obfuscation.H2WindowPacer (shared transport primitive) and
// classifies timing shifts via W2 + anytime-valid CS (+TDA on signal).
type H2FlowDesyncProbe struct {
	Authority string
	Path      string
	// Mode: "window-stall" (default) or "settings-jitter".
	Mode            string
	Hold            time.Duration
	Attempts        int
	Timeout         time.Duration
	Idle            time.Duration
	MaxBody         int64
	RobustAlpha     float64
	AnomalyShiftMS  float64
	SuccessContains string
	AllowPlain      bool // test-only
}

func (p *H2FlowDesyncProbe) Name() string { return "h2-flow-desync" }
func (p *H2FlowDesyncProbe) Execute(ctx context.Context, target Target, conn net.Conn) (*Result, error) {
	return nil, fmt.Errorf("%w: use ExecuteMulti", ErrMultiConn)
}

func (p *H2FlowDesyncProbe) timeout() time.Duration { return orDuration(p.Timeout, 10*time.Second) }
func (p *H2FlowDesyncProbe) idle() time.Duration    { return orDuration(p.Idle, 1500*time.Millisecond) }
func (p *H2FlowDesyncProbe) attempts() int {
	if p.Attempts > 0 {
		return p.Attempts
	}
	return 2
}
func (p *H2FlowDesyncProbe) mode() string {
	m := strings.ToLower(strings.TrimSpace(p.Mode))
	m = strings.ReplaceAll(m, "_", "-")
	if m == "" {
		return "window-stall"
	}
	return m
}

func (p *H2FlowDesyncProbe) validateMode(mode string) error {
	switch mode {
	case "window-stall", "settings-jitter":
		return nil
	default:
		return fmt.Errorf("probe: unsupported h2-flow-desync mode %q", mode)
	}
}

// jitterSettings returns two SETTINGS payloads with conflicting flow-control
// parameters. Sending them around the request window probes whether the peer
// applies window updates atomically or permits a transient zero-window state.
func jitterSettings() ([]http2.Setting, []http2.Setting) {
	first := []http2.Setting{
		{ID: http2.SettingInitialWindowSize, Val: 0},
		{ID: http2.SettingMaxConcurrentStreams, Val: 1},
		{ID: http2.SettingMaxFrameSize, Val: 16384},
	}
	second := []http2.Setting{
		{ID: http2.SettingInitialWindowSize, Val: 65535},
		{ID: http2.SettingMaxConcurrentStreams, Val: 1<<31 - 1},
		{ID: http2.SettingMaxFrameSize, Val: 16384},
	}
	return first, second
}

func (p *H2FlowDesyncProbe) dial(ctx context.Context, source ConnSource) (net.Conn, error) {
	if p.AllowPlain {
		return source.Dial(ctx)
	}
	return dialH2(ctx, source)
}

func (p *H2FlowDesyncProbe) ExecuteMulti(ctx context.Context, target Target, source ConnSource) (*Result, error) {
	if target.Addr == "" || source == nil {
		return nil, fmt.Errorf("probe: h2-flow-desync needs target and conn source")
	}
	conn0, err := p.dial(ctx, source)
	if err != nil {
		return nil, err
	}
	e := newExec(ctx, p.Name(), target, conn0, p.timeout(), defaultMaxHeader, orInt64(p.MaxBody, defaultMaxBody))
	_ = conn0.Close()

	authority := p.Authority
	if authority == "" {
		authority = target.HostHeader()
	}
	path := p.Path
	if path == "" {
		path = target.RequestPath()
	}
	mode := p.mode()
	if err := p.validateMode(mode); err != nil {
		return nil, err
	}
	hold := p.Hold
	if hold <= 0 {
		hold = 200 * time.Millisecond
	}
	idle := p.idle()

	// Baseline control TTFB samples.
	controlTTFB := make([]float64, 0, 4)
	for i := 0; i < 3; i++ {
		conn, err := p.dial(ctx, source)
		if err != nil {
			break
		}
		ex := newExec(ctx, p.Name()+"/control", target, conn, p.timeout(), defaultMaxHeader, orInt64(p.MaxBody, defaultMaxBody))
		tun, err := newH2Tunnel(ex, authority, orInt64(p.MaxBody, defaultMaxBody))
		if err != nil {
			_ = conn.Close()
			continue
		}
		start := time.Now()
		resp, _ := tun.do(ctx, "GET", path, idle)
		if resp != nil {
			controlTTFB = append(controlTTFB, float64(time.Since(start).Microseconds())/1000.0)
			e.res.Responses = append(e.res.Responses, resp.response(len(e.res.Responses)+1))
		}
		_ = conn.Close()
	}
	med := 50.0
	if len(controlTTFB) > 0 {
		med = medianSorted(controlTTFB)
	}
	noiseMS := maxFloat(robustSpread(controlTTFB), DefaultMinSigmaMS)
	cs := NewAnytimeValidCS(p.robustAlphaOrDefault(), 1/(2*noiseMS), noiseMS)
	anomalyMS := p.AnomalyShiftMS
	if anomalyMS <= 0 {
		anomalyMS = 4 * noiseMS
	}
	cs.ConfigureStop(anomalyMS, 1.5*noiseMS)

	mutTTFB := make([]float64, 0, p.attempts())
	confirmed := false
	for attempt := 1; attempt <= p.attempts(); attempt++ {
		conn, err := p.dial(ctx, source)
		if err != nil {
			e.addFinding(Finding{Kind: "dial_error", Confidence: ConfidenceLow, Detail: err.Error()})
			continue
		}
		e.attach(conn)
		tun, err := newH2Tunnel(e, authority, orInt64(p.MaxBody, defaultMaxBody))
		if err != nil {
			_ = conn.Close()
			e.conn = nil
			return e.finish(), err
		}
		start := time.Now()
		resp, stallErr := p.runFlowCase(ctx, conn, e, tun, mode, authority, path, hold, idle)
		ttfb := float64(time.Since(start).Microseconds()) / 1000.0
		if resp != nil {
			e.res.Responses = append(e.res.Responses, resp.response(len(e.res.Responses)+1))
			mutTTFB = append(mutTTFB, ttfb)
			if p.SuccessContains != "" && containsMarker(resp.body, p.SuccessContains) {
				e.addFinding(Finding{Kind: "h2_flow_confirmed", Confidence: ConfidenceHigh, Detail: fmt.Sprintf("marker %q observed", p.SuccessContains), Response: len(e.res.Responses)})
				confirmed = true
			}
		} else if stallErr != nil {
			// timeout/stall is timing evidence, not transport fault by itself.
			mutTTFB = append(mutTTFB, ttfb)
			e.addFinding(Finding{Kind: "h2_window_stall", Confidence: ConfidenceMedium, Detail: fmt.Sprintf("mode=%s stall/err=%v ttfb_ms=%.2f", mode, stallErr, ttfb)})
		}
		_ = conn.Close()
		e.conn = nil

		if len(mutTTFB) > 0 {
			delta := mutTTFB[len(mutTTFB)-1] - med
			cs.Observe(delta)
		}
		if len(mutTTFB) >= minRobustPairs {
			shift := HodgesLehmannShift(zeroCentered(controlTTFB), zeroCentered(mutTTFB))
			w2 := Wasserstein2Decompose(zeroCentered(controlTTFB), zeroCentered(mutTTFB))
			stop, signal := cs.ShouldStop(minRobustPairs)
			e.res.Math.CleanResiduals = zeroCentered(controlTTFB)
			e.res.Math.MutResiduals = zeroCentered(mutTTFB)
			e.res.Math.MutLatencies = append([]float64(nil), mutTTFB...)
			e.res.Math.NoiseMS = noiseMS
			e.res.Math.Hold = hold
			e.res.Math.CSObservations = cs.N
			e.res.Math.CSStopped = stop
			if (signal || mathAbs(shift) > anomalyMS) && len(mutTTFB) >= 4 {
				tda := ComputeTDA(mutTTFB, noiseMS)
				e.res.TDASummary = &tda
			}
			if signal && w2.Source != "proxy_noise" {
				e.addFinding(Finding{Kind: "h2_flow_timing_shift", Confidence: ConfidenceMedium,
					Detail: fmt.Sprintf("shift_ms=%.2f w2=%.4f src=%s", shift, w2.W2Sq, w2.Source), Score: clamp01(mathAbs(shift) / maxFloat(anomalyMS, 1))})
				e.res.TimingDivergence = "h2_window_stall"
				confirmed = true
			}
			if stop {
				break
			}
		}
	}
	e.res.Mutation = "h2_flow/" + mode
	burstMode := "h2-window-pacer"
	if mode == "settings-jitter" {
		burstMode = "h2-settings-jitter"
	}
	e.res.Burst = &Burst{Mode: burstMode, HoldMS: float64(hold.Microseconds()) / 1000.0, Requests: 1}
	if e.res.ParserDivergence == "" {
		if confirmed {
			e.res.ParserDivergence = string(ParserFEClosedBEWaiting)
		} else {
			e.res.ParserDivergence = string(ParserSyncOK)
		}
	}
	return e.finish(), nil
}

func (p *H2FlowDesyncProbe) robustAlphaOrDefault() float64 {
	if p.RobustAlpha > 0 && p.RobustAlpha < 1 {
		return p.RobustAlpha
	}
	return 0.05
}

func (p *H2FlowDesyncProbe) runFlowCase(ctx context.Context, conn net.Conn, e *exec, tun *h2Tunnel, mode, authority, path string, hold, idle time.Duration) (*h2StreamResponse, error) {
	if mode == "settings-jitter" {
		if err := p.writeJitterSettings(ctx, tun, hold); err != nil {
			return nil, err
		}
	}
	// Send HEADERS with END_HEADERS but no END_STREAM.
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for _, f := range []hpack.HeaderField{
		{Name: ":method", Value: "POST"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: authority},
		{Name: ":path", Value: path},
		{Name: "content-type", Value: "application/x-www-form-urlencoded"},
		{Name: "user-agent", Value: "omnislash-probe/1"},
	} {
		if err := enc.WriteField(f); err != nil {
			return nil, err
		}
	}
	var out bytes.Buffer
	fr := http2.NewFramer(&out, nil)
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: tun.nextID, BlockFragment: hb.Bytes(), EndHeaders: true, EndStream: false}); err != nil {
		return nil, err
	}
	if err := e.write(out.Bytes()); err != nil {
		return nil, err
	}

	body := []byte("x=1&y=2&z=3")
	pacer := &obfuscation.H2WindowPacer{StreamID: tun.nextID, FrameSize: len(body), WindowStep: 65535, Delay: hold}
	// Use pacer for controlled DATA+WINDOW_UPDATE+END_STREAM (shared primitive).
	// Write through a conn wrapper that records via exec.write.
	rw := &recordingSplitConn{conn: conn, exec: e}
	if err := pacer.WriteTo(rw, body); err != nil {
		return nil, err
	}
	return tun.readStream(ctx, tun.nextID, idle)
}

func (p *H2FlowDesyncProbe) writeJitterSettings(ctx context.Context, tun *h2Tunnel, hold time.Duration) error {
	first, second := jitterSettings()
	if err := tun.control(func(fr *http2.Framer) error {
		return fr.WriteSettings(first...)
	}); err != nil {
		return fmt.Errorf("probe: h2 settings-jitter first frame: %w", err)
	}
	delay := hold
	if delay <= 0 || delay > 250*time.Millisecond {
		delay = 50 * time.Millisecond
	}
	if err := sleepContext(ctx, delay); err != nil {
		return err
	}
	if err := tun.control(func(fr *http2.Framer) error {
		return fr.WriteSettings(second...)
	}); err != nil {
		return fmt.Errorf("probe: h2 settings-jitter second frame: %w", err)
	}
	return nil
}

func zeroCentered(v []float64) []float64 {
	if len(v) == 0 {
		return nil
	}
	med := medianSorted(v)
	out := make([]float64, len(v))
	for i, x := range v {
		out[i] = x - med
	}
	return out
}

var _ Probe = (*H2FlowDesyncProbe)(nil)
var _ MultiConnProbe = (*H2FlowDesyncProbe)(nil)
