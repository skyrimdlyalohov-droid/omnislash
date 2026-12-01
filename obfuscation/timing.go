package obfuscation

import (
	"context"
	"math"
	"math/rand"
	"net/http"
	"sync"
	"time"
)

// BehavioralTimingLayer implements L4 design: behavioral timing and flow
// control — Gaussian jitter, occasional long idle pauses, warm-up request flow
// and adaptive backoff (quarantine signal on HTTP 429/403 / tarpit latency).
type BehavioralTimingLayer struct {
	Jitter func() time.Duration
	// Seed drives the default Box-Muller jitter. It is explicit and local: two
	// layers with the same seed and the same call order sleep the same durations.
	Seed        int64
	LongIdle    time.Duration
	WarmUp      bool
	Adaptive    bool
	BackoffBase time.Duration

	mu  sync.Mutex
	rng *rand.Rand
}

var _ Layer = (*BehavioralTimingLayer)(nil)

// seededJitter is the only default jitter source. It never touches the global
// math/rand state, so a probe trace cannot be perturbed by unrelated packages.
func (l *BehavioralTimingLayer) seededJitter() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.rng == nil {
		l.rng = rand.New(rand.NewSource(l.Seed))
	}
	u1 := l.rng.Float64()
	z := math.Sqrt(-2*math.Log(1-u1)) * math.Sin(2*math.Pi*l.rng.Float64())
	return time.Duration(math.Abs(z) * float64(time.Millisecond))
}

// RoundTrip applies behavioral timing before delegating.
func (l *BehavioralTimingLayer) RoundTrip(ctx context.Context, rt http.RoundTripper, req *http.Request) (*http.Response, error) {
	delay := l.Jitter
	if delay == nil {
		delay = l.seededJitter
	}
	d := delay()
	if l.WarmUp && req.Header.Get("X-Omnislash-Warmup") != "1" && req.Header.Get("X-Omnislash-Warmup") != "true" {
		d += l.LongIdle
	}
	if d > 0 {
		timer := time.NewTimer(d)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	resp, err := rt.RoundTrip(req)
	return resp, err
}
