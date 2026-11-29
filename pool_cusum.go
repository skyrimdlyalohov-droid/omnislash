package omnislash

import (
	"math"
	"time"
)

// CUSUMTracker is a one-sided Page-Hinkley accumulator for a positive change
// in the mean of a stream. It keeps only O(1) state:
//
//	S_t = max(0, S_{t-1} + (x_t - mu0 - delta))
//
// x_t is either a normalized proxy latency (ms) or a node failure indicator,
// mu0 is a rolling in-control baseline and delta is the tolerated drift. A
// trip occurs when S_t reaches threshold. Unlike a hard timeout this detects a
// steady drift before any single sample becomes an outlier, which is exactly
// how a degrading public proxy behaves.
//
// The baseline is updated with a small EMA while the process is in control so
// a permanently slower (but healthy) pool is not flagged forever. A trip also
// bumps failureScore, which can be used as a separate node failure indicator
// by the pool.
type CUSUMTracker struct {
	mu0          float64
	delta        float64
	threshold    float64
	alpha        float64
	value        float64
	peak         float64
	trips        int
	failureScore float64
	initialized  bool
}

const cusumBaselineAlpha = 0.05

// NewCUSUMTracker builds an accumulator. Non-positive slack/threshold fall
// back to safe defaults so a partially filled config cannot disable it.
func NewCUSUMTracker(mu0, delta, threshold float64) *CUSUMTracker {
	if delta < 0 {
		delta = 0
	}
	if threshold <= 0 {
		threshold = defaultCUSUMThresholdMS
	}
	if mu0 <= 0 {
		mu0 = 0
	}
	return &CUSUMTracker{mu0: mu0, delta: delta, threshold: threshold, alpha: cusumBaselineAlpha, initialized: true}
}

// NewCUSUM is kept as a constructor alias for callers using the older name.
func NewCUSUM(mu0, delta, threshold float64) *CUSUMTracker {
	return NewCUSUMTracker(mu0, delta, threshold)
}

// Observe feeds one sample and reports whether the threshold was crossed.
func (c *CUSUMTracker) Observe(x float64) bool {
	if c == nil || math.IsNaN(x) {
		return false
	}
	if !c.initialized {
		c.mu0 = x
		c.initialized = true
	}
	value := c.value + x - c.mu0 - c.delta
	if value < 0 || math.IsNaN(value) {
		value = 0
	}
	c.value = value
	if value > c.peak {
		c.peak = value
	}
	if value >= c.threshold {
		c.trips++
		c.failureScore++
		c.value = 0 // re-arm after a cooldown instead of tripping every sample
		return true
	}
	// Rolling baseline: while in control, slowly follow legitimate changes in
	// the pool's normal latency without erasing an ongoing drift signal.
	if x <= c.mu0+c.delta {
		c.mu0 += c.alpha * (x - c.mu0)
	}
	return false
}

// Reset clears the running sum while keeping the tuned baseline and threshold.
func (c *CUSUMTracker) Reset() {
	if c == nil {
		return
	}
	c.value = 0
	c.peak = 0
}

// ObserveFailure folds a binary node failure indicator into the accumulator.
// It uses the same Page-Hinkley update with x_t = 1 on failure, 0 otherwise,
// and is useful as an additional input alongside normalized latency.
func (c *CUSUMTracker) ObserveFailure(failed bool) bool {
	x := 0.0
	if failed {
		x = 1.0
	}
	return c.Observe(x)
}

func (c *CUSUMTracker) Value() float64        { return c.value }
func (c *CUSUMTracker) Peak() float64         { return c.peak }
func (c *CUSUMTracker) Trips() int            { return c.trips }
func (c *CUSUMTracker) Threshold() float64    { return c.threshold }
func (c *CUSUMTracker) FailureScore() float64 { return c.failureScore }
func (c *CUSUMTracker) Baseline() float64     { return c.mu0 }

const (
	defaultCUSUMDeltaMS     = 250.0
	defaultCUSUMThresholdMS = 1500.0
	defaultCUSUMCooldown    = 2 * time.Minute
)

func durationMS(d Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(time.Duration(d).Microseconds()) / 1000.0
}

// configureCUSUM applies the cooldown config to a proxy. It is called from
// NewPool; bare proxies in unit tests keep the safe defaults.
func (p *Proxy) configureCUSUM(cfg CooldownConfig) {
	if p == nil {
		return
	}
	delta := durationMS(cfg.CUSUMDelta)
	if delta <= 0 {
		delta = defaultCUSUMDeltaMS
	}
	threshold := durationMS(cfg.CUSUMThreshold)
	if threshold <= 0 {
		threshold = defaultCUSUMThresholdMS
	}
	cooldown := time.Duration(cfg.CUSUMCooldown)
	if cooldown <= 0 {
		cooldown = defaultCUSUMCooldown
	}
	p.mu.Lock()
	p.cusumDeltaMS = delta
	p.cusumThresholdMS = threshold
	p.cusumCooldown = cooldown
	p.mu.Unlock()
}

// observeCUSUM feeds one successful latency sample. mu0 is set from the first
// sample; a sustained positive drift then cools the proxy down before any hard
// timeout occurs. CUSUM observations never train the learning store.
func (p *Proxy) observeCUSUM(now time.Time, latency time.Duration) {
	if p == nil || latency <= 0 {
		return
	}
	x := float64(latency.Microseconds()) / 1000.0
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.hinf == nil {
		noise := math.Max(p.cusumDeltaMS, 1)
		p.hinf = NewHInfFilter(2, noise/2, noise)
	}
	p.hinf.Update(x)
	if !p.cusumReady {
		p.cusum = NewCUSUM(x, p.cusumDeltaMS, p.cusumThresholdMS)
		p.cusumReady = true
		return
	}
	if p.cusum.Observe(x) {
		until := now.Add(p.cusumCooldown)
		if until.After(p.cooldownUntil) {
			p.cooldownUntil = until
		}
		p.lastError = "cusum: sustained proxy latency drift"
	}
}

// HInfFilter is a scalar discrete H-infinity filter for non-Gaussian proxy
// latency. The gain is attenuated by a disturbance bound gamma so a single
// adversarial spike cannot move the baseline as far as a Kalman update would.
// It keeps O(1) state and never changes the transport path.
type HInfFilter struct {
	estimate     float64
	covariance   float64
	gamma        float64
	processNoise float64
	measureNoise float64
	lastGain     float64
	initialized  bool
}

// NewHInfFilter builds the filter. Invalid noise or gamma values fall back to
// safe defaults so a partly filled configuration cannot disable the filter.
func NewHInfFilter(gamma, processNoise, measurementNoise float64) *HInfFilter {
	if gamma <= 1 {
		gamma = 2
	}
	if processNoise < 0 {
		processNoise = 0
	}
	if measurementNoise <= 0 {
		measurementNoise = 1
	}
	return &HInfFilter{gamma: gamma, processNoise: processNoise, measureNoise: measurementNoise}
}

// Update absorbs one RTT sample (ms) and returns the robust baseline estimate.
func (f *HInfFilter) Update(z float64) float64 {
	if f == nil || math.IsNaN(z) {
		return 0
	}
	if !f.initialized {
		f.estimate = z
		f.covariance = f.measureNoise
		f.initialized = true
		f.lastGain = 0
		return f.estimate
	}
	predicted := f.covariance + f.processNoise
	// gamma^-2 term is the worst-case disturbance amplification allowed into
	// the gain; it keeps the filter below the Kalman gain for gamma < inf.
	denominator := predicted + f.measureNoise - predicted/(f.gamma*f.gamma)
	if denominator <= 1e-9 || math.IsNaN(denominator) {
		denominator = f.measureNoise
	}
	gain := predicted / denominator
	if gain < 0 || math.IsNaN(gain) {
		gain = 0
	}
	if gain > 1 {
		gain = 1
	}
	f.lastGain = gain
	f.estimate += gain * (z - f.estimate)
	f.covariance = (1 - gain) * predicted
	if f.covariance < 1e-6 {
		f.covariance = 1e-6
	}
	return f.estimate
}

func (f *HInfFilter) Estimate() float64 {
	if f == nil {
		return 0
	}
	return f.estimate
}
func (f *HInfFilter) Gain() float64 {
	if f == nil {
		return 0
	}
	return f.lastGain
}

// CriticalSlowingDown is the RG-flow early warning for a mutator escalation.
// Near a phase transition a stable fixed point loses resilience: lag-1
// autocorrelation rho1 tends to 1 and the response variance grows as a power
// law. The detector tracks both with O(1) exponentially weighted moments and
// reports a trip only after two consecutive windows satisfy both conditions.
type CriticalSlowingDown struct {
	mean       float64
	variance   float64
	lagProduct float64
	baseline   float64
	prevDev    float64
	risk       float64
	streak     int
	count      int
}

const csdAlpha = 0.08

// Observe feeds one RTT residual (or mutation-response magnitude). It returns
// true exactly when escalation should be frozen at the transition threshold.
func (c *CriticalSlowingDown) Observe(x float64) bool {
	if c == nil || math.IsNaN(x) {
		return false
	}
	if c.count == 0 {
		c.mean = x
		c.variance = 1e-6
		c.baseline = 1e-6
		c.prevDev = 0
		c.count = 1
		return false
	}
	deviation := x - c.mean
	c.mean += csdAlpha * deviation
	c.variance = (1-csdAlpha)*c.variance + csdAlpha*deviation*deviation
	c.lagProduct = (1-csdAlpha)*c.lagProduct + csdAlpha*c.prevDev*deviation
	c.prevDev = deviation
	c.count++

	variance := math.Max(c.variance, 1e-9)
	rho := c.lagProduct / variance
	if rho < 0 {
		rho = 0
	}
	if rho > 1 {
		rho = 1
	}
	growth := variance / math.Max(c.baseline, 1e-9)
	// log2 growth converts the power-law increase into a bounded risk score.
	score := rho * clampUnit(math.Log2(1+growth)/4)
	c.risk = score
	if rho >= 0.85 && growth >= 4 {
		c.streak++
	} else {
		c.streak = 0
		// While the system is in control, follow the slow drift of the baseline.
		c.baseline += csdAlpha * (variance - c.baseline)
	}
	return c.streak >= 2
}

func (c *CriticalSlowingDown) Risk() float64 {
	if c == nil {
		return 0
	}
	return c.risk
}
func (c *CriticalSlowingDown) Reset() {
	if c == nil {
		return
	}
	c.streak = 0
	c.risk = 0
	c.baseline = math.Max(c.variance, 1e-6)
}
