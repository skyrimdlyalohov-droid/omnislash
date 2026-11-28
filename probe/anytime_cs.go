package probe

import "math"

// AnytimeValidCS is a sequential, anytime-valid confidence sequence for the
// mean shift between paired clean/mutated timing residuals.
//
// It carries two complementary tests over the same stream:
//
//  1. A Ville e-value martingale exp(lambda*delta - lambda^2*rho/2) whose
//     crossing of 1/alpha gives the classical sequential rejection.
//
//  2. A Howard-Ramdas confidence sequence (a sub-Gaussian super-martingale):
//
//     C_t(alpha) = delta_hat +- sqrt( 2*(v_t + rho)
//     * ln( (1/alpha) * sqrt((v_t + rho)/rho) ) / t^2 )
//
//     rho is the variance proxy fixed before the first pair (from the jitter
//     gate IQR), not learned from the same residuals. This is what makes
//     stopping at t >= 3 statistically valid instead of optional stopping.
//
// The interval is used for a three-way decision: entirely in the zero band
// (stop, no signal), entirely above the anomaly threshold (stop, signal), or
// inconclusive (keep sampling).
type AnytimeValidCS struct {
	Alpha         float64
	Lambda        float64
	VarianceProxy float64 // rho, in ms^2, pinned before sampling
	LogE          float64
	N             int

	deltaSum  float64
	deltaSq   float64
	anomalyMS float64
	zeroMS    float64
}

// NewAnytimeValidCS builds a sequential test with fixed tuning. sigmaMS is the
// pre-registered noise scale in milliseconds. Non-positive inputs fall back to
// safe defaults; alpha is clamped to (0, 1).
func NewAnytimeValidCS(alpha, lambda, sigmaMS float64) AnytimeValidCS {
	if alpha <= 0 || alpha >= 1 {
		alpha = 0.05
	}
	if lambda <= 0 {
		lambda = 1
	}
	if sigmaMS <= 0 {
		sigmaMS = DefaultMinSigmaMS
	}
	rho := sigmaMS * sigmaMS
	return AnytimeValidCS{
		Alpha:         alpha,
		Lambda:        lambda,
		VarianceProxy: rho,
		anomalyMS:     4 * sigmaMS,
		zeroMS:        1.5 * sigmaMS,
	}
}

// ConfigureStop sets the two decision bands in milliseconds. A zero band of
// zero disables the "no shift" early exit; a non-positive anomaly threshold
// disables the "signal" early exit.
func (cs *AnytimeValidCS) ConfigureStop(anomalyMS, zeroMS float64) {
	if cs == nil {
		return
	}
	cs.anomalyMS = anomalyMS
	cs.zeroMS = zeroMS
}

// Observe adds one paired residual difference (mutated - clean) and reports
// whether the Ville e-value threshold has been crossed. It also updates the
// sufficient statistics of the Howard-Ramdas interval.
func (cs *AnytimeValidCS) Observe(delta float64) bool {
	if cs == nil {
		return false
	}
	if math.IsNaN(delta) || math.IsInf(delta, 0) {
		delta = 0
	}
	logValue := cs.Lambda*delta - 0.5*cs.Lambda*cs.Lambda*cs.VarianceProxy
	if math.IsNaN(logValue) {
		logValue = math.Inf(-1)
	}
	cs.LogE += logValue
	cs.N++
	cs.deltaSum += delta
	cs.deltaSq += delta * delta
	return cs.Stop()
}

// Stop reports whether the current e-process rejects the no-shift hypothesis.
func (cs AnytimeValidCS) Stop() bool {
	return cs.N > 0 && cs.LogE >= -math.Log(cs.Alpha)
}

// EValue returns the compound e-value (may overflow to +Inf after a strong and
// sustained shift; Stop compares in log space and stays finite).
func (cs AnytimeValidCS) EValue() float64 { return math.Exp(cs.LogE) }

// Threshold is the crossing level 1/alpha.
func (cs AnytimeValidCS) Threshold() float64 { return 1 / cs.Alpha }

// DeltaHat is the running mean of paired residuals.
func (cs AnytimeValidCS) DeltaHat() float64 {
	if cs.N <= 0 {
		return 0
	}
	return cs.deltaSum / float64(cs.N)
}

// ConfidenceInterval returns the Howard-Ramdas anytime-valid interval for the
// mean shift. Before the first observation it degenerates to {0}.
func (cs AnytimeValidCS) ConfidenceInterval() (lo, hi float64) {
	if cs.N <= 0 {
		return 0, 0
	}
	t := float64(cs.N)
	mean := cs.deltaSum / t
	v := cs.deltaSq/t - mean*mean
	if v < 0 || math.IsNaN(v) {
		v = 0
	}
	rho := cs.VarianceProxy
	if rho <= 0 || math.IsNaN(rho) {
		rho = DefaultMinSigmaMS * DefaultMinSigmaMS
	}
	spread := v + rho
	logTerm := (1 / cs.Alpha) * math.Sqrt(spread/rho)
	if logTerm <= 1 || math.IsNaN(logTerm) {
		return mean, mean
	}
	width := math.Sqrt(2*spread*math.Log(logTerm)) / t
	return mean - width, mean + width
}

// ShouldStop applies the three-way early-stop rule once at least minPairs have
// been observed. signal is true only when the whole interval is above the
// anomaly threshold; otherwise a stop means "no evidence of a shift".
func (cs AnytimeValidCS) ShouldStop(minPairs int) (stop, signal bool) {
	if cs.N < max(minPairs, 1) {
		return false, false
	}
	lo, hi := cs.ConfidenceInterval()
	if math.IsNaN(lo) || math.IsNaN(hi) {
		return false, false
	}
	if cs.anomalyMS > 0 && lo > cs.anomalyMS {
		return true, true
	}
	if cs.zeroMS > 0 && lo >= -cs.zeroMS && hi <= cs.zeroMS {
		return true, false
	}
	return false, false
}
