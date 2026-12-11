package probe

import (
	"fmt"
	"math"
	"sort"
)

// This file implements the small-sample telemetry contour used by
// differential-fuzz. All three estimators are stdlib-only and deterministic:
//   - Hodges-Lehmann location shift (29.3% breakdown point) instead of a mean
//     that a single public-proxy outlier can move arbitrarily far;
//   - 1D Wasserstein W1 plus the requested W2^2 decomposition into location,
//     scale and quantile-correlation (shape) components;
//   - an anytime-valid confidence sequence built from e-values, so a real
//     parser delay can stop the measurement after 3-4 pairs while keeping the
//     false-alarm level bounded by alpha (Ville's inequality).
//
// The sequential guarantee assumes that the variance proxy is fixed *before*
// any pair is observed. The caller passes the jitter-gate IQR for that reason;
// estimating it from the same pairs would invalidate the martingale bound.

// W2Breakdown is the auditable quadratic Wasserstein decomposition plus the
// proxy-vs-backend attribution derived from it.
type W2Breakdown struct {
	W1         float64
	W2Sq       float64
	LocationSq float64
	ScaleSq    float64
	ShapeSq    float64
	ShapeRatio float64
	Rho        float64
	SkewRatio  float64 // upper-tail / lower-tail spread of the mutated sample
	Source     string
}

// WassersteinComponents is the algebraic split of the 1D quadratic transport
// cost. ShapeSq is the part that cannot be explained by a location/scale
// change of the proxy stream; Rho is the correlation of sorted quantiles.
type WassersteinComponents struct {
	W1         float64
	W2Sq       float64
	LocationSq float64
	ScaleSq    float64
	ShapeSq    float64
	ShapeRatio float64
	Rho        float64
}

// HodgesLehmannShift returns the median of all pairwise differences
// mutated[j] - clean[i]. Unlike a difference of means it tolerates up to
// roughly 29.3% contaminated pairs, which is what a public proxy pool
// produces.
func HodgesLehmannShift(clean, mutated []float64) float64 {
	if len(clean) == 0 || len(mutated) == 0 {
		return 0
	}
	diffs := make([]float64, 0, len(clean)*len(mutated))
	for _, y := range mutated {
		for _, x := range clean {
			diffs = append(diffs, y-x)
		}
	}
	return medianSorted(diffs)
}

func medianSorted(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2
}

// resampleQuantiles maps an empirical sample onto n equally spaced quantile
// levels by linear interpolation. It lets W1/W2 compare samples of unequal
// length without silently truncating the longer side.
func resampleQuantiles(sorted []float64, n int) []float64 {
	out := make([]float64, n)
	if len(sorted) == 0 || n <= 0 {
		return out
	}
	if len(sorted) == 1 {
		for i := range out {
			out[i] = sorted[0]
		}
		return out
	}
	for i := range out {
		pos := float64(i) * float64(len(sorted)-1) / float64(max(n-1, 1))
		lo := int(math.Floor(pos))
		hi := int(math.Ceil(pos))
		if lo < 0 {
			lo = 0
		}
		if hi >= len(sorted) {
			hi = len(sorted) - 1
		}
		weight := pos - float64(lo)
		out[i] = sorted[lo]*(1-weight) + sorted[hi]*weight
	}
	return out
}

func meanStd(values []float64) (mean, std float64) {
	if len(values) == 0 {
		return 0, 0
	}
	for _, v := range values {
		mean += v
	}
	mean /= float64(len(values))
	for _, v := range values {
		d := v - mean
		std += d * d
	}
	std = math.Sqrt(std / float64(len(values)))
	return mean, std
}

// WassersteinDecompose computes W1 = mean |x_(i) - y_(i)| and the quadratic
// decomposition requested for the W2 metric:
//
//	W2^2 = (muP - muQ)^2 + (sigmaP - sigmaQ)^2 + 2 sigmaP sigmaQ (1 - rho)
//
// rho is the Pearson correlation of the two sorted (quantile) samples. The
// last term is reported as ShapeSq and ShapeRatio = ShapeSq / W2Sq.
func WassersteinDecompose(clean, mutated []float64) WassersteinComponents {
	if len(clean) == 0 || len(mutated) == 0 {
		return WassersteinComponents{}
	}
	xSorted := append([]float64(nil), clean...)
	ySorted := append([]float64(nil), mutated...)
	sort.Float64s(xSorted)
	sort.Float64s(ySorted)
	n := max(len(xSorted), len(ySorted))
	x := resampleQuantiles(xSorted, n)
	y := resampleQuantiles(ySorted, n)

	var w1 float64
	for i := range x {
		w1 += math.Abs(x[i] - y[i])
	}
	w1 /= float64(n)

	mx, sx := meanStd(x)
	my, sy := meanStd(y)
	location := (mx - my) * (mx - my)
	scale := (sx - sy) * (sx - sy)
	rho := quantileCorrelation(x, y, mx, my, sx, sy)
	shape := 2 * sx * sy * (1 - rho)
	if shape < 0 { // only possible after floating-point rounding
		shape = 0
	}
	total := location + scale + shape
	ratio := 0.0
	if total > 0 {
		ratio = shape / total
	}
	return WassersteinComponents{
		W1: w1, W2Sq: total, LocationSq: location, ScaleSq: scale,
		ShapeSq: shape, ShapeRatio: ratio, Rho: rho,
	}
}

// Wasserstein2Decompose is the named entry point requested by the Layer-3
// specification. It reuses the exact quadratic split and adds an attribution:
// a dominating ScaleSq with a small ShapeSq is proxy jitter, while a large
// ShapeSq is an asymmetric parser/backend tail that no amount of jitter
// scaling can explain.
func Wasserstein2Decompose(clean, mutated []float64) W2Breakdown {
	w := WassersteinDecompose(clean, mutated)
	b := W2Breakdown{
		W1: w.W1, W2Sq: w.W2Sq, LocationSq: w.LocationSq,
		ScaleSq: w.ScaleSq, ShapeSq: w.ShapeSq,
		ShapeRatio: w.ShapeRatio, Rho: w.Rho, Source: "inconclusive",
	}
	if len(mutated) > 0 {
		b.SkewRatio = tailSkewRatio(mutated)
	}
	if b.W2Sq <= 0 {
		return b
	}
	switch {
	case b.SkewRatio >= 3 || b.ShapeRatio >= 0.20 || b.Rho < 0.70 && b.ShapeSq > 0:
		b.Source = "backend_tail"
	case b.ScaleSq/b.W2Sq >= 0.50 && b.ShapeRatio <= 0.20:
		b.Source = "proxy_noise"
	case b.LocationSq/b.W2Sq >= 0.60:
		b.Source = "location_shift"
	}
	return b
}

// tailSkewRatio compares the upper and lower half-spreads of a sample. Proxy
// jitter is roughly symmetric (~1); a parser queue stuck for 250ms is strongly
// right-skewed and gives a large ratio even on a very short sample.
func tailSkewRatio(values []float64) float64 {
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	q50 := empiricalQuantile(sorted, 0.5)
	upper := empiricalQuantile(sorted, 0.9) - q50
	lower := q50 - empiricalQuantile(sorted, 0.1)
	if lower <= 0 {
		if upper <= 0 {
			return 1
		}
		return math.Inf(1)
	}
	if upper < 0 {
		return 0
	}
	return upper / lower
}

func empiricalQuantile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	pos := p * float64(len(sorted)-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo < 0 {
		lo = 0
	}
	if hi >= len(sorted) {
		hi = len(sorted) - 1
	}
	return sorted[lo]*(1-(pos-float64(lo))) + sorted[hi]*(pos-float64(lo))
}

func quantileCorrelation(x, y []float64, mx, my, sx, sy float64) float64 {
	if sx <= 0 || sy <= 0 {
		return 0
	}
	var cov float64
	for i := range x {
		cov += (x[i] - mx) * (y[i] - my)
	}
	cov /= float64(len(x))
	rho := cov / (sx * sy)
	if rho > 1 {
		return 1
	}
	if rho < -1 {
		return -1
	}
	return rho
}

// AnytimeValidCS lives in anytime_cs.go. It carries both the e-value
// martingale and the Howard-Ramdas confidence sequence used for early stopping.

// RobustTimingStats is the auditable summary written into Finding.Detail.
type RobustTimingStats struct {
	HL   float64
	W1   float64
	W2Sq float64
	// W2LocationMS and W2ScaleMS are the square roots of the location and
	// scale terms of the W2 decomposition. They are the discriminator between a
	// real parser-location shift and symmetric proxy/Pareto stretching: the
	// latter raises scale/shape while leaving location close to the channel
	// baseline.
	W2LocationMS float64
	W2ScaleMS    float64
	W2ShapeScore float64
	ShapeRatio   float64
	SkewRatio    float64
	W2Source     string
	Rho          float64
	EValue       float64
	LogE         float64
	N            int
	Stop         bool
	// BaselineMS is the existing HInf-filtered channel RTT baseline supplied
	// by the caller. RelativeShift is the Hodges-Lehmann location shift as a
	// fraction of that baseline; it lets a 1.5-2 ms parser delay on a 1-5 ms
	// channel clear the same 50% relative threshold a slow channel uses.
	BaselineMS    float64
	RelativeShift float64
}

// CombinedShiftScore maps a Mahalanobis distance to a normalized [0,1]
// evidence score. The detector's rejection threshold (3) maps to exactly 0.5,
// so a 0.5 export gate fires only on at-threshold or stronger shifts.
func CombinedShiftScore(distance float64) float64 {
	if distance <= 0 || math.IsNaN(distance) {
		return 0
	}
	return distance / (distance + 3)
}

// EvaluateCombinedShift scores 5D response metric vectors against the
// pre-registered in-control covariance (a diagonal noise model supplied by the
// caller, with a ridge term applied inside MahalanobisDistance). It is the
// Layer-3 multivariate detector: several individually sub-threshold shifts can
// still be anomalous together.
func EvaluateCombinedShift(vectors [][]float64, noise []float64) (float64, bool) {
	n := len(vectors)
	if n < 3 || len(noise) != combinedMetricsDim {
		return 0, false
	}
	dim := combinedMetricsDim
	mu := make([]float64, dim) // in-control null: every metric at zero shift
	cov := make([][]float64, dim)
	for i := 0; i < dim; i++ {
		cov[i] = make([]float64, dim)
		if noise[i] > 0 {
			cov[i][i] = noise[i] * noise[i]
		} else {
			cov[i][i] = 1
		}
	}
	best := 0.0
	for _, v := range vectors {
		if len(v) != dim {
			return 0, false
		}
		if d := MahalanobisDistance(v, mu, cov, 1e-6); d > best {
			best = d
		}
	}
	return best, best > 0
}

const combinedMetricsDim = 5

// EvaluateRobustTiming combines the distributional estimators with the
// sequential test. sigmaMS must be the pre-registered transport noise scale
// (the jitter-gate IQR in milliseconds), not an estimate from these pairs.
func EvaluateRobustTiming(clean, mutated []float64, alpha, sigmaMS, baselineMS float64) (RobustTimingStats, bool) {
	stats := RobustTimingStats{}
	if len(clean) == 0 || len(mutated) == 0 {
		return stats, false
	}
	if sigmaMS < DefaultMinSigmaMS {
		sigmaMS = DefaultMinSigmaMS
	}
	if alpha <= 0 || alpha >= 1 {
		alpha = 0.05
	}
	w := Wasserstein2Decompose(clean, mutated)
	stats.HL = HodgesLehmannShift(clean, mutated)
	stats.W1 = w.W1
	stats.W2Sq = w.W2Sq
	stats.W2LocationMS = math.Sqrt(math.Max(0, w.LocationSq))
	stats.W2ScaleMS = math.Sqrt(math.Max(0, w.ScaleSq))
	stats.W2ShapeScore = w.ShapeRatio
	stats.ShapeRatio = w.ShapeRatio
	stats.SkewRatio = w.SkewRatio
	stats.W2Source = w.Source
	stats.Rho = w.Rho

	cs := NewAnytimeValidCS(alpha, 1/(2*sigmaMS), sigmaMS)
	n := min(len(clean), len(mutated))
	for i := 0; i < n; i++ {
		cs.Observe(mutated[i] - clean[i])
	}
	stats.EValue = cs.EValue()
	stats.LogE = cs.LogE
	stats.N = cs.N
	stats.Stop = cs.Stop()
	stats.BaselineMS = baselineMS
	if baselineMS > 0 {
		stats.RelativeShift = math.Abs(stats.HL) / baselineMS
	}
	// The absolute e-value test is calibrated against the transport jitter and
	// can miss a sub-jitter parser delay on a very fast channel. Reuse the
	// existing W2 location attribution and the HInf baseline as a relative
	// gate: >=50% of the channel RTT is anomalous even when 1.5-2 ms is below
	// the absolute anomaly band. It requires the same minimum pair count and
	// never fires on a clean or slow channel.
	if stats.N >= minRobustPairs && stats.W2Source == "location_shift" &&
		math.Abs(stats.HL) >= DefaultMinSigmaMS && stats.RelativeShift >= 0.50 {
		stats.Stop = true
	}
	return stats, stats.Stop
}

const (
	// timingLocationFloorMS is the absolute minimum location shift that can be
	// called a parser/backend delay. Below it, W2 is proxy jitter, not a target
	// behaviour.
	timingLocationFloorMS = 12.0
	// timingLocationScaleFraction keeps a loud symmetric Pareto channel from
	// manufacturing a location verdict by scale alone.
	timingLocationScaleFraction = 0.45
	// timingLocationBaselineFraction is the decisive relative gate. A real
	// 60 ms blind delay on a 50-70 ms channel clears it; a 20-45 ms Pareto
	// location artifact on a 90-130 ms channel does not.
	timingLocationBaselineFraction = 0.45
)

// timingEvidenceQualified is the single gate for medium timing verdicts:
// combined_weak_shift, Timing_Desync and parser_tail_asymmetry. It requires a
// location-dominant W2 component that is material against both the scale
// component and the HInf channel baseline. A symmetric Pareto stretch with a
// large W2Scale but a small location component is rejected even when the
// Mahalanobis/e-value thresholds are crossed.
//
// The shape term is not required to be large: in the honest field runs a real
// 60 ms blind delay produced a low W2ShapeScore (0.00-0.03) and a
// location_shift/backend-tail attribution, while Pareto noise often produced a
// high shape score. W2ShapeScore is therefore used only as attribution
// evidence, never as a positive trigger by itself.
func timingEvidenceQualified(stats RobustTimingStats) bool {
	if stats.N < minRobustPairs || stats.W2LocationMS <= 0 {
		return false
	}
	floor := math.Max(timingLocationFloorMS, timingLocationScaleFraction*stats.W2ScaleMS)
	if stats.BaselineMS > 0 {
		floor = math.Max(floor, timingLocationBaselineFraction*stats.BaselineMS)
	}
	if stats.W2LocationMS <= floor {
		return false
	}
	// Location-dominant W2 is the primary signal. A right-tail skew is allowed
	// as a secondary attribution when the backend queue (not symmetric proxy
	// scaling) produced the location shift.
	return stats.W2Source == "location_shift" || stats.SkewRatio >= 3.0
}

// MahalanobisDistance computes sqrt((v-mu)^T (Sigma + lambda I)^-1 (v-mu))
// with a Gauss-Jordan inverse and partial pivoting. The ridge term keeps the
// inverse well-defined on the 3-8 pair samples used here. It catches a
// combination of individually sub-threshold metric shifts.
func MahalanobisDistance(v, mu []float64, cov [][]float64, lambda float64) float64 {
	n := len(v)
	if n == 0 || len(mu) != n || len(cov) != n {
		return 0
	}
	if lambda <= 0 {
		lambda = 1e-6
	}
	a := make([][]float64, n)
	for i := range a {
		if len(cov[i]) != n {
			return 0
		}
		a[i] = make([]float64, 2*n)
		copy(a[i], cov[i])
		a[i][i] += lambda
		a[i][n+i] = 1
	}
	if !gaussJordanInverse(a) {
		return 0
	}
	d := make([]float64, n)
	for i := range d {
		d[i] = v[i] - mu[i]
	}
	sum := 0.0
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			sum += d[i] * a[i][n+j] * d[j]
		}
	}
	if sum <= 0 || math.IsNaN(sum) || math.IsInf(sum, 0) {
		return 0
	}
	return math.Sqrt(sum)
}

// gaussJordanInverse reduces the augmented matrix in place. The left half
// becomes the identity and the right half the inverse of the original matrix.
func gaussJordanInverse(a [][]float64) bool {
	n := len(a)
	for col := 0; col < n; col++ {
		pivot := col
		for r := col + 1; r < n; r++ {
			if math.Abs(a[r][col]) > math.Abs(a[pivot][col]) {
				pivot = r
			}
		}
		if math.Abs(a[pivot][col]) < 1e-12 {
			return false
		}
		if pivot != col {
			a[col], a[pivot] = a[pivot], a[col]
		}
		divisor := a[col][col]
		for c := 0; c < 2*n; c++ {
			a[col][c] /= divisor
		}
		for r := 0; r < n; r++ {
			if r == col {
				continue
			}
			factor := a[r][col]
			if factor == 0 {
				continue
			}
			for c := 0; c < 2*n; c++ {
				a[r][c] -= factor * a[col][c]
			}
		}
	}
	return true
}

// Format is a compact, deterministic detail string for raw-exchange review.
func (s RobustTimingStats) Format() string {
	return fmt.Sprintf("hl_ms=%.3f w1_ms=%.3f w2sq=%.3f loc_ms=%.3f scale_ms=%.3f shape=%.3f skew=%.3f source=%s rho=%.3f log_e=%.3f n=%d baseline_ms=%.3f relative=%.3f",
		s.HL, s.W1, s.W2Sq, s.W2LocationMS, s.W2ScaleMS, s.ShapeRatio, s.SkewRatio,
		s.W2Source, s.Rho, s.LogE, s.N, s.BaselineMS, s.RelativeShift)
}
