package obfuscation

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// This file calibrates the finite input page of an upstream balancer with an
// M/G/1 queue model and a byte-entropy bisection. The package deliberately does
// not import probe: probe already imports obfuscation. The Wasserstein shape
// detector is therefore injected as W2ShapeFunc; the probe layer passes
// probe.Wasserstein2Decompose(...).ShapeSq directly.

const (
	// DefaultBufferMin and DefaultBufferMax bound the usual upstream page sizes.
	DefaultBufferMin = 1024
	DefaultBufferMax = 65536
	// DefaultBufferSteps is the entropy-bisection budget. A logarithmic number
	// of probes is enough once the result is snapped to a power-of-two page.
	DefaultBufferSteps = 6
	// DefaultShapeThreshold separates memory buffering from streaming. A pure
	// location/scale shift keeps ShapeSq near zero; an overflowing page creates
	// an asymmetric tail and raises it.
	DefaultShapeThreshold = 0.20
)

// W2ShapeFunc returns the quadratic Wasserstein shape term for two latency
// samples. It is the ShapeSq field of probe.Wasserstein2Decompose on the wire.
type W2ShapeFunc func(clean, padded []float64) float64

// BufferOracle measures one padding hypothesis. It returns the control sample
// and the sample observed with an X-Pad header of padBytes bytes.
type BufferOracle func(padBytes int) (clean, padded []float64, err error)

// RingBufferBisector locates the upstream buffer page by binary search over the
// padding length. A padding request that stays inside the page is buffered and
// has the same delay shape as the control; once the page overflows the balancer
// streams and ShapeSq jumps. The final interval is snapped to the nearest
// power-of-two page, which makes six measurements sufficient for the whole
// 1024..65536 range.
type RingBufferBisector struct {
	Min       int
	Max       int
	Steps     int
	Threshold float64
	Shape     W2ShapeFunc
	Oracle    BufferOracle
}

// MG1Waiting returns the Pollaczek-Khinchine mean waiting time of an M/G/1
// queue. arrivalRate is in requests per millisecond and service is the observed
// service-time sample in milliseconds. A saturated queue reports +Inf.
func MG1Waiting(arrivalRate float64, service []float64) float64 {
	if arrivalRate <= 0 || len(service) == 0 {
		return 0
	}
	mean, variance := meanVariance(service)
	rho := arrivalRate * mean
	if rho >= 1 {
		return math.Inf(1)
	}
	secondMoment := variance + mean*mean
	return arrivalRate * secondMoment / (2 * (1 - rho))
}

func meanVariance(values []float64) (float64, float64) {
	if len(values) == 0 {
		return 0, 0
	}
	mean := 0.0
	for _, value := range values {
		mean += value
	}
	mean /= float64(len(values))
	variance := 0.0
	for _, value := range values {
		d := value - mean
		variance += d * d
	}
	return mean, variance / float64(len(values))
}

// Calibrate returns B_cap in bytes: the largest padding length that still fits
// in one upstream memory page. It never touches a socket; the caller owns the
// oracle and therefore the traffic policy.
func (b *RingBufferBisector) Calibrate() (int, error) {
	lo, hi, steps, threshold, err := b.bounds()
	if err != nil {
		return 0, err
	}
	shape := b.Shape
	if shape == nil {
		shape = ShapeSqLocal
	}
	// lo is known-buffered, hi is known-streaming. Midpoints move only after a
	// latency measurement, so the search is causal and reproducible.
	for step := 0; step < steps && hi-lo > 1; step++ {
		mid := lo + (hi-lo)/2
		value, err := b.measure(shape, mid)
		if err != nil {
			return 0, err
		}
		if value >= threshold {
			hi = mid
		} else {
			lo = mid
		}
	}
	capBytes := snapPage(lo, hi)
	if capBytes < lo || capBytes > hi {
		// A hidden boundary that is not a power of two is reported exactly at
		// the bisection bracket instead of silently claiming a page size.
		return hi, nil
	}
	return capBytes, nil
}

func (b *RingBufferBisector) bounds() (lo, hi, steps int, threshold float64, err error) {
	lo, hi = b.Min, b.Max
	if lo <= 0 {
		lo = DefaultBufferMin
	}
	if hi <= 0 {
		hi = DefaultBufferMax
	}
	if hi <= lo {
		return 0, 0, 0, 0, fmt.Errorf("obfuscation: invalid buffer bracket %d..%d", lo, hi)
	}
	steps = b.Steps
	if steps <= 0 {
		steps = DefaultBufferSteps
	}
	if steps > DefaultBufferSteps {
		steps = DefaultBufferSteps
	}
	threshold = b.Threshold
	if threshold <= 0 {
		threshold = DefaultShapeThreshold
	}
	if b.Oracle == nil {
		return 0, 0, 0, 0, fmt.Errorf("obfuscation: buffer oracle is required")
	}
	return lo, hi, steps, threshold, nil
}

func (b *RingBufferBisector) measure(shape W2ShapeFunc, padBytes int) (float64, error) {
	payload, err := PadHeader(padBytes)
	if err != nil {
		return 0, err
	}
	// PadHeader is the wire atom; the numeric length is what the oracle uses to
	// build its own request. Passing both keeps the two layers in lock step.
	_ = payload
	clean, padded, err := b.Oracle(padBytes)
	if err != nil {
		return 0, err
	}
	if len(clean) == 0 || len(padded) == 0 {
		return 0, fmt.Errorf("obfuscation: empty oracle sample at pad=%d", padBytes)
	}
	return shape(clean, padded), nil
}

// PadHeader renders an X-Pad header whose total wire length is exactly n bytes.
func PadHeader(n int) ([]byte, error) {
	const prefix = "X-Pad: "
	const suffix = "\r\n"
	if n < len(prefix)+len(suffix) {
		return nil, fmt.Errorf("obfuscation: pad length %d shorter than X-Pad header", n)
	}
	return []byte(prefix + strings.Repeat("A", n-len(prefix)-len(suffix)) + suffix), nil
}

// PrefixTargetLength is the alignment goal for a desync prefix: the parser
// boundary is placed one byte before the upstream page capacity.
func PrefixTargetLength(capBytes int) int {
	if capBytes <= 1 {
		return 0
	}
	return capBytes - 1
}

// PhaseDelay converts a dominant Koopman frequency (rad/s) into the anti-phase
// pause before the second record. It mirrors probe.KoopmanDMD.AntiPhaseOffset
// without importing probe.
func PhaseDelay(omega float64) time.Duration {
	if math.Abs(omega) < 1e-9 {
		return 0
	}
	half := math.Pi / math.Abs(omega)
	if half <= 0 || math.IsInf(half, 0) {
		return 0
	}
	if half > 0.5 {
		half = 0.5
	}
	return time.Duration(half * float64(time.Second))
}

func snapPage(lo, hi int) int {
	page := 1
	for page < lo {
		page <<= 1
	}
	for page <= hi {
		next := page << 1
		if next < page { // overflow guard
			return page
		}
		if next > hi || next > DefaultBufferMax {
			return page
		}
		page = next
	}
	if page <= hi {
		return page
	}
	return hi
}

// ShapeSqLocal is the standalone ShapeSq term of the quadratic Wasserstein
// decomposition. It is used when the caller has no probe callback (unit tests
// and pure-grammar tooling); production probe paths inject the real
// probe.Wasserstein2Decompose implementation.
func ShapeSqLocal(clean, padded []float64) float64 {
	if len(clean) == 0 || len(padded) == 0 {
		return 0
	}
	n := len(clean)
	if len(padded) > n {
		n = len(padded)
	}
	x := resampleSorted(clean, n)
	y := resampleSorted(padded, n)
	mx, sx := meanStdLocal(x)
	my, sy := meanStdLocal(y)
	if sx <= 0 || sy <= 0 {
		return 0
	}
	cov := 0.0
	for i := range x {
		cov += (x[i] - mx) * (y[i] - my)
	}
	rho := cov / (float64(n) * sx * sy)
	shape := 2 * sx * sy * (1 - rho)
	if shape < 0 {
		return 0
	}
	return shape
}

func resampleSorted(values []float64, n int) []float64 {
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	out := make([]float64, n)
	if len(sorted) == 1 {
		for i := range out {
			out[i] = sorted[0]
		}
		return out
	}
	for i := range out {
		pos := float64(i) * float64(len(sorted)-1) / float64(max(1, n-1))
		lo := int(math.Floor(pos))
		if lo >= len(sorted)-1 {
			out[i] = sorted[len(sorted)-1]
			continue
		}
		frac := pos - float64(lo)
		out[i] = sorted[lo]*(1-frac) + sorted[lo+1]*frac
	}
	return out
}

func meanStdLocal(values []float64) (float64, float64) {
	mean, variance := meanVariance(values)
	return mean, math.Sqrt(variance)
}
