package probe

import (
	"math"
	"testing"
)

func TestHodgesLehmannShiftIgnoresProxyOutliers(t *testing.T) {
	clean := []float64{100, 100, 100, 100, 100, 10000}
	mutated := []float64{150, 150, 150, 150, 150}
	if got := HodgesLehmannShift(clean, mutated); math.Abs(got-50) > 1e-9 {
		t.Fatalf("Hodges-Lehmann shift = %.3f, want 50 (mean would be corrupted)", got)
	}
	if got := HodgesLehmannShift(mutated, clean); math.Abs(got+50) > 1e-9 {
		t.Fatalf("reverse shift = %.3f, want -50", got)
	}
	if got := HodgesLehmannShift(nil, mutated); got != 0 {
		t.Fatalf("empty side shift = %v, want 0", got)
	}
}

func TestWassersteinDecompose(t *testing.T) {
	identical := WassersteinDecompose([]float64{1, 2, 3}, []float64{1, 2, 3})
	if math.Abs(identical.W1) > 1e-9 || math.Abs(identical.W2Sq) > 1e-9 {
		t.Fatalf("identical samples: %+v", identical)
	}

	shift := WassersteinDecompose([]float64{1, 2, 3}, []float64{4, 5, 6})
	if math.Abs(shift.W1-3) > 1e-9 || math.Abs(shift.W2Sq-9) > 1e-9 {
		t.Fatalf("pure location shift: %+v", shift)
	}
	if math.Abs(shift.LocationSq-9) > 1e-9 || shift.ShapeSq > 1e-9 {
		t.Fatalf("location/shape split = %.3f/%.3f, want 9/0", shift.LocationSq, shift.ShapeSq)
	}

	shape := WassersteinDecompose([]float64{0, 0, 0, 10}, []float64{0, 10, 10, 10})
	if math.Abs(shape.W1-5) > 1e-9 {
		t.Fatalf("W1 = %.3f, want 5", shape.W1)
	}
	if math.Abs(shape.W2Sq-(shape.LocationSq+shape.ScaleSq+shape.ShapeSq)) > 1e-9 {
		t.Fatalf("W2 decomposition is not additive: %+v", shape)
	}
	if shape.ShapeSq <= 0 || shape.ShapeRatio <= 0 {
		t.Fatalf("asymmetric queue tail produced no shape component: %+v", shape)
	}
	if shape.Rho < -1 || shape.Rho > 1 {
		t.Fatalf("quantile correlation out of range: %.3f", shape.Rho)
	}
}

func TestW2DecomposeDistinguishesProxyJitterFromParserTail(t *testing.T) {
	proxy := Wasserstein2Decompose(
		[]float64{98, 99, 100, 100, 101, 102},
		[]float64{80, 90, 100, 110, 120, 130},
	)
	tail := Wasserstein2Decompose(
		[]float64{99, 100, 100, 101, 100, 99},
		[]float64{100, 100, 100, 100, 100, 350},
	)
	if proxy.Source != "proxy_noise" {
		t.Fatalf("symmetric jitter spread attributed to %q: %+v", proxy.Source, proxy)
	}
	if tail.Source != "backend_tail" {
		t.Fatalf("250ms parser tail attributed to %q: %+v", tail.Source, tail)
	}
	if proxy.ShapeSq > tail.ShapeSq {
		t.Fatalf("proxy shape %.3f exceeded parser tail shape %.3f", proxy.ShapeSq, tail.ShapeSq)
	}
}

func TestTimingEvidenceGateRejectsSymmetricParetoLocation(t *testing.T) {
	// Values are taken from the honest heavy-Pareto audit: location 12.3 ms,
	// scale 3.1 ms, HInf 122 ms. It crossed the old Mahalanobis/e-value gate but
	// is not a real parser delay.
	heavy := RobustTimingStats{
		N: 5, W2LocationMS: 12.3, W2ScaleMS: 3.1, W2ShapeScore: 0.75,
		W2Source: "backend_tail", SkewRatio: 4.7, BaselineMS: 122.0,
	}
	if timingEvidenceQualified(heavy) {
		t.Fatalf("heavy Pareto location was accepted: %+v", heavy)
	}
	// A real 61.5 ms blind delay on a 57 ms channel: location dominates scale
	// and clears the baseline fraction.
	blind := RobustTimingStats{
		N: 5, W2LocationMS: 61.5, W2ScaleMS: 5.8, W2ShapeScore: 0.01,
		W2Source: "location_shift", SkewRatio: 0.17, BaselineMS: 57.0,
	}
	if !timingEvidenceQualified(blind) {
		t.Fatalf("real blind location was rejected: %+v", blind)
	}
	// A right-tail queued backend can have a low shape score but a large skew;
	// the gate accepts the location plus that attribution.
	tail := blind
	tail.W2Source = "backend_tail"
	tail.SkewRatio = 6.8
	if !timingEvidenceQualified(tail) {
		t.Fatalf("right-tail blind location was rejected: %+v", tail)
	}
	// Symmetric scale-only stretch must not qualify even with a large location
	// component relative to the absolute floor.
	symmetric := RobustTimingStats{
		N: 5, W2LocationMS: 20, W2ScaleMS: 30, W2ShapeScore: 0.05,
		W2Source: "proxy_noise", SkewRatio: 1.0, BaselineMS: 100,
	}
	if timingEvidenceQualified(symmetric) {
		t.Fatalf("symmetric scale stretch was accepted: %+v", symmetric)
	}
}

func TestEvaluateCombinedShiftCatchesDistributedWeakSignals(t *testing.T) {
	noise := []float64{1, 0.25, 32, 0.1, 0.1}
	quiet := [][]float64{{0, 0, 0, 0, 0}, {0, 0, 0, 0, 0}, {0, 0, 0, 0, 0}}
	if d, ok := EvaluateCombinedShift(quiet, noise); ok && d > 0 {
		t.Fatalf("all-zero vectors produced distance %.3f", d)
	}
	weak := [][]float64{
		{2.5, 0.5, 40, 0.2, 0.2},
		{2.6, 0.5, 40, 0.2, 0.2},
		{2.5, 0.6, 41, 0.2, 0.2},
	}
	d, ok := EvaluateCombinedShift(weak, noise)
	if !ok || d <= 3 {
		t.Fatalf("combined weak shifts were not flagged: d=%.3f ok=%v", d, ok)
	}
	if _, ok := EvaluateCombinedShift(weak[:2], noise); ok {
		t.Fatal("fewer than three vectors must not produce a detector verdict")
	}
}

func TestMahalanobisDistanceWithRidgeInverse(t *testing.T) {
	cov := [][]float64{{1, 0.8, 0}, {0.8, 1, 0}, {0, 0, 1}}
	mu := []float64{0, 0, 0}
	if d := MahalanobisDistance([]float64{0, 0, 0}, mu, cov, 0.1); d != 0 {
		t.Fatalf("zero deviation distance = %.3f", d)
	}
	single := MahalanobisDistance([]float64{1, 0, 0}, mu, cov, 0.1)
	if single <= 0 {
		t.Fatalf("single-axis distance = %.3f", single)
	}
	// Positively correlated axes share variance: the same per-axis deviation
	// is less anomalous along the correlated direction.
	correlated := MahalanobisDistance([]float64{1, 1, 0}, mu, cov, 0.1)
	independent := MahalanobisDistance([]float64{1, 0, 1}, mu, cov, 0.1)
	if correlated >= independent {
		t.Fatalf("correlated %.3f >= independent %.3f", correlated, independent)
	}
	// A singular covariance must be rescued by lambda, not panic or return NaN.
	singular := [][]float64{{1, 1}, {1, 1}}
	if d := MahalanobisDistance([]float64{1, -1}, []float64{0, 0}, singular, 0.5); d <= 0 {
		t.Fatalf("ridge inverse on singular covariance = %.3f", d)
	}
	if d := MahalanobisDistance([]float64{1}, mu, cov, 1); d != 0 {
		t.Fatalf("dimension mismatch should be rejected, got %.3f", d)
	}
}

func TestAnytimeValidCSStopsOnlyOnSustainedShift(t *testing.T) {
	quiet := NewAnytimeValidCS(0.05, 1, 1)
	for i := 0; i < 4; i++ {
		if quiet.Observe(0) {
			t.Fatalf("no-shift sequence stopped at pair %d: %+v", i+1, quiet)
		}
	}
	if quiet.EValue() > quiet.Threshold() {
		t.Fatalf("no-shift e-value %.3f crossed threshold %.3f", quiet.EValue(), quiet.Threshold())
	}

	shifted := NewAnytimeValidCS(0.05, 1, 1)
	if shifted.Observe(2) {
		t.Fatalf("Ville threshold ln(20) must not be crossed by a single 2ms pair: %+v", shifted)
	}
	if !shifted.Observe(2) {
		t.Fatalf("a sustained 2ms shift with sigma=1ms should cross after two pairs: %+v", shifted)
	}

	// Escalation must be monotone: once the martingale crosses it never un-crosses.
	before := shifted.EValue()
	shifted.Observe(1)
	if shifted.EValue() < before {
		t.Fatalf("e-value decreased after another positive observation")
	}
}

func TestEvaluateRobustTiming(t *testing.T) {
	clean := []float64{-1, 1, -1, 1}
	mutated := []float64{19, 21, 19, 21}
	stats, ok := EvaluateRobustTiming(clean, mutated, 0.05, 2, 20)
	if !ok || !stats.Stop {
		t.Fatalf("sustained 20ms parser delay was not detected: %+v", stats)
	}
	if math.Abs(stats.HL-20) > 1e-9 || math.Abs(stats.W1-20) > 1e-9 {
		t.Fatalf("shift estimates = %.3f/%.3f, want 20/20", stats.HL, stats.W1)
	}
	if stats.N != 4 || stats.LogE <= 0 {
		t.Fatalf("sequential telemetry missing: %+v", stats)
	}
	if got := stats.Format(); got == "" {
		t.Fatal("detail format is empty")
	}

	quiet, ok := EvaluateRobustTiming(clean, clean, 0.05, 2, 20)
	if ok || quiet.Stop {
		t.Fatalf("identical streams must not stop the measurement: %+v", quiet)
	}
	if _, ok := EvaluateRobustTiming(nil, mutated, 0.05, 2, 20); ok {
		t.Fatal("empty clean side must not produce evidence")
	}
}

func TestEvaluateRobustTimingFastChannelRelativeShift(t *testing.T) {
	// 1-5 ms channel with a 1.5-2 ms parser delay: the absolute e-value is
	// deliberately small, but the relative shift is over 50% of the baseline.
	clean := []float64{-0.4, 0.2, -0.1, 0.1}
	mutated := []float64{1.4, 1.9, 1.5, 1.8}
	stats, ok := EvaluateRobustTiming(clean, mutated, 0.05, 0.5, 2.0)
	if !ok || !stats.Stop {
		t.Fatalf("fast-channel relative shift was ignored: %+v", stats)
	}
	if stats.RelativeShift < 0.50 {
		t.Fatalf("relative shift = %.3f, want >= 0.50", stats.RelativeShift)
	}
	if stats.W2Source != "location_shift" {
		t.Fatalf("fast-channel source = %q, want location_shift", stats.W2Source)
	}
	slow, ok := EvaluateRobustTiming(clean, []float64{1.4, 1.9, 1.5, 1.8}, 0.05, 0.5, 200.0)
	if ok || slow.Stop {
		t.Fatalf("1.5-2 ms shift on a 200 ms channel must stay sub-threshold: %+v", slow)
	}
}
