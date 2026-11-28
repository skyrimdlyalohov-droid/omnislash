package probe

import (
	"math"
	"testing"
)

func TestAnytimeConfidenceSequenceStopsAtThreePairs(t *testing.T) {
	cs := NewAnytimeValidCS(0.05, 1/(2*2), 2)
	cs.ConfigureStop(10, 3)

	for i := 1; i < minRobustPairs; i++ {
		cs.Observe(25)
		if stop, _ := cs.ShouldStop(minRobustPairs); stop {
			t.Fatalf("CI stopped before %d pairs (t=%d)", minRobustPairs, i)
		}
	}
	cs.Observe(25)
	stop, signal := cs.ShouldStop(minRobustPairs)
	if !stop || !signal {
		lo, hi := cs.ConfidenceInterval()
		t.Fatalf("25ms sustained shift did not stop at t=3: stop=%v signal=%v CI=[%.3f,%.3f]", stop, signal, lo, hi)
	}
	if got := cs.DeltaHat(); math.Abs(got-25) > 1e-9 {
		t.Fatalf("delta hat = %.3f, want 25", got)
	}
}

func TestAnytimeConfidenceSequenceEarlyNoShiftVerdict(t *testing.T) {
	cs := NewAnytimeValidCS(0.05, 1/(2*2), 2)
	cs.ConfigureStop(10, 3)
	for i := 0; i < minRobustPairs; i++ {
		cs.Observe(0)
	}
	stop, signal := cs.ShouldStop(minRobustPairs)
	if !stop || signal {
		lo, hi := cs.ConfidenceInterval()
		t.Fatalf("flat zero stream should stop as no-shift at t=3: stop=%v signal=%v CI=[%.3f,%.3f]", stop, signal, lo, hi)
	}

	// With a pre-registered variance of 2ms, ordinary jitter must not be
	// mistaken for an anomaly once a handful of pairs is available.
	noisy := NewAnytimeValidCS(0.05, 1/(2*2), 2)
	noisy.ConfigureStop(10, 3)
	for _, d := range []float64{1, -1, 1, -1, 1, -1} {
		noisy.Observe(d)
	}
	if stop, signal := noisy.ShouldStop(minRobustPairs); stop && signal {
		t.Fatalf("zero-mean jitter was classified as a signal: %+v", noisy)
	}
}

func TestAnytimeConfidenceSequenceIntervalBoundsAndMonotonicity(t *testing.T) {
	cs := NewAnytimeValidCS(0.05, 1, 1)
	lo, hi := cs.ConfidenceInterval()
	if lo != 0 || hi != 0 {
		t.Fatalf("empty CI = [%.3f,%.3f], want [0,0]", lo, hi)
	}
	for i := 0; i < 6; i++ {
		cs.Observe(2)
	}
	lo, hi = cs.ConfidenceInterval()
	if !(lo <= cs.DeltaHat() && cs.DeltaHat() <= hi) {
		t.Fatalf("sample mean outside CI: [%.3f, %.3f] mean %.3f", lo, hi, cs.DeltaHat())
	}
	if hi-lo <= 0 || math.IsInf(hi, 0) || math.IsNaN(hi) {
		t.Fatalf("invalid CI width: [%.3f, %.3f]", lo, hi)
	}
	if !cs.Stop() {
		t.Fatalf("e-value martingale should reject a sustained 2ms shift: logE=%.3f", cs.LogE)
	}
}
