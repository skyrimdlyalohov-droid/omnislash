package omnislash

import (
	"math"
	"testing"
)

func TestHInfFilterStabilizesAfterRTTSpikes(t *testing.T) {
	filter := NewHInfFilter(1.6, 0.05, 1)
	const baseline = 50.0
	for i := 0; i < 10; i++ {
		if got := filter.Update(baseline); math.Abs(got-baseline) > 1e-9 {
			t.Fatalf("warmup sample %d: got %.3f", i, got)
		}
	}
	spikes := []float64{200, 220, 190, 180}
	maxDeviation := 0.0
	for _, spike := range spikes {
		got := filter.Update(spike)
		if deviation := math.Abs(got - baseline); deviation > maxDeviation {
			maxDeviation = deviation
		}
		if filter.Gain() > 0.5 {
			t.Fatalf("H-infinity gain not attenuated: %.3f", filter.Gain())
		}
	}
	if maxDeviation >= 100 {
		t.Fatalf("spike amplified into baseline: max deviation %.3f", maxDeviation)
	}
	for i := 0; i < 20; i++ {
		filter.Update(baseline)
	}
	if got := filter.Estimate(); math.Abs(got-baseline) > 3 {
		t.Fatalf("filter did not return to baseline: got %.3f", got)
	}
	if got := NewHInfFilter(0, -1, 0).Update(5); got != 5 {
		t.Fatalf("invalid config fallback failed: %.3f", got)
	}
}

func TestCriticalSlowingDownTripsOnlyOnSustainedCriticality(t *testing.T) {
	stable := &CriticalSlowingDown{}
	for i := 0; i < 40; i++ {
		stable.Observe(math.Sin(float64(i)))
	}
	if stable.Observe(0) {
		t.Fatal("stable jitter must not trip critical slowing down")
	}
	if stable.Risk() < 0 || stable.Risk() > 1 {
		t.Fatalf("risk out of range: %.3f", stable.Risk())
	}

	// Growing persistent deviations: rho1 -> 1 and variance rising together.
	critical := &CriticalSlowingDown{}
	amplitude := 1.0
	tripped := false
	for i := 0; i < 120; i++ {
		if i%20 == 0 && i > 0 {
			amplitude *= 3
		}
		value := amplitude + 0.05*math.Sin(float64(i))
		if critical.Observe(value) {
			tripped = true
			break
		}
	}
	if !tripped {
		t.Fatalf("critical transition not detected: risk=%.3f", critical.Risk())
	}
	critical.Reset()
	if critical.Risk() != 0 {
		t.Fatalf("reset left residual risk: %.3f", critical.Risk())
	}
}
