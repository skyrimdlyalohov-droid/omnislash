package obfuscation

import (
	"math"
	"testing"
)

func TestRingBufferBisectorConvergesToHiddenPage(t *testing.T) {
	const hidden = 8192
	clean := []float64{10.0, 10.2, 9.9, 10.1, 10.0, 10.3, 9.8, 10.1}
	calls := 0
	oracle := func(padBytes int) ([]float64, []float64, error) {
		calls++
		padded := append([]float64(nil), clean...)
		if padBytes >= hidden {
			// A streaming page produces an asymmetric backend tail. A pure
			// location/scale change must not trigger the detector.
			padded[6] = 80
			padded[7] = 140
		} else {
			for i := range padded {
				padded[i] += 0.25
			}
		}
		return clean, padded, nil
	}
	bisector := &RingBufferBisector{Oracle: oracle}
	got, err := bisector.Calibrate()
	if err != nil {
		t.Fatalf("Calibrate: %v", err)
	}
	if got != hidden {
		t.Fatalf("B_cap = %d, want %d", got, hidden)
	}
	if calls > DefaultBufferSteps {
		t.Fatalf("oracle called %d times, want <= %d", calls, DefaultBufferSteps)
	}
}

func TestShapeSqLocalDistinguishesTailFromLocationShift(t *testing.T) {
	clean := []float64{10, 10.2, 9.9, 10.1, 10, 10.3, 9.8, 10.1}
	shifted := append([]float64(nil), clean...)
	for i := range shifted {
		shifted[i] += 4
	}
	if shape := ShapeSqLocal(clean, shifted); shape >= DefaultShapeThreshold {
		t.Fatalf("pure location shift has ShapeSq=%.3f, want below %.3f", shape, DefaultShapeThreshold)
	}
	tailed := append([]float64(nil), clean...)
	tailed[7] = 90
	if shape := ShapeSqLocal(clean, tailed); shape < DefaultShapeThreshold {
		t.Fatalf("backend tail has ShapeSq=%.3f, want at least %.3f", shape, DefaultShapeThreshold)
	}
}

func TestPadHeaderExactLengthAndMG1Waiting(t *testing.T) {
	header, err := PadHeader(64)
	if err != nil {
		t.Fatal(err)
	}
	if len(header) != 64 {
		t.Fatalf("PadHeader length = %d, want 64", len(header))
	}
	if _, err := PadHeader(8); err == nil {
		t.Fatal("PadHeader accepted a length shorter than the header")
	}
	waiting := MG1Waiting(0.05, []float64{4, 5, 6, 5})
	if waiting <= 0 || math.IsInf(waiting, 0) {
		t.Fatalf("MG1Waiting = %v, want finite positive", waiting)
	}
	if saturated := MG1Waiting(1.0, []float64{4, 5}); !math.IsInf(saturated, 1) {
		t.Fatalf("saturated M/G/1 = %v, want +Inf", saturated)
	}
	if target := PrefixTargetLength(8192); target != 8191 {
		t.Fatalf("PrefixTargetLength = %d, want 8191", target)
	}
	if phase := PhaseDelay(1000); phase <= 0 || phase > 500_000_000 {
		t.Fatalf("PhaseDelay = %s, want positive and <= 500ms", phase)
	}
}
