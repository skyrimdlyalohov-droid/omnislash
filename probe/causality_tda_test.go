package probe

import (
	"encoding/json"
	"math"
	"math/rand"
	"testing"
)

func TestGrangerCausalitySeparatesBackendQueueFromJitter(t *testing.T) {
	const n = 80
	x := make([]float64, n)
	y := make([]float64, n)
	rng := rand.New(rand.NewSource(7))
	for i := range x {
		x[i] = float64(i%13) / 13
	}
	for i := range x {
		noise := rng.NormFloat64() * 0.5
		if i >= 2 {
			y[i] = 100 + 25*x[i-1] + 10*x[i-2] + noise
		} else {
			y[i] = 100 + noise
		}
	}
	if f := GrangerCausalityScore(x, y, 2); f < 5 {
		t.Fatalf("chunk sends did not Granger-cause backend delay: F=%.3f", f)
	}

	unrelated := make([]float64, n)
	for i := range unrelated {
		unrelated[i] = rng.NormFloat64()
	}
	if f := GrangerCausalityScore(unrelated, y, 2); f >= 5 {
		t.Fatalf("unrelated jitter produced F=%.3f", f)
	}
	if f := GrangerCausalityScore(x[:3], y[:3], 2); f != 0 {
		t.Fatalf("short series must be rejected: F=%.3f", f)
	}
}

func TestComputeTDARandomNoiseHasNoPersistentLoop(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	noise := make([]float64, 64)
	for i := range noise {
		noise[i] = 100 + rng.NormFloat64()*8
	}
	summary := ComputeTDA(noise, 14)
	if len(summary.Points) == 0 || summary.Samples != len(noise) {
		t.Fatalf("delay cloud missing: %+v", summary)
	}
	if summary.Beta1 != 0 {
		t.Fatalf("random noise produced beta1=%d pairs=%+v", summary.Beta1, summary.Pairs)
	}
	if summary.MaxPersistence >= 14 {
		t.Fatalf("random noise max persistence %.3f exceeded threshold 14", summary.MaxPersistence)
	}
	if summary.Beta0 < 1 {
		t.Fatalf("beta0 = %d", summary.Beta0)
	}
}

func TestComputeTDAPeriodicParserStallHasPersistentLoop(t *testing.T) {
	stall := make([]float64, 64)
	for i := range stall {
		v := 100 + 30*math.Sin(2*math.Pi*float64(i)/12)
		if i%12 == 0 {
			v += 220 // parser queue occasionally wedges for a full tick
		}
		stall[i] = v
	}
	summary := ComputeTDA(stall, 14)
	if summary.Beta1 < 1 {
		t.Fatalf("periodic parser stall produced no persistent cycle: beta1=%d max=%.3f pairs=%+v",
			summary.Beta1, summary.MaxPersistence, summary.Pairs)
	}
	if summary.MaxPersistence <= 14 {
		t.Fatalf("cycle persistence %.3f is below the noise floor", summary.MaxPersistence)
	}
	encoded, err := json.Marshal(summary)
	if err != nil || len(encoded) == 0 {
		t.Fatalf("TDASummary is not JSON serialisable: %v", err)
	}
	var decoded TDASummary
	if err := json.Unmarshal(encoded, &decoded); err != nil || decoded.Beta1 != summary.Beta1 {
		t.Fatalf("TDASummary round trip failed: %v decoded=%+v", err, decoded)
	}
}

func TestComputeTDAShortSeriesIsSafe(t *testing.T) {
	summary := ComputeTDA([]float64{1, 2}, 1)
	if summary.Beta0 != 0 || summary.Beta1 != 0 || len(summary.Pairs) != 0 {
		t.Fatalf("short series produced topological features: %+v", summary)
	}
}
