package probe

import (
	"math"
	"testing"
	"time"
)

func TestFitKoopmanDMDRecoversHiddenPeriod(t *testing.T) {
	const period = 24 * time.Millisecond
	dt := 2 * time.Millisecond
	omega := 2 * math.Pi / period.Seconds()
	series := make([]float64, 160)
	for i := range series {
		tSec := float64(i) * dt.Seconds()
		series[i] = 100 + 7*math.Exp(-2*tSec)*math.Cos(omega*tSec) + 9*math.Exp(-14*tSec)*math.Cos(3*omega*tSec)
	}
	x, xp := DMDSnapshots(series, 6)
	fit, err := FitKoopmanDMD(x, xp, dt)
	if err != nil {
		t.Fatalf("FitKoopmanDMD: %v", err)
	}
	if fit.Rank <= 0 {
		t.Fatalf("unexpected rank: %d", fit.Rank)
	}
	wantOmega := math.Abs(omega)
	gotOmega := math.Abs(fit.DominantOmega)
	if math.Abs(gotOmega-wantOmega)/wantOmega > 0.05 {
		t.Fatalf("hidden buffer frequency: got %.1f rad/s, want %.1f rad/s (omegas=%v)", gotOmega, wantOmega, fit.Omega)
	}
	if fit.DominantSigma >= 0 {
		t.Fatalf("expected decaying buffer mode, got sigma=%.3f", fit.DominantSigma)
	}
	phase := fit.AntiPhaseOffset()
	if phase <= 0 || phase > period/2+100*time.Microsecond {
		t.Fatalf("anti-phase offset %v outside expected half-period %v", phase, period/2)
	}
}

func TestDMDSnapshotsAndDegenerateInput(t *testing.T) {
	x, xp := DMDSnapshots([]float64{1, 2, 3, 4}, 2)
	if len(x) != 2 || len(xp) != 2 || len(x[0]) != 2 {
		t.Fatalf("bad snapshot dimensions: %d/%d x %d", len(x), len(xp), len(x[0]))
	}
	if x[0][0] != 1 || x[1][1] != 3 || xp[0][1] != 3 || xp[1][1] != 4 {
		t.Fatalf("bad snapshot contents: x=%v xp=%v", x, xp)
	}
	if _, err := FitKoopmanDMD(nil, nil, time.Millisecond); err == nil {
		t.Fatal("expected error on empty snapshots")
	}
	if got := (KoopmanDMD{}).AntiPhaseOffset(); got != 0 {
		t.Fatalf("zero DMD returned non-zero offset %v", got)
	}
}

func TestTropicalRaceOffsetsCollisionPoint(t *testing.T) {
	// Two upstream paths: A carries a fixed 900us, B carries a fixed 200us plus
	// a launch-dependent queueing term of slope 1. Colliding at 1200us means A
	// launches at 300us and B at 1000us, so B must wait 700us after A.
	a := []TropicalSample{
		{Launch: 100 * time.Microsecond, Arrival: 1000 * time.Microsecond},
		{Launch: 500 * time.Microsecond, Arrival: 1400 * time.Microsecond},
		{Launch: 900 * time.Microsecond, Arrival: 1800 * time.Microsecond},
	}
	b := []TropicalSample{
		{Launch: 100 * time.Microsecond, Arrival: 300 * time.Microsecond},
		{Launch: 500 * time.Microsecond, Arrival: 700 * time.Microsecond},
		{Launch: 900 * time.Microsecond, Arrival: 1100 * time.Microsecond},
	}
	got := ComputeTropicalRaceOffsets([][]TropicalSample{a, b}, 1200*time.Microsecond)
	if len(got.Offsets) != 2 || got.Collision != 1200*time.Microsecond {
		t.Fatalf("unexpected schedule: %+v", got)
	}
	if got.Offsets[0] != 0 {
		t.Fatalf("earliest path must launch immediately, got %v", got.Offsets[0])
	}
	if got.Offsets[1] != 700*time.Microsecond {
		t.Fatalf("race offset: got %v, want 700us", got.Offsets[1])
	}
	if len(got.Vertices) != 2 || len(got.Vertices[0]) == 0 || len(got.Vertices[1]) == 0 {
		t.Fatalf("missing tropical vertices: %+v", got.Vertices)
	}
}

func TestTropicalRaceOffsetsMedianAndCeiling(t *testing.T) {
	series := [][]TropicalSample{
		{{Launch: time.Millisecond, Arrival: 3 * time.Millisecond}},
		{{Launch: time.Millisecond, Arrival: 20 * time.Millisecond}},
	}
	got := ComputeTropicalRaceOffsets(series, 0)
	if got.Collision != 20*time.Millisecond {
		t.Fatalf("median collision point: got %v", got.Collision)
	}
	if got.Offsets[0] != 10*time.Millisecond || got.Offsets[1] != 0 {
		t.Fatalf("median offsets (clamped by antispam ceiling): got %v", got.Offsets)
	}
	fast := ComputeTropicalRaceOffsets([][]TropicalSample{
		{{Launch: 0, Arrival: time.Millisecond}},
		{{Launch: 0, Arrival: 30 * time.Millisecond}},
	}, 30*time.Millisecond)
	if fast.Offsets[0] != 10*time.Millisecond || fast.Offsets[1] != 0 {
		t.Fatalf("antispam ceiling not applied: %v", fast.Offsets)
	}
}
