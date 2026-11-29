package probe

import (
	"fmt"
	"math/rand"
	"testing"
	"time"

	omnislash "github.com/skyrimdlyalohov-droid/omnislash"
)

func benchMathHeaders(n int) []string {
	if n > 32 {
		n = 32
	}
	headers := make([]string, 0, n)
	for i := 0; i < n; i++ {
		headers = append(headers, fmt.Sprintf("X-Bench-%02d", i))
	}
	return headers
}

func benchMathSeries(n int, seed int64) []float64 {
	rng := rand.New(rand.NewSource(seed))
	series := make([]float64, n)
	for i := range series {
		series[i] = 100 + 6*rng.NormFloat64() + 18*float64(i%11)/11
	}
	return series
}

func benchMathBellSamples(perSetting int, seed int64) []BellSample {
	rng := rand.New(rand.NewSource(seed))
	samples := make([]BellSample, 0, 4*perSetting)
	for settingA := 0; settingA < 2; settingA++ {
		for settingB := 0; settingB < 2; settingB++ {
			for i := 0; i < perSetting; i++ {
				samples = append(samples, BellSample{
					SettingA: settingA,
					SettingB: settingB,
					OutcomeA: QueuePhaseOutcome(rng.NormFloat64()),
					OutcomeB: QueueSignatureOutcome(
						[]byte(fmt.Sprintf("marker-%d-%d-%d", settingA, settingB, i%3)),
						fmt.Sprintf("marker-%d", settingA), 0,
					),
				})
			}
		}
	}
	return samples
}

// BenchmarkHadamardOMP32 measures the 32-candidate compressed-sensing decode.
// The signature callback is in-memory: no socket is opened by Decode.
func BenchmarkHadamardOMP32(b *testing.B) {
	mux := NewHadamardCacheMux(benchMathHeaders(32))
	mux.Threshold = 0.15
	mux.Signature = func(active []string) ([]float64, error) {
		signature := []float64{0.10, 0.20, 0.30}
		has := func(name string) bool {
			for _, header := range active {
				if header == name {
					return true
				}
			}
			return false
		}
		if has("X-Bench-03") && has("X-Bench-07") {
			signature[0] += 2.40
			signature[1] += 1.80
		}
		if has("X-Bench-11") {
			signature[2] += 0.90
		}
		return signature, nil
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := mux.Decode(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkComputeTDA covers both delay-cloud sizes used by the post-analysis
// layer: 16 and 32 Takens points, DSU beta0 and the F2 boundary reduction.
func BenchmarkComputeTDA(b *testing.B) {
	for _, points := range []int{16, 32} {
		b.Run(fmt.Sprintf("points=%d", points), func(b *testing.B) {
			series := benchMathSeries(points+2, int64(100+points))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				summary := ComputeTDA(series, 12)
				if summary.Samples != len(series) {
					b.Fatalf("samples = %d, want %d", summary.Samples, len(series))
				}
			}
		})
	}
}

func BenchmarkWasserstein2Decompose(b *testing.B) {
	clean := benchMathSeries(16, 71)
	mutated := make([]float64, len(clean))
	for i := range mutated {
		mutated[i] = clean[i] + 4*float64(i%3-1) + 2
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if breakdown := Wasserstein2Decompose(clean, mutated); breakdown.W2Sq < 0 {
			b.Fatalf("negative W2Sq: %+v", breakdown)
		}
	}
}

func BenchmarkKoopmanDMD(b *testing.B) {
	series := benchMathSeries(32, 19)
	x, xp := DMDSnapshots(series, 2)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		fit, err := FitKoopmanDMD(x, xp, time.Millisecond)
		if err != nil {
			b.Fatal(err)
		}
		if fit.Rank < 0 {
			b.Fatalf("negative DMD rank %d", fit.Rank)
		}
	}
}

func BenchmarkBellQueueCorrelator(b *testing.B) {
	rng := rand.New(rand.NewSource(23))
	samples := benchMathBellSamples(96, 23)
	correlator := &BellQueueCorrelator{
		Samples: samples,
		TagA:    fmt.Sprintf("A_%016x", rng.Uint64()),
		TagB:    fmt.Sprintf("B_%016x", rng.Uint64()),
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, err := correlator.Violates(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkCUSUMAndHInfHotPath guards the only computation allowed in the
// per-byte transport loop: two scalar updates with O(1) state and no heap work.
func BenchmarkCUSUMAndHInfHotPath(b *testing.B) {
	cusum := omnislash.NewCUSUM(100, 5, 50)
	filter := omnislash.NewHInfFilter(2, 0.5, 1)
	var sink float64
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		observation := 100 + float64(i%7)
		cusum.Observe(observation)
		sink += filter.Update(observation)
	}
	b.StopTimer()
	if sink == 0 {
		b.Fatal("filter output was optimized away")
	}
}
