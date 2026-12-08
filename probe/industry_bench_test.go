package probe

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

func emitIndustryJSON(t testing.TB, v interface{}) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	t.Logf("INDUSTRY_RESULT:%s", b)
	if p := os.Getenv("INDUSTRY_BENCH_OUT"); p != "" {
		_ = os.WriteFile(p, b, 0o644)
	}
}

func percentileFloat(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if p <= 0 {
		return sorted[0]
	}
	if p >= 100 {
		return sorted[len(sorted)-1]
	}
	k := (float64(len(sorted)-1) * p / 100.0)
	f := int(k)
	c := f + 1
	if c >= len(sorted) {
		return sorted[f]
	}
	return sorted[f]*(float64(c)-k) + sorted[c]*(k-float64(f))
}

func benchTelemetry(i int) *omnislash.MathTelemetry {
	v := float64(i%100) / 100.0
	return &omnislash.MathTelemetry{
		CUSUMScore:             0.5 + v,
		HInfBaselineMS:         100.0 + v*50,
		AnytimeCSStoppedAtStep: 3 + (i % 5),
		W2LocationMS:           20.0 + v*30,
		W2ScaleMS:              2.0 + v,
		W2ShapeScore:           1.0 + v,
		MDLDeltaBits:           10.0 + v*10,
		BDMScore:               1.5 + v,
		JSDTokens:              8.0 + v*5,
		MahalanobisD:           5.0 + v*3,
		GrangerFStat:           15.0 + v*10,
		KoopmanPeriodMS:        400.0 + v*100,
		TDABeta0:               5 + (i % 4),
		TDABeta1:               4 + (i % 3),
		TDAMaxPersistence:      3.0 + v*2,
		ACLOracleScore:         1.0 + v,
		BellCHSHS:              2.5 + v,
		KripkeCountermodels:    8 + (i % 6),
		W2Source:               "shape_tail",
	}
}

// simpleSingleflight simulates concurrent dedup (Singleflight pattern).
type simpleSingleflight struct {
	mu sync.Mutex
	m  map[string]chan struct{}
}

func (s *simpleSingleflight) Do(key string, fn func()) {
	s.mu.Lock()
	if ch, ok := s.m[key]; ok {
		s.mu.Unlock()
		<-ch
		return
	}
	ch := make(chan struct{})
	s.m[key] = ch
	s.mu.Unlock()
	fn()
	s.mu.Lock()
	delete(s.m, key)
	close(ch)
	s.mu.Unlock()
}

func TestIndustryMetaMLTailLatencyAndGoroutines(t *testing.T) {
	m, err := NewMetaML("../state/learned_weights.json")
	if err != nil {
		t.Fatalf("NewMetaML: %v", err)
	}

	const workers = 16
	const itersPerWorker = 300
	latencies := make([]float64, 0, workers*itersPerWorker)
	var mu sync.Mutex
	var sf simpleSingleflight
	sf.m = make(map[string]chan struct{})
	var sfExec atomic.Int64

	goroutinesBefore := runtime.NumGoroutine()
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < itersPerWorker; i++ {
				// Proxy rotation simulation: 4 keys
				key := fmt.Sprintf("proxy-%d", i%4)
				sf.Do(key, func() { sfExec.Add(1) })

				start := time.Now()
				_ = m.Run(benchTelemetry(id*1000 + i))
				dur := float64(time.Since(start).Nanoseconds())
				mu.Lock()
				latencies = append(latencies, dur)
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	runtime.GC()
	goroutinesAfter := runtime.NumGoroutine()

	sort.Float64s(latencies)
	res := map[string]interface{}{
		"test": "TestIndustryMetaMLTailLatencyAndGoroutines",
		"latency_ns": map[string]float64{
			"p50":   percentileFloat(latencies, 50),
			"p95":   percentileFloat(latencies, 95),
			"p99":   percentileFloat(latencies, 99),
			"p99.9": percentileFloat(latencies, 99.9),
		},
		"samples":             len(latencies),
		"workers":             workers,
		"proxy_rotation_keys": 4,
		"singleflight_execs":  sfExec.Load(),
		"goroutines_before":   goroutinesBefore,
		"goroutines_after":    goroutinesAfter,
		"goroutine_leak":      goroutinesAfter > goroutinesBefore+workers+8,
	}
	emitIndustryJSON(t, res)
	if res["goroutine_leak"].(bool) {
		t.Fatalf("goroutine leak: before=%d after=%d", goroutinesBefore, goroutinesAfter)
	}
}

func BenchmarkIndustryMetaML(b *testing.B) {
	m, err := NewMetaML("../state/learned_weights.json")
	if err != nil {
		b.Fatalf("NewMetaML: %v", err)
	}
	t := benchTelemetry(42)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.Run(t)
	}
}
