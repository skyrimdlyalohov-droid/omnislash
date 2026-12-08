package obfuscation

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sort"
	"sync"
	"testing"
	"time"
)

func emitJSON(t testing.TB, v interface{}) {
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

func TestIndustryDeterministicBytes(t *testing.T) {
	// Deterministic framing mutation
	raw := []byte("POST /submit HTTP/1.1\r\nHost: target.example\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
	modes := []FramingMode{FramingOWSBeforeColon, FramingOWSInValue, FramingConflictingHeaders, FramingChunkBoundary}
	for _, mode := range modes {
		a, err := ApplyFramingMutationSeeded(raw, mode, 42)
		if err != nil {
			// Some modes may not apply to this raw; try another raw
			raw2 := []byte("POST /submit HTTP/1.1\r\nHost: target.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 11\r\n\r\n1\r\nA\r\n0\r\n\r\n")
			a, err = ApplyFramingMutationSeeded(raw2, mode, 42)
			if err != nil {
				t.Fatalf("mode %s: %v", mode, err)
			}
			b, err2 := ApplyFramingMutationSeeded(raw2, mode, 42)
			if err2 != nil {
				t.Fatalf("mode %s second: %v", mode, err2)
			}
			if !bytes.Equal(a, b) {
				t.Fatalf("mode %s not deterministic", mode)
			}
			continue
		}
		b, err := ApplyFramingMutationSeeded(raw, mode, 42)
		if err != nil {
			t.Fatalf("mode %s second: %v", mode, err)
		}
		if !bytes.Equal(a, b) {
			t.Fatalf("mode %s not deterministic", mode)
		}
	}

	// Deterministic record split
	payload := []byte("GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
	pivot := len("GET / HTTP/1.1\r\nHost: x\r\n")
	w1 := NewSplitRecordWriter(pivot, 0)
	w1.Delay = 0 // no sleep for determinism in test
	c1 := &captureConn{}
	if err := w1.WriteTo(c1, payload); err != nil {
		t.Fatalf("split 1: %v", err)
	}
	w2 := NewSplitRecordWriter(pivot, 0)
	w2.Delay = 0
	c2 := &captureConn{}
	if err := w2.WriteTo(c2, payload); err != nil {
		t.Fatalf("split 2: %v", err)
	}
	if !bytes.Equal(c1.buf.Bytes(), c2.buf.Bytes()) {
		t.Fatal("split record not deterministic")
	}
	if !bytes.Equal(c1.buf.Bytes(), payload) {
		t.Fatal("split record altered payload bytes")
	}

	emitJSON(t, map[string]interface{}{
		"test":                 "TestIndustryDeterministicBytes",
		"deterministic":        true,
		"framing_modes_ok":     len(modes),
		"split_bytes_match":    true,
		"split_payload_intact": true,
	})
}

func percentile(sorted []float64, p float64) float64 {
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

func TestIndustryObfuscationTailLatency(t *testing.T) {
	raw := []byte("POST /submit HTTP/1.1\r\nHost: target.example\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
	payload := []byte("GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
	pivot := len("GET / HTTP/1.1\r\nHost: x\r\n")

	const workers = 16
	const itersPerWorker = 200
	var mu sync.Mutex
	latencies := make([]float64, 0, workers*itersPerWorker)

	// Simple singleflight-like dedup for "proxy rotation" simulation
	type sfGroup struct {
		mu sync.Mutex
		m  map[string]*sync.Once
	}
	sf := &sfGroup{m: map[string]*sync.Once{}}
	var sfCalls int64
	var sfMu sync.Mutex

	var wg sync.WaitGroup
	goroutinesBefore := runtime.NumGoroutine()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < itersPerWorker; i++ {
				key := fmt.Sprintf("proxy-%d", i%4) // proxy rotation among 4
				sf.mu.Lock()
				once, ok := sf.m[key]
				if !ok {
					once = &sync.Once{}
					sf.m[key] = once
				}
				sf.mu.Unlock()
				once.Do(func() {
					sfMu.Lock()
					sfCalls++
					sfMu.Unlock()
				})

				start := time.Now()
				_, err := ApplyFramingMutationSeeded(raw, FramingOWSBeforeColon, int64(id*1000+i))
				if err != nil {
					t.Errorf("framing: %v", err)
					return
				}
				wr := NewSplitRecordWriter(pivot, 0)
				wr.Delay = 0
				c := &captureConn{}
				if err := wr.WriteTo(c, payload); err != nil {
					t.Errorf("split: %v", err)
					return
				}
				dur := float64(time.Since(start).Nanoseconds())
				mu.Lock()
				latencies = append(latencies, dur)
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	runtime.GC()
	time.Sleep(10 * time.Millisecond)
	goroutinesAfter := runtime.NumGoroutine()

	sort.Float64s(latencies)
	res := map[string]interface{}{
		"test": "TestIndustryObfuscationTailLatency",
		"latency_ns": map[string]float64{
			"p50":   percentile(latencies, 50),
			"p95":   percentile(latencies, 95),
			"p99":   percentile(latencies, 99),
			"p99.9": percentile(latencies, 99.9),
		},
		"samples":             len(latencies),
		"workers":             workers,
		"proxy_rotation_keys": 4,
		"singleflight_calls":  sfCalls,
		"goroutines_before":   goroutinesBefore,
		"goroutines_after":    goroutinesAfter,
		"goroutine_leak":      goroutinesAfter > goroutinesBefore+workers+5,
	}
	emitJSON(t, res)
	if res["goroutine_leak"].(bool) {
		t.Fatalf("goroutine leak: before=%d after=%d", goroutinesBefore, goroutinesAfter)
	}
}

func BenchmarkIndustryObfuscation(b *testing.B) {
	raw := []byte("POST /submit HTTP/1.1\r\nHost: target.example\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
	payload := []byte("GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
	pivot := len("GET / HTTP/1.1\r\nHost: x\r\n")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = ApplyFramingMutationSeeded(raw, FramingOWSBeforeColon, int64(i))
		wr := NewSplitRecordWriter(pivot, 0)
		wr.Delay = 0
		c := &captureConn{}
		_ = wr.WriteTo(c, payload)
	}
}
