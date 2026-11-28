package probe

import (
	"context"
	"errors"
	"math"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// statusZeroFuzzMock returns a normal response for the jitter gate and the
// first paired clean GET, then simulates a proxy that produced no HTTP reply.
type statusZeroFuzzMock struct{ cleanPairs atomic.Int32 }

func (m *statusZeroFuzzMock) serve(conn net.Conn) {
	defer conn.Close()
	req, err := readGadgetRequest(conn)
	if err != nil {
		return
	}
	if _, mutated := req.headers["transfer-encoding"]; mutated {
		writeGadgetResponse(conn, 200, nil, `{"ok":true}`)
		return
	}
	if !strings.Contains(req.path, "_omni_cb=") { // jitter gate
		writeGadgetResponse(conn, 200, nil, "ok")
		return
	}
	if m.cleanPairs.Add(1) >= 2 {
		writeGadgetResponse(conn, 0, nil, "")
		return
	}
	writeGadgetResponse(conn, 200, nil, `{"ok":true}`)
}

// slowMutationFuzzMock adds a parser-like delay only to mutated carriers;
// the jitter gate and clean GETs stay fast. It models the 150-600ms tail on a
// small sample without touching the network.
type slowMutationFuzzMock struct{ mutated atomic.Int32 }

func (m *slowMutationFuzzMock) serve(conn net.Conn) {
	defer conn.Close()
	req, err := readGadgetRequest(conn)
	if err != nil {
		return
	}
	if strings.Contains(req.path, "_omni_cb=") {
		if _, changed := req.headers["transfer-encoding"]; changed {
			m.mutated.Add(1)
			time.Sleep(30 * time.Millisecond)
		}
	}
	writeGadgetResponse(conn, 200, nil, `{"ok":true}`)
}

func TestRobustTimingStopsEarlyOnParserDelay(t *testing.T) {
	mock := &slowMutationFuzzMock{}
	p := &DifferentialFuzzProbe{
		Mutations:    []string{"chunk_extensions"},
		Pairs:        8,
		Hold:         time.Millisecond,
		JitterMaxIQR: time.Second,
		Timeout:      2 * time.Second,
	}
	res, err := p.ExecuteMulti(context.Background(), Target{Addr: "lab.test:80", Host: "lab.test"},
		&pipeGadgetSource{mock: mock})
	if err != nil {
		t.Fatal(err)
	}
	var robust bool
	for _, f := range res.Findings {
		if f.Kind == "differential_ttfb_robust" {
			robust = true
		}
	}
	if !robust {
		t.Fatalf("no robust timing finding: %+v", res.Findings)
	}
	if got := mock.mutated.Load(); got < minRobustPairs || got > minRobustPairs+1 {
		t.Fatalf("sequential test used %d pairs, want %d-%d", got, minRobustPairs, minRobustPairs+1)
	}
	if res.TimingDivergence != string(ParserTimingDesync) {
		t.Fatalf("timing divergence = %q", res.TimingDivergence)
	}
}

func TestRobustTimingIgnoresEqualStreams(t *testing.T) {
	p := &DifferentialFuzzProbe{
		Mutations:    []string{"chunk_extensions"},
		Pairs:        4,
		Hold:         time.Millisecond,
		JitterMaxIQR: time.Second,
		Timeout:      time.Second,
	}
	res, err := p.ExecuteMulti(context.Background(), Target{Addr: "lab.test:80", Host: "lab.test"},
		&pipeGadgetSource{mock: &gadgetMock{trigger: "X-Never-Sent"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Kind == "differential_ttfb_robust" || f.Kind == string(ParserTimingDesync) {
			t.Fatalf("equal streams produced a robust timing finding: %+v", f)
		}
	}
}

func TestStatusZeroIsTransportNotNeighborShift(t *testing.T) {
	p := &DifferentialFuzzProbe{
		Mutations:    []string{"chunk_extensions"},
		Pairs:        3,
		Hold:         time.Millisecond,
		JitterMaxIQR: time.Second,
		Timeout:      time.Second,
	}
	res, err := p.ExecuteMulti(context.Background(), Target{Addr: "lab.test:80", Host: "lab.test"},
		&pipeGadgetSource{mock: &statusZeroFuzzMock{}})
	if !errors.Is(err, ErrTransportEmptyResponse) {
		t.Fatalf("err = %v, want ErrTransportEmptyResponse", err)
	}
	if res == nil {
		t.Fatal("transport failure must still return its partial result")
	}
	for _, f := range res.Findings {
		if f.Kind == "neighbor_shift" {
			t.Fatalf("status 0 was classified as neighbor_shift: %+v", f)
		}
		if f.Kind == "transport_empty_response" && f.Confidence == ConfidenceHigh {
			t.Fatalf("transport artifact was marked high confidence: %+v", f)
		}
	}
}

func TestResponseStructuralShiftSuppressesDynamicTokens(t *testing.T) {
	cases := []struct {
		name        string
		contentType string
		base        string
		sample      string
		wantOK      bool
		wantShift   bool
	}{
		{
			name:        "json token and timestamp rotate",
			contentType: "application/json",
			base:        `{"admin_panel":true,"token":"AAAAAAAA","ts":1710000000,"items":[{"name":"a"}]}`,
			sample:      `{"admin_panel":true,"token":"BBBBBBBB","ts":1719999999,"items":[{"name":"a"}]}`,
			wantOK:      true,
			wantShift:   false,
		},
		{
			name:        "json gains a key",
			contentType: "application/json",
			base:        `{"admin_panel":true,"token":"AAAAAAAA","items":[{"name":"a"}]}`,
			sample:      `{"admin_panel":true,"token":"BBBBBBBB","secret":"new","items":[{"name":"a"}]}`,
			wantOK:      true,
			wantShift:   true,
		},
		{
			name:        "html csrf rotates",
			contentType: "text/html",
			base:        `<html><body><form><input name="csrf" value="AAAAAAAA"></form></body></html>`,
			sample:      `<html><body><form><input name="csrf" value="BBBBBBBB"></form></body></html>`,
			wantOK:      true,
			wantShift:   false,
		},
		{
			name:        "plain text has no skeleton",
			contentType: "text/plain",
			base:        `request 1710000000 accepted`,
			sample:      `request 1719999999 accepted`,
			wantOK:      false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := &Response{
				Body:    tc.sample,
				Headers: []Header{{Key: "Content-Type", Value: tc.contentType}},
			}
			distance, ok := responseStructuralShift([]byte(tc.base), tc.contentType, resp)
			if ok != tc.wantOK {
				t.Fatalf("structural comparator available = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			shifted := distance > 0.15
			if shifted != tc.wantShift {
				t.Fatalf("distance = %.3f, shifted = %v, want %v", distance, shifted, tc.wantShift)
			}
		})
	}
}

func TestObserveSignedKeepsNegativeResiduals(t *testing.T) {
	var signed, latency Welford
	signed.ObserveSigned(-2.5)
	latency.Observe(-2.5)

	if signed.Count() != 1 {
		t.Fatalf("signed count = %d, want 1", signed.Count())
	}
	if math.Abs(signed.Mean()+2.5) > 1e-9 {
		t.Fatalf("signed mean = %v, want -2.5", signed.Mean())
	}
	if latency.Count() != 0 {
		t.Fatalf("latency count = %d, want 0", latency.Count())
	}
}

func TestTimingDesyncFindingUsesSignedResiduals(t *testing.T) {
	var clean, mutated Welford
	for i := 0; i < 6; i++ {
		clean.ObserveSigned(float64(i%3-1) * 0.1)
		mutated.ObserveSigned(-4 - float64(i)*0.1)
	}

	z, detail, ok := timingDesyncFinding(&clean, &mutated)
	if !ok {
		t.Fatal("timing finding was not produced")
	}
	if math.Abs(z) < SignalZThreshold {
		t.Fatalf("z = %.3f, want |z| >= %.1f", z, SignalZThreshold)
	}
	if !strings.Contains(detail, "z=") {
		t.Fatalf("detail = %q, want a z score", detail)
	}

	var empty Welford
	if _, _, ok := timingDesyncFinding(&empty, &mutated); ok {
		t.Fatal("an empty clean side must not produce timing evidence")
	}
}
