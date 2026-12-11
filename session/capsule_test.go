package session

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type countingTier1 struct {
	calls atomic.Int32
	seed  atomic.Int32
}

func (f *countingTier1) Refresh(context.Context, *Capsule) (Snapshot, error) {
	generation := f.seed.Add(1)
	f.calls.Add(1)
	return Snapshot{
		JWT:    Token{Kind: TokenJWT, Value: fmt.Sprintf("jwt-%d", generation), ExpiresAt: time.Now().Add(time.Hour)},
		Cookie: Token{Kind: TokenCookie, Value: fmt.Sprintf("cookie-%d", generation)},
		CSRF:   []string{fmt.Sprintf("csrf-%d-a", generation), fmt.Sprintf("csrf-%d-b", generation)},
		Nonce:  []string{fmt.Sprintf("nonce-%d-a", generation), fmt.Sprintf("nonce-%d-b", generation)},
	}, nil
}

func linearTokens(prefix string, count int) []string {
	out := make([]string, count)
	for i := range out {
		out[i] = fmt.Sprintf("%s-%03d", prefix, i)
	}
	return out
}

func TestConcurrentRefreshUsesSingleTier1Request(t *testing.T) {
	tier1 := &countingTier1{}
	seed := Snapshot{
		JWT:    Token{Kind: TokenJWT, Value: "expired", ExpiresAt: time.Now().Add(-time.Hour)},
		Cookie: Token{Kind: TokenCookie, Value: "cookie-0"},
	}
	capsule := NewCapsule("capsule-a", tier1, seed)

	const workers = 50
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- capsule.ObserveStatus(context.Background(), 401)
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("worker refresh failed: %v", err)
		}
	}

	// Followers that observe an in-flight barrier return without waiting for
	// the leader, so the single Tier-1 request completes asynchronously.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if tier1.calls.Load() == 1 && capsule.RefreshCount() == 1 && capsule.Phase() == "active" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if got := tier1.calls.Load(); got != 1 {
		t.Fatalf("Tier-1 requests: got %d, want exactly 1", got)
	}
	if got := capsule.RefreshCount(); got != 1 {
		t.Fatalf("committed refreshes: got %d, want 1", got)
	}
	if got := capsule.Snapshot().JWT.Value; got != "jwt-1" {
		t.Fatalf("refreshed JWT: got %q, want jwt-1", got)
	}
	if capsule.Expired() {
		t.Fatal("capsule still expired after the single refresh")
	}
	if phase := capsule.Phase(); phase != "active" {
		t.Fatalf("Mealy phase after success = %q, want active", phase)
	}
}

func TestLinearTokensAreConsumedAtomicallyOnConnWrite(t *testing.T) {
	tier1 := &countingTier1{}
	seed := Snapshot{
		JWT:   Token{Kind: TokenJWT, Value: "jwt-0", ExpiresAt: time.Now().Add(time.Hour)},
		CSRF:  linearTokens("csrf", 100),
		Nonce: linearTokens("nonce", 100),
	}
	capsule := NewCapsule("capsule-b", tier1, seed)
	conn := &recordingConn{}
	request := []byte("POST /api/orders HTTP/1.1\r\nHost: shop.test\r\n\r\n")

	const workers = 50
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- capsule.Issue(context.Background(), conn, request)
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("issue failed: %v", err)
		}
	}

	csrfValues := conn.headerValues("X-Omnislash-CSRF")
	nonceValues := conn.headerValues("X-Omnislash-Nonce")
	if len(csrfValues) != workers || len(nonceValues) != workers {
		t.Fatalf("write counts: csrf=%d nonce=%d want %d each", len(csrfValues), len(nonceValues), workers)
	}
	if duplicates := duplicatesIn(csrfValues); len(duplicates) != 0 {
		t.Fatalf("CSRF tokens were replayed: %v", duplicates)
	}
	if duplicates := duplicatesIn(nonceValues); len(duplicates) != 0 {
		t.Fatalf("nonce tokens were replayed: %v", duplicates)
	}
	if got := capsule.LinearRemaining(TokenCSRF); got != 100-workers {
		t.Fatalf("remaining CSRF: got %d, want %d", got, 100-workers)
	}
	if got := capsule.LinearRemaining(TokenNonce); got != 100-workers {
		t.Fatalf("remaining nonce: got %d, want %d", got, 100-workers)
	}
	if got := tier1.calls.Load(); got != 0 {
		t.Fatalf("valid session must not refresh, got %d calls", got)
	}
	for _, raw := range conn.writes() {
		if bytes.Count(raw, []byte("\r\n\r\n")) != 1 {
			t.Fatalf("injected headers broke the request boundary: %q", raw)
		}
	}
}

func TestDeltaCRDTMergeIsMonotonic(t *testing.T) {
	seed := Snapshot{JWT: Token{Kind: TokenJWT, Value: "jwt-0"}}
	first := NewCapsule("capsule-a", nil, seed)
	second := NewCapsule("capsule-b", nil, seed)

	deltaA := first.tick("worker-a")
	deltaB := second.tick("worker-b")
	if !first.MergeDelta(deltaB) {
		t.Fatal("fresh remote delta must advance the clock")
	}
	if first.MergeDelta(deltaB) {
		t.Fatal("duplicate delta must be a no-op")
	}
	clock := first.Clock()
	if clock[peerSlot("worker-a")] < deltaA[peerSlot("worker-a")] {
		t.Fatal("local tick was lost during delta merge")
	}
	if clock[peerSlot("worker-b")] != deltaB[peerSlot("worker-b")] {
		t.Fatal("remote tick was not joined")
	}
}

func duplicatesIn(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	duplicates := make([]string, 0)
	for _, value := range values {
		if _, ok := seen[value]; ok {
			duplicates = append(duplicates, value)
		}
		seen[value] = struct{}{}
	}
	return duplicates
}

type recordingConn struct {
	mu       sync.Mutex
	recorded [][]byte
}

func (c *recordingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.recorded = append(c.recorded, append([]byte(nil), p...))
	return len(p), nil
}

func (c *recordingConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *recordingConn) Close() error                     { return nil }
func (c *recordingConn) LocalAddr() net.Addr              { return stubAddr{} }
func (c *recordingConn) RemoteAddr() net.Addr             { return stubAddr{} }
func (c *recordingConn) SetDeadline(time.Time) error      { return nil }
func (c *recordingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *recordingConn) SetWriteDeadline(time.Time) error { return nil }

func (c *recordingConn) writes() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([][]byte(nil), c.recorded...)
}

func (c *recordingConn) headerValues(name string) []string {
	prefix := name + ": "
	values := make([]string, 0)
	for _, raw := range c.writes() {
		for _, line := range strings.Split(string(raw), "\r\n") {
			if strings.HasPrefix(line, prefix) {
				values = append(values, strings.TrimPrefix(line, prefix))
			}
		}
	}
	return values
}

type stubAddr struct{}

func (stubAddr) Network() string { return "mem" }
func (stubAddr) String() string  { return "mem" }
