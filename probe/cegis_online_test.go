package probe

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/obfuscation"
)

type connSourceFunc func(context.Context) (net.Conn, error)

func (f connSourceFunc) Dial(ctx context.Context) (net.Conn, error) { return f(ctx) }

type scriptedConnSource struct {
	mu     sync.Mutex
	dials  int
	seen   []string
	handle func(req []byte) []byte
}

func (s *scriptedConnSource) Dial(ctx context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		br := bufio.NewReader(server)
		var req bytes.Buffer
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			req.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		s.mu.Lock()
		s.dials++
		s.seen = append(s.seen, req.String())
		s.mu.Unlock()
		_, _ = server.Write(s.handle(req.Bytes()))
	}()
	return client, nil
}

func (s *scriptedConnSource) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dials
}

func (s *scriptedConnSource) saw(substr string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, req := range s.seen {
		if strings.Contains(req, substr) {
			return true
		}
	}
	return false
}

func oracleResponse(status int, body string) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, http.StatusText(status), len(body), body))
}

func TestOnlineGrammarOracleBaselineCandidateVictim(t *testing.T) {
	candidate := []byte("GET /cegis HTTP/1.1\r\nHost: example.test\r\n" +
		"User-Agent:\r\n probe\r\n\r\n")
	src := &scriptedConnSource{handle: func(req []byte) []byte {
		text := string(req)
		switch {
		case strings.Contains(text, "/cegis"):
			return oracleResponse(400, "bad")
		case strings.Contains(text, "\r\n "):
			// The clean-mutation control folds the baseline's User-Agent
			// header, so the front-end rejects it for the same reason.
			return oracleResponse(400, "bad")
		default:
			return oracleResponse(200, "base")
		}
	}}
	oracle := (&OnlineGrammarOracle{
		Source:    src,
		Target:    Target{Addr: "example.test:80", Host: "example.test"},
		Timeout:   time.Second,
		MaxHeader: 4096,
		MaxBody:   4096,
	}).RuleOracle(context.Background())

	status, err := oracle(candidate, []obfuscation.GrammarRule{obfuscation.RuleObsFold})
	if err != nil {
		t.Fatal(err)
	}
	if status != 400 {
		t.Fatalf("front-end reject status = %d, want 400", status)
	}
	if !src.saw("/cegis") {
		t.Fatal("oracle never sent the candidate request")
	}
	if !src.saw("User-Agent:\r\n probe") {
		t.Fatal("oracle never sent the obs-folded candidate")
	}
	if !src.saw("Connection: keep-alive") {
		t.Fatal("oracle never sent the victim request")
	}
	if got := src.count(); got < 4 {
		t.Fatalf("dials = %d, want baseline + canary + candidate/victim", got)
	}
}

type mutationOnlySource struct{ dials int }

func (s *mutationOnlySource) Dial(context.Context) (net.Conn, error) {
	s.dials++
	return nil, errors.New("must not dial")
}
func (s *mutationOnlySource) MutationEnabled() bool { return true }

func TestOnlineGrammarOracleFailsClosedWithoutDialOracle(t *testing.T) {
	src := &mutationOnlySource{}
	oracle := (&OnlineGrammarOracle{Source: src, Target: Target{Addr: "example.test:80"}}).Oracle(context.Background())
	_, err := oracle([]byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"))
	if err == nil {
		t.Fatal("mutation-enabled source without DialOracle was accepted")
	}
	if !errors.Is(err, obfuscation.ErrCEGISAbort) {
		t.Fatalf("error = %v, want ErrCEGISAbort", err)
	}
	if src.dials != 0 {
		t.Fatalf("dialed %d times, want fail-closed before dial", src.dials)
	}
}

func TestOracleClassifyFrontendAndBackend(t *testing.T) {
	base := &oracleObservation{status: 200, bodyHash: "base", bodyLen: 4}
	victim := &oracleObservation{status: 200, bodyHash: "base", bodyLen: 4}
	candidate := &oracleObservation{status: 400, bodyHash: "bad", bodyLen: 3}
	rules := []obfuscation.GrammarRule{obfuscation.RuleOWS}

	front := &OnlineGrammarOracle{
		baseline:      base,
		cleanControls: map[string]*oracleObservation{oracleRuleKey(rules): {status: 400}},
	}
	status, err := front.classify(context.Background(), rules, candidate, []*oracleObservation{victim})
	if err != nil || status != 400 {
		t.Fatalf("front-end classify = %d, %v; want 400", status, err)
	}

	backend := &OnlineGrammarOracle{
		baseline:      base,
		cleanControls: map[string]*oracleObservation{oracleRuleKey(rules): {status: 200}},
	}
	status, err = backend.classify(context.Background(), rules, candidate, []*oracleObservation{victim})
	if err != nil || status != 200 {
		t.Fatalf("backend-suspect classify = %d, %v; want 200", status, err)
	}

	changedVictim := &oracleObservation{status: 200, bodyHash: "different", bodyLen: 8}
	status, err = backend.classify(context.Background(), rules, candidate, []*oracleObservation{changedVictim})
	if err != nil || status != 200 {
		t.Fatalf("backend evidence classify = %d, %v; want 200", status, err)
	}
}

func TestOracleCanaryReflectionIsNotBackendEvidence(t *testing.T) {
	base := &oracleObservation{status: 200, bodyHash: "base", bodyLen: 4}
	candidate := &oracleObservation{status: 200, bodyHash: "canary", bodyLen: 6, canarySeen: true}
	o := &OnlineGrammarOracle{baseline: base, canaryReflected: true}
	status, err := o.classify(context.Background(), nil, candidate, []*oracleObservation{base})
	if err != nil || status != 200 {
		t.Fatalf("reflected canary classify = %d, %v; want 200", status, err)
	}
}

func TestOracleTransportCounters(t *testing.T) {
	base := &oracleObservation{status: 200}
	o := &OnlineGrammarOracle{baseline: base}
	rules := []obfuscation.GrammarRule{obfuscation.RuleOWS}
	if _, err := o.transportResult(rules, io.EOF); !errors.Is(err, errOracleInconclusive) {
		t.Fatalf("first transport error = %v", err)
	}
	if status, err := o.transportResult(rules, io.EOF); err != nil || status != 400 {
		t.Fatalf("second same-rule error = %d, %v; want frontend reject", status, err)
	}

	abort := &OnlineGrammarOracle{baseline: base}
	distinct := []obfuscation.GrammarRule{
		obfuscation.RuleOWS, obfuscation.RuleChunkExt, obfuscation.RuleTEMixedCase,
	}
	for i, rule := range distinct {
		_, err := abort.transportResult([]obfuscation.GrammarRule{rule}, io.EOF)
		if i < 2 {
			if !errors.Is(err, errOracleInconclusive) {
				t.Fatalf("transport %d error = %v, want inconclusive", i, err)
			}
			continue
		}
		if !errors.Is(err, obfuscation.ErrCEGISAbort) || errors.Is(err, ErrFrontendRejected) {
			t.Fatalf("abort error = %v, want non-frontend CEGIS abort", err)
		}
	}
}

func TestSmuggleChainGrammarOraclesPrefersExplicitVerdict(t *testing.T) {
	calls := 0
	p := &SmuggleChainProbe{
		OnlineCEGIS: true,
		GrammarVerdict: func([]byte) (int, error) {
			calls++
			return 200, nil
		},
	}
	source := connSourceFunc(func(context.Context) (net.Conn, error) {
		t.Fatal("explicit verdict must not build a network oracle")
		return nil, nil
	})
	verdict, signal, rule := p.grammarOracles(context.Background(), source, Target{}, "")
	if verdict == nil || signal != nil || rule != nil {
		t.Fatalf("verdict=%v signal=%v rule=%v", verdict, signal, rule)
	}
	if _, err := verdict([]byte("candidate")); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("explicit verdict calls = %d, want 1", calls)
	}
}

func TestSmuggleChainOnlineCEGISRejectsNilSource(t *testing.T) {
	p := &SmuggleChainProbe{OnlineCEGIS: true}
	if _, err := p.ExecuteMulti(context.Background(), Target{Addr: "example.test:80"}, nil); err == nil {
		t.Fatal("nil source accepted with OnlineCEGIS")
	}
}

func TestSmuggleChainOnlineCEGISUsesPinnedSource(t *testing.T) {
	addr, _ := rawServer(t, func(conn net.Conn) error {
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		return writeHTTP(conn, http.StatusBadRequest)
	})
	src := &countingSource{addr: addr}
	p := &SmuggleChainProbe{
		OnlineCEGIS: true,
		Attempts:    1,
		Timeout:     2 * time.Second,
		Idle:        50 * time.Millisecond,
	}
	res, err := p.ExecuteMulti(context.Background(), Target{Addr: addr}, src)
	if err != nil {
		t.Fatal(err)
	}
	if got := src.dials.Load(); got < 7 {
		t.Fatalf("source dials = %d, want at least one per CEGIS rule", got)
	}
	if !hasFinding(res, "grammar_cegis_candidate") {
		t.Fatalf("missing grammar_cegis_candidate finding: %+v", res.Findings)
	}
}

func TestSmuggleChainGrammarOraclesBuildsOnlineWhenEnabled(t *testing.T) {
	src := &scriptedConnSource{handle: func([]byte) []byte { return oracleResponse(200, "base") }}
	p := &SmuggleChainProbe{OnlineCEGIS: true, Timeout: time.Second}
	verdict, signal, rule := p.grammarOracles(context.Background(), src,
		Target{Addr: "example.test:80", Host: "example.test"}, "")
	if verdict != nil || signal == nil || rule == nil {
		t.Fatalf("verdict=%v signal=%v rule=%v, want online verdict/signal/rule oracles", verdict, signal, rule)
	}
}

func TestOnlineGrammarOracleFailsClosedWithoutSource(t *testing.T) {
	oracle := (*OnlineGrammarOracle)(nil).Oracle(context.Background())
	if _, err := oracle([]byte("GET / HTTP/1.1\r\n\r\n")); err == nil {
		t.Fatal("nil oracle accepted a candidate")
	}
}

type allowAllScope struct{}

func (allowAllScope) CheckTarget(ctx context.Context, target string) (string, error) {
	return target, nil
}

func TestSessionSourceDialOracleSkipsMutation(t *testing.T) {
	addr, _ := rawServer(t, func(conn net.Conn) error { return nil })
	cfg := omnislash.DefaultConfig()
	cfg.TrustTier = omnislash.TrustTierTrusted
	cfg.AllowDirect = true
	cfg.Health.Enabled = false
	cfg.Scope.Enabled = false
	cfg.DialTimeout = omnislash.Duration(time.Second)
	cfg.HandshakeTimeout = omnislash.Duration(time.Second)
	pool, err := omnislash.NewPool(&cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	dialer := omnislash.NewDialer(pool, nil)
	session, err := dialer.NewSession(time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	runner := NewRunner(dialer)
	if err := runner.SetMutationPolicy(&MutationPolicy{
		Enabled: true,
		Scope:   allowAllScope{},
		Mode:    MutationHeaderFolding,
	}); err != nil {
		t.Fatal(err)
	}
	src := &sessionSource{
		session: session,
		addr:    addr,
		runner:  runner,
		ctx:     context.Background(),
		target:  Target{Addr: addr},
	}
	oracleConn, err := src.DialOracle(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(src.mutation) != 0 {
		t.Fatalf("DialOracle registered %d mutation connections", len(src.mutation))
	}
	_ = oracleConn.Close()

	mutated, err := src.Dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(src.mutation) != 1 {
		t.Fatalf("Dial mutation connections = %d, want 1", len(src.mutation))
	}
	_ = mutated.Close()
	src.closeAll()
}

func TestCEGISCanaryIsOnlyInInnerRequest(t *testing.T) {
	target := Target{Addr: "lab.test:443", Host: "lab.test"}
	chain := &SmuggleChainProbe{
		Variant:        VariantTECL,
		SmuggledMethod: "GET",
		SmuggledPath:   "/inner",
	}
	payload, err := chain.buildTECL(target, "omni-canary-test")
	if err != nil {
		t.Fatal(err)
	}
	parts := bytes.SplitN(payload, []byte("\r\n\r\n"), 2)
	if len(parts) != 2 {
		t.Fatalf("payload has no header/body split: %q", payload)
	}
	if bytes.Contains(parts[0], []byte("omni-canary-test")) {
		t.Fatal("canary leaked into outer carrier headers")
	}
	if !bytes.Contains(parts[1], []byte("X-Omni-Cegis: omni-canary-test")) {
		t.Fatal("canary missing from inner smuggled request")
	}

	probe := &SmugglingProbe{Variant: VariantTECL, Canary: "omni-canary-test"}
	payload, err = probe.build(VariantTECL, target, "/inner")
	if err != nil {
		t.Fatal(err)
	}
	parts = bytes.SplitN(payload, []byte("\r\n\r\n"), 2)
	if len(parts) != 2 || bytes.Contains(parts[0], []byte("omni-canary-test")) {
		t.Fatal("canary leaked into outer carrier headers")
	}
	if !bytes.Contains(parts[1], []byte("X-Omni-Cegis: omni-canary-test")) {
		t.Fatal("canary missing from TE.CL inner request")
	}
}
