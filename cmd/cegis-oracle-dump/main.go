// Command cegis-oracle-dump exercises the P0 #1 CEGIS oracle against
// deterministic loopback scripts and writes the raw request/response dumps.
//
// It is an offline evidence tool: it never dials a real network. Each scenario
// records every byte the oracle wrote, the bytes the scripted peer returned, the
// rule verdict and whether the synthesizer produced a positive finding.
package main

import (
	"bufio"
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash/obfuscation"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

const (
	dumpCanary = "omni-dump-canary"
	basePath   = "/cegis"
)

var baseRequest = []byte("GET " + basePath + " HTTP/1.1\r\nHost: lab.test\r\nConnection: close\r\n\r\n")

// event is one request/response pair observed on a scripted connection.
type event struct {
	dial   int
	req    []byte
	resp   []byte
	err    error
	closed bool
}

type dialScript struct {
	responses [][]byte
	fail      error
}

type scriptSource struct {
	mu     sync.Mutex
	dials  int
	events []event
	script func(dial int) dialScript
}

func (s *scriptSource) Dial(ctx context.Context) (net.Conn, error) {
	return s.DialOracle(ctx)
}

func (s *scriptSource) DialOracle(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.dials++
	dial := s.dials
	s.mu.Unlock()

	next := s.script(dial)
	if next.fail != nil {
		s.record(event{dial: dial, err: next.fail})
		return nil, next.fail
	}

	client, server := net.Pipe()
	go func() {
		defer server.Close()
		br := bufio.NewReader(server)
		for i, resp := range next.responses {
			req, err := readRequest(br)
			if err != nil {
				s.record(event{dial: dial, req: req, err: err})
				return
			}
			s.record(event{dial: dial, req: req, resp: resp})
			if _, err := server.Write(resp); err != nil {
				return
			}
			_ = i
		}
		s.record(event{dial: dial, closed: true})
	}()
	return client, nil
}

func (s *scriptSource) record(e event) {
	s.mu.Lock()
	s.events = append(s.events, e)
	s.mu.Unlock()
}

func (s *scriptSource) snapshot() []event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]event, len(s.events))
	copy(out, s.events)
	sort.SliceStable(out, func(i, j int) bool { return out[i].dial < out[j].dial })
	return out
}

// readRequest reads one request head plus a Content-Length body when present.
func readRequest(br *bufio.Reader) ([]byte, error) {
	var raw bytes.Buffer
	contentLength := 0
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return raw.Bytes(), err
		}
		raw.WriteString(line)
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "content-length:") {
			fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(lower, "content-length:")), "%d", &contentLength)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if contentLength > 0 {
		body := make([]byte, contentLength)
		if _, err := io.ReadFull(br, body); err != nil {
			return raw.Bytes(), err
		}
		raw.Write(body)
	}
	return raw.Bytes(), nil
}

func response(status int, body string) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s",
		status, statusText(status), len(body), body))
}

func statusText(status int) string {
	switch status {
	case 200:
		return "OK"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 429:
		return "Too Many Requests"
	case 500:
		return "Internal Server Error"
	case 501:
		return "Not Implemented"
	case 502:
		return "Bad Gateway"
	default:
		return "Status"
	}
}

func newOracle(src probe.ConnSource) *probe.OnlineGrammarOracle {
	return &probe.OnlineGrammarOracle{
		Source:    src,
		Target:    probe.Target{Addr: "lab.test:80", Host: "lab.test", Path: basePath},
		Timeout:   2 * time.Second,
		MaxHeader: 8192,
		MaxBody:   8192,
		Canary:    dumpCanary,
	}
}

func runSynthesis(ctx context.Context, src *scriptSource, signal obfuscation.GrammarSignal) (int, obfuscation.GrammarSynthesis, error) {
	oracle := newOracle(src)
	ruleVerdict := oracle.RuleOracle(ctx)
	status := 200
	recording := func(candidate []byte, rules []obfuscation.GrammarRule) (int, error) {
		code, err := ruleVerdict(candidate, rules)
		if err == nil {
			status = code
		}
		return code, err
	}
	synth := &obfuscation.GrammarCEGISSynthesizer{
		Base:          baseRequest,
		Rules:         []obfuscation.GrammarRule{obfuscation.RuleOWS},
		Order:         2,
		MaxCandidates: 2,
		RuleVerdict:   recording,
		Signal: func(base, candidate []byte) obfuscation.GrammarSignal {
			return signal
		},
	}
	res, err := synth.Synthesize()
	if err != nil {
		status = 0
	}
	return status, res, err
}

func dump(name, note string, events []event, status int, err error, res obfuscation.GrammarSynthesis, findings int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "=== %s ===\n", name)
	fmt.Fprintf(&b, "note: %s\n", note)
	fmt.Fprintf(&b, "target: lab.test:80%s\n", basePath)
	fmt.Fprintf(&b, "canary: %s\n\n", dumpCanary)
	for _, e := range events {
		fmt.Fprintf(&b, "--- dial %d ---\n", e.dial)
		if len(e.req) > 0 {
			fmt.Fprintf(&b, "request:\n%s\n", e.req)
		}
		if len(e.resp) > 0 {
			fmt.Fprintf(&b, "response:\n%s\n", e.resp)
		}
		if e.err != nil {
			fmt.Fprintf(&b, "transport_error: %v\n", e.err)
		}
		if e.closed {
			fmt.Fprintf(&b, "peer_closed: true\n")
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "--- oracle result ---\n")
	fmt.Fprintf(&b, "rule_status: %d\n", status)
	if err != nil {
		fmt.Fprintf(&b, "error: %v\n", err)
		fmt.Fprintf(&b, "cegis_abort: %t\n", errorsIs(err, obfuscation.ErrCEGISAbort))
	} else {
		fmt.Fprintf(&b, "error: none\n")
		fmt.Fprintf(&b, "cegis_abort: false\n")
	}
	fmt.Fprintf(&b, "synthesis_positive: %t\n", res.Positive)
	fmt.Fprintf(&b, "synthesis_rules: %v\n", ruleStrings(res.Rules))
	fmt.Fprintf(&b, "synthesis_rejected: %v\n", ruleStrings(res.Rejected))
	fmt.Fprintf(&b, "findings: %d\n", findings)
	return b.String()
}

func ruleStrings(rules []obfuscation.GrammarRule) []string {
	out := make([]string, len(rules))
	for i, rule := range rules {
		out[i] = string(rule)
	}
	return out
}

func errorsIs(err error, target error) bool {
	return err != nil && strings.Contains(err.Error(), target.Error())
}

func containsRule(rules []obfuscation.GrammarRule, want obfuscation.GrammarRule) bool {
	for _, rule := range rules {
		if rule == want {
			return true
		}
	}
	return false
}

func main() {
	out := flag.String("out", "runs/oracle-dumps", "directory for the raw dumps")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	ctx := context.Background()
	dumps := map[string]string{}
	var failures []error

	// 1. Clean baseline: the mutation is accepted and nothing shifts.
	src := &scriptSource{script: func(dial int) dialScript {
		if dial == 3 {
			return dialScript{responses: [][]byte{response(200, "base"), response(200, "base")}}
		}
		return dialScript{responses: [][]byte{response(200, "base")}}
	}}
	status, res, err := runSynthesis(ctx, src, obfuscation.GrammarSignal{})
	dumps["01-clean-baseline.txt"] = dump("clean baseline", "candidate and victim are byte-identical to the baseline; no signal", src.snapshot(), status, err, res, positiveFindings(res))
	if err := check("clean-baseline", status == 200 && !res.Positive && positiveFindings(res) == 0, "accepted rule with zero signal must not produce a finding"); err != nil {
		failures = append(failures, err)
	}

	// 2. Front-end reject: the clean-mutation control is rejected too.
	src = &scriptSource{script: func(dial int) dialScript {
		switch dial {
		case 3:
			return dialScript{responses: [][]byte{response(400, "reject"), response(200, "base")}}
		default:
			if dial == 4 {
				return dialScript{responses: [][]byte{response(400, "reject")}}
			}
			return dialScript{responses: [][]byte{response(200, "base")}}
		}
	}}
	status, res, err = runSynthesis(ctx, src, obfuscation.GrammarSignal{})
	dumps["02-frontend-reject.txt"] = dump("front-end reject", "candidate 400 and the clean-mutation control 400 on a healthy baseline: rule rejected, no finding", src.snapshot(), status, err, res, positiveFindings(res))
	if err := check("frontend-reject", status == 400 && !res.Positive && containsRule(res.Rejected, obfuscation.RuleOWS) && positiveFindings(res) == 0, "matching clean control rejects the rule without a finding"); err != nil {
		failures = append(failures, err)
	}

	// 3. Backend 400 with a clean victim: strict NO_EFFECT. The clean
	// mutation passes, so the 400 is not a front-end grammar rejection, but
	// the victim never shifted and the signal is zero.
	src = &scriptSource{script: func(dial int) dialScript {
		switch dial {
		case 3:
			return dialScript{responses: [][]byte{response(400, "backend bad request"), response(200, "base")}}
		case 4:
			return dialScript{responses: [][]byte{response(200, "base")}}
		default:
			return dialScript{responses: [][]byte{response(200, "base")}}
		}
	}}
	status, res, err = runSynthesis(ctx, src, obfuscation.GrammarSignal{})
	dumps["03-backend-400-clean-victim-no-effect.txt"] = dump("backend 400 + clean victim (NO_EFFECT)", "backend returned 400, victim stayed byte-identical, clean mutation passed, zero signal: strict NO_EFFECT with no findings", src.snapshot(), status, err, res, positiveFindings(res))
	if err := check("backend-400-clean-victim", status == 200 && !res.Positive && positiveFindings(res) == 0, "backend 400 with a clean victim must be strict NO_EFFECT"); err != nil {
		failures = append(failures, err)
	}

	// 4. Canary reached the backend: the inner marker is reflected despite a
	// 400 status. That is backend evidence, not a front-end reject.
	src = &scriptSource{script: func(dial int) dialScript {
		switch dial {
		case 3:
			return dialScript{responses: [][]byte{response(400, "inner ok X-Omni-Cegis: "+dumpCanary), response(200, "base")}}
		default:
			return dialScript{responses: [][]byte{response(200, "base")}}
		}
	}}
	status, res, err = runSynthesis(ctx, src, obfuscation.GrammarSignal{W2Sq: 0.6, TDA: 0.4, MDL: 0.3})
	dumps["04-canary-reached-backend.txt"] = dump("canary reached backend", "candidate 400 reflects the inner canary; canary evidence keeps the rule and a positive signal yields one finding", src.snapshot(), status, err, res, positiveFindings(res))
	if err := check("canary-backend-evidence", status == 200 && res.Positive && positiveFindings(res) == 1, "inner canary keeps a 400 candidate as backend evidence"); err != nil {
		failures = append(failures, err)
	}

	// 5. Queue shift: the poison queues a second response on the victim path.
	src = &scriptSource{script: func(dial int) dialScript {
		if dial == 3 {
			return dialScript{responses: [][]byte{response(200, "queued"), response(200, "victim-a"), response(200, "victim-b")}}
		}
		return dialScript{responses: [][]byte{response(200, "base")}}
	}}
	status, res, err = runSynthesis(ctx, src, obfuscation.GrammarSignal{W2Sq: 0.8, TDA: 0.5, MDL: 0.4})
	dumps["05-queue-shift-extra-response.txt"] = dump("queue shift / extra response", "victim connection delivered two responses; extra response is backend evidence and the positive signal yields one finding", src.snapshot(), status, err, res, positiveFindings(res))
	if err := check("queue-shift-extra", status == 200 && res.Positive && positiveFindings(res) == 1, "extra victim response is backend evidence"); err != nil {
		failures = append(failures, err)
	}

	// 6. CEGIS abort on the third consecutive transport failure. Rules are
	// nil so the same-rule reject path cannot fire before the counter.
	src = &scriptSource{script: func(dial int) dialScript {
		if dial >= 3 {
			return dialScript{fail: io.ErrUnexpectedEOF}
		}
		return dialScript{responses: [][]byte{response(200, "base")}}
	}}
	oracle := newOracle(src)
	verdict := oracle.RuleOracle(ctx)
	var lastErr error
	lastStatus := 0
	for i := 0; i < 3; i++ {
		lastStatus, lastErr = verdict([]byte("GET /cegis HTTP/1.1\r\nHost: lab.test\r\n\r\n"), nil)
	}
	dumps["06-cegis-abort-third-transport-failure.txt"] = dump("CEGIS abort on third transport failure", "baseline and canary control succeed; the next three candidate dials fail and the third consecutive failure aborts CEGIS", src.snapshot(), lastStatus, lastErr, obfuscation.GrammarSynthesis{}, 0)
	transportFails := 0
	for _, e := range src.snapshot() {
		if e.err != nil {
			transportFails++
		}
	}
	if err := check("cegis-abort", lastErr != nil && errorsIs(lastErr, obfuscation.ErrCEGISAbort) && transportFails == 3, "third consecutive transport failure returns ErrCEGISAbort"); err != nil {
		failures = append(failures, err)
	}

	for _, err := range failures {
		fmt.Fprintln(os.Stderr, err)
	}
	if len(failures) > 0 {
		os.Exit(1)
	}
	for name, body := range dumps {
		path := filepath.Join(*out, name)
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(path)
	}
}

func positiveFindings(res obfuscation.GrammarSynthesis) int {
	if res.Positive {
		return 1
	}
	return 0
}

// checks collects the P0 #1 invariants that the dumps must demonstrate.
func check(name string, ok bool, detail string) error {
	if ok {
		fmt.Printf("OK %s: %s\n", name, detail)
		return nil
	}
	return fmt.Errorf("FAIL %s: %s", name, detail)
}
