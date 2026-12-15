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

// event is one request/response step observed on a scripted connection.
// resp holds the exact bytes the peer wrote for that request, so an extra
// response in a single burst remains visible in the dump.
type event struct {
	dial   int
	req    []byte
	resp   []byte
	err    error
	closed bool
}

// peerBehavior describes how the scripted peer answers each oracle phase.
// Nil fields fall back to a clean 200 "base" response.
type peerBehavior struct {
	candidate [][]byte
	clean     [][]byte
	victim    [][]byte
}

type scriptSource struct {
	mu       sync.Mutex
	wg       sync.WaitGroup
	dials    int
	events   []event
	behavior peerBehavior
	failAt   func(dial int) error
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

	if s.failAt != nil {
		if err := s.failAt(dial); err != nil {
			s.record(event{dial: dial, err: err})
			return nil, err
		}
	}

	client, server := net.Pipe()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer server.Close()
		br := bufio.NewReader(server)
		for {
			req, err := readRequest(br)
			if err != nil {
				if len(req) > 0 {
					s.record(event{dial: dial, req: req, err: err})
				}
				s.record(event{dial: dial, closed: true})
				return
			}
			kind := requestKind(req)
			resps := s.reply(kind)
			if len(resps) == 0 {
				s.record(event{dial: dial, req: req, closed: true})
				return
			}
			s.record(event{dial: dial, req: req, resp: bytes.Join(resps, nil)})
			for _, resp := range resps {
				if _, err := server.Write(resp); err != nil {
					return
				}
			}
			// A candidate connection stays open for the victim request; every
			// other phase is a single exchange, so close the pipe to give the
			// reader a deterministic EOF instead of a read timeout.
			if kind != "candidate" {
				s.record(event{dial: dial, closed: true})
				return
			}
		}
	}()
	return client, nil
}

func (s *scriptSource) reply(kind string) [][]byte {
	base := [][]byte{response(200, "base")}
	switch kind {
	case "candidate":
		if len(s.behavior.candidate) > 0 {
			return s.behavior.candidate
		}
	case "clean":
		if len(s.behavior.clean) > 0 {
			return s.behavior.clean
		}
	case "victim":
		if len(s.behavior.victim) > 0 {
			return s.behavior.victim
		}
	}
	return base
}

// requestKind names the oracle phase from the bytes it actually sent. The
// baseline control and the clean-mutation control are both Connection: close;
// only the clean control carries the folded header.
func requestKind(req []byte) string {
	canary := bytes.Contains(req, []byte("X-Omni-Cegis:"))
	keepAlive := bytes.Contains(req, []byte("Connection: keep-alive"))
	switch {
	case canary && keepAlive:
		return "victim"
	case canary:
		return "canary-control"
	case bytes.Contains(req, []byte("Connection:\r\n")):
		return "candidate"
	case bytes.Contains(req, []byte("User-Agent:\r\n")):
		return "clean"
	case keepAlive:
		return "baseline-victim"
	default:
		return "control"
	}
}

func (s *scriptSource) record(e event) {
	s.mu.Lock()
	s.events = append(s.events, e)
	s.mu.Unlock()
}

func (s *scriptSource) snapshot() []event {
	s.wg.Wait()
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
		Rules:         []obfuscation.GrammarRule{obfuscation.RuleObsFold},
		Order:         2,
		MaxCandidates: 2,
		RuleVerdict:   recording,
		Signal: func(base, candidate []byte) obfuscation.GrammarSignal {
			if bytes.Equal(base, candidate) {
				// The unmutated carrier is the signal reference: comparing it
				// with itself yields zero, so only a real mutation can confirm.
				return obfuscation.GrammarSignal{}
			}
			measured := oracle.SignalFor(candidate)
			if signal.W2Sq > measured.W2Sq {
				measured.W2Sq = signal.W2Sq
			}
			if signal.TDA > measured.TDA {
				measured.TDA = signal.TDA
			}
			if signal.MDL > measured.MDL {
				measured.MDL = signal.MDL
			}
			return measured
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

func sawRequest(events []event, kind string) bool {
	for _, e := range events {
		if len(e.req) > 0 && requestKind(e.req) == kind {
			return true
		}
	}
	return false
}

func sawResponse(events []event, status int, body string) bool {
	marker := []byte(fmt.Sprintf("HTTP/1.1 %d ", status))
	needle := []byte(body)
	for _, e := range events {
		if bytes.Contains(e.resp, marker) && bytes.Contains(e.resp, needle) {
			return true
		}
	}
	return false
}

func sawResponseBurst(events []event, status int, min int) bool {
	marker := []byte(fmt.Sprintf("HTTP/1.1 %d ", status))
	for _, e := range events {
		if bytes.Count(e.resp, marker) >= min {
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
	src := &scriptSource{}
	status, res, err := runSynthesis(ctx, src, obfuscation.GrammarSignal{})
	events := src.snapshot()
	dumps["01-clean-baseline.txt"] = dump("clean baseline", "candidate and victim are byte-identical to the baseline; no signal", events, status, err, res, positiveFindings(res))
	if err := check("clean-baseline", status == 200 && !res.Positive && positiveFindings(res) == 0 && containsRule(res.Survivors, obfuscation.RuleObsFold) && sawRequest(events, "candidate") && sawRequest(events, "victim"), "accepted rule with zero signal must not produce a finding"); err != nil {
		failures = append(failures, err)
	}

	// 2. Front-end reject: the clean-mutation control is rejected too.
	src = &scriptSource{behavior: peerBehavior{
		candidate: [][]byte{response(400, "reject")},
		clean:     [][]byte{response(400, "reject")},
	}}
	status, res, err = runSynthesis(ctx, src, obfuscation.GrammarSignal{})
	events = src.snapshot()
	dumps["02-frontend-reject.txt"] = dump("front-end reject", "candidate 400 and the clean-mutation control 400 on a healthy baseline: rule rejected, no finding", events, status, err, res, positiveFindings(res))
	if err := check("frontend-reject", status == 400 && !res.Positive && containsRule(res.Rejected, obfuscation.RuleObsFold) && positiveFindings(res) == 0 && sawRequest(events, "candidate") && sawRequest(events, "clean") && sawResponse(events, 400, "reject"), "matching clean control rejects the rule without a finding"); err != nil {
		failures = append(failures, err)
	}

	// 3. Backend 400 with a clean victim: strict NO_EFFECT. The clean
	// mutation passes, so the 400 is not a front-end grammar rejection, but
	// the victim never shifted and the signal is zero.
	src = &scriptSource{behavior: peerBehavior{
		candidate: [][]byte{response(400, "backend bad request")},
	}}
	status, res, err = runSynthesis(ctx, src, obfuscation.GrammarSignal{})
	events = src.snapshot()
	dumps["03-backend-400-clean-victim-no-effect.txt"] = dump("backend 400 + clean victim (NO_EFFECT)", "backend returned 400, victim stayed byte-identical, clean mutation passed, zero signal: strict NO_EFFECT with no findings", events, status, err, res, positiveFindings(res))
	if err := check("backend-400-clean-victim", status == 200 && !res.Positive && positiveFindings(res) == 0 && containsRule(res.Survivors, obfuscation.RuleObsFold) && sawRequest(events, "candidate") && sawRequest(events, "victim") && sawRequest(events, "clean") && sawResponse(events, 400, "backend bad request"), "backend 400 with a clean victim must be strict NO_EFFECT"); err != nil {
		failures = append(failures, err)
	}

	// 4. Canary reached the backend: the inner marker is reflected despite a
	// 400 status. That is backend evidence, not a front-end reject.
	src = &scriptSource{behavior: peerBehavior{
		candidate: [][]byte{response(400, "inner ok X-Omni-Cegis: "+dumpCanary)},
	}}
	status, res, err = runSynthesis(ctx, src, obfuscation.GrammarSignal{W2Sq: 0.6, TDA: 0.4, MDL: 0.3})
	events = src.snapshot()
	dumps["04-canary-reached-backend.txt"] = dump("canary reached backend", "candidate 400 reflects the inner canary; canary evidence keeps the rule and a positive signal yields one finding", events, status, err, res, positiveFindings(res))
	if err := check("canary-backend-evidence", status == 200 && res.Positive && positiveFindings(res) == 1 && containsRule(res.Rules, obfuscation.RuleObsFold) && containsRule(res.Survivors, obfuscation.RuleObsFold) && sawRequest(events, "candidate") && sawResponse(events, 400, dumpCanary), "inner canary keeps a 400 candidate as backend evidence"); err != nil {
		failures = append(failures, err)
	}

	// 5. Queue shift: the poison queues a second response on the victim path.
	// The candidate is a 400 and the clean control would also be 400, so the
	// only way to reach 200 without a rule reject is the extra-response branch.
	// The injected signal is zero: the finding must come from the oracle's own
	// recorded signal, which promotes a multi-response victim to MDL=1.0.
	src = &scriptSource{behavior: peerBehavior{
		candidate: [][]byte{response(400, "queued")},
		victim:    [][]byte{response(200, "base"), response(200, "victim-b")},
		clean:     [][]byte{response(400, "reject")},
	}}
	status, res, err = runSynthesis(ctx, src, obfuscation.GrammarSignal{})
	events = src.snapshot()
	dumps["05-queue-shift-extra-response.txt"] = dump("queue shift / extra response", "victim connection delivered two responses on a 400 candidate; the extra response short-circuits the clean control and promotes the oracle signal to MDL=1.0", events, status, err, res, positiveFindings(res))
	if err := check("queue-shift-extra", status == 200 && res.Positive && positiveFindings(res) == 1 && containsRule(res.Rules, obfuscation.RuleObsFold) && containsRule(res.Survivors, obfuscation.RuleObsFold) && sawRequest(events, "candidate") && sawRequest(events, "victim") && sawResponseBurst(events, 200, 2) && !sawRequest(events, "clean"), "extra victim response is backend evidence"); err != nil {
		failures = append(failures, err)
	}

	// 6. CEGIS abort on the third consecutive transport failure. Rules are
	// nil so the same-rule reject path cannot fire before the counter.
	src = &scriptSource{failAt: func(dial int) error {
		if dial >= 4 {
			return io.ErrUnexpectedEOF
		}
		return nil
	}}
	oracle := newOracle(src)
	verdict := oracle.RuleOracle(ctx)
	var lastErr error
	lastStatus := 0
	for i := 0; i < 3; i++ {
		lastStatus, lastErr = verdict([]byte("GET /cegis HTTP/1.1\r\nHost: lab.test\r\n\r\n"), nil)
	}
	events = src.snapshot()
	dumps["06-cegis-abort-third-transport-failure.txt"] = dump("CEGIS abort on third transport failure", "baseline control, canary control and baseline victim succeed; the next three candidate dials fail and the third consecutive failure aborts CEGIS", events, lastStatus, lastErr, obfuscation.GrammarSynthesis{}, 0)
	transportFails := 0
	for _, e := range events {
		if e.err != nil {
			transportFails++
		}
	}
	if err := check("cegis-abort", lastErr != nil && errorsIs(lastErr, obfuscation.ErrCEGISAbort) && transportFails == 3 && sawRequest(events, "control") && sawRequest(events, "canary-control") && sawRequest(events, "baseline-victim"), "third consecutive transport failure returns ErrCEGISAbort"); err != nil {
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
