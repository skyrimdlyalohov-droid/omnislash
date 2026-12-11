package probe

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// gadgetMock is an in-process HTTP/1.1 peer on net.Pipe. It never dials and
// never touches a real interface: the probe only writes bytes to the conn it
// was given.
type gadgetMock struct {
	trigger  string
	status   int
	requests atomic.Int32
}

type gadgetRequest struct {
	path    string
	headers map[string]string
}

// readGadgetRequest parses one HTTP/1.1 request from a loopback peer. It is
// shared by every in-process mock so the tests cannot disagree about framing.
func readGadgetRequest(conn net.Conn) (gadgetRequest, error) {
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return gadgetRequest{}, err
	}
	parts := strings.Fields(strings.TrimRight(line, "\r\n"))
	path := "/"
	if len(parts) > 1 {
		path = parts[1]
	}
	headers := make(map[string]string)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return gadgetRequest{}, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		key, value, ok := strings.Cut(line, ":")
		if ok {
			headers[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
		}
	}
	drainGadgetBody(br, headers)
	return gadgetRequest{path: path, headers: headers}, nil
}

// drainGadgetBody consumes the framed body with the same buffered reader so a
// loopback peer never leaves the probe's single Write blocked on net.Pipe.
func drainGadgetBody(br *bufio.Reader, headers map[string]string) {
	if raw, ok := headers["content-length"]; ok {
		if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n > 0 {
			_, _ = io.ReadFull(br, make([]byte, n))
		}
		return
	}
	if te := strings.ToLower(headers["transfer-encoding"]); strings.Contains(te, "chunked") {
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			sizeField := strings.TrimSpace(strings.SplitN(line, ";", 2)[0])
			n, err := strconv.ParseInt(sizeField, 16, 64)
			if err != nil || n < 0 {
				return
			}
			if n == 0 {
				for {
					trailer, err := br.ReadString('\n')
					if err != nil || strings.TrimRight(trailer, "\r\n") == "" {
						return
					}
				}
			}
			if _, err := io.ReadFull(br, make([]byte, n+2)); err != nil { // chunk data + CRLF
				return
			}
		}
	}
}

func (m *gadgetMock) serve(conn net.Conn) {
	defer conn.Close()
	req, err := readGadgetRequest(conn)
	if err != nil {
		return
	}
	m.requests.Add(1)
	if m.status != 0 {
		writeGadgetResponse(conn, m.status, nil, "blocked")
		return
	}
	if canary, ok := req.headers[strings.ToLower(m.trigger)]; ok && canary != "" {
		writeGadgetResponse(conn, 301, map[string]string{
			"Location": "https://redirect.test/landing",
			"X-Echo":   canary,
		}, `{"ok":false}`)
		return
	}
	n := m.requests.Load()
	writeGadgetResponse(conn, 200, nil,
		fmt.Sprintf(`{"admin_panel":true,"token":"T%d","ts":%d,"items":[{"name":"a"}]}`, n, n))
}

func writeGadgetResponse(conn net.Conn, status int, extra map[string]string, body string) {
	var out strings.Builder
	fmt.Fprintf(&out, "HTTP/1.1 %d OK\r\nContent-Type: application/json\r\n", status)
	for key, value := range extra {
		fmt.Fprintf(&out, "%s: %s\r\n", key, value)
	}
	fmt.Fprintf(&out, "Content-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	_, _ = conn.Write([]byte(out.String()))
}

// gadgetPeer is any in-process HTTP/1.1 mock. It keeps the pipe source shared
// by chained, standalone and rejection tests without duplicating transport.
type gadgetPeer interface{ serve(net.Conn) }

type pipeGadgetSource struct {
	mock gadgetPeer
}

func (s *pipeGadgetSource) Dial(context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	go s.mock.serve(server)
	return client, nil
}

func TestGadgetProbeBisectsBatchToOneHeader(t *testing.T) {
	mock := &gadgetMock{trigger: "X-Rewrite-URL"}
	source := &pipeGadgetSource{mock: mock}
	headers := []string{
		"X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-For", "X-Real-IP",
		"X-Original-URL", "X-Rewrite-URL", "X-Host", "Accept-Language",
	}
	probe := &GadgetProbe{
		Headers:     headers,
		BatchSize:   4,
		MaxRequests: 24,
	}
	result, err := probe.ExecuteMulti(context.Background(), Target{Addr: "lab.test:80", Host: "lab.test"}, source)
	if err != nil {
		t.Fatal(err)
	}
	var confirmed bool
	for _, f := range result.Findings {
		if f.Kind == "unkeyed_header" {
			confirmed = true
			if f.Confidence != ConfidenceHigh || !strings.Contains(f.Detail, "X-Rewrite-URL") {
				t.Fatalf("finding = %+v, want high-confidence X-Rewrite-URL", f)
			}
			if f.Response <= 0 {
				t.Fatal("finding has no response sequence for the raw exchange")
			}
		}
	}
	if !confirmed {
		t.Fatalf("batch was not narrowed to one header: %+v", result.Findings)
	}
	if len(result.Exchanges) == 0 || len(result.Exchanges) >= len(headers) {
		t.Fatalf("group search sent %d requests for %d headers; expected fewer", len(result.Exchanges), len(headers))
	}
	for _, exchange := range result.Exchanges {
		if !strings.HasPrefix(exchange.Raw, "GET ") {
			t.Fatalf("gadget request is not GET: %q", exchange.Raw)
		}
		if strings.Contains(exchange.Raw, "User-Agent:") {
			t.Fatalf("probe added a scanner signature: %q", exchange.Raw)
		}
	}
}

func TestGadgetProbeSTOPRules(t *testing.T) {
	cases := []struct {
		name         string
		status       int
		wantRequests int
	}{
		{"rate limit", 429, 1},
		{"unavailable", 503, 1},
		{"repeated forbidden", 403, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mock := &gadgetMock{status: tc.status}
			probe := &GadgetProbe{
				Headers:     DefaultGadgetHeaders,
				BatchSize:   4,
				MaxRequests: 16,
			}
			result, err := probe.ExecuteMulti(context.Background(), Target{Addr: "lab.test:80", Host: "lab.test"}, &pipeGadgetSource{mock: mock})
			if err != nil {
				t.Fatal(err)
			}
			if got := int(mock.requests.Load()); got != tc.wantRequests {
				t.Fatalf("requests = %d, want %d", got, tc.wantRequests)
			}
			var stopped bool
			for _, f := range result.Findings {
				if f.Kind == "gadget_stop" {
					stopped = true
				}
				if f.Kind == "unkeyed_header" {
					t.Fatal("blocked response was mistaken for a gadget")
				}
			}
			if !stopped {
				t.Fatalf("no STOP finding: %+v", result.Findings)
			}
		})
	}
}

func TestGadgetProbeIgnoresDynamicValues(t *testing.T) {
	mock := &gadgetMock{}
	probe := &GadgetProbe{
		Headers:     []string{"X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP", "Via"},
		BatchSize:   4,
		MaxRequests: 8,
	}
	result, err := probe.ExecuteMulti(context.Background(), Target{Addr: "lab.test:80", Host: "lab.test"}, &pipeGadgetSource{mock: mock})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range result.Findings {
		if f.Kind != "gadget_no_signal" {
			t.Fatalf("dynamic values produced a false finding: %+v", f)
		}
	}
}

func TestGadgetCanariesAreRandomPerCall(t *testing.T) {
	probe := &GadgetProbe{}
	first, err := probe.canary()
	if err != nil {
		t.Fatal(err)
	}
	second, err := probe.canary()
	if err != nil {
		t.Fatal(err)
	}
	if first == second || len(first) != 24 || strings.Contains(first, "omni") {
		t.Fatalf("canaries are not fresh random hex values: %q, %q", first, second)
	}
}

func TestHadamardCacheMuxDecodesNonlinearPair(t *testing.T) {
	headers := []string{"X-A", "X-B", "X-C", "X-D"}
	mux := NewHadamardCacheMux(headers)
	// Only the compound key X-A + X-B changes the isolated response.
	mux.Signature = func(active []string) ([]float64, error) {
		signature := []float64{0.2, 0.1, 0.3}
		hasA, hasB := false, false
		for _, header := range active {
			hasA = hasA || strings.EqualFold(header, "X-A")
			hasB = hasB || strings.EqualFold(header, "X-B")
		}
		if hasA && hasB {
			signature = []float64{2.7, 2.1, 0.3}
		}
		return signature, nil
	}
	findings, err := mux.Decode()
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("Hadamard/OMP did not recover the pair")
	}
	found := false
	for _, finding := range findings {
		if len(finding.Headers) == 2 &&
			strings.EqualFold(finding.Headers[0], "X-A") && strings.EqualFold(finding.Headers[1], "X-B") {
			found = true
		}
	}
	if !found {
		t.Fatalf("pair X-A+X-B missing from findings: %+v", findings)
	}
	// The multiplexing budget stays logarithmic in the candidate count.
	if rows := len(mux.Rows()); rows > 8 {
		t.Fatalf("used %d Hadamard rows for 4 candidates, want <= 8", rows)
	}
}

func TestHadamardCacheMuxForcesIsolatorAndReplacesStaleCanary(t *testing.T) {
	mux := NewHadamardCacheMux([]string{"X-Forwarded-Host", "Fastly-Host"})
	if len(mux.Isolator) != 16 {
		t.Fatalf("isolator = %q, want 16 hex digits", mux.Isolator)
	}
	path := mux.IsolatePath("/admin?_omni_cb=deadbeefdeadbeef&x=1")
	if strings.Count(path, "_omni_cb=") != 1 || !strings.Contains(path, "_omni_cb="+mux.Isolator) {
		t.Fatalf("isolator was not forced: %q", path)
	}
	base := []byte("GET /admin HTTP/1.1\r\nHost: lab.test\r\nX-Old: keep\r\n\r\n")
	request := string(mux.BuildRequest(base, 1))
	if !strings.Contains(request, "GET /admin?_omni_cb="+mux.Isolator+" HTTP/1.1") {
		t.Fatalf("request path is not isolated: %q", request)
	}
	if !strings.Contains(request, "X-Old: keep\r\n") || !strings.HasSuffix(request, "\r\n\r\n") {
		t.Fatalf("request lost its byte-exact framing: %q", request)
	}
}

func TestCechCacheGlueingAcrossThreeNodes(t *testing.T) {
	mux := NewHadamardCacheMux(nil)
	isolator := mux.Isolator
	path := "/admin?_omni_cb=" + isolator
	baseline := []float64{0.1, 0.1, 0.1}
	nodes := []CechObservation{
		{Node: "pop-a", ASN: "AS1", PoP: "FRA", Path: path, Status: 200, Poisoned: true, Signature: []float64{0.8, 0.75, 0.82}},
		{Node: "pop-b", ASN: "AS2", PoP: "AMS", Path: path, Status: 200, Poisoned: true, Signature: []float64{0.78, 0.8, 0.79}},
		{Node: "pop-c", ASN: "AS3", PoP: "LHR", Path: path, Status: 200, Poisoned: true, Signature: []float64{0.81, 0.77, 0.8}},
	}
	glue := &CechCacheGlueing{Isolator: isolator, Baseline: baseline, Observations: nodes}
	ok, cocycle, detail := glue.Glue()
	if !ok {
		t.Fatalf("three poisoned nodes did not glue: cocycle=%.3f detail=%q", cocycle, detail)
	}
	if !strings.Contains(detail, "H0 section") {
		t.Fatalf("glue detail = %q", detail)
	}

	nodes[2].Signature = []float64{3.0, 3.0, 3.0}
	if ok, cocycle, _ = glue.Glue(); ok {
		t.Fatalf("divergent node glued with cocycle %.3f", cocycle)
	}
	nodes[2].Signature = []float64{0.8, 0.77, 0.8}
	nodes[2].Path = "/admin?_omni_cb=othercanary00"
	if ok, _, detail = glue.Glue(); ok {
		t.Fatalf("node outside the isolation guard glued: %q", detail)
	}
}

func TestGadgetHadamardFindsUnkeyedHeader(t *testing.T) {
	mock := &gadgetMock{trigger: "X-Rewrite-URL"}
	p := &GadgetProbe{
		Mode:        GadgetHadamard,
		Headers:     []string{"X-Forwarded-Host", "X-Forwarded-Proto", "X-Original-URL", "X-Rewrite-URL"},
		BatchSize:   4,
		MaxRequests: 32,
	}
	res, err := p.ExecuteMulti(context.Background(), Target{Addr: "lab.test:80", Host: "lab.test", Path: "/target"}, &pipeGadgetSource{mock: mock})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Findings {
		if f.Kind == "unkeyed_header" && strings.Contains(f.Detail, "X-Rewrite-URL") {
			found = true
		}
	}
	if !found {
		t.Fatalf("Hadamard/OMP did not identify the trigger header: %+v", res.Findings)
	}
	if !containsString(res.UnkeyedHeaders, "X-Rewrite-URL") {
		t.Fatalf("unkeyed headers = %v, want X-Rewrite-URL", res.UnkeyedHeaders)
	}
}
