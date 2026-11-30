package probe

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNumericIDVariants(t *testing.T) {
	got := numericIDVariants("42", 6)
	if len(got) != 6 {
		t.Fatalf("variants = %v", got)
	}
	if got[0] != "42" || got[1] != "43" || got[2] != "41" {
		t.Fatalf("variants = %v", got)
	}
	if numericIDVariants("not-a-number", 4) != nil {
		t.Fatal("non-numeric id produced numeric variants")
	}
}

func TestUUIDIDVariants(t *testing.T) {
	id := "123e4567-e89b-12d3-a456-426614174000"
	got := uuidIDVariants("{"+strings.ToUpper(id)+"}", 10)
	if len(got) < 5 {
		t.Fatalf("variants = %v", got)
	}
	if got[0] != "{123E4567-E89B-12D3-A456-426614174000}" {
		t.Fatalf("original uuid variant = %q", got[0])
	}
	if !strings.Contains(strings.Join(got, ","), "00000000-0000-0000-0000-000000000000") {
		t.Fatalf("nil uuid missing: %v", got)
	}
	if uuidIDVariants("plain", 4) != nil {
		t.Fatal("non-uuid id produced uuid variants")
	}
}

func TestInjectMassFieldsAndJSONTypeSubstitution(t *testing.T) {
	body := []byte(`{"name":"alice","role":"user"}`)
	got := string(injectMassFields(body, defaultMassFields))
	for _, field := range []string{"is_admin", "verified", "internal"} {
		if !strings.Contains(got, `"`+field+`":true`) {
			t.Fatalf("field %s missing: %s", field, got)
		}
	}
	if !strings.Contains(got, `"role":"user"`) {
		t.Fatalf("existing field overwritten: %s", got)
	}
	if string(injectMassFields([]byte("not-json"), defaultMassFields)) != "not-json" {
		t.Fatal("invalid JSON was rewritten")
	}
	substituted := string(JSONTypeSubstitution([]byte(`{"id":123,"name":"x"}`), "id"))
	if !strings.Contains(substituted, `"id":[123]`) {
		t.Fatalf("type substitution = %s", substituted)
	}
}

type idorMock struct {
	own      string
	foreign  string
	requests atomic.Int32
}

func (m *idorMock) serve(conn net.Conn) {
	defer conn.Close()
	req, err := readGadgetRequest(conn)
	if err != nil {
		return
	}
	m.requests.Add(1)
	if strings.Contains(req.path, m.foreign) {
		writeGadgetResponse(conn, 200, nil, `{"kind":"other_user","secret":"private","entries":[{"id":1}]}`)
		return
	}
	if strings.Contains(req.path, m.own) {
		writeGadgetResponse(conn, 200, nil, `{"kind":"self","entries":[]}`)
		return
	}
	writeGadgetResponse(conn, 403, nil, `{"error":"forbidden"}`)
}

func TestIDOREntropyProbeDetectsForeignObjectWithOneAccount(t *testing.T) {
	mock := &idorMock{own: "42", foreign: "43"}
	p := &IDOREntropyProbe{ObjectID: "42", Path: "/api/orders/42", Method: "GET",
		MaxPairs: 4, Threshold: 0.05, Timeout: time.Second}
	res, err := p.ExecuteMulti(context.Background(),
		Target{Addr: "lab.test:80", Host: "lab.test", Path: "/api/orders/42",
			Headers: []Header{{Key: "Authorization", Value: "Bearer capsule-token"}}},
		&pipeGadgetSource{mock: mock})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Findings {
		if f.Kind == "idor_entropy_shift" {
			found = true
			if f.Confidence != ConfidenceHigh || !strings.Contains(f.Detail, "43") {
				t.Fatalf("finding = %+v", f)
			}
		}
	}
	if !found {
		t.Fatalf("no IDOR finding: %+v", res.Findings)
	}
	if res.RawPair == nil || !strings.Contains(res.RawPair.Mutated, "/api/orders/43") ||
		!strings.Contains(res.RawPair.Clean, "Bearer capsule-token") {
		t.Fatalf("RawPair = %+v", res.RawPair)
	}
	if mock.requests.Load() < 2 {
		t.Fatalf("insufficient requests: %d", mock.requests.Load())
	}
}

func TestIDOREntropyProbeIgnoresUniformDenials(t *testing.T) {
	mock := &idorMock{own: "42", foreign: "unreachable-id"}
	p := &IDOREntropyProbe{ObjectID: "42", Path: "/api/orders/42", Method: "GET",
		MaxPairs: 4, Threshold: 0.05, Timeout: time.Second}
	res, err := p.ExecuteMulti(context.Background(),
		Target{Addr: "lab.test:80", Host: "lab.test", Path: "/api/orders/42"},
		&pipeGadgetSource{mock: mock})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Kind == "idor_entropy_shift" || f.Kind == "mass_assignment_entropy_shift" {
			t.Fatalf("uniform denial produced a finding: %+v", f)
		}
	}
}

func TestIDOREntropyProbeDetectsMassAssignment(t *testing.T) {
	mock := &massAssignMock{}
	p := &IDOREntropyProbe{ObjectID: "42", Path: "/api/orders/42", Method: "POST",
		Body: `{"name":"alice"}`, AllowWrite: true, MaxPairs: 2,
		Threshold: 0.05, Timeout: time.Second}
	res, err := p.ExecuteMulti(context.Background(),
		Target{Addr: "lab.test:80", Host: "lab.test", Path: "/api/orders/42"},
		&pipeGadgetSource{mock: mock})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Findings {
		if f.Kind == "mass_assignment_entropy_shift" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no mass-assignment finding: %+v", res.Findings)
	}
	if !mock.sawPrivileged {
		t.Fatal("privileged fields were not sent")
	}
}

type massAssignMock struct {
	sawPrivileged bool
}

func (m *massAssignMock) serve(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.Fields(strings.TrimRight(line, "\r\n"))
	path := "/"
	if len(parts) > 1 {
		path = parts[1]
	}
	headers := map[string]string{}
	contentLength := 0
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		key, value, ok := strings.Cut(line, ":")
		if ok {
			key = strings.ToLower(strings.TrimSpace(key))
			headers[key] = strings.TrimSpace(value)
			if key == "content-length" {
				fmt.Sscanf(value, "%d", &contentLength)
			}
		}
	}
	body := make([]byte, contentLength)
	if contentLength > 0 {
		_, _ = io.ReadFull(br, body)
	}
	if strings.Contains(path, "43") || strings.Contains(path, "41") || strings.Contains(path, "0") {
		writeGadgetResponse(conn, 403, nil, `{"error":"forbidden"}`)
		return
	}
	if strings.Contains(string(body), `"is_admin":true`) {
		m.sawPrivileged = true
		writeGadgetResponse(conn, 200, nil, `{"kind":"admin","privileges":["all"],"entries":[{"id":1}]}`)
		return
	}
	writeGadgetResponse(conn, 200, nil, `{"kind":"self","entries":[]}`)
}
