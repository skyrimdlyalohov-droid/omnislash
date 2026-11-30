package probe

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseValidationErrorJSON(t *testing.T) {
	hints := ParseValidationError([]byte(`{"detail":[{"loc":["body","amount"],"msg":"ensure this value is greater than 0","type":"value_error"},{"loc":["query","user_id"],"msg":"invalid uuid for parameter user_id","type":"value_error"}]}`))
	byName := map[string]ValidationHint{}
	for _, h := range hints {
		byName[h.Name] = h
	}
	if h, ok := byName["amount"]; !ok || h.Location != "body" {
		t.Fatalf("amount hint = %+v", h)
	}
	if h, ok := byName["user_id"]; !ok || h.Kind != "uuid" || h.Location != "query" {
		t.Fatalf("user_id hint = %+v", h)
	}
}

func TestParseValidationErrorTextAndGraphQL(t *testing.T) {
	cases := []struct {
		body string
		name string
		kind string
		loc  string
	}{
		{`missing required field: X`, "X", "string", "body"},
		{`unknown field Y`, "Y", "string", "body"},
		{`GraphQL validation: Did you mean "emailAddress"?`, "emailAddress", "string", "body"},
		{`invalid integer for parameter limit`, "limit", "integer", "query"},
		{`field "owner_id" is required`, "owner_id", "string", "body"},
	}
	for _, tc := range cases {
		hints := ParseValidationError([]byte(tc.body))
		found := false
		for _, h := range hints {
			if h.Name == tc.name && h.Kind == tc.kind && h.Location == tc.loc {
				found = true
			}
		}
		if !found {
			t.Fatalf("%q: hints = %+v", tc.body, hints)
		}
	}
}

func TestParseValidationErrorEnum(t *testing.T) {
	hints := ParseValidationError([]byte(`{"message":"role must be one of admin,user"}`))
	if len(hints) == 0 {
		t.Fatal("no hints")
	}
	if hints[0].Kind != "enum" || len(hints[0].Values) != 2 {
		t.Fatalf("enum hints = %+v", hints)
	}
}

func TestApplySchemaHintsQueryAndBody(t *testing.T) {
	raw := []byte("POST /api/create?_omni_cb=abc HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"name\":\"x\"}")
	hints := []ValidationHint{
		{Name: "owner_id", Kind: "integer", Location: "query"},
		{Name: "role", Kind: "enum", Location: "body", Values: []string{"admin"}},
	}
	out := string(ApplySchemaHints(raw, hints))
	if !strings.Contains(out, "owner_id=1") {
		t.Fatalf("query hint missing: %s", out)
	}
	if !strings.Contains(out, `"role":"admin"`) {
		t.Fatalf("body hint missing: %s", out)
	}
	if !strings.Contains(out, `"name":"x"`) {
		t.Fatalf("original field lost: %s", out)
	}
}

func TestApplySchemaHintsPreservesExistingFields(t *testing.T) {
	raw := []byte("GET /x?role=admin HTTP/1.1\r\nHost: x\r\n\r\n")
	out := string(ApplySchemaHints(raw, []ValidationHint{{Name: "role", Kind: "string", Location: "query"}}))
	if strings.Count(out, "role=") != 1 {
		t.Fatalf("field duplicated: %s", out)
	}
}

func TestSchemaMinerProbeFollowsValidationHints(t *testing.T) {
	client, server := net.Pipe()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(server)

	done := make(chan *Result, 1)
	go func() {
		p := &SchemaMinerProbe{Method: "GET", Paths: []string{"/api"}, Timeout: 2 * time.Second}
		res, _ := p.Execute(context.Background(), Target{Addr: "x:443", Host: "x", Path: "/"}, client)
		done <- res
	}()

	readRequest := func() string {
		t.Helper()
		var lines []string
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("read request: %v", err)
			}
			lines = append(lines, strings.TrimRight(line, "\r\n"))
			if line == "\r\n" {
				break
			}
		}
		return strings.Join(lines, "\n")
	}
	writeResponse := func(status, body string) {
		t.Helper()
		payload := fmt.Sprintf("HTTP/1.1 %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, len(body), body)
		if _, err := server.Write([]byte(payload)); err != nil {
			t.Fatalf("write response: %v", err)
		}
	}

	first := readRequest()
	if !strings.Contains(first, "GET /api") {
		t.Fatalf("first request = %q", first)
	}
	writeResponse("422 Unprocessable Entity", `{"detail":[{"loc":["query","user_id"],"msg":"invalid uuid for parameter user_id"}]}`)
	second := readRequest()
	if !strings.Contains(second, "user_id=") {
		t.Fatalf("hint not injected into follow-up request: %q", second)
	}
	writeResponse("200 OK", `{"ok":true}`)

	select {
	case res := <-done:
		if res == nil {
			t.Fatal("nil result")
		}
		hintFound, shiftFound := false, false
		for _, f := range res.Findings {
			if f.Kind == "schema_hint" {
				hintFound = true
			}
			if f.Kind == "validation_schema_shift" {
				shiftFound = true
			}
		}
		if !hintFound || !shiftFound {
			t.Fatalf("findings = %+v", res.Findings)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("probe did not finish")
	}
	_ = server.Close()
	_ = client.Close()
}
