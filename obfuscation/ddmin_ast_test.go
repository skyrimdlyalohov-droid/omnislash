package obfuscation

import (
	"bytes"
	"fmt"
	"testing"
)

func TestMinimizeASTPayloadKeepsOnlyConflictingHeader(t *testing.T) {
	ast := RequestAST{RequestLine: []byte("GET / HTTP/1.1")}
	for i := 0; i < 12; i++ {
		ast.Headers = append(ast.Headers, PayloadAtom{Kind: "header", Raw: []byte(fmt.Sprintf("X-Noise-%02d: benign", i))})
	}
	ast.Headers[7] = PayloadAtom{Kind: "header", Raw: []byte("X-Conflict: parser-desync")}

	predicate := func(candidate RequestAST) bool {
		for _, atom := range candidate.Headers {
			if bytes.Contains(atom.Raw, []byte("X-Conflict")) {
				return true
			}
		}
		return false
	}
	minimal := MinimizeASTPayload(ast, predicate)
	if len(minimal.Headers) != 1 {
		t.Fatalf("expected one irreducible header, got %d: %v", len(minimal.Headers), minimal.Headers)
	}
	if !bytes.Contains(minimal.Headers[0].Raw, []byte("X-Conflict")) {
		t.Fatalf("wrong atom survived ddmin: %q", minimal.Headers[0].Raw)
	}
	if !predicate(minimal) {
		t.Fatal("minimized request no longer reproduces the anomaly")
	}
}

func TestParseRequestASTRoundTripAndFramingConflict(t *testing.T) {
	raw := []byte("POST /sso/ HTTP/1.1\r\nHost: lab.test\r\nContent-Length: 6\r\nX-Trace: abc\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
	ast := ParseRequestAST(raw)
	if string(ast.RequestLine) != "POST /sso/ HTTP/1.1" {
		t.Fatalf("request line: %q", ast.RequestLine)
	}
	if len(ast.Headers) != 2 || len(ast.FramingMeta) != 2 {
		t.Fatalf("unexpected atom split: headers=%d framing=%d", len(ast.Headers), len(ast.FramingMeta))
	}
	if !HasFramingConflict(ast) {
		t.Fatal("CL+TE request must be recognized as a framing conflict")
	}
	if got := string(ast.Render()); got != string(raw) {
		t.Fatalf("round-trip mismatch:\n got %q\nwant %q", got, raw)
	}
	withoutTE := RequestAST{RequestLine: ast.RequestLine, Headers: ast.Headers, FramingMeta: ast.FramingMeta[:1]}
	if HasFramingConflict(withoutTE) {
		t.Fatal("single framing declaration must not be a conflict")
	}
}
