package probe

import (
	"bufio"
	"strings"
	"testing"
)

func readTestResponse(wire string) (*Response, error) {
	return readResponse(bufio.NewReader(strings.NewReader(wire)), 0, 4096, 4096)
}

func TestPartialResponseIsNotCompleteWireEvidence(t *testing.T) {
	cases := []struct {
		name string
		wire string
	}{
		{"partial headers", "HTTP/1.1 200 OK\r\nContent-Len"},
		{"partial chunked body", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel"},
		{"partial content-length body", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := readTestResponse(tc.wire)
			if resp == nil {
				t.Fatal("readResponse returned no response to classify")
			}
			if err == nil {
				t.Fatal("partial response returned nil error")
			}
			if !resp.Truncated {
				t.Fatalf("Truncated = false, want true: %+v", resp)
			}
			if responseCompleteForShift(resp) {
				t.Fatalf("partial response counted as complete wire evidence: %+v", resp)
			}
		})
	}
}

func TestCompleteResponsesAreShiftEvidence(t *testing.T) {
	clResp, err := readTestResponse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
	if err != nil {
		t.Fatal(err)
	}
	if clResp.Truncated || clResp.Raw == "" || !responseCompleteForShift(clResp) {
		t.Fatalf("complete content-length response rejected: %+v", clResp)
	}

	closeResp, err := readTestResponse("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello")
	if err != nil {
		t.Fatal(err)
	}
	if closeResp.Truncated || closeResp.Framing != "close" || !responseCompleteForShift(closeResp) {
		t.Fatalf("complete close-delimited response rejected: %+v", closeResp)
	}
}

func TestShiftOracleIgnoresPartialExtraResponse(t *testing.T) {
	baseline, err := readTestResponse("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbase")
	if err != nil {
		t.Fatal(err)
	}
	victim, err := readTestResponse("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbase")
	if err != nil {
		t.Fatal(err)
	}
	partial, _ := readTestResponse("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart")
	if partial == nil || !partial.Truncated {
		t.Fatalf("fixture partial extra response is not truncated: %+v", partial)
	}

	p := &SmuggleChainProbe{}
	if ok, detail, _ := p.shiftOracle(baseline, []*Response{victim, partial}); ok {
		t.Fatalf("partial extra response produced a structural shift: %s", detail)
	}

	complete, err := readTestResponse("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbase")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := p.shiftOracle(baseline, []*Response{victim, complete}); !ok {
		t.Fatal("complete extra response was not treated as a shift")
	}
}
