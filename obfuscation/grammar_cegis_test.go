package obfuscation

import (
	"bytes"
	"sort"
	"testing"
)

const grammarBaseRequest = "POST /smuggle HTTP/1.1\r\n" +
	"Host: lab.test\r\n" +
	"X-A: a\r\n" +
	"X-B: b\r\n" +
	"Content-Length: 5\r\n" +
	"Transfer-Encoding: chunked\r\n" +
	"\r\n" +
	"5\r\nG\r\n\r\nG\r\n0\r\n\r\n"

func TestGrammarRulesProduceByteExactMutations(t *testing.T) {
	base := []byte(grammarBaseRequest)
	cases := []struct {
		rule GrammarRule
		want string
	}{
		{RuleOWS, "Transfer-Encoding\t:\tchunked"},
		{RuleObsFold, "X-A:\r\n a"},
		{RuleChunkExt, "5;x=1\r\n"},
		{RuleTEMixedCase, "tRaNsFeR-eNcOdInG: chunked"},
		{RuleHeaderReorder, "X-B: b\r\nX-A: a"},
		{RuleUnpairedCR, "Transfer-Encoding: chunked\r\r\n"},
		{RuleCtlVTab, "Transfer-Encoding:\x0bchunked"},
	}
	for _, tc := range cases {
		got, ok := applyGrammarRule(base, tc.rule)
		if !ok {
			t.Fatalf("rule %s did not apply", tc.rule)
		}
		if !bytes.Contains(got, []byte(tc.want)) {
			t.Fatalf("rule %s produced %q, want it to contain %q", tc.rule, got, tc.want)
		}
		// All rules keep the terminal chunk line and the request line.
		if !bytes.HasPrefix(got, []byte("POST /smuggle HTTP/1.1\r\n")) ||
			!bytes.HasSuffix(got, []byte("0\r\n\r\n")) {
			t.Fatalf("rule %s changed the request or chunk terminator: %q", tc.rule, got)
		}
	}
}

func TestGrammarCEGISRejects400And501Classes(t *testing.T) {
	oracle := func(candidate []byte) (int, error) {
		switch {
		case bytes.Contains(candidate, []byte("\t:")):
			return 400, nil
		case bytes.Contains(candidate, []byte("tRaNsFeR")):
			return 501, nil
		default:
			return 200, nil
		}
	}
	synth := &GrammarCEGISSynthesizer{Base: []byte(grammarBaseRequest), Verdict: oracle}
	result, err := synth.Synthesize()
	if err != nil {
		t.Fatal(err)
	}
	rejected := make([]string, 0, len(result.Rejected))
	for _, rule := range result.Rejected {
		rejected = append(rejected, string(rule))
	}
	sort.Strings(rejected)
	want := []string{"ows", "te_mixed_case"}
	if len(rejected) != len(want) {
		t.Fatalf("rejected classes = %v, want %v", rejected, want)
	}
	for i := range want {
		if rejected[i] != want[i] {
			t.Fatalf("rejected classes = %v, want %v", rejected, want)
		}
	}
	if bytes.Contains(result.Payload, []byte("\t:")) || bytes.Contains(result.Payload, []byte("tRaNsFeR")) {
		t.Fatalf("counterexample rules survived in %q", result.Payload)
	}
	if bytes.Contains(result.Payload, []byte("Content-Length: 5")) == false &&
		!bytes.Contains(result.Payload, []byte("Content-Length:")) {
		t.Fatalf("base framing was lost: %q", result.Payload)
	}
}

func TestGrammarCEGISComposesByMPSWeightAndMinimizesOnSignal(t *testing.T) {
	base := []byte(grammarBaseRequest)
	weights := map[string]float64{
		"ctl_vtab|chunk_ext": 5.0,
		"chunk_ext|ows":      0.1,
	}
	signal := func(_, candidate []byte) GrammarSignal {
		if bytes.Contains(candidate, []byte(";x=1")) && bytes.IndexByte(candidate, 0x0b) >= 0 {
			return GrammarSignal{W2Sq: 0.8, TDA: 0.1}
		}
		return GrammarSignal{}
	}
	synth := &GrammarCEGISSynthesizer{
		Base: base, PairWeights: weights, Signal: signal,
		Verdict: func([]byte) (int, error) { return 200, nil },
	}
	result, err := synth.Synthesize()
	if err != nil {
		t.Fatal(err)
	}
	if !result.Positive || result.Signal.W2Sq != 0.8 {
		t.Fatalf("signal = %+v positive=%v, want W2Sq 0.8", result.Signal, result.Positive)
	}
	if len(result.Rules) != 2 || result.Rules[0] != RuleChunkExt || result.Rules[1] != RuleCtlVTab {
		t.Fatalf("composed rules = %v, want [chunk_ext ctl_vtab]", result.Rules)
	}
	if len(result.Minimized) == 0 {
		t.Fatal("positive signal did not trigger ddmin")
	}
	if len(result.Minimized) >= len(result.Payload) {
		t.Fatalf("ddmin did not shrink: %d -> %d", len(result.Payload), len(result.Minimized))
	}
	lower := bytes.ToLower(result.Minimized)
	if !bytes.Contains(lower, []byte("content-length")) || !bytes.Contains(lower, []byte("transfer-encoding")) {
		t.Fatalf("ddmin dropped the framing conflict: %q", result.Minimized)
	}
	if bytes.IndexByte(result.Minimized, 0x0b) < 0 || !bytes.Contains(result.Minimized, []byte(";x=1")) {
		t.Fatalf("ddmin dropped a composite marker: %q", result.Minimized)
	}
}

func TestGrammarCEGISWithoutPositiveSignalKeepsCandidateUnminimized(t *testing.T) {
	synth := &GrammarCEGISSynthesizer{Base: []byte(grammarBaseRequest)}
	result, err := synth.Synthesize()
	if err != nil {
		t.Fatal(err)
	}
	if result.Positive || len(result.Minimized) != 0 {
		t.Fatalf("unexpected confirmation: positive=%v minimized=%q", result.Positive, result.Minimized)
	}
	if !bytes.Equal(result.Payload, []byte(grammarBaseRequest)) && len(result.Rules) == 0 {
		t.Fatal("synthesizer returned a mutation without any rule")
	}
}
