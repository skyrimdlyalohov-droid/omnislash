package obfuscation

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ErrCEGISAbort stops the synthesis loop. The oracle uses it when the pinned
// session is no longer usable; continuing would burn the exit IP with
// candidates that cannot be measured.
var ErrCEGISAbort = errors.New("obfuscation: CEGIS aborted")

// This file is the byte-grammar half of the request synthesizer. Every rule is
// an equivalence transformation of HTTP/1.1 syntax under RFC 9112, applied to
// raw bytes only: the E-graph node is the request, and the rules are the edges
// that make one node parse differently in a front-end and a back-end. Nothing
// here dials; a counterexample oracle and a timing signal are injected so the
// same synthesis can run against a lab fixture or an already recorded trace.

// GrammarRule identifies one RFC 9112 equivalence class.
type GrammarRule string

const (
	// RuleOWS moves optional whitespace around the colon of a framing header.
	RuleOWS GrammarRule = "ows"
	// RuleObsFold replaces a header's SP with an obs-fold line break.
	RuleObsFold GrammarRule = "obs_fold"
	// RuleChunkExt adds a chunk extension to the first chunk-size line.
	RuleChunkExt GrammarRule = "chunk_ext"
	// RuleTEMixedCase changes the case of the Transfer-Encoding field name.
	RuleTEMixedCase GrammarRule = "te_mixed_case"
	// RuleHeaderReorder swaps two independent header lines.
	RuleHeaderReorder GrammarRule = "header_reorder"
	// RuleUnpairedCR appends a bare CR to a framing header value.
	RuleUnpairedCR GrammarRule = "unpaired_cr"
	// RuleCtlVTab inserts a vertical tab as header whitespace.
	RuleCtlVTab GrammarRule = "ctl_vtab"
)

var grammarRuleRank = map[GrammarRule]int{
	RuleOWS: 0, RuleObsFold: 1, RuleChunkExt: 2, RuleTEMixedCase: 3,
	RuleHeaderReorder: 4, RuleUnpairedCR: 5, RuleCtlVTab: 6,
}

func allGrammarRules() []GrammarRule {
	return []GrammarRule{RuleOWS, RuleObsFold, RuleChunkExt, RuleTEMixedCase,
		RuleHeaderReorder, RuleUnpairedCR, RuleCtlVTab}
}

// GrammarOracle returns the target status for one candidate request. Statuses
// 400 and 501 are counterexamples; err means the measurement was inconclusive.
type GrammarOracle func(candidate []byte) (status int, err error)

// GrammarRuleOracle is the rule-aware form of GrammarOracle. The rule names let
// a transport-close counter be scoped to one equivalence class without
// guessing from the candidate bytes.
type GrammarRuleOracle func(candidate []byte, rules []GrammarRule) (status int, err error)

// GrammarSignal carries the three confirmation channels used by the chain:
// quadratic Wasserstein distance, topological persistence (TDA) and MDL shift.
type GrammarSignal struct {
	W2Sq float64
	TDA  float64
	MDL  float64
}

// GrammarSignalOracle scores a candidate against the base request. It is
// injected from probe, which owns the real W2²/TDA/MDL implementations.
type GrammarSignalOracle func(base, candidate []byte) GrammarSignal

// GrammarCEGISSynthesizes candidate mutations with a counterexample-guided loop.
// First each grammar class is verified alone; classes rejected with 400/501 are
// excluded. Survivors are then composed to order two and three, ranked by the
// MPS feature-coupling weights ("ruleA|ruleB" -> weight) and verified again. A
// candidate with a positive W2²/TDA/MDL signal is compressed with ddmin before
// it is handed back to the caller.
type GrammarCEGISSynthesizer struct {
	Base            []byte
	Rules           []GrammarRule      // nil selects every rule
	PairWeights     map[string]float64 // MPS coupling, canonical rule order
	Order           int                // highest composition order, 2 or 3
	MaxCandidates   int                // verification budget
	SignalThreshold float64            // default 0.05
	Verdict         GrammarOracle
	RuleVerdict     GrammarRuleOracle // preferred over Verdict when set
	Signal          GrammarSignalOracle
}

// GrammarSynthesis is the result of one CEGIS run. Minimized is populated only
// when a confirmation signal was observed.
type GrammarSynthesis struct {
	Payload   []byte
	Rules     []GrammarRule
	Rejected  []GrammarRule
	Signal    GrammarSignal
	Positive  bool
	Minimized []byte
}

// Synthesize runs the CEGIS loop. A missing Verdict means no counterexamples
// (offline composition); a missing Signal means no confirmation, so the best
// ranked candidate is returned unminimized.
func (s *GrammarCEGISSynthesizer) Synthesize() (GrammarSynthesis, error) {
	if s == nil || len(s.Base) == 0 {
		return GrammarSynthesis{}, fmt.Errorf("obfuscation: grammar base request is empty")
	}
	verdict := s.Verdict
	if verdict == nil {
		verdict = func([]byte) (int, error) { return 200, nil }
	}
	ruleVerdict := s.RuleVerdict
	if ruleVerdict == nil {
		ruleVerdict = func(candidate []byte, _ []GrammarRule) (int, error) {
			return verdict(candidate)
		}
	}
	signalFn := s.Signal
	if signalFn == nil {
		signalFn = func([]byte, []byte) GrammarSignal { return GrammarSignal{} }
	}
	threshold := s.SignalThreshold
	if threshold <= 0 {
		threshold = 0.05
	}
	maxOrder := s.Order
	if maxOrder < 2 || maxOrder > 3 {
		maxOrder = 3
	}
	budget := s.MaxCandidates
	if budget <= 0 {
		budget = 24
	}
	rules := s.Rules
	if rules == nil {
		rules = allGrammarRules()
	}

	type candidate struct {
		rules   []GrammarRule
		payload []byte
		score   float64
		signal  GrammarSignal
	}
	var candidates []candidate
	var rejected []GrammarRule
	var survivors []GrammarRule

	// Stage 1: verify every equivalence class in isolation.
	for _, rule := range canonicalRules(rules) {
		payload, ok := s.applyRules([]GrammarRule{rule})
		if !ok {
			continue
		}
		status, err := ruleVerdict(payload, []GrammarRule{rule})
		if err != nil {
			if errors.Is(err, ErrCEGISAbort) {
				return GrammarSynthesis{}, err
			}
			continue // inconclusive: do not claim either acceptance or rejection
		}
		if grammarRejected(status) {
			rejected = append(rejected, rule)
			continue
		}
		survivors = append(survivors, rule)
		candidates = append(candidates, candidate{rules: []GrammarRule{rule}, payload: payload})
	}

	// Stage 2: compose survivors. Pair weights decide which combinations are
	// sent to the oracle first, so a weak signal never consumes the budget.
	composites := make([]candidate, 0, 32)
	for i := 0; i < len(survivors); i++ {
		for j := i + 1; j < len(survivors); j++ {
			pair := []GrammarRule{survivors[i], survivors[j]}
			composites = append(composites, candidate{rules: pair, score: s.compositionScore(pair)})
		}
	}
	if maxOrder >= 3 {
		for i := 0; i < len(survivors); i++ {
			for j := i + 1; j < len(survivors); j++ {
				for k := j + 1; k < len(survivors); k++ {
					triple := []GrammarRule{survivors[i], survivors[j], survivors[k]}
					composites = append(composites, candidate{rules: triple, score: s.compositionScore(triple)})
				}
			}
		}
	}
	sort.SliceStable(composites, func(i, j int) bool {
		if composites[i].score != composites[j].score {
			return composites[i].score > composites[j].score
		}
		return strings.Join(ruleNames(composites[i].rules), "|") < strings.Join(ruleNames(composites[j].rules), "|")
	})
	if len(composites) > budget {
		composites = composites[:budget]
	}
	for _, combo := range composites {
		payload, ok := s.applyRules(combo.rules)
		if !ok {
			continue
		}
		status, err := ruleVerdict(payload, combo.rules)
		if err != nil {
			if errors.Is(err, ErrCEGISAbort) {
				return GrammarSynthesis{}, err
			}
			continue // inconclusive
		}
		if grammarRejected(status) {
			continue // CEGIS counterexample: this equivalence class is excluded
		}
		combo.payload = payload
		candidates = append(candidates, combo)
	}

	result := GrammarSynthesis{Payload: append([]byte(nil), s.Base...), Rejected: rejected}
	if len(candidates) == 0 {
		return result, nil
	}
	chosen := 0
	for i := range candidates {
		candidates[i].signal = signalFn(s.Base, candidates[i].payload)
		if grammarSignalPositive(candidates[i].signal, threshold) {
			chosen = i
			break
		}
	}
	c := candidates[chosen]
	result.Payload = c.payload
	result.Rules = c.rules
	result.Signal = c.signal
	result.Positive = grammarSignalPositive(c.signal, threshold)
	if result.Positive {
		minimal := MinimizeASTPayload(ParseRequestAST(c.payload), grammarPreserves(c.rules))
		if rendered := minimal.Render(); len(rendered) > 0 {
			result.Minimized = rendered
		}
	}
	return result, nil
}

func grammarRejected(status int) bool { return status == 400 || status == 501 }

func grammarSignalPositive(s GrammarSignal, threshold float64) bool {
	return s.W2Sq > threshold || s.TDA > threshold || s.MDL > threshold
}

func (s *GrammarCEGISSynthesizer) compositionScore(rules []GrammarRule) float64 {
	if len(rules) < 2 || len(s.PairWeights) == 0 {
		return 0
	}
	total := 0.0
	pairs := 0
	for i := 0; i < len(rules); i++ {
		for j := i + 1; j < len(rules); j++ {
			if weight, ok := s.pairWeight(rules[i], rules[j]); ok {
				total += weight
				pairs++
			}
		}
	}
	if pairs == 0 {
		return 0
	}
	return total / float64(pairs)
}

func (s *GrammarCEGISSynthesizer) pairWeight(a, b GrammarRule) (float64, bool) {
	key := pairKey(a, b)
	if weight, ok := s.PairWeights[key]; ok {
		return weight, true
	}
	weight, ok := s.PairWeights[string(b)+"|"+string(a)]
	return weight, ok
}

func pairKey(a, b GrammarRule) string {
	if a < b {
		return string(a) + "|" + string(b)
	}
	return string(b) + "|" + string(a)
}

func ruleNames(rules []GrammarRule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, string(r))
	}
	return out
}

func canonicalRules(rules []GrammarRule) []GrammarRule {
	seen := make(map[GrammarRule]bool, len(rules))
	out := make([]GrammarRule, 0, len(rules))
	for _, r := range rules {
		if _, ok := grammarRuleRank[r]; !ok || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool { return grammarRuleRank[out[i]] < grammarRuleRank[out[j]] })
	return out
}

// ApplyGrammarRules applies an equivalence-class mutation to a clean request.
// It is used by the online oracle's clean-mutation control, not by the CEGIS
// loop itself.
func ApplyGrammarRules(base []byte, rules []GrammarRule) ([]byte, bool) {
	return (&GrammarCEGISSynthesizer{Base: base}).applyRules(rules)
}

// applyRules composes rules in canonical order so a rule pair is independent
// of the order in which CEGIS discovered it.
func (s *GrammarCEGISSynthesizer) applyRules(rules []GrammarRule) ([]byte, bool) {
	out := append([]byte(nil), s.Base...)
	changed := false
	for _, rule := range canonicalRules(rules) {
		next, ok := applyGrammarRule(out, rule)
		if !ok {
			continue
		}
		out = next
		changed = true
	}
	return out, changed
}

func applyGrammarRule(raw []byte, rule GrammarRule) ([]byte, bool) {
	head, tail, ok := grammarSplit(raw)
	if !ok {
		return raw, false
	}
	lines := bytes.Split(head, []byte("\r\n"))
	if len(lines) < 2 {
		return raw, false
	}
	framing := grammarLine(lines, false)
	switch rule {
	case RuleOWS:
		i := framing
		if i < 0 {
			i = 1
		}
		key, value, found := grammarKeyValue(lines[i])
		if !found {
			return raw, false
		}
		k := append(append([]byte(nil), bytes.TrimRight(key, " \t")...), '\t')
		v := append([]byte{'\t'}, bytes.TrimLeft(value, " \t")...)
		lines[i] = append(append(k, ':'), v...)
	case RuleObsFold:
		i := -1
		for n := 1; n < len(lines); n++ {
			if n != framing {
				i = n
				break
			}
		}
		if i < 0 {
			i = framing
		}
		key, value, found := grammarKeyValue(lines[i])
		if !found {
			return raw, false
		}
		lines[i] = append(append(append([]byte(nil), key...), ':', '\r', '\n', ' '), bytes.TrimLeft(value, " \t")...)
	case RuleChunkExt:
		return applyChunkExtension(raw, head, tail, lines)
	case RuleTEMixedCase:
		i := grammarLine(lines, true)
		if i < 0 {
			return raw, false
		}
		key, _, found := grammarKeyValue(lines[i])
		if !found {
			return raw, false
		}
		lines[i] = append(append([]byte(nil), grammarFlipCase(key)...), lines[i][len(key):]...)
	case RuleHeaderReorder:
		if len(lines) < 3 {
			return raw, false
		}
		lines[1], lines[2] = lines[2], lines[1]
	case RuleUnpairedCR:
		i := framing
		if i < 0 {
			i = 1
		}
		lines[i] = append(append([]byte(nil), lines[i]...), '\r')
	case RuleCtlVTab:
		i := framing
		if i < 0 {
			i = 1
		}
		key, value, found := grammarKeyValue(lines[i])
		if !found {
			return raw, false
		}
		trimmed := bytes.TrimLeft(value, " \t")
		lines[i] = append(append(append([]byte(nil), key...), ':', '\x0b'), trimmed...)
	default:
		return raw, false
	}
	out := grammarJoin(lines, tail)
	return out, !bytes.Equal(out, raw)
}

func grammarSplit(raw []byte) (head, tail []byte, ok bool) {
	at := bytes.Index(raw, []byte("\r\n\r\n"))
	if at < 0 {
		return nil, nil, false
	}
	return raw[:at], raw[at:], true
}

func grammarJoin(lines [][]byte, tail []byte) []byte {
	out := append([]byte(nil), bytes.Join(lines, []byte("\r\n"))...)
	return append(out, tail...)
}

// grammarLine returns the first header line whose field name is framing (or
// Transfer-Encoding only). Line 0 is the request line and is never edited.
func grammarLine(lines [][]byte, teOnly bool) int {
	for i := 1; i < len(lines); i++ {
		colon := bytes.IndexByte(lines[i], ':')
		if colon < 0 {
			continue
		}
		key := bytes.TrimSpace(lines[i][:colon])
		if asciiEqualFold(key, "transfer-encoding") ||
			(!teOnly && asciiEqualFold(key, "content-length")) {
			return i
		}
	}
	return -1
}

func grammarKeyValue(line []byte) (key, value []byte, ok bool) {
	colon := bytes.IndexByte(line, ':')
	if colon < 0 {
		return nil, nil, false
	}
	return line[:colon], line[colon+1:], true
}

func grammarFlipCase(key []byte) []byte {
	out := append([]byte(nil), key...)
	letters := 0
	for i, c := range out {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			if letters%2 == 1 {
				out[i] = asciiUpper(c)
			} else {
				out[i] = asciiLower(c)
			}
			letters++
		}
	}
	return out
}

func asciiUpper(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - ('a' - 'A')
	}
	return c
}

func applyChunkExtension(raw, head, tail []byte, lines [][]byte) ([]byte, bool) {
	ext := []byte(";x=1")
	body := tail[4:]
	if end := bytes.Index(body, []byte("\r\n")); end > 0 {
		size := body[:end]
		if isHexChunkSize(size) && bytes.Contains(bytes.ToLower(head), []byte("chunked")) {
			out := append([]byte(nil), raw[:len(raw)-len(body)]...)
			out = append(out, size...)
			out = append(out, ext...)
			out = append(out, body[end:]...)
			return out, true
		}
	}
	i := grammarLine(lines, true)
	if i < 0 {
		return raw, false
	}
	key, value, found := grammarKeyValue(lines[i])
	if !found {
		return raw, false
	}
	lines[i] = append(append(append([]byte(nil), key...), ':'), append(bytes.TrimRight(value, " \t"), ext...)...)
	out := grammarJoin(lines, tail)
	return out, !bytes.Equal(out, raw)
}

// grammarPreserves keeps both framing declarations and at least one concrete
// marker of the surviving rules, so ddmin cannot compress the anomaly away.
func grammarPreserves(rules []GrammarRule) func(RequestAST) bool {
	return func(ast RequestAST) bool {
		raw := ast.Render()
		lower := strings.ToLower(string(raw))
		if !strings.Contains(lower, "content-length") || !strings.Contains(lower, "transfer-encoding") {
			return false
		}
		for _, rule := range rules {
			switch rule {
			case RuleOWS:
				if strings.Contains(string(raw), "\t:") || strings.Contains(string(raw), ":\t") {
					return true
				}
			case RuleObsFold:
				if strings.Contains(string(raw), "\r\n ") {
					return true
				}
			case RuleChunkExt:
				if strings.Contains(lower, ";x=1") {
					return true
				}
			case RuleTEMixedCase:
				if strings.Contains(string(raw), "tRaNsFeR") {
					return true
				}
			case RuleUnpairedCR:
				if strings.Contains(string(raw), "\r\r\n") {
					return true
				}
			case RuleCtlVTab:
				if bytes.IndexByte(raw, 0x0b) >= 0 {
					return true
				}
			default: // header reorder has no local byte marker
				return true
			}
		}
		return false
	}
}
