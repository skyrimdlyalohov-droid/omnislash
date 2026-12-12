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
	// SkipMinimize defers ddmin until the caller has re-validated the
	// unminimized candidate against the live target. It prevents the probe
	// from spending the final oracle on bytes that were never confirmed.
	SkipMinimize bool
}

// GrammarSynthesis is the result of one CEGIS run. Minimized is populated only
// when a confirmation signal was observed.
type GrammarSynthesis struct {
	Payload   []byte
	Rules     []GrammarRule
	Survivors []GrammarRule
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
	// The unmutated carrier is always a candidate. Without it a CEGIS run that
	// survives only one grammar class (historically "ows") silently replaces the
	// canonical CL.TE/TE.CL bytes and never tests the plain payload against the
	// live front-end. The base is first so it wins when no mutation has a
	// positive W2/TDA/MDL signal.
	candidates := []candidate{{payload: append([]byte(nil), s.Base...)}}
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

	result := GrammarSynthesis{Payload: append([]byte(nil), s.Base...), Rejected: rejected, Survivors: append([]GrammarRule(nil), survivors...)}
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
	result.Rules = c.rules
	result.Signal = c.signal
	result.Positive = grammarSignalPositive(c.signal, threshold)
	if result.Positive {
		// Only a confirmed counterexample replaces the canonical carrier. An
		// unconfirmed grammar class is a lead in the audit, not a reason to
		// send different bytes than the operator declared.
		result.Payload = c.payload
		if !s.SkipMinimize && len(c.rules) > 0 {
			minimal := MinimizeASTPayload(ParseRequestAST(c.payload), grammarPreserves(c.rules))
			if rendered := minimal.Render(); len(rendered) > 0 {
				result.Minimized = rendered
			}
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
	switch rule {
	case RuleOWS:
		i := grammarLine(lines, true)
		if i < 0 {
			return raw, false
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
			key, _, found := grammarKeyValue(lines[n])
			if !found || isPinnedHeaderKey(key) {
				continue
			}
			i = n
			break
		}
		if i < 0 {
			return raw, false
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
		indices := make([]int, 0, 2)
		for n := 1; n < len(lines); n++ {
			key, _, found := grammarKeyValue(lines[n])
			if !found || isPinnedHeaderKey(key) {
				continue
			}
			indices = append(indices, n)
			if len(indices) == 2 {
				break
			}
		}
		if len(indices) < 2 {
			return raw, false
		}
		lines[indices[0]], lines[indices[1]] = lines[indices[1]], lines[indices[0]]
	case RuleUnpairedCR:
		i := grammarLine(lines, true)
		if i < 0 {
			return raw, false
		}
		lines[i] = append(append([]byte(nil), lines[i]...), '\r')
	case RuleCtlVTab:
		i := grammarLine(lines, true)
		if i < 0 {
			return raw, false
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
		if len(ast.RawBody) == 0 {
			return false
		}
		if _, ok := canonicalHeaderValue(ast.Headers, "host"); !ok {
			return false
		}
		if _, ok := canonicalHeaderValue(ast.FramingMeta, "content-length"); !ok {
			return false
		}
		if !canonicalTransferEncodingChunked(ast.FramingMeta) {
			return false
		}
		if !bodyCarriesSmuggledTail(ast.RawBody) {
			return false
		}
		raw := ast.Render()
		lower := bytes.ToLower(raw)
		for _, rule := range rules {
			switch rule {
			case RuleOWS:
				if bytes.Contains(raw, []byte("\t:")) || bytes.Contains(raw, []byte(":\t")) {
					return true
				}
			case RuleObsFold:
				if bytes.Contains(raw, []byte("\r\n ")) {
					return true
				}
			case RuleChunkExt:
				if bytes.Contains(lower, []byte(";x=1")) {
					return true
				}
			case RuleTEMixedCase:
				if bytes.Contains(raw, []byte("tRaNsFeR")) {
					return true
				}
			case RuleUnpairedCR:
				if bytes.Contains(raw, []byte("\r\r\n")) {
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

// canonicalHeaderValue finds a header line whose name has no whitespace before
// the colon and whose value is non-empty. It rejects Host folds such as
// "Host:\r\n 127.0.0.1" and framing lookalikes such as "Transfer-Encoding :".
func canonicalHeaderValue(atoms []PayloadAtom, name string) (string, bool) {
	for _, atom := range atoms {
		key, value, ok := headerKeyValue(atom.Raw)
		if !ok || bytes.ContainsAny(key, " \t") {
			continue
		}
		if !bytes.EqualFold(key, []byte(name)) {
			continue
		}
		trimmed := bytes.TrimSpace(value)
		if len(trimmed) == 0 {
			continue
		}
		return string(trimmed), true
	}
	return "", false
}

func canonicalTransferEncodingChunked(atoms []PayloadAtom) bool {
	for _, atom := range atoms {
		key, value, ok := headerKeyValue(atom.Raw)
		if !ok || bytes.ContainsAny(key, " \t") {
			continue
		}
		if !bytes.EqualFold(key, []byte("transfer-encoding")) {
			continue
		}
		if bytes.Contains(bytes.ToLower(value), []byte("chunked")) {
			return true
		}
	}
	return false
}

// bodyCarriesSmuggledTail keeps the wire body that makes the carrier a
// smuggling primitive: the CL.TE/TE.TE terminal chunk + G prefix, or a full
// smuggled HTTP/1.1 request for TE.CL.
func bodyCarriesSmuggledTail(body []byte) bool {
	if bytes.Contains(body, []byte("\r\n\r\nG")) {
		return true
	}
	if bytes.Contains(body, []byte("HTTP/1.1")) && bytes.Contains(body, []byte("\r\n")) {
		return true
	}
	return false
}
