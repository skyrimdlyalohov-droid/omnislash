package probe

import (
	"strings"

	"github.com/skyrimdlyalohov-droid/omnislash/obfuscation"
)

// maybeCEGISMutate applies the shared GrammarCEGISSynthesizer (CEGIS + MPS
// ranking) to a raw HTTP/1.1 payload when mutation selection requests it.
// It is a common hook for desync/smuggling probes so they don't carry isolated
// mutation logic. When no CEGIS mode is requested it returns (nil,false).
func maybeCEGISMutate(base []byte, mutations []string, _ []string) ([]byte, string, bool) {
	if len(base) == 0 || len(mutations) == 0 {
		return nil, "", false
	}
	want := false
	var rules []obfuscation.GrammarRule
	for _, m := range mutations {
		m = strings.ToLower(strings.TrimSpace(m))
		if obfuscation.IsGrammarAllRulesName(m) {
			want = true
			continue
		}
		if rule, ok := obfuscation.GrammarRuleForName(m); ok {
			want = true
			rules = append(rules, rule)
		}
	}
	if !want {
		return nil, "", false
	}
	s := &obfuscation.GrammarCEGISSynthesizer{
		Base:          base,
		Rules:         rules, // nil means all rules
		Order:         2,
		MaxCandidates: 16,
	}
	out, err := s.Synthesize()
	if err != nil || len(out.Payload) == 0 {
		return nil, "", false
	}
	name := "cegis"
	if len(out.Rules) > 0 {
		parts := make([]string, 0, len(out.Rules))
		for _, r := range out.Rules {
			parts = append(parts, string(r))
		}
		name = "cegis:" + strings.Join(parts, "+")
	}
	return out.Payload, name, true
}
