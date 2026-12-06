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
		switch m {
		case "cegis", "cegis_grammar", "grammar", "grammar_cegis":
			want = true
		case "obs_fold":
			want = true
			rules = append(rules, obfuscation.RuleObsFold)
		case "chunk_ext":
			want = true
			rules = append(rules, obfuscation.RuleChunkExt)
		case "te_mixed_case":
			want = true
			rules = append(rules, obfuscation.RuleTEMixedCase)
		case "header_reorder":
			want = true
			rules = append(rules, obfuscation.RuleHeaderReorder)
		case "unpaired_cr":
			want = true
			rules = append(rules, obfuscation.RuleUnpairedCR)
		case "ctl_vtab":
			want = true
			rules = append(rules, obfuscation.RuleCtlVTab)
		case "ows":
			want = true
			rules = append(rules, obfuscation.RuleOWS)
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
