package obfuscation

import "sort"

// GrammarCatalogEntry is the single catalog entry for one HTTP/1.1 grammar
// concern. Rule entries drive the CEGIS equivalence-class set and the grammar
// hook; Name entries drive probe.Mutator.Mutations. One entry carries both when
// a probe mutation is the wire form of the same grammar class, so ordering and
// metadata live in one place.
type GrammarCatalogEntry struct {
	Rule         GrammarRule // empty for mutation-only entries
	Name         string      // canonical mutation name; empty for rule-only entries
	Aliases      []string    // extra names accepted by the grammar hook
	Category     string
	Description  string
	RuleRank     int // canonical composition order; -1 when Rule is empty
	MutationRank int // canonical Mutations() order; -1 when Name is empty
}

// grammarCatalog is the sole source of both the grammar rule set and the probe
// mutation metadata. Rule names are the strings accepted by the CEGIS hook;
// MutationRank preserves the historical Mutations() order.
var grammarCatalog = []GrammarCatalogEntry{
	{Rule: RuleOWS, Description: "optional whitespace around framing header colon", RuleRank: 0, MutationRank: -1},
	{Rule: RuleObsFold, Description: "obs-fold line break in a header value", RuleRank: 1, MutationRank: -1},
	{Rule: RuleChunkExt, Name: "chunk_extensions", Category: "framing", Description: "GET body with a chunk extension", RuleRank: 2, MutationRank: 10},
	{Rule: RuleTEMixedCase, Description: "mixed-case Transfer-Encoding field name", RuleRank: 3, MutationRank: -1},
	{Rule: RuleHeaderReorder, Description: "swap two independent header lines", RuleRank: 4, MutationRank: -1},
	{Rule: RuleUnpairedCR, Name: "unpaired_cr", Category: "linebreak", Description: "unpaired \\r in header folding", RuleRank: 5, MutationRank: 5},
	{Rule: RuleCtlVTab, Name: "ctl_vtab", Category: "control", Description: "inject 0x0b in header value", RuleRank: 6, MutationRank: 2},

	{Name: "ctl_nul", Category: "control", Description: "inject 0x00 in header value", RuleRank: -1, MutationRank: 0},
	{Name: "ctl_tab", Category: "control", Description: "inject 0x09 in header value", RuleRank: -1, MutationRank: 1},
	{Name: "ctl_ff", Category: "control", Description: "inject 0x0c in header value", RuleRank: -1, MutationRank: 3},
	{Name: "ctl_del", Category: "control", Description: "inject 0x7f in header value", RuleRank: -1, MutationRank: 4},
	{Name: "unpaired_lf", Category: "linebreak", Description: "unpaired \\n in header folding", RuleRank: -1, MutationRank: 6},
	{Name: "space_before_colon", Category: "separator", Description: "Header : value", RuleRank: -1, MutationRank: 7},
	{Name: "cl_te_duplicate", Category: "framing", Description: "duplicate CL and TE variations", RuleRank: -1, MutationRank: 8},
	{Name: "te_obfuscation", Category: "framing", Description: "Transfer-Encoding obfuscation", RuleRank: -1, MutationRank: 9},
	{Name: "post_chunk_extensions", Category: "framing", Description: "POST body with ambiguous chunk extensions", RuleRank: -1, MutationRank: 11},
	{Name: "boundary_shift", Category: "framing", Description: "chunk boundary shifted by a leading CRLF", RuleRank: -1, MutationRank: 12},
}

var grammarRuleRank = func() map[GrammarRule]int {
	out := make(map[GrammarRule]int, len(grammarCatalog))
	for _, entry := range grammarCatalog {
		if entry.Rule != "" && entry.RuleRank >= 0 {
			out[entry.Rule] = entry.RuleRank
		}
	}
	return out
}()

func allGrammarRules() []GrammarRule {
	out := make([]GrammarRule, 0, len(grammarRuleRank))
	for _, entry := range grammarCatalog {
		if entry.Rule != "" {
			out = append(out, entry.Rule)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return grammarRuleRank[out[i]] < grammarRuleRank[out[j]]
	})
	return out
}

// GrammarMutationCatalog returns the mutation entries in historical order. The
// probe package maps them into its public Mutation type so metadata has one
// owner.
func GrammarMutationCatalog() []GrammarCatalogEntry {
	out := make([]GrammarCatalogEntry, 0, len(grammarCatalog))
	for _, entry := range grammarCatalog {
		if entry.Name == "" {
			continue
		}
		entry.Aliases = append([]string(nil), entry.Aliases...)
		out = append(out, entry)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].MutationRank < out[j].MutationRank
	})
	return out
}

// GrammarRuleForName resolves a rule name (or catalog alias) used by the CEGIS
// hook. The caller normalizes case and whitespace.
func GrammarRuleForName(name string) (GrammarRule, bool) {
	for _, entry := range grammarCatalog {
		if entry.Rule == "" {
			continue
		}
		if name == string(entry.Rule) {
			return entry.Rule, true
		}
		for _, alias := range entry.Aliases {
			if name == alias {
				return entry.Rule, true
			}
		}
	}
	return "", false
}

// grammarAllRuleAliases select the complete rule set when passed to the CEGIS
// hook instead of naming individual rules.
var grammarAllRuleAliases = []string{"cegis", "cegis_grammar", "grammar", "grammar_cegis"}

// IsGrammarAllRulesName reports whether a normalized hook name selects every
// grammar rule.
func IsGrammarAllRulesName(name string) bool {
	for _, alias := range grammarAllRuleAliases {
		if name == alias {
			return true
		}
	}
	return false
}
