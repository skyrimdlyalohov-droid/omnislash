package probe

import "strings"

// PoCRequest returns the exact request bytes that best reproduce a finding.
// Preference order: the AST-ddmin minimal request when a detector produced one,
// then the mutated/clean raw pair, then the last framing-bearing exchange, the
// last exact socket write and finally the last burst payload. No byte is
// rewritten here: redaction is the daemon's job and happens on the export copy.
func PoCRequest(res *Result) []byte {
	if res == nil {
		return nil
	}
	if pair := res.RawPair; pair != nil {
		for _, candidate := range []string{pair.Minimal, pair.Mutated, pair.Clean} {
			if strings.TrimSpace(candidate) != "" {
				return []byte(candidate)
			}
		}
	}
	for i := len(res.Exchanges) - 1; i >= 0; i-- {
		raw := res.Exchanges[i].Raw
		if strings.Contains(strings.ToLower(raw), "transfer-encoding") {
			return []byte(raw)
		}
	}
	if n := len(res.Exchanges); n > 0 && res.Exchanges[n-1].Raw != "" {
		return []byte(res.Exchanges[n-1].Raw)
	}
	for i := len(res.Payloads) - 1; i >= 0; i-- {
		if res.Payloads[i] != "" {
			return []byte(res.Payloads[i])
		}
	}
	return nil
}
