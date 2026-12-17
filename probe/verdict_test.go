package probe

import "testing"

// TestVerdictFromResultMediumDesyncIsLead locks the arbiter ruling that a
// downgraded (medium) desync_confirmed must project onto the weak lead shape:
// no PoC export, no objective, medium severity. The confirmed shape (high
// confidence) must stay untouched.
func TestVerdictFromResultMediumDesyncIsLead(t *testing.T) {
	res := &Result{Findings: []Finding{{Kind: "desync_confirmed", Confidence: ConfidenceMedium, Detail: "downgraded by confirmCrossExit"}}}
	AttachVerdict(res)
	if res.Verdict == nil {
		t.Fatal("no verdict attached")
	}
	if res.Verdict.PoCAllowed {
		t.Fatal("PoCAllowed = true for medium desync_confirmed")
	}
	if res.Verdict.ObjectiveMet {
		t.Fatal("ObjectiveMet = true for medium desync_confirmed")
	}
	if res.Verdict.Kind != "request_smuggling_lead" {
		t.Fatalf("verdict kind = %q, want request_smuggling_lead", res.Verdict.Kind)
	}
	if res.Verdict.Severity != SeverityMedium {
		t.Fatalf("verdict severity = %q, want medium", res.Verdict.Severity)
	}
	if res.Verdict.Confidence != ConfidenceMedium {
		t.Fatalf("verdict confidence = %q, want medium", res.Verdict.Confidence)
	}

	hi := &Result{Findings: []Finding{{Kind: "desync_confirmed", Confidence: ConfidenceHigh, Detail: "victim marker echoed"}}}
	AttachVerdict(hi)
	if hi.Verdict == nil || !hi.Verdict.PoCAllowed || !hi.Verdict.ObjectiveMet {
		t.Fatalf("high desync_confirmed lost its confirmed shape: %+v", hi.Verdict)
	}
	if hi.Verdict.Kind != "request_smuggling" {
		t.Fatalf("verdict kind = %q, want request_smuggling", hi.Verdict.Kind)
	}
}

// TestVerdictFromResultMediumObjectiveKindsAreLeads locks the arbiter ruling
// for sibling objective kinds: any objective-kind finding that is not
// high-confidence must project onto a shape without PoC export and without
// the campaign objective. The kind is not rewritten (the taxonomy stays
// intact); the desync family keeps its desync_signal substitution on top.
func TestVerdictFromResultMediumObjectiveKindsAreLeads(t *testing.T) {
	for _, kind := range []string{"smuggle_confirmed", "upgrade_desync_confirmed"} {
		t.Run(kind, func(t *testing.T) {
			res := &Result{Findings: []Finding{{Kind: kind, Confidence: ConfidenceMedium, Detail: "downgraded mid-flight"}}}
			AttachVerdict(res)
			if res.Verdict == nil {
				t.Fatal("no verdict attached")
			}
			if res.Verdict.PoCAllowed {
				t.Fatalf("PoCAllowed = true for medium %s", kind)
			}
			if res.Verdict.ObjectiveMet {
				t.Fatalf("ObjectiveMet = true for medium %s", kind)
			}
			if res.Verdict.Kind != "request_smuggling" {
				t.Fatalf("verdict kind = %q, want request_smuggling (kind not rewritten)", res.Verdict.Kind)
			}
			if res.Verdict.Confidence != ConfidenceMedium {
				t.Fatalf("verdict confidence = %q, want medium", res.Verdict.Confidence)
			}

			hi := &Result{Findings: []Finding{{Kind: kind, Confidence: ConfidenceHigh, Detail: "victim marker echoed"}}}
			AttachVerdict(hi)
			if hi.Verdict == nil || !hi.Verdict.PoCAllowed || !hi.Verdict.ObjectiveMet {
				t.Fatalf("high %s lost its confirmed shape: %+v", kind, hi.Verdict)
			}
			if hi.Verdict.Kind != "request_smuggling" {
				t.Fatalf("verdict kind = %q, want request_smuggling", hi.Verdict.Kind)
			}
		})
	}
}
