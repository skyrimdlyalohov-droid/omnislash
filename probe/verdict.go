package probe

import (
	"context"
	"strings"
	"time"
)

// Evidence is one observable wire fact supporting or rejecting a verdict. It
// is intentionally separate from Finding: a finding is an audit message, while
// evidence is the machine-readable input to a Judge.
type Evidence struct {
	Kind       string  `json:"kind"`
	Detail     string  `json:"detail,omitempty"`
	Confidence string  `json:"confidence,omitempty"`
	Response   int     `json:"response,omitempty"`
	Score      float64 `json:"score,omitempty"`
}

// EvidenceState answers "how strong is the observation", not "how severe is
// the impact". A real parser differential is observed even when it is not a
// cross-user desync.
const (
	EvidenceObserved   = "observed"
	EvidenceReproduced = "reproduced"
	EvidenceLocalFault = "local_fault"
)

// Scope answers "what did the observation affect". Escalation is a Scope
// transition, never a boolean flip.
const (
	ScopeNone        = "none"
	ScopeSelf        = "self"
	ScopeSameClient  = "same-client"
	ScopeCrossClient = "cross-client"
	ScopeCrossUser   = "cross-user"
	ScopeGlobal      = "global"
)

// Severity is the impact axis. It is deliberately independent of Confidence.
const (
	SeverityInfo   = "info"
	SeverityLow    = "low"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

// Verdict is the single machine-readable result of one experiment. It keeps
// evidence strength, impact scope, PoC eligibility and objective completion on
// separate axes; no single boolean can represent all four without either
// suppressing a real differential or overclaiming a cross-user exploit.
type Verdict struct {
	Kind          string     `json:"kind,omitempty"`
	EvidenceState string     `json:"evidence_state,omitempty"`
	Scope         string     `json:"scope,omitempty"`
	Severity      string     `json:"severity,omitempty"`
	Confidence    string     `json:"confidence,omitempty"`
	Evidence      []Evidence `json:"evidence,omitempty"`
	Carrier       []byte     `json:"carrier,omitempty"`
	Victim        []byte     `json:"victim,omitempty"`
	ResponseSeq   int        `json:"response_seq,omitempty"`
	// FindingKind is the exact high-confidence finding a type-specific Judge
	// confirmed. Replay must reproduce this same finding kind.
	FindingKind string `json:"finding_kind,omitempty"`
	// PoCAllowed means the exact bytes are worth exporting even when the
	// campaign objective is not met. ObjectiveMet is the only success gate.
	PoCAllowed   bool `json:"poc_allowed"`
	ReplayPassed bool `json:"replay_passed"`
	ObjectiveMet bool `json:"objective_met"`
}

// ExchangePlan is the connection-level plan owned by Runner.Exchange. Probes
// supply bytes; they never choose or open the victim connection themselves.
type ExchangePlan struct {
	Carrier  []byte        `json:"carrier,omitempty"`
	Victim   []byte        `json:"victim,omitempty"`
	SameConn bool          `json:"same_conn,omitempty"`
	Hold     time.Duration `json:"hold,omitempty"`
	Attempts int           `json:"attempts,omitempty"`
	Idle     time.Duration `json:"idle,omitempty"`
	Budget   time.Duration `json:"budget,omitempty"`
	// Findings are the probe's typed observations for this exchange. A Judge
	// evaluates only these observations and never re-derives them from priors.
	Findings []Finding `json:"-"`
	// ObjectiveKind is the finding kind the caller asks the Judge to confirm.
	// Empty lets the Judge pick any kind it owns.
	ObjectiveKind string `json:"-"`
}

// Profile records the front-end/back-end facts that determine which plans are
// eligible. It is filled from wire observations, not from heuristics.
type Profile struct {
	Addr           string     `json:"addr,omitempty"`
	Server         string     `json:"server,omitempty"`
	FrontendUsesCL bool       `json:"frontend_uses_cl,omitempty"`
	FrontendUsesTE bool       `json:"frontend_uses_te,omitempty"`
	AcceptsCLTE    bool       `json:"accepts_clte,omitempty"`
	BackendReuse   bool       `json:"backend_reuse,omitempty"`
	KeepAlive      bool       `json:"keep_alive,omitempty"`
	TLS            string     `json:"tls,omitempty"`
	HTTP2          bool       `json:"http2,omitempty"`
	Cache          bool       `json:"cache,omitempty"`
	Evidence       []Evidence `json:"evidence,omitempty"`
}

// Plan is one hypothesis selected by the campaign FSM. The probe owns payload
// construction; Runner owns execution; a type-specific Judge owns confirmation.
type Plan struct {
	Kind          string       `json:"kind,omitempty"`
	Target        Target       `json:"target"`
	Exchange      ExchangePlan `json:"exchange"`
	Preconditions []string     `json:"preconditions,omitempty"`
	Profile       Profile      `json:"profile,omitempty"`
}

// Judge is the type-specific confirmation boundary. Implementations must use
// the exact carrier/victim bytes and the responses observed by Runner; they
// must not consult learning priors.
type Judge interface {
	Judge(ctx context.Context, target Target, source ConnSource, plan ExchangePlan, responses []*Response) (Verdict, error)
}

type verdictShape struct {
	kind          string
	evidenceState string
	scope         string
	severity      string
	pocAllowed    bool
	objectiveMet  bool
}

// verdictShapes maps legacy finding kinds onto the four independent axes.
// Confirmed impact kinds are reproduced and objective-met; self-smuggling is a
// real observed differential but not cross-user impact.
var verdictShapes = map[string]verdictShape{
	"smuggle_confirmed":             {kind: "request_smuggling", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"desync_confirmed":              {kind: "request_smuggling", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"h2_cl_confirmed":               {kind: "request_smuggling", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"h2_binary_smuggle_confirmed":   {kind: "request_smuggling", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"h2_flow_confirmed":             {kind: "request_smuggling", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"h2c_tunnel_confirmed":          {kind: "request_smuggling", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"h2_tunnel_confirmed":           {kind: "request_smuggling", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"pause_desync_confirmed":        {kind: "request_smuggling", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"h3_cl_desync":                  {kind: "request_smuggling", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"h3_te_desync":                  {kind: "request_smuggling", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"cache_poisoned":                {kind: "cache_poisoning", evidenceState: EvidenceReproduced, scope: ScopeGlobal, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"idor_entropy_shift":            {kind: "authorization_bypass", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"mass_assignment_entropy_shift": {kind: "authorization_bypass", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"wcd_cache_poisoned":            {kind: "cache_poisoning", evidenceState: EvidenceReproduced, scope: ScopeGlobal, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"bell_queue_coupling":           {kind: "queue_coupling", evidenceState: EvidenceReproduced, scope: ScopeCrossClient, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"race_confirmed":                {kind: "race_condition", evidenceState: EvidenceReproduced, scope: ScopeGlobal, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"race_success":                  {kind: "race_condition", evidenceState: EvidenceReproduced, scope: ScopeGlobal, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"universal_key_confirmed":       {kind: "cache_poisoning", evidenceState: EvidenceReproduced, scope: ScopeGlobal, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"upgrade_desync_confirmed":      {kind: "request_smuggling", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"internal_acl_bypass":           {kind: "acl_bypass", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"bola":                          {kind: "authorization_bypass", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"bfla":                          {kind: "authorization_bypass", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},
	"blind_403":                     {kind: "authorization_bypass", evidenceState: EvidenceReproduced, scope: ScopeCrossUser, severity: SeverityHigh, pocAllowed: true, objectiveMet: true},

	"smuggled_response_observed": {kind: "parser_differential", evidenceState: EvidenceObserved, scope: ScopeSelf, severity: SeverityMedium, pocAllowed: true, objectiveMet: false},
	"desync_signal":              {kind: "request_smuggling_lead", evidenceState: EvidenceObserved, scope: ScopeNone, severity: SeverityMedium, pocAllowed: false, objectiveMet: false},
	"smuggle_chain_unconfirmed":  {kind: "request_smuggling_lead", evidenceState: EvidenceObserved, scope: ScopeNone, severity: SeverityLow, pocAllowed: false, objectiveMet: false},
	"engine_fault":               {kind: "engine_fault", evidenceState: EvidenceLocalFault, scope: ScopeNone, severity: SeverityInfo, pocAllowed: false, objectiveMet: false},
	"target_rejected":            {kind: "parser_rejection", evidenceState: EvidenceObserved, scope: ScopeNone, severity: SeverityLow, pocAllowed: false, objectiveMet: false},
	"differential_status":        {kind: "parser_differential", evidenceState: EvidenceObserved, scope: ScopeNone, severity: SeverityMedium, pocAllowed: false, objectiveMet: false},
	"combined_weak_shift":        {kind: "timing_anomaly", evidenceState: EvidenceObserved, scope: ScopeNone, severity: SeverityLow, pocAllowed: false, objectiveMet: false},
	"ml_meta_anomaly":            {kind: "statistical_anomaly", evidenceState: EvidenceObserved, scope: ScopeNone, severity: SeverityLow, pocAllowed: false, objectiveMet: false},
	"gadget_no_signal":           {kind: "no_signal", evidenceState: EvidenceObserved, scope: ScopeNone, severity: SeverityInfo, pocAllowed: false, objectiveMet: false},
	"jitter_iqr":                 {kind: "timing_noise", evidenceState: EvidenceObserved, scope: ScopeNone, severity: SeverityInfo, pocAllowed: false, objectiveMet: false},
	"koopman_chain_phase":        {kind: "pacing", evidenceState: EvidenceObserved, scope: ScopeNone, severity: SeverityInfo, pocAllowed: false, objectiveMet: false},
	"grammar_cegis_candidate":    {kind: "grammar_candidate", evidenceState: EvidenceObserved, scope: ScopeNone, severity: SeverityLow, pocAllowed: false, objectiveMet: false},
	"transport_retry":            {kind: "transport_retry", evidenceState: EvidenceObserved, scope: ScopeNone, severity: SeverityLow, pocAllowed: false, objectiveMet: false},
	"ast_minimized_poc":          {kind: "poc_evidence", evidenceState: EvidenceObserved, scope: ScopeNone, severity: SeverityLow, pocAllowed: false, objectiveMet: false},
}

// verdictKindOrder makes the projection deterministic when a result contains
// several confirmed findings. Objective-met kinds come first; evidence-only
// findings never promote themselves to objective-met.
var verdictKindOrder = []string{
	"smuggle_confirmed", "desync_confirmed", "h2_cl_confirmed",
	"h2_binary_smuggle_confirmed", "h2_flow_confirmed", "h2c_tunnel_confirmed",
	"h2_tunnel_confirmed", "pause_desync_confirmed",
	"h3_cl_desync", "h3_te_desync", "cache_poisoned", "idor_entropy_shift",
	"mass_assignment_entropy_shift", "wcd_cache_poisoned",
	"bell_queue_coupling", "race_confirmed", "race_success", "universal_key_confirmed",
	"upgrade_desync_confirmed", "internal_acl_bypass", "bola", "bfla", "blind_403",
}

// AttachVerdict fills Result.Verdict from legacy findings without changing any
// probe decision. It is idempotent so Runner and the daemon can both call it.
func AttachVerdict(res *Result) *Result {
	if res == nil {
		return nil
	}
	if res.Verdict == nil {
		res.Verdict = VerdictFromResult(res)
	}
	return res
}

// RefreshVerdict re-projects findings after a late addition such as
// confirmCrossExit or bizlogic. It is the daemon-side counterpart to
// AttachVerdict and is still a pure projection, not a new decision.
func RefreshVerdict(res *Result) *Result {
	if res == nil {
		return nil
	}
	var replayPassed bool
	if res.Verdict != nil {
		replayPassed = res.Verdict.ReplayPassed
	}
	res.Verdict = VerdictFromResult(res)
	if res.Verdict != nil {
		res.Verdict.ReplayPassed = replayPassed
	}
	return res
}

// VerdictFromResult projects legacy findings into the Verdict contract without
// changing any probe behavior. It is the adapter used while probes migrate to
// the Judge interface. Evidence-only findings keep ObjectiveMet=false even when
// their evidence confidence is high.
func VerdictFromResult(res *Result) *Verdict {
	if res == nil {
		return nil
	}
	carrier := PoCRequest(res)
	v := &Verdict{
		Carrier: carrier,
		Victim:  victimFromResult(res, carrier),
	}
	for _, f := range res.Findings {
		v.Evidence = append(v.Evidence, Evidence{
			Kind:       f.Kind,
			Detail:     f.Detail,
			Confidence: f.Confidence,
			Response:   f.Response,
			Score:      f.Score,
		})
	}
	// Objective-met findings win deterministically, and only through the
	// type-specific Judge that owns the finding family.
	for _, kind := range verdictKindOrder {
		for _, f := range res.Findings {
			if f.Kind == kind && f.Confidence == ConfidenceHigh {
				if judged, ok := confirmViaJudge(res, kind); ok {
					judged.Confidence = f.Confidence
					judged.ResponseSeq = f.Response
					return &judged
				}
			}
		}
	}
	// A real parser differential is exportable but is not the campaign
	// objective. It must never be promoted to request_smuggling by accident.
	for _, f := range res.Findings {
		if f.Kind == "smuggled_response_observed" {
			applyVerdictShape(v, verdictShapes[f.Kind])
			v.Confidence = f.Confidence
			v.ResponseSeq = f.Response
			return v
		}
	}
	if len(res.Findings) > 0 {
		f := res.Findings[0]
		shape := verdictShapes[f.Kind]
		if shape.kind == "" {
			shape = verdictShape{kind: f.Kind, evidenceState: EvidenceObserved, scope: ScopeNone, severity: SeverityLow}
		}
		// A desync finding that is not high-confidence is a lead, not a
		// confirmed reproduction: it must not unlock PoC export or the
		// objective. confirmCrossExit marks run-error findings unconfirmed by
		// downgrading them to medium, and the runner emits desync_signal for
		// exchanges without victim-stage evidence; both must project onto the
		// weak lead shape instead of the confirmed one.
		if f.Kind == "desync_confirmed" && f.Confidence != ConfidenceHigh {
			shape = verdictShapes["desync_signal"]
		}
		if f.Confidence != ConfidenceHigh {
			// Any objective-kind finding that is not high-confidence is a
			// lead, not a confirmed reproduction: strip the export and
			// objective flags from the projected shape (the desync family
			// additionally falls back to the weak desync_signal shape
			// above). The kind itself is not rewritten, so the taxonomy
			// stays intact.
			shape.pocAllowed = false
			shape.objectiveMet = false
		}
		applyVerdictShape(v, shape)
		v.Confidence = strongestConfidence(res.Findings)
		v.ResponseSeq = f.Response
	}
	return v
}

func applyVerdictShape(v *Verdict, shape verdictShape) {
	if v == nil {
		return
	}
	v.Kind = shape.kind
	v.EvidenceState = shape.evidenceState
	v.Scope = shape.scope
	v.Severity = shape.severity
	v.PoCAllowed = shape.pocAllowed
	v.ObjectiveMet = shape.objectiveMet
}

func strongestConfidence(findings []Finding) string {
	best := ""
	for _, f := range findings {
		if f.Confidence == ConfidenceHigh {
			return ConfidenceHigh
		}
		if f.Confidence == ConfidenceMedium {
			best = ConfidenceMedium
		}
		if best == "" {
			best = ConfidenceLow
		}
	}
	return best
}

// victimFromResult returns the clean baseline request when the probe recorded
// a RawPair, otherwise the last non-TE request as a best-effort projection.
// Carrier is the exact PoC request; an empty victim means the controller must
// supply it from the plan.
func victimFromResult(res *Result, carrier []byte) []byte {
	if res == nil {
		return nil
	}
	if res.RawPair != nil {
		if clean := res.RawPair.Clean; strings.TrimSpace(clean) != "" && clean != string(carrier) {
			return []byte(clean)
		}
	}
	for i := len(res.Exchanges) - 1; i >= 0; i-- {
		raw := res.Exchanges[i].Raw
		if raw == "" || raw == string(carrier) {
			continue
		}
		if strings.Contains(strings.ToLower(raw), "transfer-encoding") {
			continue
		}
		return []byte(raw)
	}
	return nil
}
