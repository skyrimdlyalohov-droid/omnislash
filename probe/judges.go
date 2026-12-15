package probe

import (
	"context"
)

// Type-specific Judges are the single confirmation boundary for objective
// findings. A Judge evaluates only the typed wire observations carried by the
// ExchangePlan (and the responses captured by Runner.Exchange). It never reads
// learning priors, the online weights file or the daemon orchestrator: the
// confirmation is a pure function of the observed evidence.
//
// Each family below mirrors the detached confirmation logic owned by its probe
// (smuggling chain, cache verifier, H2 tunnel/flow, race burst, single-account
// IDOR entropy, two-capsule bizlogic). A medium/low confidence observation is
// never promoted to an objective by a Judge.

var (
	smugglingJudgeKinds = map[string]bool{
		"smuggle_confirmed":        true,
		"desync_confirmed":         true,
		"upgrade_desync_confirmed": true,
		"pause_desync_confirmed":   true,
		"internal_acl_bypass":      true,
		"bell_queue_coupling":      true,
		"h3_cl_desync":             true,
		"h3_te_desync":             true,
	}
	h2JudgeKinds = map[string]bool{
		"h2_cl_confirmed":             true,
		"h2_binary_smuggle_confirmed": true,
		"h2_flow_confirmed":           true,
		"h2c_tunnel_confirmed":        true,
		"h2_tunnel_confirmed":         true,
	}
	cacheJudgeKinds = map[string]bool{
		"cache_poisoned":          true,
		"wcd_cache_poisoned":      true,
		"universal_key_confirmed": true,
	}
	raceJudgeKinds = map[string]bool{
		"race_confirmed": true,
		"race_success":   true,
	}
	idorJudgeKinds = map[string]bool{
		"idor_entropy_shift":            true,
		"mass_assignment_entropy_shift": true,
	}
	bizLogicJudgeKinds = map[string]bool{
		"bola":      true,
		"bfla":      true,
		"blind_403": true,
	}
)

// SmugglingJudge confirms request-smuggling and desync evidence.
type SmugglingJudge struct{}

// CacheJudge confirms cache-poisoning evidence, including raw universal-key
// marker confirmation.
type CacheJudge struct{}

// H2Judge confirms HTTP/2 downgrade/tunnel/flow desync evidence.
type H2Judge struct{}

// RaceJudge confirms a single-use race window with more than one success.
type RaceJudge struct{}

// IDORJudge confirms single-account IDOR and mass-assignment entropy shifts.
type IDORJudge struct{}

// BizLogicJudge confirms two-capsule BOLA/BFLA/blind-403 access findings.
type BizLogicJudge struct{}

func (SmugglingJudge) Judge(_ context.Context, _ Target, _ ConnSource, plan ExchangePlan, _ []*Response) (Verdict, error) {
	return judgeConfirmed(plan, smugglingJudgeKinds), nil
}

func (CacheJudge) Judge(_ context.Context, _ Target, _ ConnSource, plan ExchangePlan, _ []*Response) (Verdict, error) {
	return judgeConfirmed(plan, cacheJudgeKinds), nil
}

func (H2Judge) Judge(_ context.Context, _ Target, _ ConnSource, plan ExchangePlan, _ []*Response) (Verdict, error) {
	return judgeConfirmed(plan, h2JudgeKinds), nil
}

func (RaceJudge) Judge(_ context.Context, _ Target, _ ConnSource, plan ExchangePlan, _ []*Response) (Verdict, error) {
	return judgeConfirmed(plan, raceJudgeKinds), nil
}

func (IDORJudge) Judge(_ context.Context, _ Target, _ ConnSource, plan ExchangePlan, _ []*Response) (Verdict, error) {
	return judgeConfirmed(plan, idorJudgeKinds), nil
}

func (BizLogicJudge) Judge(_ context.Context, _ Target, _ ConnSource, plan ExchangePlan, _ []*Response) (Verdict, error) {
	return judgeConfirmed(plan, bizLogicJudgeKinds), nil
}

type kindJudge struct {
	kinds map[string]bool
	judge Judge
}

var typeJudges = []kindJudge{
	{smugglingJudgeKinds, SmugglingJudge{}},
	{h2JudgeKinds, H2Judge{}},
	{cacheJudgeKinds, CacheJudge{}},
	{raceJudgeKinds, RaceJudge{}},
	{idorJudgeKinds, IDORJudge{}},
	{bizLogicJudgeKinds, BizLogicJudge{}},
}

// JudgeForFinding returns the type-specific Judge that owns a finding kind.
func JudgeForFinding(kind string) (Judge, bool) {
	for _, entry := range typeJudges {
		if entry.kinds[kind] {
			return entry.judge, true
		}
	}
	return nil, false
}

// judgeConfirmed is the shared closed-world check: only a high-confidence
// observation owned by the Judge's family may produce an objective verdict.
// The returned Evidence lists every observation so an auditor can inspect the
// rejected ones as well.
func judgeConfirmed(plan ExchangePlan, allowed map[string]bool) Verdict {
	v := Verdict{
		Carrier: plan.Carrier,
		Victim:  plan.Victim,
	}
	for _, f := range plan.Findings {
		v.Evidence = append(v.Evidence, Evidence{
			Kind:       f.Kind,
			Detail:     f.Detail,
			Confidence: f.Confidence,
			Response:   f.Response,
			Score:      f.Score,
		})
	}
	want := plan.ObjectiveKind
	for _, f := range plan.Findings {
		if !allowed[f.Kind] || f.Confidence != ConfidenceHigh {
			continue
		}
		if want != "" && f.Kind != want {
			continue
		}
		shape, ok := verdictShapes[f.Kind]
		if !ok || !shape.objectiveMet {
			continue
		}
		applyVerdictShape(&v, shape)
		v.Confidence = f.Confidence
		v.ResponseSeq = f.Response
		v.FindingKind = f.Kind
		return v
	}
	return v
}

// confirmViaJudge runs the Judge registered for kind against the result's
// observations. It is the only path VerdictFromResult uses to promote an
// objective finding.
func confirmViaJudge(res *Result, kind string) (Verdict, bool) {
	if res == nil {
		return Verdict{}, false
	}
	judge, ok := JudgeForFinding(kind)
	if !ok {
		return Verdict{}, false
	}
	carrier := PoCRequest(res)
	plan := ExchangePlan{
		Carrier:       carrier,
		Victim:        victimFromResult(res, carrier),
		Findings:      res.Findings,
		ObjectiveKind: kind,
	}
	responses := make([]*Response, 0, len(res.Responses))
	for i := range res.Responses {
		responses = append(responses, &res.Responses[i])
	}
	verdict, err := judge.Judge(context.Background(), Target{Addr: res.Target}, nil, plan, responses)
	if err != nil || !verdict.ObjectiveMet {
		return Verdict{}, false
	}
	return verdict, true
}
