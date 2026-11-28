package probe

import (
	"math"
	"testing"
	"time"
)

func TestOctagonLimitSolverFindsBoundaryBypass(t *testing.T) {
	observations := []NumericObservation{
		{Values: map[string]float64{"amount": 100}, Status: 200},
		{Values: map[string]float64{"amount": 50, "bonus": 60}, Status: 200},
		{Values: map[string]float64{"amount": 101}, Status: 422},
	}
	solver := LearnOctagon(observations)
	if !solver.Violates(map[string]float64{"amount": 101}) {
		t.Fatal("learned octagon did not reject the known 422 sample")
	}
	// The target validator rounds to float32-like tolerance: a value just past
	// the inferred integer bound is still accepted by the real controller.
	targetAccepts := func(values map[string]float64) bool {
		amount := values["amount"]
		return amount <= 100 || math.Abs(amount-100) < 1e-5
	}
	for _, candidate := range solver.BoundaryVectors() {
		if solver.Violates(candidate.Values) && targetAccepts(candidate.Values) {
			if candidate.Kind == "rounding" {
				return
			}
		}
	}
	t.Fatalf("no boundary bypass synthesized: %+v", solver.BoundaryVectors())
}

func TestWorkflowNonContractibleLoop(t *testing.T) {
	graph := BuildWorkflowGraph([]WorkflowEdge{
		{From: "draft", To: "review", Verb: "submit"},
		{From: "review", To: "published", Verb: "approve"},
		{From: "published", To: "draft", Verb: "edit"},
		{From: "draft", To: "archived", Verb: "archive"},
	})
	effects := map[string]float64{
		"submit": 0.1, "approve": 0.1, "edit": 0.7, "archive": 0.0,
	}
	loops := graph.NonContractibleLoops(func(verb string) float64 { return effects[verb] })
	if len(loops) == 0 {
		t.Fatal("expected a non-contractible draft -> published -> draft loop")
	}
	found := false
	for _, loop := range loops {
		for _, verb := range loop.Verbs {
			if verb == "edit" && loop.Residual > 0 {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("loop did not retain the edit side effect: %+v", loops)
	}
}

func TestSheafCohomologyDetectsInconsistentHandles(t *testing.T) {
	loop := WorkflowLoop{
		States: []string{"draft", "published", "draft"},
		Verbs:  []string{"submit", "rollback"},
	}
	observations := []HandleObservation{
		{Handle: "balance", Value: 100}, {Handle: "balance", Value: 90},
		{Handle: "status", Value: 1}, {Handle: "status", Value: 0},
		{Handle: "limit", Value: 10}, {Handle: "limit", Value: 10},
	}
	result := SheafCohomology(loop, observations)
	if result.H1 < 2 {
		t.Fatalf("expected H1 != 0 for balance and status, got %+v", result)
	}
	if len(result.Conflicting) < 2 {
		t.Fatalf("expected two conflicting handles, got %v", result.Conflicting)
	}
	consistent := SheafCohomology(loop, []HandleObservation{
		{Handle: "balance", Value: 100}, {Handle: "balance", Value: 100},
	})
	if consistent.H1 != 0 {
		t.Fatalf("consistent handle produced H1=%d", consistent.H1)
	}
}

func TestSagaMPCChoosesCompensatableFault(t *testing.T) {
	steps := []SagaStep{
		{Name: "create", FailureP: 0.01, Compensate: true},
		{Name: "charge", FailureP: 0.40, Compensate: true},
		{Name: "notify", FailureP: 0.05, Compensate: false},
	}
	plan := PlanSaga(steps, 5)
	if plan.FailureStep != 1 || !plan.WitnessNode {
		t.Fatalf("MPC selected the wrong Saga fault: %+v", plan)
	}
}

func TestLightConeOffsetAndWilsonLoop(t *testing.T) {
	nodes := []NodeRTT{
		{Name: "local", ASN: 100, RTT: 10 * time.Millisecond},
		{Name: "eu", ASN: 200, RTT: 20 * time.Millisecond},
		{Name: "us", ASN: 300, RTT: 40 * time.Millisecond},
		{Name: "apac", ASN: 400, RTT: 80 * time.Millisecond},
	}
	if offset := LightConeOffset(nodes); offset >= 0 {
		t.Fatalf("expected a negative local replication bias, got %f", offset)
	}
	loop := WilsonLoop(nodes)
	if len(loop) != 5 || loop[0] != loop[len(loop)-1] {
		t.Fatalf("expected a closed 4-ASN Wilson loop, got %v", loop)
	}
	asns := make(map[int]struct{})
	for _, index := range loop[:4] {
		asns[nodes[index].ASN] = struct{}{}
	}
	if len(asns) != 4 {
		t.Fatalf("Wilson loop reused an ASN: %v", loop)
	}
}

func TestMyersonWarmupPrefixPrecedesLimitIntervention(t *testing.T) {
	pacer := NewMyersonTrustPacer()
	solver := LearnOctagon([]NumericObservation{
		{Values: map[string]float64{"amount": 100}, Status: 200},
		{Values: map[string]float64{"amount": 101}, Status: 422},
	})
	plan := pacer.BeforeOctagon(solver)
	if len(plan.Actions) == 0 || len(plan.Trajectory) != len(plan.Actions) {
		t.Fatalf("no warm-up prefix synthesized: %+v", plan)
	}
	if !plan.IncentiveCompatible {
		t.Fatal("warm-up prefix contains an incentive-incompatible action")
	}
	for _, action := range plan.Actions {
		if !HonestAction(action) {
			t.Fatalf("dishonest warm-up action: %+v", action)
		}
	}
	if plan.FinalTrust < pacer.Model.PeakTrust-0.1 {
		t.Fatalf("prefix did not climb to peak trust: %f", plan.FinalTrust)
	}
	if plan.BlockProbability >= plan.BaseRisk {
		t.Fatalf("warm-up did not reduce block probability: %f >= %f",
			plan.BlockProbability, plan.BaseRisk)
	}
	for index := 1; index < len(plan.Trajectory); index++ {
		if plan.Trajectory[index].Trust < plan.Trajectory[index-1].Trust-1e-9 {
			t.Fatalf("trust trajectory is not monotone: %+v", plan.Trajectory)
		}
	}

	race := pacer.BeforeRace([]NodeRTT{{Name: "local", ASN: 1, RTT: time.Millisecond}})
	saga := pacer.BeforeSaga(SagaPlan{FailureStep: 1, WitnessNode: true})
	if len(race.Actions) == 0 || len(saga.Actions) == 0 {
		t.Fatal("race and Saga hooks must also return a warm-up prefix")
	}
}
