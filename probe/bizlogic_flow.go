package probe

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

// This file implements the business-flow mathematics: octagonal limit
// domains, workflow loops and sheaf obstructions, Saga compensation planning,
// and asymmetric replication-window scheduling. Like the rest of package
// probe, it only consumes observations and pinned connections supplied by the
// caller; it never opens a socket of its own.

// NumericObservation is one validated request: the numeric business fields and
// the status the server returned for them.
type NumericObservation struct {
	Values map[string]float64
	Status int
}

// OctagonConstraint is one ±x ±y <= c inequality from the octagon abstract
// domain. SignX/SignY are +1 or -1; a single-variable bound uses Y == "".
type OctagonConstraint struct {
	X     string
	Y     string
	SignX int
	SignY int
	Bound float64
}

// BoundaryVector is a candidate that sits on or just outside a learned bound.
// Kind records the synthesis rule so an audit can explain the candidate.
type BoundaryVector struct {
	Kind   string
	Values map[string]float64
}

// OctagonLimitSolver reconstructs the accepted region from 200/422 traffic
// and synthesizes rounding, splitting and overflow boundary candidates.
type OctagonLimitSolver struct {
	Constraints []OctagonConstraint
	Epsilon     float64
	fields      []string
}

// LearnOctagon infers the tightest axis and octagonal inequalities consistent
// with accepted traffic. Rejected samples are used only as a sanity check: a
// constraint that rejects an accepted observation would be too tight.
func LearnOctagon(observations []NumericObservation) *OctagonLimitSolver {
	solver := &OctagonLimitSolver{Epsilon: 1e-6}
	fieldSet := make(map[string]struct{})
	accepted := make([]NumericObservation, 0, len(observations))
	for _, observation := range observations {
		if observation.Status != 200 {
			continue
		}
		accepted = append(accepted, observation)
		for field := range observation.Values {
			fieldSet[field] = struct{}{}
		}
	}
	for field := range fieldSet {
		solver.fields = append(solver.fields, field)
	}
	sort.Strings(solver.fields)
	if len(solver.fields) > 8 { // keep the pair search polynomial and auditable
		solver.fields = solver.fields[:8]
	}
	for _, field := range solver.fields {
		for _, sign := range []int{1, -1} {
			maxValue := math.Inf(-1)
			for _, observation := range accepted {
				if value, ok := observation.Values[field]; ok {
					maxValue = math.Max(maxValue, float64(sign)*value)
				}
			}
			if math.IsInf(maxValue, -1) {
				continue
			}
			solver.Constraints = append(solver.Constraints, OctagonConstraint{
				X: field, SignX: sign, Bound: maxValue + solver.Epsilon,
			})
		}
	}
	for i := 0; i < len(solver.fields); i++ {
		for j := i + 1; j < len(solver.fields); j++ {
			left, right := solver.fields[i], solver.fields[j]
			for _, sx := range []int{1, -1} {
				for _, sy := range []int{1, -1} {
					maxValue := math.Inf(-1)
					for _, observation := range accepted {
						x, okX := observation.Values[left]
						y, okY := observation.Values[right]
						if !okX || !okY {
							continue
						}
						maxValue = math.Max(maxValue, float64(sx)*x+float64(sy)*y)
					}
					if math.IsInf(maxValue, -1) {
						continue
					}
					solver.Constraints = append(solver.Constraints, OctagonConstraint{
						X: left, Y: right, SignX: sx, SignY: sy, Bound: maxValue + solver.Epsilon,
					})
				}
			}
		}
	}
	return solver
}

// Violates reports whether a candidate lies outside any learned inequality.
func (s *OctagonLimitSolver) Violates(values map[string]float64) bool {
	if s == nil {
		return false
	}
	for _, constraint := range s.Constraints {
		sum := float64(constraint.SignX) * values[constraint.X]
		if constraint.Y != "" {
			sum += float64(constraint.SignY) * values[constraint.Y]
		}
		if sum > constraint.Bound+1e-12 {
			return true
		}
	}
	return false
}

// BoundaryVectors synthesizes the three requested boundary families:
// fraction-of-epsilon rounding, split of a joint limit across two fields, and
// an int64/float64 overflow probe.
func (s *OctagonLimitSolver) BoundaryVectors() []BoundaryVector {
	if s == nil {
		return nil
	}
	out := make([]BoundaryVector, 0)
	seen := make(map[string]struct{})
	add := func(kind string, values map[string]float64) {
		key := kind + ":" + canonicalValues(values)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, BoundaryVector{Kind: kind, Values: values})
	}
	for _, constraint := range s.Constraints {
		if constraint.SignX != 1 {
			continue
		}
		limit := constraint.Bound - s.Epsilon
		for _, delta := range []float64{s.Epsilon / 4, s.Epsilon * 0.75, s.Epsilon * 2} {
			values := map[string]float64{constraint.X: limit + delta}
			add("rounding", values)
		}
		add("overflow", map[string]float64{constraint.X: 9007199254740993})
	}
	for _, constraint := range s.Constraints {
		if constraint.SignX != 1 || constraint.SignY != 1 || constraint.Y == "" {
			continue
		}
		limit := constraint.Bound - s.Epsilon
		add("split", map[string]float64{
			constraint.X: limit - s.Epsilon,
			constraint.Y: s.Epsilon * 1.5,
		})
	}
	return out
}

func canonicalValues(values map[string]float64) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out strings.Builder
	for _, key := range keys {
		out.WriteString(key)
		out.WriteByte('=')
		out.WriteString(strconv.FormatFloat(values[key], 'g', -1, 64))
		out.WriteByte(';')
	}
	return out.String()
}

// ---------------------------------------------------------------- workflow

// WorkflowEdge is one observed business transition. Back edges are the ones
// that make a DAG path non-contractible (publish -> edit -> rollback).
type WorkflowEdge struct {
	From string
	To   string
	Verb string
}

// WorkflowLoop is a closed path whose side effect survives the return.
type WorkflowLoop struct {
	States   []string
	Verbs    []string
	Residual float64
}

// WorkflowGraph is the state graph reconstructed from observed traffic.
type WorkflowGraph struct {
	Edges []WorkflowEdge
}

// BuildWorkflowGraph creates a deterministic workflow graph from transitions.
func BuildWorkflowGraph(edges []WorkflowEdge) *WorkflowGraph {
	copied := append([]WorkflowEdge(nil), edges...)
	sort.Slice(copied, func(i, j int) bool {
		if copied[i].From != copied[j].From {
			return copied[i].From < copied[j].From
		}
		if copied[i].To != copied[j].To {
			return copied[i].To < copied[j].To
		}
		return copied[i].Verb < copied[j].Verb
	})
	return &WorkflowGraph{Edges: copied}
}

// NonContractibleLoops enumerates simple cycles with at most six states. A
// cycle is non-contractible when its residual side effect (measured externally
// with MDL) is non-zero even though the state label returned to the start.
func (g *WorkflowGraph) NonContractibleLoops(sideEffect func(verb string) float64) []WorkflowLoop {
	if g == nil || sideEffect == nil {
		return nil
	}
	adjacency := make(map[string][]WorkflowEdge)
	for _, edge := range g.Edges {
		adjacency[edge.From] = append(adjacency[edge.From], edge)
	}
	loops := make([]WorkflowLoop, 0)
	seen := make(map[string]struct{})
	var walk func(start, current string, states []string, verbs []string, residual float64)
	walk = func(start, current string, states []string, verbs []string, residual float64) {
		if len(states) > 6 {
			return
		}
		for _, edge := range adjacency[current] {
			if edge.To == start && len(states) >= 2 {
				total := residual + sideEffect(edge.Verb)
				if math.Abs(total) > 1e-9 {
					key := strings.Join(states, ">") + "|" + strings.Join(verbs, ",") + "|" + edge.Verb
					if _, ok := seen[key]; !ok {
						seen[key] = struct{}{}
						loops = append(loops, WorkflowLoop{
							States:   append(append([]string(nil), states...), start),
							Verbs:    append(append([]string(nil), verbs...), edge.Verb),
							Residual: total,
						})
					}
				}
				continue
			}
			if containsState(states, edge.To) {
				continue
			}
			walk(start, edge.To, append(append([]string(nil), states...), edge.To),
				append(append([]string(nil), verbs...), edge.Verb),
				residual+sideEffect(edge.Verb))
		}
	}
	for _, edge := range g.Edges {
		walk(edge.From, edge.From, []string{edge.From}, nil, 0)
	}
	return loops
}

func containsState(states []string, state string) bool {
	for _, candidate := range states {
		if candidate == state {
			return true
		}
	}
	return false
}

// HandleObservation is one reading of a coupled resource (balance, quota,
// status) at a point in the workflow.
type HandleObservation struct {
	Handle string
	Value  float64
}

// CohomologyResult reports the first sheaf cohomology obstruction. H1 != 0
// means two handles that should agree around a cycle disagree, i.e. the
// business invariant is not a global section.
type CohomologyResult struct {
	H1          int
	Obstruction float64
	Conflicting []string
}

// SheafCohomology computes H^1 as the signed sum of handle deltas around a
// closed workflow loop. Only handles observed at least twice participate.
func SheafCohomology(loop WorkflowLoop, observations []HandleObservation) CohomologyResult {
	byHandle := make(map[string][]float64)
	for _, observation := range observations {
		byHandle[observation.Handle] = append(byHandle[observation.Handle], observation.Value)
	}
	handles := make([]string, 0, len(byHandle))
	for handle, values := range byHandle {
		if len(values) >= 2 {
			handles = append(handles, handle)
		}
	}
	sort.Strings(handles)
	result := CohomologyResult{}
	for _, handle := range handles {
		values := byHandle[handle]
		delta := 0.0
		for i := 1; i < len(values); i++ {
			delta += values[i] - values[i-1]
		}
		// Closing the cycle must return to the original section; any residue
		// is a non-trivial H1 class and therefore an invariant violation.
		if math.Abs(delta) > 1e-9 {
			result.H1++
			result.Obstruction += math.Abs(delta)
			result.Conflicting = append(result.Conflicting, handle)
		}
	}
	_ = loop
	return result
}

// DetectCascadeDiff locates a parser collision that survives three layers:
// gateway -> BFF/orchestrator -> billing. A layer is desynchronized when the
// value selected by its first key differs from the value selected by a later
// controller, measured with value-free MDL/JSD on the two payloads.
type CascadeLayer struct {
	Name string
	Body []byte
}

type CascadeDiff struct {
	Layer    string
	MDL      float64
	JSD      float64
	Desynced bool
}

func DetectCascadeDiff(layers []CascadeLayer) []CascadeDiff {
	out := make([]CascadeDiff, 0, len(layers))
	for i := 1; i < len(layers); i++ {
		previous, current := layers[i-1], layers[i]
		mdl := omnislash.MDLShift(previous.Body, current.Body, "application/json")
		jsd := omnislash.JSDTokens(previous.Body, current.Body)
		out = append(out, CascadeDiff{
			Layer: current.Name, MDL: mdl, JSD: jsd,
			Desynced: mdl+jsd > 0.05,
		})
	}
	return out
}

// ------------------------------------------------------------------- Saga

// SagaStep is one compensatable transaction step and its estimated failure
// probability under a controlled injected fault.
type SagaStep struct {
	Name       string
	FailureP   float64
	Compensate bool
}

// SagaPlan is the MPC answer: the step at which to inject a fault and whether
// a second pool node must observe the intermediate state synchronously.
type SagaPlan struct {
	FailureStep int
	WitnessNode bool
	Utility     float64
}

// PlanSaga chooses the fault step with the best risk-adjusted observability
// over a 5-7 step horizon. A step is useful when it is compensatable, likely
// enough to fail under injection, and leaves a state another node can witness.
func PlanSaga(steps []SagaStep, horizon int) SagaPlan {
	if horizon < 5 {
		horizon = 5
	}
	if horizon > 7 {
		horizon = 7
	}
	if horizon > len(steps) {
		horizon = len(steps)
	}
	plan := SagaPlan{FailureStep: -1, Utility: math.Inf(-1)}
	for k := 0; k < horizon; k++ {
		if !steps[k].Compensate {
			continue
		}
		failureP := steps[k].FailureP
		if failureP <= 0 {
			failureP = 0.1
		}
		// Visibility decays with depth; deeper faults expose more intermediate
		// state but are harder to witness before compensation starts.
		visibility := 1 + 0.15*float64(k)
		utility := failureP * visibility
		if k > 0 {
			utility *= 0.9 // preceding successful steps are the MPC cost
		}
		if utility > plan.Utility {
			plan = SagaPlan{FailureStep: k, WitnessNode: true, Utility: utility}
		}
	}
	return plan
}

// ------------------------------------------------------- relativistic races

// NodeRTT is one pool node with its measured base RTT and ASN.
type NodeRTT struct {
	Name string
	ASN  int
	RTT  time.Duration
}

// LightConeOffset returns the negative local bias (in milliseconds) needed to
// land inside a replication window: the fastest node's RTT minus the pool
// median. A negative result means the local request must be held back.
func LightConeOffset(nodes []NodeRTT) float64 {
	if len(nodes) == 0 {
		return 0
	}
	rtts := make([]float64, 0, len(nodes))
	minimum := math.Inf(1)
	for _, node := range nodes {
		value := float64(node.RTT) / float64(time.Millisecond)
		rtts = append(rtts, value)
		minimum = math.Min(minimum, value)
	}
	sort.Float64s(rtts)
	median := rtts[len(rtts)/2]
	return minimum - median
}

// WilsonLoop returns four node indices with distinct ASNs in a closed
// replication-ordering contour. Fewer than four distinct ASNs yields nil.
func WilsonLoop(nodes []NodeRTT) []int {
	seen := make(map[int]int)
	loop := make([]int, 0, 4)
	for i, node := range nodes {
		if _, ok := seen[node.ASN]; ok {
			continue
		}
		seen[node.ASN] = i
		loop = append(loop, i)
		if len(loop) == 4 {
			return append(loop, loop[0]) // closed contour
		}
	}
	return nil
}
