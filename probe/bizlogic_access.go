package probe

import (
	"bytes"
	"encoding/json"
	"math"
	"sort"
	"strings"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

// This file is the algebra-of-access layer. It consumes exchanges that were
// already produced on pinned capsules; it never dials and never opens a second
// connection. The verdicts are deliberately evidence-first: every score is
// accompanied by the raw exchanges that produced it.

// CapsuleExchange is one observed request/response pair inside an authorized
// capsule. Timings are TTFB/round-trip samples in milliseconds; they may be
// empty when only the body is available.
type CapsuleExchange struct {
	Capsule  string
	ObjectID string
	Method   string
	Route    string
	Request  []byte
	Response *Response
	Timings  []float64
}

// AccessCapsule groups the exchanges of one tested identity (UserA, UserB,
// anon, or an alternative interface such as v2/graphql/mobile-bff).
type AccessCapsule struct {
	ID        string
	Exchanges []CapsuleExchange
}

// AccessOptions controls the sensitivity of the access algebra. Zero values
// select conservative defaults.
type AccessOptions struct {
	CommutativityThreshold float64
	BlindMIThreshold       float64
	ClusterThreshold       int
}

// AccessFinding is a business-logic access verdict with its decomposed score.
type AccessFinding struct {
	Kind       string
	Confidence string
	Detail     string
	ObjectID   string
	Route      string
	Score      float64
	MutualInfo float64
	Clusters   int
	MDL        float64
	JSD        float64
	W2Shape    float64
	BDM        float64
}

// BlindOracleResult is the conditional information carried by 403 responses.
type BlindOracleResult struct {
	MutualInfo   float64
	Clusters     int
	ShapeGap     float64
	BDMGap       float64
	Discriminate bool
}

func accessOptions(options AccessOptions) AccessOptions {
	if options.CommutativityThreshold <= 0 {
		options.CommutativityThreshold = 0.28
	}
	if options.BlindMIThreshold <= 0 {
		options.BlindMIThreshold = 0.04
	}
	if options.ClusterThreshold <= 0 {
		options.ClusterThreshold = 2
	}
	return options
}

func exchangeBody(ex CapsuleExchange) []byte {
	if ex.Response == nil {
		return nil
	}
	return []byte(ex.Response.Body)
}

func exchangeStatus(ex CapsuleExchange) int {
	if ex.Response == nil {
		return 0
	}
	return ex.Response.Status
}

func clampUnit(value float64) float64 {
	if math.IsNaN(value) || value < 0 {
		return 0
	}
	if value > 1 {
		return 1
	}
	return value
}

// CommutativityDefect is the MDL + JSDTokens + W2^2-shape tensor requested for
// dual-capsule checks. MDL catches partial masking that leaves the status code
// unchanged, JSD catches structural leaks, and the Wasserstein shape term
// catches a response-shape or timing change that looks like noise in a mean.
func CommutativityDefect(base, test CapsuleExchange) (score, mdl, jsd, shape float64) {
	baseBody, testBody := exchangeBody(base), exchangeBody(test)
	mdl = omnislash.MDLShift(baseBody, testBody, "application/json")
	jsd = omnislash.JSDTokens(baseBody, testBody)
	if len(base.Timings) > 0 && len(test.Timings) > 0 {
		w := WassersteinDecompose(base.Timings, test.Timings)
		shape = clampUnit(w.ShapeSq / (1 + w.ShapeSq))
	}
	score = clampUnit(0.45*mdl + 0.35*jsd + 0.20*shape)
	return score, mdl, jsd, shape
}

func confidenceFromScore(score float64) string {
	switch {
	case score >= 0.60:
		return ConfidenceHigh
	case score >= 0.30:
		return ConfidenceMedium
	default:
		return ConfidenceLow
	}
}

// AnalyzeDualCapsule compares an owner capsule with a second capsule that
// holds both its own object and the owner's object. A foreign object whose
// representation is closer to the second capsule's own data is a BOLA/IDOR;
// a foreign object that is reachable through a different verb is a BFLA.
func AnalyzeDualCapsule(owner, other AccessCapsule, options AccessOptions) []AccessFinding {
	options = accessOptions(options)
	findings := make([]AccessFinding, 0)
	for _, cross := range other.Exchanges {
		if cross.ObjectID == "" || exchangeStatus(cross) == 0 {
			continue
		}
		var ownerExchange *CapsuleExchange
		for i := range owner.Exchanges {
			if owner.Exchanges[i].ObjectID == cross.ObjectID {
				ownerExchange = &owner.Exchanges[i]
				break
			}
		}
		if ownerExchange == nil {
			continue
		}
		if exchangeStatus(cross) == 403 {
			continue // handled by the blind oracle
		}
		baseline := cross
		for _, own := range other.Exchanges {
			if own.ObjectID != cross.ObjectID && exchangeStatus(own) == 200 {
				baseline = own
				break
			}
		}
		if baseline.ObjectID == cross.ObjectID {
			baseline = *ownerExchange
		}
		score, mdl, jsd, shape := CommutativityDefect(baseline, cross)
		if score < options.CommutativityThreshold && baseline.ObjectID == cross.ObjectID {
			continue
		}
		kind := "BOLA"
		detail := "foreign object returned with the second capsule's own representation"
		if !strings.EqualFold(cross.Method, ownerExchange.Method) {
			kind = "BFLA"
			detail = "foreign object mutated through a verb absent from the owner capsule"
		} else if score >= options.CommutativityThreshold {
			detail = "200 OK masks the foreign object only partially; MDL/JSD/W2 shape leak remains"
		} else {
			continue
		}
		findings = append(findings, AccessFinding{
			Kind: kind, Confidence: confidenceFromScore(score), Detail: detail,
			ObjectID: cross.ObjectID, Route: cross.Route, Score: score,
			MDL: mdl, JSD: jsd, W2Shape: shape,
			BDM: omnislash.BDMScore(exchangeBody(cross)),
		})
	}
	return findings
}

// Blind403Oracle estimates I(ObjectID; W2_Shape, BDM | Status=403). Valid and
// invalid foreign IDs both return 403; the conditional mutual information says
// whether the validator leaks validity through response shape or complexity.
// The same features are clustered with a deterministic HDP-style Chinese
// restaurant process, so the finding names the distinguishing cluster.
func Blind403Oracle(valid, invalid []CapsuleExchange, options AccessOptions) BlindOracleResult {
	options = accessOptions(options)
	features := make([][]float64, 0, len(valid)+len(invalid))
	classes := make([]int, 0, len(valid)+len(invalid))
	validShape, invalidShape := 0.0, 0.0
	validBDM, invalidBDM := 0.0, 0.0
	for _, ex := range valid {
		if exchangeStatus(ex) != 403 {
			continue
		}
		features = append(features, blindFeatures(ex))
		classes = append(classes, 0)
		validShape += features[len(features)-1][0]
		validBDM += features[len(features)-1][1]
	}
	for _, ex := range invalid {
		if exchangeStatus(ex) != 403 {
			continue
		}
		features = append(features, blindFeatures(ex))
		classes = append(classes, 1)
		invalidShape += features[len(features)-1][0]
		invalidBDM += features[len(features)-1][1]
	}
	if len(features) < 2 || len(classes) < 2 {
		return BlindOracleResult{}
	}
	validCount, invalidCount := 0, 0
	for _, class := range classes {
		if class == 0 {
			validCount++
		} else {
			invalidCount++
		}
	}
	if validCount > 0 {
		validShape /= float64(validCount)
		validBDM /= float64(validCount)
	}
	if invalidCount > 0 {
		invalidShape /= float64(invalidCount)
		invalidBDM /= float64(invalidCount)
	}
	clusters := HDPCluster(features, 4.0)
	result := BlindOracleResult{
		MutualInfo: mutualInformation(classes, clusters),
		Clusters:   distinctCount(clusters),
		ShapeGap:   math.Abs(validShape - invalidShape),
		BDMGap:     math.Abs(validBDM - invalidBDM),
	}
	result.Discriminate = result.MutualInfo >= options.BlindMIThreshold &&
		result.Clusters >= options.ClusterThreshold
	return result
}

// blindFeatures maps a 403 response into the shape/complexity plane. Timing
// shape is the upper-tail fraction of the sorted samples; BDM measures the
// micro-body complexity that MDL cannot describe with a stable skeleton.
func blindFeatures(ex CapsuleExchange) []float64 {
	timings := append([]float64(nil), ex.Timings...)
	sort.Float64s(timings)
	shape := 0.0
	if len(timings) >= 3 {
		median := timings[len(timings)/2]
		upper, lower := 0.0, 0.0
		for _, value := range timings {
			if value >= median {
				upper += value - median
			} else {
				lower += median - value
			}
		}
		shape = clampUnit(upper / (1 + upper + lower))
	}
	return []float64{shape, clampUnit(omnislash.BDMScore(exchangeBody(ex)))}
}

// HDPCluster is a deterministic Chinese-restaurant-process assignment with a
// Dirichlet-process concentration parameter. Existing tables attract points
// proportionally to their mass and inversely to their feature distance; a new
// table is opened when the concentration score wins.
func HDPCluster(features [][]float64, alpha float64) []int {
	if alpha <= 0 {
		alpha = 1
	}
	labels := make([]int, len(features))
	centers := make([][]float64, 0)
	counts := make([]int, 0)
	for i, point := range features {
		best, bestScore := -1, math.Inf(-1)
		for c, center := range centers {
			score := math.Log(float64(counts[c])+1) - featureDistance(point, center)
			if score > bestScore {
				best, bestScore = c, score
			}
		}
		newScore := math.Log(alpha) - 0.5*featureNorm(point)
		if len(centers) == 0 || newScore > bestScore {
			best = len(centers)
			centers = append(centers, append([]float64(nil), point...))
			counts = append(counts, 1)
		} else {
			counts[best]++
			updateCenter(centers[best], point, counts[best])
		}
		labels[i] = best
	}
	return labels
}

func updateCenter(center, point []float64, count int) {
	for i := range center {
		if i < len(point) && count > 0 {
			center[i] += (point[i] - center[i]) / float64(count)
		}
	}
}

func featureDistance(a, b []float64) float64 {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	sum := 0.0
	for i := 0; i < n; i++ {
		d := a[i] - b[i]
		sum += d * d
	}
	return math.Sqrt(sum)
}

func featureNorm(a []float64) float64 {
	sum := 0.0
	for _, value := range a {
		sum += value * value
	}
	return math.Sqrt(sum)
}

func mutualInformation(left, right []int) float64 {
	if len(left) == 0 || len(left) != len(right) {
		return 0
	}
	joint := make(map[[2]int]int)
	leftCount := make(map[int]int)
	rightCount := make(map[int]int)
	for i := range left {
		key := [2]int{left[i], right[i]}
		joint[key]++
		leftCount[left[i]]++
		rightCount[right[i]]++
	}
	total := float64(len(left))
	value := 0.0
	for key, count := range joint {
		p := float64(count) / total
		px := float64(leftCount[key[0]]) / total
		py := float64(rightCount[key[1]]) / total
		if p > 0 {
			value += p * math.Log2(p/(px*py))
		}
	}
	if value < 0 {
		return 0
	}
	return value
}

func distinctCount(values []int) int {
	seen := make(map[int]struct{}, len(values))
	for _, value := range values {
		seen[value] = struct{}{}
	}
	return len(seen)
}

// APIFunctorCheck projects a blocked v1 operation onto interfaces discovered
// in traffic (v2, graphql, mobile/bff). A non-commutative square -- blocked on
// the main REST path, allowed on the projected path for the same object -- is
// a missing authorization check in the alternative controller.
func APIFunctorCheck(base, projected []CapsuleExchange, options AccessOptions) []AccessFinding {
	options = accessOptions(options)
	findings := make([]AccessFinding, 0)
	for _, alt := range projected {
		if exchangeStatus(alt) != 200 || alt.ObjectID == "" {
			continue
		}
		for _, main := range base {
			if main.ObjectID != alt.ObjectID || exchangeStatus(main) != 403 {
				continue
			}
			score, mdl, jsd, shape := CommutativityDefect(main, alt)
			score = clampUnit(score + 0.25) // status transition is itself a defect
			findings = append(findings, AccessFinding{
				Kind: "FUNCTOR_BYPASS", Confidence: confidenceFromScore(score),
				Detail:   "403 on " + main.Route + " commutes to 200 on " + alt.Route,
				ObjectID: alt.ObjectID, Route: alt.Route, Score: score,
				MDL: mdl, JSD: jsd, W2Shape: shape,
				BDM: omnislash.BDMScore(exchangeBody(alt)),
			})
			break
		}
	}
	return findings
}

// AnalyzeAccess runs the full Phase-2 algebra over already collected traffic.
func AnalyzeAccess(owner, other AccessCapsule, blocked, projected []CapsuleExchange, options AccessOptions) ([]AccessFinding, BlindOracleResult) {
	findings := AnalyzeDualCapsule(owner, other, options)
	findings = append(findings, APIFunctorCheck(blocked, projected, options)...)
	var valid, invalid []CapsuleExchange
	for _, ex := range append(append([]CapsuleExchange(nil), owner.Exchanges...), other.Exchanges...) {
		if exchangeStatus(ex) != 403 {
			continue
		}
		if ex.ObjectID != "" {
			valid = append(valid, ex)
		} else {
			invalid = append(invalid, ex)
		}
	}
	oracle := Blind403Oracle(valid, invalid, options)
	if oracle.Discriminate {
		findings = append(findings, AccessFinding{
			Kind: "BLIND_403", Confidence: confidenceFromScore(oracle.MutualInfo * 8),
			Detail: "403 responses leak object validity through W2 shape and BDM",
			Score:  oracle.MutualInfo, MutualInfo: oracle.MutualInfo,
			Clusters: oracle.Clusters, BDM: oracle.BDMGap, W2Shape: oracle.ShapeGap,
		})
	}
	return findings, oracle
}

// ---------------------------------------------------------------------------
// Contextual access predicates (Kripke-Joyal) and multi-layer spectral cascade
// (Leray-Serre). Both consume already captured traffic; neither opens a socket.

// ContextObservation is one observed authorization decision at a known object
// lifecycle state. The state dimension is what a static Role -> Endpoint table
// misses: the same role is allowed on a draft and denied after publication.
type ContextObservation struct {
	Layer  string
	Role   string
	Verb   string
	State  string
	Status int
}

// ContextRule is a modal predicate P_layer(role, verb, state): allowed or
// denied at one Kripke world. Weight is the number of traffic witnesses.
type ContextRule struct {
	Layer   string
	Role    string
	Verb    string
	State   string
	Allowed bool
	Weight  float64
}

type ruleKey struct {
	layer, role, verb, state string
	allowed                  bool
}

// ContextPredicate is the recovered truth value of a predicate at a world.
type ContextPredicate struct {
	Layer, Role, Verb, State string
	AllowProbability         float64
	Observations             int
}

// KripkeCountermodel is a state in which one controller forces an action while
// a downstream controller does not block the transition out of that state.
type KripkeCountermodel struct {
	From, To, Role, Verb string
	LayerA, LayerB       string
	Detail               string
	Score                float64
}

// KripkeJoyalContextSolver stores a finite Kripke frame (worlds + transition
// relation) with one forcing relation per controller layer.
type KripkeJoyalContextSolver struct {
	worlds map[string][]string
	rules  map[ruleKey]float64
}

func NewKripkeJoyalContextSolver() *KripkeJoyalContextSolver {
	return &KripkeJoyalContextSolver{
		worlds: make(map[string][]string),
		rules:  make(map[ruleKey]float64),
	}
}

func (s *KripkeJoyalContextSolver) AddWorld(name string, transitions ...string) {
	if s == nil {
		return
	}
	if _, ok := s.worlds[name]; !ok {
		s.worlds[name] = make([]string, 0, len(transitions))
	}
	for _, to := range transitions {
		if to != "" && !containsState(s.worlds[name], to) {
			s.worlds[name] = append(s.worlds[name], to)
		}
	}
}

func (s *KripkeJoyalContextSolver) AddTransition(from, to string) { s.AddWorld(from, to) }

// InferRules converts captured status codes into forcing relations. 2xx forces
// allow, 401/403/404/422 force deny; every other status is ignored.
func (s *KripkeJoyalContextSolver) InferRules(observations []ContextObservation) {
	for _, observation := range observations {
		allowed := false
		switch {
		case observation.Status >= 200 && observation.Status < 300:
			allowed = true
		case observation.Status == 401, observation.Status == 403,
			observation.Status == 404, observation.Status == 422:
		default:
			continue
		}
		s.AddRule(ContextRule{
			Layer: observation.Layer, Role: observation.Role, Verb: observation.Verb,
			State: observation.State, Allowed: allowed, Weight: 1,
		})
	}
}

func (s *KripkeJoyalContextSolver) AddRule(rule ContextRule) {
	if s == nil || rule.Layer == "" || rule.State == "" {
		return
	}
	if rule.Weight <= 0 {
		rule.Weight = 1
	}
	key := ruleKey{rule.Layer, rule.Role, rule.Verb, rule.State, rule.Allowed}
	s.rules[key] += rule.Weight
	s.AddWorld(rule.State)
}

func (s *KripkeJoyalContextSolver) predicate(layer, role, verb, state string) ContextPredicate {
	predicate := ContextPredicate{Layer: layer, Role: role, Verb: verb, State: state}
	allow, total := 0.0, 0.0
	for key, weight := range s.rules {
		if key.layer != layer || key.role != role || key.verb != verb || key.state != state {
			continue
		}
		predicate.Observations += int(weight)
		total += weight
		if key.allowed {
			allow += weight
		}
	}
	if total > 0 {
		predicate.AllowProbability = clampUnit(allow / total)
	}
	return predicate
}

// Predicates enumerates every (layer, role, verb, world) pair seen in traffic.
func (s *KripkeJoyalContextSolver) Predicates() []ContextPredicate {
	if s == nil {
		return nil
	}
	keys := make([]ruleKey, 0, len(s.rules))
	for key := range s.rules {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].layer != keys[j].layer {
			return keys[i].layer < keys[j].layer
		}
		if keys[i].state != keys[j].state {
			return keys[i].state < keys[j].state
		}
		if keys[i].role != keys[j].role {
			return keys[i].role < keys[j].role
		}
		if keys[i].verb != keys[j].verb {
			return keys[i].verb < keys[j].verb
		}
		return keys[i].allowed != keys[j].allowed // allowed first
	})
	out := make([]ContextPredicate, 0, len(keys))
	seen := make(map[[4]string]struct{})
	for _, key := range keys {
		identity := [4]string{key.layer, key.role, key.verb, key.state}
		if _, ok := seen[identity]; ok {
			continue
		}
		seen[identity] = struct{}{}
		out = append(out, s.predicate(key.layer, key.role, key.verb, key.state))
	}
	return out
}

// FindCountermodels walks the transition relation and returns states where an
// upstream controller forces the action and the downstream controller does not
// block the transition (the classic Kripke-Joyal countermodel for a static
// authorization law).
func (s *KripkeJoyalContextSolver) FindCountermodels() []KripkeCountermodel {
	if s == nil {
		return nil
	}
	worlds := make([]string, 0, len(s.worlds))
	for world := range s.worlds {
		worlds = append(worlds, world)
	}
	sort.Strings(worlds)
	predicates := s.Predicates()
	layers := make(map[string]struct{})
	for _, predicate := range predicates {
		layers[predicate.Layer] = struct{}{}
	}
	layerNames := make([]string, 0, len(layers))
	for layer := range layers {
		layerNames = append(layerNames, layer)
	}
	sort.Strings(layerNames)
	if len(layerNames) < 2 {
		return nil
	}
	allow := make(map[[4]string]float64)
	observed := make(map[[4]string]bool)
	for _, predicate := range predicates {
		key := [4]string{predicate.Layer, predicate.Role, predicate.Verb, predicate.State}
		allow[key] = predicate.AllowProbability
		observed[key] = predicate.Observations > 0
	}
	out := make([]KripkeCountermodel, 0)
	for _, from := range worlds {
		for _, to := range s.worlds[from] {
			for a := 0; a < len(layerNames); a++ {
				for b := 0; b < len(layerNames); b++ {
					if a == b {
						continue
					}
					for _, predicate := range predicates {
						keyA := [4]string{layerNames[a], predicate.Role, predicate.Verb, from}
						keyB := [4]string{layerNames[b], predicate.Role, predicate.Verb, to}
						if !observed[keyA] || allow[keyA] < 0.5 {
							continue
						}
						deny := 1.0
						if observed[keyB] {
							deny = 1.0 - allow[keyB]
						}
						if deny < 0.5 {
							continue
						}
						out = append(out, KripkeCountermodel{
							From: from, To: to, Role: predicate.Role, Verb: predicate.Verb,
							LayerA: layerNames[a], LayerB: layerNames[b],
							Detail: layerNames[a] + " forces " + predicate.Verb + " in " + from +
								", but " + layerNames[b] + " does not lift the transition to " + to,
							Score: clampUnit(allow[keyA] * deny),
						})
					}
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		if out[i].To != out[j].To {
			return out[i].To < out[j].To
		}
		if out[i].LayerA != out[j].LayerA {
			return out[i].LayerA < out[j].LayerA
		}
		return out[i].Role < out[j].Role
	})
	return out
}

// LeraySerreCascade generalizes the H^1 sheaf detector to a layered service
// fibration. d2 is the first differential between adjacent layers; d3 is the
// second-order differential across three layers. A non-zero d3 localizes a
// parser collision that survives the whole gateway -> billing chain.
type LeraySerreCascade struct {
	Threshold float64
}

type LeraySerreResult struct {
	D2        []float64
	D3        []float64
	Localized []string
	Score     float64
	Detected  bool
}

// Compute consumes the already captured per-layer payloads (CascadeLayer is
// shared with the flow detector) and evaluates the first two differentials.
func (c *LeraySerreCascade) Compute(layers []CascadeLayer) LeraySerreResult {
	result := LeraySerreResult{}
	if len(layers) < 2 {
		return result
	}
	threshold := c.Threshold
	if threshold <= 0 {
		threshold = 0.05
	}
	diffs := DetectCascadeDiff(layers)
	result.D2 = make([]float64, 0, len(diffs))
	for index, diff := range diffs {
		value := diff.MDL + diff.JSD + authorizationKeyDisagreement(layers[index+1].Body)
		result.D2 = append(result.D2, clampUnit(value))
		if value > threshold {
			result.Localized = append(result.Localized, layers[index+1].Name)
		}
	}
	result.D3 = make([]float64, 0, len(result.D2))
	for index := 1; index < len(result.D2); index++ {
		value := math.Abs(result.D2[index]-result.D2[index-1]) +
			0.5*authorizationKeyDisagreement(layers[index+1].Body)
		result.D3 = append(result.D3, clampUnit(value))
		if value > threshold {
			name := layers[index+1].Name + "->" + layers[index].Name
			if !containsState(result.Localized, name) {
				result.Localized = append(result.Localized, name)
			}
		}
	}
	for _, value := range result.D2 {
		result.Score = math.Max(result.Score, value)
	}
	for _, value := range result.D3 {
		result.Score = math.Max(result.Score, value)
	}
	result.Detected = len(result.D2) > 0 && len(result.D3) > 0 && result.Score > threshold
	return result
}

var cascadeKeys = []string{"role", "admin", "verified", "status"}

// authorizationKeyDisagreement compares first-key-wins and last-key-wins
// semantics for authorization-relevant duplicate keys in one layer payload.
func authorizationKeyDisagreement(body []byte) float64 {
	first, last := firstLastFields(body)
	for _, name := range cascadeKeys {
		left, okLeft := first[name]
		right, okRight := last[name]
		if okLeft != okRight {
			return 1
		}
		if okLeft && !bytes.Equal(bytes.TrimSpace(left), bytes.TrimSpace(right)) {
			return 1
		}
	}
	return 0
}

func firstLastFields(body []byte) (map[string]json.RawMessage, map[string]json.RawMessage) {
	first := make(map[string]json.RawMessage)
	last := make(map[string]json.RawMessage)
	decoder := json.NewDecoder(bytes.NewReader(body))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return first, last
	}
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return first, last
		}
		key, ok := keyToken.(string)
		if !ok {
			return first, last
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return first, last
		}
		if _, seen := first[key]; !seen {
			first[key] = value
		}
		last[key] = value
	}
	return first, last
}
