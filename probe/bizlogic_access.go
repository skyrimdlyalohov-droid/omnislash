package probe

import (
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
