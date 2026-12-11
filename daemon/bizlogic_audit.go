package daemon

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/skyrimdlyalohov-droid/omnislash/obfuscation"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

// BizLogicAudit is the compact, publishable part of the two-capsule audit. It
// carries scores only: no request bytes, cookies or Authorization headers are
// ever copied into the JSONL audit line.
type BizLogicAudit struct {
	Capsule        string                 `json:"capsule"`
	Isolator       string                 `json:"isolator"`
	Features       []string               `json:"features"`
	Exchanges      int                    `json:"exchanges"`
	PairCount      int                    `json:"pair_count,omitempty"`
	Commutativity  *BizLogicCommutativity `json:"commutativity,omitempty"`
	AccessFindings []BizLogicFinding      `json:"access_findings,omitempty"`
	BlindOracle    *BizLogicBlindOracle   `json:"blind_oracle,omitempty"`
	// EGraph summarizes the JSON collision classes generated from captured
	// request bodies. Only counts and kinds are published; bodies and keys with
	// values remain in memory.
	EGraphNodes   int      `json:"egraph_nodes,omitempty"`
	EGraphClasses int      `json:"egraph_classes,omitempty"`
	EGraphKinds   []string `json:"egraph_kinds,omitempty"`
}

// BizLogicCommutativity is one MDL/JSD/W2-shape comparison of the same object
// observed from the two capsules.
type BizLogicCommutativity struct {
	ObjectID string  `json:"object_id"`
	Route    string  `json:"route"`
	Score    float64 `json:"score"`
	MDL      float64 `json:"mdl"`
	JSD      float64 `json:"jsd"`
	W2Shape  float64 `json:"w2_shape"`
}

// BizLogicFinding is an access verdict without the raw exchange evidence.
type BizLogicFinding struct {
	Kind       string  `json:"kind"`
	Confidence string  `json:"confidence"`
	Detail     string  `json:"detail"`
	ObjectID   string  `json:"object_id"`
	Route      string  `json:"route"`
	Score      float64 `json:"score"`
	MDL        float64 `json:"mdl"`
	JSD        float64 `json:"jsd"`
	W2Shape    float64 `json:"w2_shape"`
	BDM        float64 `json:"bdm"`
}

// BizLogicBlindOracle is the conditional information carried by 403 responses.
type BizLogicBlindOracle struct {
	MutualInfo   float64 `json:"mutual_info"`
	Clusters     int     `json:"clusters"`
	ShapeGap     float64 `json:"shape_gap"`
	BDMGap       float64 `json:"bdm_gap"`
	Discriminate bool    `json:"discriminate"`
}

const maxBizLogicExchanges = 64

// setLatestBizLogic publishes the most recent score-only audit for /stats.
func (d *Daemon) setLatestBizLogic(audit *BizLogicAudit) {
	if d == nil || audit == nil {
		return
	}
	d.bizMu.Lock()
	d.latestBizLogic = audit
	d.bizMu.Unlock()
}

// observeBizLogic records the captured exchanges of one capsule and, once both
// capsules have reported, derives access-algebra metrics from them. The method
// never dials and never mutates the result: all solvers run over copies.
func (d *Daemon) observeBizLogic(job *JobConfig, res *probe.Result) *BizLogicAudit {
	if d == nil || job == nil || !d.cfg.BizLogic.Enabled {
		return nil
	}
	id := capsuleForJob(job.Name)
	if id == "" {
		return nil
	}
	audit := &BizLogicAudit{
		Capsule:  id,
		Isolator: d.cfg.BizLogic.Isolator,
		Features: enabledBizLogicFeatures(d.cfg.BizLogic),
	}
	defer d.setLatestBizLogic(audit)
	// The captured bytes already passed the transport scope. This second check
	// keeps the audit->Finding promotion fail-closed for a job configured with
	// a host outside the current UI scope.
	if !d.bizLogicScopeAllows(job) {
		return audit
	}
	if res == nil {
		return audit
	}
	exchanges := capturedCapsuleExchanges(id, res)
	audit.Exchanges = len(exchanges)

	d.bizMu.Lock()
	if d.bizExchanges == nil {
		d.bizExchanges = make(map[string][]probe.CapsuleExchange, 2)
	}
	d.bizExchanges[id] = append(d.bizExchanges[id], exchanges...)
	if len(d.bizExchanges[id]) > maxBizLogicExchanges {
		d.bizExchanges[id] = append([]probe.CapsuleExchange(nil),
			d.bizExchanges[id][len(d.bizExchanges[id])-maxBizLogicExchanges:]...)
	}
	owner := append([]probe.CapsuleExchange(nil), d.bizExchanges["user_a"]...)
	other := append([]probe.CapsuleExchange(nil), d.bizExchanges["user_b"]...)
	d.bizMu.Unlock()

	if d.cfg.BizLogic.Features.EGraphJSON && d.bizLogicScopeAllows(job) {
		audit.EGraphNodes, audit.EGraphClasses, audit.EGraphKinds =
			egraphSummary(owner, other)
	}
	audit.PairCount = min(len(owner), len(other))
	if audit.PairCount == 0 {
		return audit
	}
	// Both capsule tails are ordered by capture time, so index 0 is the same
	// logical object in each identity and gives the most recent comparison.
	score, mdl, jsd, shape := probe.CommutativityDefect(owner[0], other[0])
	audit.Commutativity = &BizLogicCommutativity{
		ObjectID: owner[0].ObjectID,
		Route:    owner[0].Route,
		Score:    score,
		MDL:      mdl,
		JSD:      jsd,
		W2Shape:  shape,
	}
	if d.cfg.BizLogic.Features.KripkeJoyal || d.cfg.BizLogic.Features.Octagon {
		for _, finding := range probe.AnalyzeDualCapsule(
			probe.AccessCapsule{ID: "user_a", Exchanges: owner},
			probe.AccessCapsule{ID: "user_b", Exchanges: other},
			probe.AccessOptions{},
		) {
			audit.AccessFindings = append(audit.AccessFindings, BizLogicFinding{
				Kind: finding.Kind, Confidence: finding.Confidence, Detail: finding.Detail,
				ObjectID: finding.ObjectID, Route: finding.Route, Score: finding.Score,
				MDL: finding.MDL, JSD: finding.JSD, W2Shape: finding.W2Shape, BDM: finding.BDM,
			})
		}
	}
	valid, invalid := splitBlindOracle(owner, other)
	blind := probe.Blind403Oracle(valid, invalid, probe.AccessOptions{})
	audit.BlindOracle = &BizLogicBlindOracle{
		MutualInfo: blind.MutualInfo, Clusters: blind.Clusters,
		ShapeGap: blind.ShapeGap, BDMGap: blind.BDMGap, Discriminate: blind.Discriminate,
	}
	if res != nil {
		res.Findings = append(res.Findings, bizLogicProbeFindings(audit.AccessFindings, audit.BlindOracle)...)
	}
	return audit
}

// bizLogicProbeFindings promotes already-solved business-logic anomalies into
// the standard Finding stream. Details contain object IDs/routes only; tokens
// and request bodies never enter this function.
func bizLogicProbeFindings(access []BizLogicFinding, blind *BizLogicBlindOracle) []probe.Finding {
	out := make([]probe.Finding, 0, len(access)+1)
	for _, finding := range access {
		kind := strings.ToLower(strings.TrimSpace(finding.Kind))
		switch kind {
		case "bola", "bfla":
		default:
			continue
		}
		out = append(out, probe.Finding{
			Kind:       kind,
			Confidence: finding.Confidence,
			Detail:     finding.Detail,
			Score:      finding.Score,
		})
	}
	if blind != nil && blind.Discriminate {
		confidence := probe.ConfidenceLow
		switch {
		case blind.MutualInfo >= 0.60:
			confidence = probe.ConfidenceHigh
		case blind.MutualInfo >= 0.30:
			confidence = probe.ConfidenceMedium
		}
		out = append(out, probe.Finding{
			Kind:       "blind_403",
			Confidence: confidence,
			Detail:     fmt.Sprintf("403 oracle separates valid/invalid objects (mi=%.4f clusters=%d)", blind.MutualInfo, blind.Clusters),
			Score:      blind.MutualInfo,
		})
	}
	return out
}

// capturedCapsuleExchanges converts already captured responses into the
// library's exchange shape. ObjectID is the request target including its
// query, so different routes stay distinct and matching routes pair across
// capsules. Request bytes stay in res and are never duplicated into the audit.
func capturedCapsuleExchanges(capsule string, res *probe.Result) []probe.CapsuleExchange {
	out := make([]probe.CapsuleExchange, 0, len(res.Responses))
	rawBySeq := make(map[int]string, len(res.Exchanges))
	for _, ex := range res.Exchanges {
		rawBySeq[ex.Seq] = ex.Raw
	}
	for i := range res.Responses {
		resp := &res.Responses[i]
		objectID := res.Target
		if target := requestTarget(rawBySeq[resp.Seq]); target != "" {
			objectID = target
		}
		out = append(out, probe.CapsuleExchange{
			Capsule:  capsule,
			ObjectID: fmt.Sprintf("%s#%d", objectID, resp.Seq),
			Method:   requestMethod(rawBySeq[resp.Seq]),
			Route:    res.Target,
			Request:  []byte(rawBySeq[resp.Seq]),
			Response: resp,
			Timings:  []float64{float64(resp.At.Microseconds()) / 1000.0},
		})
	}
	return out
}

func requestMethod(raw string) string {
	if raw == "" {
		return ""
	}
	return strings.SplitN(raw, " ", 2)[0]
}

// requestTarget extracts only the request-target (URI) from the first line of
// a raw request. The full request bytes and every header stay in the in-memory
// Result; only this opaque object identifier is allowed into the audit.
func requestTarget(raw string) string {
	if raw == "" {
		return ""
	}
	fields := strings.Fields(strings.SplitN(raw, "\r\n", 2)[0])
	if len(fields) < 2 {
		return ""
	}
	return fields[1]
}

// splitBlindOracle separates 403-observations into a valid and an invalid
// object class using the capsule that first observed the object. Deterministic
// and bounded: the solver needs at least one witness in each class.
func splitBlindOracle(owner, other []probe.CapsuleExchange) (valid, invalid []probe.CapsuleExchange) {
	ownerObjects := make(map[string]bool, len(owner))
	for _, ex := range owner {
		ownerObjects[ex.ObjectID] = true
	}
	for _, ex := range append(append([]probe.CapsuleExchange(nil), owner...), other...) {
		if ex.Response == nil || ex.Response.Status != 403 {
			continue
		}
		if ownerObjects[ex.ObjectID] {
			valid = append(valid, ex)
		} else {
			invalid = append(invalid, ex)
		}
	}
	return valid, invalid
}

func (d *Daemon) bizLogicScopeAllows(job *JobConfig) bool {
	if d == nil || d.ui.Scope == nil || !d.ui.Scope.Enabled() {
		return true
	}
	if d.ui.Config == nil || job == nil {
		return false
	}
	return uiRunHostAllowed(job.Target.Host, d.ui.Config.Scope.AllowHosts)
}

// egraphSummary generates collision nodes from already captured JSON request
// bodies. It never dials and publishes only counts/kinds, never bodies or keys.
func egraphSummary(groups ...[]probe.CapsuleExchange) (int, int, []string) {
	nodes, classes := 0, 0
	kinds := make(map[string]struct{})
	for _, group := range groups {
		for _, exchange := range group {
			body := jsonRequestBody(exchange.Request)
			if len(body) == 0 {
				continue
			}
			var profile []byte
			if exchange.Response != nil {
				profile = []byte(exchange.Response.Body)
			}
			graph := obfuscation.BuildJSONEGraph(body, profile)
			nodes += len(graph.Nodes)
			classes += len(graph.Classes)
			for _, node := range graph.Nodes {
				kinds[node.Kind] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(kinds))
	for kind := range kinds {
		out = append(out, kind)
	}
	sort.Strings(out)
	return nodes, classes, out
}

func jsonRequestBody(raw []byte) []byte {
	at := bytes.Index(raw, []byte("\r\n\r\n"))
	if at < 0 {
		return nil
	}
	body := bytes.TrimSpace(raw[at+4:])
	if len(body) == 0 || len(body) > 64<<10 || (body[0] != '{' && body[0] != '[') {
		return nil
	}
	if !json.Valid(body) {
		return nil
	}
	return body
}

func enabledBizLogicFeatures(cfg BizLogicConfig) []string {
	out := make([]string, 0, 7)
	for _, feature := range []struct {
		name    string
		enabled bool
	}{
		{"kripke_joyal", cfg.Features.KripkeJoyal},
		{"leray_serre", cfg.Features.LeraySerre},
		{"octagon", cfg.Features.Octagon},
		{"egraph_json", cfg.Features.EGraphJSON},
		{"myerson_pacer", cfg.Features.MyersonPacer},
		{"dmrg_qubo", cfg.Features.DMRGQUBO},
		{"scm", cfg.Features.SCM},
	} {
		if feature.enabled {
			out = append(out, feature.name)
		}
	}
	return out
}
