package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	rawhttp "github.com/projectdiscovery/rawhttp/client"
	"github.com/skyrimdlyalohov-droid/omnislash"
)

// ID mutations are generated offline and deterministically. No second account
// is needed: the only identity is the capsule attached to target.Headers.
var (
	defaultMassFields = []string{"is_admin", "role", "verified", "internal"}
	uuidPattern       = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// numericIDVariants returns deterministic neighbours of a decimal identifier.
// The list always starts with the original id so caller pairs are ordered.
func numericIDVariants(id string, limit int) []string {
	base, err := strconv.ParseInt(strings.TrimSpace(id), 10, 64)
	if err != nil {
		return nil
	}
	candidates := []string{
		id,
		strconv.FormatInt(base+1, 10),
		strconv.FormatInt(base-1, 10),
		"0", "-1",
		strconv.FormatInt(base, 10) + "0",
		"2147483647", "2147483648", "4294967295", "4294967296",
		"9007199254740993", "9223372036854775808",
	}
	return dedupeStrings(candidates, limit)
}

// uuidIDVariants returns deterministic representations and neighbouring UUIDs.
func uuidIDVariants(id string, limit int) []string {
	trimmed := strings.Trim(strings.TrimSpace(id), "{}")
	if !uuidPattern.MatchString(trimmed) {
		return nil
	}
	lower := strings.ToLower(trimmed)
	raw := strings.ReplaceAll(lower, "-", "")
	neighbour := []byte(raw)
	for i := len(neighbour) - 1; i >= 0; i-- {
		if neighbour[i] != 'f' {
			neighbour[i]++
			break
		}
		neighbour[i] = '0'
	}
	near := fmt.Sprintf("%s-%s-%s-%s-%s", neighbour[0:8], neighbour[8:12], neighbour[12:16], neighbour[16:20], neighbour[20:32])
	candidates := []string{
		id, lower, strings.ToUpper(lower), "{" + lower + "}",
		raw, "00000000-0000-0000-0000-000000000000", near,
	}
	return dedupeStrings(candidates, limit)
}

func dedupeStrings(values []string, limit int) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

// idEntropyDiff combines value-free skeleton entropy, header BDM, MDL, JSD and
// a normalised length shape. Rotating CSRF values are stripped by the skeleton
// extractor before entropy is computed.
// singleVectorShift scores one observation against the zero-shift null with
// the same diagonal noise model used by EvaluateCombinedShift. The public
// combined detector is intentionally batch-oriented (>=3 vectors); a single
// ID pair still needs a calibrated score.
func singleVectorShift(vector, noise []float64) float64 {
	if len(vector) != len(noise) {
		return 0
	}
	cov := make([][]float64, len(vector))
	mu := make([]float64, len(vector))
	for i := range vector {
		cov[i] = make([]float64, len(vector))
		if noise[i] > 0 {
			cov[i][i] = noise[i] * noise[i]
		} else {
			cov[i][i] = 1
		}
	}
	return MahalanobisDistance(vector, mu, cov, 1e-6)
}

func idEntropyDiff(base, sample *Response) (entropyDelta, bdmDelta, mdl, jsd, shape float64) {
	if base == nil || sample == nil {
		return 0, 0, 0, 0, 0
	}
	ct := responseContentType(sample)
	baseProfile := omnislash.AnalyzeStructure([]byte(base.Body), ct)
	sampleProfile := omnislash.AnalyzeStructure([]byte(sample.Body), ct)
	if baseProfile.HasTokens() && sampleProfile.HasTokens() {
		entropyDelta = math.Abs(NormalizedEntropy([]byte(baseProfile.Skeleton)) - NormalizedEntropy([]byte(sampleProfile.Skeleton)))
	} else {
		entropyDelta = math.Abs(NormalizedEntropy([]byte(base.Body)) - NormalizedEntropy([]byte(sample.Body)))
	}
	baseHeaderSig := []byte(strings.Join(structuralHeaderNames(base), "|"))
	sampleHeaderSig := []byte(strings.Join(structuralHeaderNames(sample), "|"))
	bdmDelta = math.Abs(omnislash.BDMScore(sampleHeaderSig) - omnislash.BDMScore(baseHeaderSig))
	mdl = omnislash.StructureMDLShift([]byte(base.Body), []byte(sample.Body), ct)
	jsd = omnislash.JSDTokens([]byte(base.Body), []byte(sample.Body))
	shape = math.Abs(float64(len(sample.Body)-len(base.Body))) / float64(1+len(base.Body))
	return
}

// IDOREntropyProbe mutates one authorized object reference with numeric/UUID
// neighbours and privileged JSON fields. Every request uses the single capsule
// already carried by Target; no second account or session is created.
type IDOREntropyProbe struct {
	// ObjectID is the authorized reference found during recon.
	ObjectID string
	// IDFields names JSON body keys to mutate. Empty defaults to "id".
	IDFields []string
	// MassFields are privileged keys injected into POST/PUT/PATCH bodies.
	MassFields []string
	// AllowWrite gates mass-assignment injection. Without it the probe only
	// performs read-only path/query mutations.
	AllowWrite bool
	// OOB injects the OMNI_OOB_HOST collision headers into each request.
	OOB       bool
	Method    string
	Path      string
	Body      string
	MaxPairs  int
	Threshold float64
	Timeout   time.Duration
	MaxHeader int64
	MaxBody   int64
}

func (p *IDOREntropyProbe) Name() string { return "idor-entropy-diff" }

// Execute is rejected: a clean differential needs one fresh connection per pair.
func (p *IDOREntropyProbe) Execute(ctx context.Context, target Target, conn net.Conn) (*Result, error) {
	return nil, fmt.Errorf("%w: use ExecuteMulti", ErrMultiConn)
}

func (p *IDOREntropyProbe) ExecuteMulti(ctx context.Context, target Target, source ConnSource) (*Result, error) {
	if source == nil {
		return nil, fmt.Errorf("probe: nil conn source")
	}
	method := p.Method
	if method == "" {
		method = "GET"
	}
	path := p.Path
	if path == "" {
		path = target.RequestPath()
	}
	objectID := p.ObjectID
	if objectID == "" {
		return nil, fmt.Errorf("probe: idor probe needs object_id")
	}
	variants := numericIDVariants(objectID, p.MaxPairs)
	if len(variants) == 0 {
		variants = uuidIDVariants(objectID, p.MaxPairs)
	}
	if len(variants) <= 1 {
		return nil, fmt.Errorf("probe: unsupported object id %q", objectID)
	}
	if p.MaxPairs > 0 && len(variants) > p.MaxPairs {
		variants = variants[:p.MaxPairs]
	}
	threshold := p.Threshold
	if threshold <= 0 {
		threshold = 0.15
	}

	conn, err := source.Dial(ctx)
	if err != nil {
		return nil, err
	}
	e := newExec(ctx, p.Name(), target, conn, p.Timeout, p.MaxHeader, p.MaxBody)
	_ = conn.Close()

	baselineReq := p.render(target, method, path, objectID, nil)
	baseline, err := p.exchange(ctx, target, source, e, baselineReq)
	if err != nil && baseline == nil {
		return e.finish(), err
	}
	if baseline == nil {
		return e.finish(), fmt.Errorf("probe: idor baseline got no response")
	}

	for _, id := range variants[1:] {
		if ctx.Err() != nil {
			break
		}
		mutatedPath := strings.Replace(path, objectID, id, 1)
		mutated := p.render(target, method, mutatedPath, id, nil)
		resp, exchangeErr := p.exchange(ctx, target, source, e, mutated)
		if resp == nil {
			if exchangeErr != nil {
				e.addFinding(Finding{Kind: "idor_request_error", Confidence: ConfidenceLow, Detail: exchangeErr.Error()})
			}
			continue
		}
		e.res.Math.Statuses = append(e.res.Math.Statuses, resp.Status)
		entropyDelta, bdmDelta, mdl, jsd, shape := idEntropyDiff(baseline, resp)
		vector := []float64{entropyDelta, bdmDelta, mdl, jsd, shape}
		noise := []float64{0.1, 0.1, 0.1, 0.1, 0.05}
		score := singleVectorShift(vector, noise)
		if score >= threshold && resp.Status == 200 && baseline.Status == 200 {
			e.addFinding(Finding{Kind: "idor_entropy_shift", Confidence: ConfidenceHigh,
				Detail:   fmt.Sprintf("object %q returned 200 with a different representation (score %.3f, MDL %.3f, JSD %.3f)", id, score, mdl, jsd),
				Response: resp.Seq})
			e.res.RawPair = &RawPair{Clean: string(baselineReq), Mutated: string(mutated), Minimal: string(mutated), Mutation: "idor:" + id}
		}
	}

	if p.AllowWrite && (method == "POST" || method == "PUT" || method == "PATCH") {
		body := p.Body
		if body == "" {
			body = target.SafePOSTBody
		}
		if body != "" {
			fields := p.MassFields
			if len(fields) == 0 {
				fields = defaultMassFields
			}
			privileged := injectMassFields([]byte(body), fields)
			if !bytes.Equal(privileged, []byte(body)) {
				privilegedReq := p.renderWithBody(target, method, path, privileged)
				resp, exchangeErr := p.exchange(ctx, target, source, e, privilegedReq)
				if resp != nil {
					e.res.Math.Statuses = append(e.res.Math.Statuses, resp.Status)
					_, _, mdl, jsd, _ := idEntropyDiff(baseline, resp)
					if math.Max(mdl, jsd) >= threshold && resp.Status == 200 {
						e.addFinding(Finding{Kind: "mass_assignment_entropy_shift", Confidence: ConfidenceHigh,
							Detail: fmt.Sprintf("privileged fields %s changed the authorized representation (MDL %.3f, JSD %.3f)",
								strings.Join(fields, ","), mdl, jsd), Response: resp.Seq})
						e.res.RawPair = &RawPair{Clean: string(baselineReq), Mutated: string(privilegedReq), Minimal: string(privilegedReq), Mutation: "mass-assignment"}
					}
				} else if exchangeErr != nil {
					e.addFinding(Finding{Kind: "mass_assignment_request_error", Confidence: ConfidenceLow, Detail: exchangeErr.Error()})
				}
			}
		}
	}
	return e.finish(), nil
}

func (p *IDOREntropyProbe) exchange(ctx context.Context, target Target, source ConnSource, e *exec, payload []byte) (*Response, error) {
	conn, err := source.Dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	e.attach(conn)
	if err := e.write(payload); err != nil {
		return nil, err
	}
	resp, err := e.read()
	if err != nil && resp == nil {
		return nil, err
	}
	return resp, nil
}

func (p *IDOREntropyProbe) render(target Target, method, path, id string, body []byte) []byte {
	if len(body) > 0 {
		return p.renderWithBody(target, method, path, body)
	}
	path = strings.Replace(path, "{id}", id, 1)
	headers := baseProbeHeaders(target)
	headers = appendTargetHeaders(headers, target)
	if p.OOB {
		headers = append(headers, OOBHeaders(target, path, "idor", "")...)
	}
	raw, err := render(requestSpec{Method: method, Path: path, Headers: headers})
	if err != nil {
		return []byte(method + " " + path + " HTTP/1.1\r\n\r\n")
	}
	return raw
}

func (p *IDOREntropyProbe) renderWithBody(target Target, method, path string, body []byte) []byte {
	headers := baseProbeHeaders(target)
	headers = appendTargetHeaders(headers, target)
	if p.OOB {
		headers = append(headers, OOBHeaders(target, path, "idor", "")...)
	}
	headers = append(headers,
		rawhttp.Header{Key: "Content-Type", Value: "application/json"},
		rawhttp.Header{Key: "Content-Length", Value: strconv.Itoa(len(body))},
	)
	raw, err := render(requestSpec{Method: method, Path: path, Headers: headers, Body: body})
	if err != nil {
		return []byte(method + " " + path + " HTTP/1.1\r\n\r\n")
	}
	return raw
}

// injectMassFields adds privileged keys with type-appropriate values. It never
// replaces a field the API already declared, which keeps the test read-only in
// the common case where an operator pre-approved the body.
func injectMassFields(body []byte, fields []string) []byte {
	if !json.Valid(body) {
		return body
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(body, &obj) != nil {
		return body
	}
	changed := false
	for _, field := range fields {
		if _, exists := obj[field]; exists {
			continue
		}
		value := json.RawMessage(`true`)
		switch strings.ToLower(field) {
		case "role":
			value = json.RawMessage(`"admin"`)
		case "is_admin", "verified", "internal":
			value = json.RawMessage(`true`)
		case "user_id", "owner_id":
			value = json.RawMessage(`0`)
		}
		obj[field] = value
		changed = true
	}
	if !changed {
		return body
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

// JSONTypeSubstitution renders "123 -> [123]" for one body field. It is used
// by the ID mutator when the API accepts both scalars and arrays.
func JSONTypeSubstitution(body []byte, field string) []byte {
	if !json.Valid(body) {
		return body
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(body, &obj) != nil {
		return body
	}
	value, ok := obj[field]
	if !ok {
		return body
	}
	obj[field] = json.RawMessage("[" + string(value) + "]")
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

var _ MultiConnProbe = (*IDOREntropyProbe)(nil)
