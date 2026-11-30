package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"

	rawhttp "github.com/projectdiscovery/rawhttp/client"
	"github.com/skyrimdlyalohov-droid/omnislash"
)

// ValidationHint is one field/type disclosed by a 400/422 validation error.
type ValidationHint struct {
	Name       string   `json:"name"`
	Kind       string   `json:"kind"` // string, uuid, integer, number, boolean, enum, email
	Values     []string `json:"values,omitempty"`
	Location   string   `json:"location"` // body, query, path, header, unknown
	Message    string   `json:"message,omitempty"`
	Confidence string   `json:"confidence"`
	Source     string   `json:"source,omitempty"`
}

var (
	reMissingField = regexp.MustCompile(`(?i)(?:missing|required)\s+(?:required\s+)?field\s*[:=]?\s*["']?([a-z_][a-z0-9_.-]*)["']?`)
	reUnknownField = regexp.MustCompile(`(?i)unknown\s+(?:request\s+)?field\s*[:=]?\s*["']?([a-z_][a-z0-9_.-]*)["']?`)
	reDidYouMean   = regexp.MustCompile(`(?i)did\s+you\s+mean\s+["']?([a-z_][a-z0-9_.-]*)["']?`)
	reEnumValues   = regexp.MustCompile(`(?i)(?:must\s+be|expected|one\s+of|allowed(?:\s+values)?)\s*[:=]?\s*([a-z0-9_.-]+(?:\s*,\s*[a-z0-9_.-]+)+)`)
	reTypedParam   = regexp.MustCompile(`(?i)(?:invalid|expected)\s+(uuid|guid|integer|int|number|float|boolean|bool|email|string)\s+(?:for\s+)?(?:parameter\s+|field\s+)?["']?([a-z_][a-z0-9_.-]*)["']?`)
	reFieldIs      = regexp.MustCompile(`(?i)field\s*["']?([a-z_][a-z0-9_.-]*)["']?\s+(?:is\s+)?(required|invalid|missing)`)
	reLeadingField = regexp.MustCompile(`^\s*["']?([a-z_][a-z0-9_.-]*)["']?\s+(?:must|should|is|has|needs|requires)\b`)
)

var validHintKinds = map[string]bool{
	"string": true, "uuid": true, "integer": true, "number": true,
	"boolean": true, "enum": true, "email": true,
}

// ParseValidationError extracts field names and types from common 400/422
// validation bodies. It is a pure function: the caller owns transport and
// redaction. Output is sorted by name and deduplicated.
func ParseValidationError(body []byte) []ValidationHint {
	if len(body) == 0 {
		return nil
	}
	text := string(body)
	byName := make(map[string]*ValidationHint)
	add := func(h ValidationHint) {
		h.Name = strings.TrimSpace(h.Name)
		if h.Name == "" || len(h.Name) > 64 {
			return
		}
		if !validHintKinds[h.Kind] {
			h.Kind = "string"
		}
		if h.Location == "" {
			h.Location = "unknown"
		}
		if h.Confidence == "" {
			h.Confidence = ConfidenceMedium
		}
		if existing, ok := byName[h.Name]; ok {
			if existing.Kind == "string" && h.Kind != "string" {
				existing.Kind = h.Kind
			}
			for _, v := range h.Values {
				if !containsString(existing.Values, v) {
					existing.Values = append(existing.Values, v)
				}
			}
			return
		}
		byName[h.Name] = &h
	}

	var generic interface{}
	if json.Valid(body) && json.Unmarshal(body, &generic) == nil {
		walkValidationJSON(generic, "", add)
	}
	for _, m := range reMissingField.FindAllStringSubmatch(text, -1) {
		add(ValidationHint{Name: m[1], Kind: "string", Location: "body", Message: "missing required field", Source: "text"})
	}
	for _, m := range reUnknownField.FindAllStringSubmatch(text, -1) {
		add(ValidationHint{Name: m[1], Kind: "string", Location: "body", Message: "unknown field", Source: "text"})
	}
	for _, m := range reDidYouMean.FindAllStringSubmatch(text, -1) {
		add(ValidationHint{Name: m[1], Kind: "string", Location: "body", Message: "did you mean", Source: "graphql"})
	}
	for _, m := range reTypedParam.FindAllStringSubmatch(text, -1) {
		kind := inferHintKind(m[1])
		switch m[1] {
		case "int":
			kind = "integer"
		case "bool":
			kind = "boolean"
		case "float":
			kind = "number"
		}
		add(ValidationHint{Name: m[2], Kind: kind, Location: "query", Message: m[0], Source: "text"})
	}
	for _, m := range reFieldIs.FindAllStringSubmatch(text, -1) {
		add(ValidationHint{Name: m[1], Kind: "string", Location: "body", Message: m[2], Source: "text"})
	}
	for _, m := range reEnumValues.FindAllStringSubmatch(text, -1) {
		for _, value := range strings.Split(m[1], ",") {
			value = strings.Trim(strings.TrimSpace(value), `"'`)
			if value == "" || len(value) > 32 {
				continue
			}
			for _, hint := range byName {
				if strings.Contains(strings.ToLower(hint.Message), strings.ToLower(value)) ||
					strings.Contains(strings.ToLower(text), strings.ToLower(hint.Name)+" must be one of") {
					hint.Kind = "enum"
					if !containsString(hint.Values, value) {
						hint.Values = append(hint.Values, value)
					}
				}
			}
		}
	}

	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]ValidationHint, 0, len(names))
	for _, name := range names {
		h := *byName[name]
		sort.Strings(h.Values)
		out = append(out, h)
	}
	return out
}

func walkValidationJSON(value interface{}, field string, add func(ValidationHint)) {
	switch v := value.(type) {
	case map[string]interface{}:
		for key, child := range v {
			switch strings.ToLower(key) {
			case "loc":
				parts, ok := child.([]interface{})
				if !ok || len(parts) < 2 {
					continue
				}
				name := fmt.Sprint(parts[len(parts)-1])
				location := fmt.Sprint(parts[0])
				if location != "body" && location != "query" && location != "path" && location != "header" {
					location = "unknown"
				}
				add(ValidationHint{Name: name, Kind: inferHintKind(fmt.Sprint(v["msg"])), Location: location, Message: fmt.Sprint(v["msg"]), Source: "json"})
			case "errors", "fields":
				children, ok := child.(map[string]interface{})
				if !ok {
					continue
				}
				for name, raw := range children {
					message := fmt.Sprint(raw)
					add(ValidationHint{Name: name, Kind: inferHintKind(message), Location: "body", Message: message, Source: "json"})
				}
			case "message", "msg", "detail":
				message := fmt.Sprint(child)
				if len(message) >= 256 {
					continue
				}
				name := field
				if name == "" {
					if m := reLeadingField.FindStringSubmatch(message); m != nil {
						name = m[1]
					}
				}
				if name != "" {
					add(ValidationHint{Name: name, Kind: inferHintKind(message), Location: "body", Message: message, Source: "json"})
				}
			}
			walkValidationJSON(child, key, add)
		}
	case []interface{}:
		for _, child := range v {
			walkValidationJSON(child, field, add)
		}
	}
}

func inferHintKind(message string) string {
	lower := strings.ToLower(message)
	switch {
	case strings.Contains(lower, "uuid") || strings.Contains(lower, "guid"):
		return "uuid"
	case strings.Contains(lower, "integer") || strings.Contains(lower, "must be an int"):
		return "integer"
	case strings.Contains(lower, "number") || strings.Contains(lower, "float"):
		return "number"
	case strings.Contains(lower, "boolean") || strings.Contains(lower, "must be a bool"):
		return "boolean"
	case strings.Contains(lower, "one of") || strings.Contains(lower, "allowed"):
		return "enum"
	case strings.Contains(lower, "email"):
		return "email"
	default:
		return "string"
	}
}

func containsString(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

func hintSampleValue(h ValidationHint) interface{} {
	if len(h.Values) > 0 {
		return h.Values[0]
	}
	switch h.Kind {
	case "uuid":
		return "00000000-0000-0000-0000-000000000000"
	case "integer":
		return 1
	case "number":
		return 1.5
	case "boolean":
		return true
	case "email":
		return "omni@example.invalid"
	default:
		return "omni"
	}
}

func urlSafeSample(h ValidationHint) string {
	if len(h.Values) > 0 {
		return strings.ReplaceAll(h.Values[0], " ", "%20")
	}
	switch h.Kind {
	case "uuid":
		return "00000000-0000-0000-0000-000000000000"
	case "integer", "number":
		return "1"
	case "boolean":
		return "true"
	case "email":
		return "omni@example.invalid"
	default:
		return "omni"
	}
}

// ApplySchemaHints adds previously disclosed fields to the next mutated
// request. Query hints are appended to the request line; JSON body hints are
// inserted into the top-level object. Existing fields are never overwritten.
func ApplySchemaHints(raw []byte, hints []ValidationHint) []byte {
	if len(raw) == 0 || len(hints) == 0 {
		return raw
	}
	out := append([]byte(nil), raw...)
	at := bytes.Index(out, []byte("\r\n\r\n"))
	if at < 0 {
		return raw
	}
	lineEnd := bytes.Index(out[:at], []byte("\r\n"))
	if lineEnd < 0 {
		return raw
	}
	fields := strings.Fields(string(out[:lineEnd]))
	if len(fields) < 2 {
		return raw
	}
	for _, h := range hints {
		if h.Location != "query" && h.Location != "unknown" {
			continue
		}
		if strings.Contains(fields[1], h.Name+"=") {
			continue
		}
		sep := "?"
		if strings.Contains(fields[1], "?") {
			sep = "&"
		}
		fields[1] += sep + h.Name + "=" + urlSafeSample(h)
	}
	newLine := strings.Join(fields, " ")
	out = append([]byte(newLine), out[lineEnd:]...)

	at = bytes.Index(out, []byte("\r\n\r\n"))
	if at < 0 {
		return out
	}
	body := out[at+4:]
	if len(body) == 0 || !json.Valid(body) {
		return out
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(body, &obj) != nil {
		return out
	}
	changed := false
	for _, h := range hints {
		if h.Location != "body" && h.Location != "unknown" {
			continue
		}
		if _, exists := obj[h.Name]; exists {
			continue
		}
		encoded, err := json.Marshal(hintSampleValue(h))
		if err != nil {
			continue
		}
		obj[h.Name] = encoded
		changed = true
	}
	if !changed {
		return out
	}
	encoded, err := json.Marshal(obj)
	if err != nil {
		return out
	}
	return append(out[:at+4], encoded...)
}

// SchemaMinerProbe probes one read-only endpoint, parses a validation error and
// immediately replays the same request with the disclosed fields added. It uses
// the supplied connection only and never dials.
type SchemaMinerProbe struct {
	// Seeds are optional field names used in the first validation probe.
	Seeds []string
	// Method defaults to GET; Paths defaults to target.RequestPath().
	Method string
	Paths  []string
	// MaxFields caps the fields inserted into one follow-up request.
	// OOB injects the OMNI_OOB_HOST collision headers into each request.
	OOB bool

	MaxFields   int
	MaxRequests int
	Timeout     time.Duration
	MaxHeader   int64
	MaxBody     int64
}

func (p *SchemaMinerProbe) Name() string { return "error-schema-miner" }

func (p *SchemaMinerProbe) Execute(ctx context.Context, target Target, conn net.Conn) (*Result, error) {
	method := p.Method
	if method == "" {
		method = "GET"
	}
	paths := p.Paths
	if len(paths) == 0 {
		paths = []string{target.RequestPath()}
	}
	limit := p.MaxFields
	if limit <= 0 {
		limit = 8
	}
	budget := p.MaxRequests
	if budget <= 0 {
		budget = len(paths) * 2
	}
	e := newExec(ctx, p.Name(), target, conn, p.Timeout, p.MaxHeader, p.MaxBody)

	for _, path := range paths {
		seedPath := path
		if len(p.Seeds) > 0 {
			parts := make([]string, 0, len(p.Seeds))
			for _, seed := range p.Seeds {
				parts = append(parts, seed+"=omni")
			}
			seedPath = appendQuery(path, strings.Join(parts, "&"))
		}
		first := p.render(target, method, seedPath)
		if err := e.write(first); err != nil {
			return e.finish(), err
		}
		resp, err := e.read()
		if resp == nil && err != nil {
			return e.finish(), err
		}
		if resp == nil {
			continue
		}
		e.res.Math.Statuses = append(e.res.Math.Statuses, resp.Status)
		if resp.Status != 400 && resp.Status != 422 {
			continue
		}
		hints := ParseValidationError([]byte(resp.Body))
		if len(hints) == 0 {
			e.addFinding(Finding{Kind: "validation_error_unparsed", Confidence: ConfidenceLow,
				Detail: fmt.Sprintf("%d response disclosed no recognizable field", resp.Status), Response: resp.Seq})
			continue
		}
		if len(hints) > limit {
			hints = hints[:limit]
		}
		for _, h := range hints {
			e.addFinding(Finding{Kind: "schema_hint", Confidence: ConfidenceMedium,
				Detail:   fmt.Sprintf("%d response disclosed field %q as %s at %s", resp.Status, h.Name, h.Kind, h.Location),
				Response: resp.Seq})
			e.res.Math.FindingKinds = append(e.res.Math.FindingKinds, "schema_hint")
		}
		if budget <= 1 {
			break
		}
		second := ApplySchemaHints(first, hints)
		if bytes.Equal(second, first) {
			continue
		}
		if err := e.write(second); err != nil {
			break
		}
		follow, followErr := e.read()
		budget--
		if follow == nil {
			if followErr != nil {
				break
			}
			continue
		}
		e.res.Math.Statuses = append(e.res.Math.Statuses, follow.Status)
		ct := responseContentType(follow)
		mdl := omnislash.StructureMDLShift([]byte(resp.Body), []byte(follow.Body), ct)
		jsd := omnislash.JSDTokens([]byte(resp.Body), []byte(follow.Body))
		e.addFinding(Finding{Kind: "validation_schema_shift", Confidence: ConfidenceMedium,
			Detail:   fmt.Sprintf("adding %d disclosed fields changed the response (MDL/JSD %.3f)", len(hints), math.Max(mdl, jsd)),
			Response: follow.Seq})
		e.res.RawPair = &RawPair{Clean: string(first), Mutated: string(second), Minimal: string(second), Mutation: "schema-miner"}
	}
	return e.finish(), nil
}

func (p *SchemaMinerProbe) render(target Target, method, path string) []byte {
	headers := baseProbeHeaders(target)
	headers = appendTargetHeaders(headers, target)
	if p.OOB {
		headers = append(headers, OOBHeaders(target, path, "schema", "")...)
	}
	raw, err := render(requestSpec{Method: method, Path: path, Headers: headers})
	if err != nil {
		return []byte(method + " " + path + " HTTP/1.1\r\n\r\n")
	}
	return raw
}

func baseProbeHeaders(target Target) []rawhttp.Header {
	return []rawhttp.Header{
		{Key: "Host", Value: target.HostHeader()},
		{Key: "User-Agent", Value: "omnislash-probe/1"},
		{Key: "Accept", Value: "*/*"},
		{Key: "Connection", Value: "close"},
	}
}

// appendQuery adds a raw query string without decoding the existing path.
func appendQuery(path, query string) string {
	if query == "" {
		return path
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + query
}
