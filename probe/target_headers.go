package probe

import (
	"sort"
	"strings"

	rawhttp "github.com/projectdiscovery/rawhttp/client"
)

// Reserved request headers are owned by the framing code. A capsule may name
// them by mistake; injecting a second Host or Content-Length would change the
// meaning of a smuggling probe, so they are dropped instead of duplicated.
var reservedTargetHeaders = map[string]bool{
	"host":              true,
	"content-length":    true,
	"transfer-encoding": true,
	"connection":        true,
}

// HeaderList returns a defensive copy of the target's injected headers in a
// deterministic order. It is safe to call on a zero Target.
func (t Target) HeaderList() []Header {
	if len(t.Headers) == 0 {
		return nil
	}
	out := append([]Header(nil), t.Headers...)
	sort.SliceStable(out, func(i, j int) bool {
		return strings.ToLower(out[i].Key) < strings.ToLower(out[j].Key)
	})
	return out
}

// appendTargetHeaders appends the injectable target headers to an ordered
// rawhttp header list. Reserved framing headers are skipped.
func appendTargetHeaders(headers []rawhttp.Header, target Target) []rawhttp.Header {
	for _, h := range target.HeaderList() {
		key := strings.TrimSpace(h.Key)
		if key == "" || reservedTargetHeaders[strings.ToLower(key)] {
			continue
		}
		headers = append(headers, rawhttp.Header{Key: key, Value: h.Value})
	}
	return headers
}

// targetHeaderBlock renders the injectable headers as complete CRLF lines. It
// is used by the probes that must keep byte-exact manual framing instead of
// going through rawhttp.
func targetHeaderBlock(target Target) string {
	var b strings.Builder
	for _, h := range target.HeaderList() {
		key := strings.TrimSpace(h.Key)
		if key == "" || reservedTargetHeaders[strings.ToLower(key)] {
			continue
		}
		if strings.ContainsAny(key, "\r\n") || strings.ContainsAny(h.Value, "\r\n") {
			continue
		}
		b.WriteString(key)
		b.WriteString(": ")
		b.WriteString(h.Value)
		b.WriteString("\r\n")
	}
	return b.String()
}

// HeaderBlock is the exported form of targetHeaderBlock for daemon-side
// byte-exact probes. It renders complete CRLF lines and filters reserved
// framing headers.
func (t Target) HeaderBlock() string { return targetHeaderBlock(t) }

// RedactText replaces every secret value with [REDACTED]. Short values are
// ignored so a one-character token cannot corrupt ordinary text.
func RedactText(text string, secrets []string) string {
	if text == "" || len(secrets) == 0 {
		return text
	}
	ordered := make([]string, 0, len(secrets))
	seen := make(map[string]bool, len(secrets))
	for _, secret := range secrets {
		secret = strings.TrimSpace(secret)
		if len(secret) < 4 || seen[secret] {
			continue
		}
		seen[secret] = true
		ordered = append(ordered, secret)
	}
	sort.Slice(ordered, func(i, j int) bool { return len(ordered[i]) > len(ordered[j]) })
	for _, secret := range ordered {
		text = strings.ReplaceAll(text, secret, "[REDACTED]")
	}
	return text
}

// RedactBytes is the []byte form of RedactText.
func RedactBytes(raw []byte, secrets []string) []byte {
	if len(raw) == 0 || len(secrets) == 0 {
		return raw
	}
	return []byte(RedactText(string(raw), secrets))
}

// RedactResult returns a deep-enough copy of res with every request, response
// and finding value redacted. The original Result is never mutated: solvers
// keep the real bytes, only the JSONL/export copy is sanitized.
func RedactResult(res *Result, secrets []string) *Result {
	if res == nil || len(secrets) == 0 {
		return res
	}
	cp := *res
	cp.Exchanges = append([]Exchange(nil), res.Exchanges...)
	for i := range cp.Exchanges {
		cp.Exchanges[i].Raw = RedactText(cp.Exchanges[i].Raw, secrets)
	}
	cp.Payloads = append([]string(nil), res.Payloads...)
	for i := range cp.Payloads {
		cp.Payloads[i] = RedactText(cp.Payloads[i], secrets)
	}
	cp.Responses = append([]Response(nil), res.Responses...)
	for i := range cp.Responses {
		cp.Responses[i].Raw = RedactText(cp.Responses[i].Raw, secrets)
		cp.Responses[i].Body = RedactText(cp.Responses[i].Body, secrets)
		cp.Responses[i].Reason = RedactText(cp.Responses[i].Reason, secrets)
		cp.Responses[i].Headers = append([]Header(nil), cp.Responses[i].Headers...)
		for j := range cp.Responses[i].Headers {
			cp.Responses[i].Headers[j].Value = RedactText(cp.Responses[i].Headers[j].Value, secrets)
		}
	}
	cp.Findings = append([]Finding(nil), res.Findings...)
	for i := range cp.Findings {
		cp.Findings[i].Detail = RedactText(cp.Findings[i].Detail, secrets)
	}
	if res.RawPair != nil {
		pair := *res.RawPair
		pair.Clean = RedactText(pair.Clean, secrets)
		pair.Mutated = RedactText(pair.Mutated, secrets)
		pair.Minimal = RedactText(pair.Minimal, secrets)
		cp.RawPair = &pair
	}
	return &cp
}
