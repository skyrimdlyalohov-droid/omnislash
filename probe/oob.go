package probe

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"

	rawhttp "github.com/projectdiscovery/rawhttp/client"
)

// OMNI_OOB_HOST is the operator-supplied collision domain. The daemon never
// dials it: the value is only embedded in headers so an out-of-band resolver
// can report which hop used it.
const OOBHostEnv = "OMNI_OOB_HOST"

// OOBHost returns a normalized collision domain, or "" when the detector is
// disabled. A scheme, path, port or userinfo in the variable is rejected rather
// than silently changed: a malformed host would produce an unattributable hit.
func OOBHost() string {
	host := strings.TrimSpace(os.Getenv(OOBHostEnv))
	if host == "" {
		return ""
	}
	if strings.ContainsAny(host, "/:@?#\\ \t\r\n") {
		return ""
	}
	host = strings.Trim(host, ".")
	if len(host) < 4 || len(host) > 253 {
		return ""
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return ""
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return ""
			}
		}
	}
	return strings.ToLower(host)
}

// OOBDomain builds <route_hash>.<tag>.<oob_host>. The route hash binds a hit to
// the exact path that produced it, and the tag separates simultaneous probes.
// Both are canonicalized so the same input always yields the same subdomain.
func OOBDomain(route, tag, host string) string {
	if host == "" {
		host = OOBHost()
	}
	if host == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(route))
	routeHash := hex.EncodeToString(sum[:])[:12]
	label := sanitizeOOBLabel(tag)
	if label == "" {
		label = "x"
	}
	return routeHash + "." + label + "." + host
}

func sanitizeOOBLabel(tag string) string {
	var b strings.Builder
	for i := 0; i < len(tag) && b.Len() < 24; i++ {
		c := tag[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('x')
	}
	out := strings.ToLower(b.String())
	return strings.Trim(out, "-")
}

// OOBHeaders returns the routing-injection headers for one unique domain. The
// target's own capsule headers are never overwritten: a caller that supplies a
// conflicting header keeps its value, which prevents an OOB probe from
// destroying the authenticated session it is testing.
func OOBHeaders(target Target, route, tag, host string) []rawhttp.Header {
	domain := OOBDomain(route, tag, host)
	if domain == "" {
		return nil
	}
	configured := make(map[string]bool, len(target.Headers))
	for _, h := range target.Headers {
		configured[strings.ToLower(strings.TrimSpace(h.Key))] = true
	}
	candidates := []rawhttp.Header{
		{Key: "X-Forwarded-Host", Value: domain},
		{Key: "Forwarded", Value: "for=1.1.1.1;proto=https;host=" + domain},
		{Key: "X-Original-URL", Value: "https://" + domain + "/"},
		{Key: "X-Rewrite-URL", Value: "https://" + domain + "/"},
		{Key: "Referer", Value: "https://" + domain + "/"},
	}
	out := make([]rawhttp.Header, 0, len(candidates))
	for _, h := range candidates {
		if configured[strings.ToLower(h.Key)] {
			continue
		}
		out = append(out, h)
	}
	return out
}

// AppendOOBToSmuggled inserts the OOB routing headers into a raw HTTP/1.1
// request that is about to be smuggled. It edits the header block in place and
// leaves the body byte-identical. If the request already names one of the
// headers, it is left alone so the smuggled request stays well-formed.
func AppendOOBToSmuggled(raw []byte, domain string) []byte {
	if domain == "" || len(raw) == 0 {
		return raw
	}
	at := bytes.Index(raw, []byte("\r\n\r\n"))
	if at < 0 {
		return raw
	}
	head := string(raw[:at])
	body := raw[at+4:]
	for _, name := range []string{"x-forwarded-host:", "forwarded:", "x-original-url:", "x-rewrite-url:", "referer:"} {
		for _, line := range strings.Split(head, "\r\n") {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), name) {
				return raw
			}
		}
	}
	insert := "X-Forwarded-Host: " + domain + "\r\n" +
		"X-Original-URL: https://" + domain + "/\r\n" +
		"Referer: https://" + domain + "/\r\n"
	out := make([]byte, 0, len(raw)+len(insert))
	out = append(out, head...)
	out = append(out, '\r', '\n')
	out = append(out, []byte(insert)...)
	out = append(out, '\r', '\n')
	out = append(out, body...)
	return out
}
