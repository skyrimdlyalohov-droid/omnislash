package probe

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/net/html"
)

var (
	h3UUIDRe   = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	h3HexRe    = regexp.MustCompile(`(?i)\b[0-9a-f]{16,}\b`)
	h3LongTok  = regexp.MustCompile(`\b[A-Za-z0-9_-]{20,}\b`)
	h3DigitRun = regexp.MustCompile(`\d{4,}`)
)

// normalizeH3Response returns a value-free comparison key: the status, the
// media-type family and a body skeleton that ignores nonces, CSRF tokens and
// timestamps. Exact body equality is never used: a safe origin with a dynamic
// HTML page must compare equal to itself.
func normalizeH3Response(r *H3Response) string {
	if r == nil {
		return ""
	}
	ct := strings.ToLower(H3HeaderValue(r.Headers, "content-type"))
	return fmt.Sprintf("%d|%s|%s", r.Status, h3MediaFamily(ct), normalizeH3Body(r.Body, ct))
}

func h3MediaFamily(ct string) string {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.TrimSpace(ct)
}

func normalizeH3Body(body []byte, contentType string) string {
	text := strings.TrimSpace(string(body))
	if text == "" {
		return "#empty"
	}
	if strings.Contains(contentType, "json") || strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		var value any
		if err := json.Unmarshal([]byte(text), &value); err == nil {
			return "json:" + jsonSkeleton(value)
		}
	}
	if strings.Contains(contentType, "html") || strings.Contains(text, "<html") ||
		strings.Contains(text, "<body") || strings.Contains(text, "<div") {
		if node, err := html.Parse(strings.NewReader(text)); err == nil {
			var b strings.Builder
			htmlSkeleton(node, &b)
			return "html:" + b.String()
		}
	}
	return "text:" + genericSkeleton(text)
}

// h3LooksTruncated reports an explicit truncation signal for a same-status
// response. It deliberately ignores body length alone: a dynamic page can grow
// or shrink by hundreds of bytes without any desync.
func h3LooksTruncated(baseline, victim *H3Response) bool {
	if baseline == nil || victim == nil || victim.Status != baseline.Status {
		return false
	}
	if len(victim.Body) == 0 && len(baseline.Body) > 0 {
		return true
	}
	ct := h3MediaFamily(strings.ToLower(H3HeaderValue(baseline.Headers, "content-type")))
	base := strings.ToLower(string(baseline.Body))
	got := strings.ToLower(string(victim.Body))
	if strings.Contains(ct, "html") || strings.Contains(base, "<html") || strings.Contains(base, "<body") {
		if strings.Contains(base, "</html>") && !strings.Contains(got, "</html>") {
			return true
		}
		if strings.Contains(base, "</body>") && !strings.Contains(got, "</body>") {
			return true
		}
	}
	if strings.Contains(ct, "json") || strings.HasPrefix(strings.TrimSpace(string(baseline.Body)), "{") {
		var a, b any
		if json.Unmarshal(baseline.Body, &a) == nil && json.Unmarshal(victim.Body, &b) != nil {
			return true
		}
	}
	return false
}

func jsonSkeleton(v any) string {
	switch value := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		var b strings.Builder
		b.WriteString("{")
		for i, key := range keys {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(key)
			b.WriteString(":")
			b.WriteString(jsonSkeleton(value[key]))
		}
		b.WriteString("}")
		return b.String()
	case []any:
		var b strings.Builder
		b.WriteString("[")
		for i, item := range value {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(jsonSkeleton(item))
		}
		b.WriteString("]")
		return b.String()
	default:
		return "v"
	}
}

func htmlSkeleton(node *html.Node, b *strings.Builder) {
	switch node.Type {
	case html.ElementNode:
		attrs := make([]string, 0, len(node.Attr))
		for _, attr := range node.Attr {
			attrs = append(attrs, strings.ToLower(attr.Key))
		}
		sort.Strings(attrs)
		fmt.Fprintf(b, "<%s %s>", strings.ToLower(node.Data), strings.Join(attrs, ","))
	case html.TextNode:
		if strings.TrimSpace(node.Data) != "" {
			b.WriteString("#text;")
		}
	case html.CommentNode:
		b.WriteString("#comment;")
	case html.DoctypeNode:
		b.WriteString("#doctype;")
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		htmlSkeleton(child, b)
	}
}

func genericSkeleton(text string) string {
	s := h3UUIDRe.ReplaceAllString(text, "#uuid")
	s = h3HexRe.ReplaceAllString(s, "#hex")
	s = h3LongTok.ReplaceAllString(s, "#token")
	s = h3DigitRun.ReplaceAllString(s, "#num")
	return s
}

func h3IsWAFStatus(status int) bool {
	return status == 403 || status == 429
}

func h3SameMediaFamily(a, b *H3Response) bool {
	if a == nil || b == nil {
		return false
	}
	left := h3MediaFamily(strings.ToLower(H3HeaderValue(a.Headers, "content-type")))
	right := h3MediaFamily(strings.ToLower(H3HeaderValue(b.Headers, "content-type")))
	return left == right
}

func h3IsShiftStatus(status int) bool {
	switch status {
	case 400, 404, 405, 421, 431, 501:
		return true
	default:
		return false
	}
}
