package obfuscation

import (
	"bytes"
)

// RequestAST is the structured view of one HTTP request used by syntactic
// delta debugging. The request line and body are immutable: the body is kept
// as one raw byte block after the first header/body separator so chunk
// terminators, blank lines and the smuggled tail survive byte-for-byte.
type RequestAST struct {
	RequestLine []byte
	Headers     []PayloadAtom
	FramingMeta []PayloadAtom
	// BodyChunks is retained for callers that count atoms. New parsers keep it
	// empty because RawBody is the indivisible wire body.
	BodyChunks []PayloadAtom
	// RawBody is every byte after the first \r\n\r\n separator, verbatim.
	RawBody []byte
	// order preserves the original head interleaving.
	order []atomRef
}

// PayloadAtom is one removable (or pinned) part of a request. Raw is kept
// verbatim so the minimized result is byte-identical to the wire request.
type PayloadAtom struct {
	Kind string
	Raw  []byte
	// Pinned atoms are never removed by ddmin. Host, Content-Length,
	// Transfer-Encoding and the raw body are pinned because removing them
	// changes framing instead of minimizing a reproduction.
	Pinned bool
}

// ParseRequestAST splits a raw request into line-shaped header atoms and one
// indivisible raw body. It accepts CRLF and LF input and renders CRLF on
// output; body bytes are never re-split or re-joined.
func ParseRequestAST(raw []byte) RequestAST {
	ast := RequestAST{}
	head, body, ok := splitHeadBody(raw)
	if !ok {
		head = raw
		body = nil
	}
	separator := []byte("\r\n")
	if !bytes.Contains(head, separator) && bytes.Contains(head, []byte("\n")) {
		separator = []byte("\n")
	}
	lines := bytes.Split(head, separator)
	for i, line := range lines {
		line = bytes.TrimSuffix(line, []byte("\r"))
		if i == 0 {
			ast.RequestLine = cloneBytes(line)
			continue
		}
		if len(line) == 0 {
			continue
		}
		key, _, hasColon := headerKeyValue(line)
		pinned := hasColon && isPinnedHeaderKey(key)
		atom := PayloadAtom{Kind: "header", Raw: cloneBytes(line), Pinned: pinned}
		if hasColon && (bytes.EqualFold(bytes.TrimSpace(key), []byte("content-length")) ||
			bytes.EqualFold(bytes.TrimSpace(key), []byte("transfer-encoding"))) {
			atom.Kind = "framing"
			ast.FramingMeta = append(ast.FramingMeta, atom)
			ast.order = append(ast.order, atomRef{1, len(ast.FramingMeta) - 1})
			continue
		}
		ast.Headers = append(ast.Headers, atom)
		ast.order = append(ast.order, atomRef{0, len(ast.Headers) - 1})
	}
	ast.RawBody = cloneBytes(body)
	return ast
}

// splitHeadBody returns the bytes before the first header/body separator and
// every byte after it. The separator itself is not part of either slice.
func splitHeadBody(raw []byte) (head, body []byte, ok bool) {
	if at := bytes.Index(raw, []byte("\r\n\r\n")); at >= 0 {
		return raw[:at], raw[at+4:], true
	}
	if at := bytes.Index(raw, []byte("\n\n")); at >= 0 {
		return raw[:at], raw[at+2:], true
	}
	return nil, nil, false
}

func headerKeyValue(line []byte) (key, value []byte, ok bool) {
	colon := bytes.IndexByte(line, ':')
	if colon < 0 {
		return nil, nil, false
	}
	return line[:colon], line[colon+1:], true
}

func isPinnedHeaderKey(key []byte) bool {
	trimmed := bytes.TrimSpace(key)
	return bytes.EqualFold(trimmed, []byte("host")) ||
		bytes.EqualFold(trimmed, []byte("content-length")) ||
		bytes.EqualFold(trimmed, []byte("transfer-encoding"))
}

// Render rebuilds the exact request bytes: header lines in original order,
// one CRLF separator, then the untouched RawBody.
func (a RequestAST) Render() []byte {
	var out bytes.Buffer
	out.Write(a.RequestLine)
	out.WriteString("\r\n")
	order := a.order
	if len(order) == 0 {
		order = a.headRefs()
	}
	for _, ref := range order {
		if atom := a.atomAt(ref); atom != nil {
			out.Write(atom.Raw)
			out.WriteString("\r\n")
		}
	}
	out.WriteString("\r\n")
	out.Write(a.RawBody)
	return out.Bytes()
}

func (a RequestAST) headRefs() []atomRef {
	refs := make([]atomRef, 0, len(a.Headers)+len(a.FramingMeta))
	for i := range a.Headers {
		refs = append(refs, atomRef{0, i})
	}
	for i := range a.FramingMeta {
		refs = append(refs, atomRef{1, i})
	}
	return refs
}

func (a RequestAST) atomAt(ref atomRef) *PayloadAtom {
	switch ref.section {
	case 0:
		if ref.index < len(a.Headers) {
			return &a.Headers[ref.index]
		}
	case 1:
		if ref.index < len(a.FramingMeta) {
			return &a.FramingMeta[ref.index]
		}
	}
	return nil
}

type atomRef struct {
	section int
	index   int
}

func (a RequestAST) atomCount() int {
	return len(a.Headers) + len(a.FramingMeta)
}

// refs returns only removable auxiliary header atoms. Host, Content-Length,
// Transfer-Encoding and the raw body are pinned.
func (a RequestAST) refs() []atomRef {
	refs := make([]atomRef, 0, len(a.Headers))
	for i, atom := range a.Headers {
		if atom.Pinned || isPinnedHeaderKey(atom.Raw) {
			continue
		}
		refs = append(refs, atomRef{0, i})
	}
	return refs
}

func (a RequestAST) without(drop map[atomRef]bool) RequestAST {
	out := RequestAST{
		RequestLine: cloneBytes(a.RequestLine),
		RawBody:     cloneBytes(a.RawBody),
	}
	remap := make(map[atomRef]atomRef)
	copySection := func(section int, source []PayloadAtom, target *[]PayloadAtom) {
		for i, atom := range source {
			old := atomRef{section, i}
			if drop[old] && !atom.Pinned && !isPinnedHeaderKey(atom.Raw) {
				continue
			}
			remap[old] = atomRef{section, len(*target)}
			*target = append(*target, PayloadAtom{
				Kind:   atom.Kind,
				Raw:    cloneBytes(atom.Raw),
				Pinned: atom.Pinned,
			})
		}
	}
	copySection(0, a.Headers, &out.Headers)
	copySection(1, a.FramingMeta, &out.FramingMeta)
	for _, ref := range a.order {
		if kept, ok := remap[ref]; ok {
			out.order = append(out.order, kept)
		}
	}
	return out
}

// MinimizeASTPayload applies ddmin to removable auxiliary headers. The
// predicate must report whether a candidate still reproduces the anomaly; the
// request line, Host, Content-Length, Transfer-Encoding and RawBody are never
// removed. The last candidate that satisfied the predicate is always returned,
// so the ddmin invariant is never violated.
func MinimizeASTPayload(ast RequestAST, preserves func(RequestAST) bool) RequestAST {
	if preserves == nil {
		return ast
	}
	refs := ast.refs()
	if len(refs) == 0 {
		return ast
	}
	active := append([]atomRef(nil), refs...)
	lastAccepted := ast
outer:
	for len(active) > 1 {
		granularity := 2
		for granularity <= len(active) {
			chunks := partition(active, granularity)
			reduced := false
			for _, chunk := range chunks {
				drop := make(map[atomRef]bool, len(chunk))
				for _, ref := range chunk {
					drop[ref] = true
				}
				candidate := ast.without(drop)
				if !preserves(candidate) {
					continue
				}
				lastAccepted = candidate
				keep := make([]atomRef, 0, len(active)-len(chunk))
				for _, ref := range active {
					if !drop[ref] {
						keep = append(keep, ref)
					}
				}
				active = keep
				granularity -= 2
				if granularity < 2 {
					granularity = 2
				}
				reduced = true
				break
			}
			if reduced {
				continue
			}
			if granularity >= len(active) {
				break outer
			}
			granularity *= 2
			if granularity > len(active) {
				granularity = len(active)
			}
		}
	}
	if !preserves(lastAccepted) {
		return ast
	}
	return lastAccepted
}

func partition(refs []atomRef, n int) [][]atomRef {
	if n > len(refs) {
		n = len(refs)
	}
	chunks := make([][]atomRef, 0, n)
	base := len(refs) / n
	extra := len(refs) % n
	offset := 0
	for i := 0; i < n; i++ {
		size := base
		if i < extra {
			size++
		}
		chunks = append(chunks, append([]atomRef(nil), refs[offset:offset+size]...))
		offset += size
	}
	return chunks
}

func cloneBytes(in []byte) []byte {
	if len(in) == 0 {
		return nil
	}
	return append([]byte(nil), in...)
}

// HasFramingConflict reports whether the AST still carries both major framing
// declarations. Pinned framing atoms make this invariant stable under ddmin.
func HasFramingConflict(ast RequestAST) bool {
	hasCL, hasTE := false, false
	for _, atom := range ast.FramingMeta {
		lower := bytes.ToLower(atom.Raw)
		if bytes.HasPrefix(lower, []byte("content-length:")) {
			hasCL = true
		}
		if bytes.HasPrefix(lower, []byte("transfer-encoding:")) {
			hasTE = true
		}
	}
	return hasCL && hasTE
}
