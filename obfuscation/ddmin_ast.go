package obfuscation

import (
	"bytes"
	"strings"
)

// RequestAST is the structured view of one HTTP request used by syntactic
// delta debugging. RequestLine is immutable; the remaining atoms are the units
// a Zeller ddmin pass may discard while the caller's reproduction predicate
// still holds. Keeping FramingMeta separate from ordinary headers lets the
// minimizer preserve CL/TE disagreements without guessing their syntax.
type RequestAST struct {
	RequestLine []byte
	Headers     []PayloadAtom
	FramingMeta []PayloadAtom
	BodyChunks  []PayloadAtom
	// order preserves the original head interleaving; trailingCRLF preserves
	// the terminal CRLF of chunked bodies. Both are metadata, not new atoms.
	order              []atomRef
	trailingBlankLines int
}

// PayloadAtom is one removable (or immutable) part of a request. Raw is kept
// verbatim so the minimized result is byte-identical to what Caido Replay sees.
type PayloadAtom struct {
	Kind string
	Raw  []byte
}

// ParseRequestAST splits a raw request into line-shaped atoms. It accepts both
// CRLF and LF input and renders CRLF on output.
func ParseRequestAST(raw []byte) RequestAST {
	lines := bytes.Split(raw, []byte("\n"))
	ast := RequestAST{}
	inBody := false
	for i, line := range lines {
		line = bytes.TrimSuffix(line, []byte("\r"))
		if i == 0 {
			ast.RequestLine = append([]byte(nil), line...)
			continue
		}
		if !inBody && len(line) == 0 {
			inBody = true
			continue
		}
		atom := PayloadAtom{Raw: append([]byte(nil), line...)}
		if inBody {
			if len(line) > 0 {
				atom.Kind = "body"
				ast.BodyChunks = append(ast.BodyChunks, atom)
			} else {
				ast.trailingBlankLines++
			}
			continue
		}
		lower := strings.ToLower(string(line))
		if strings.HasPrefix(lower, "content-length:") || strings.HasPrefix(lower, "transfer-encoding:") {
			atom.Kind = "framing"
			ast.FramingMeta = append(ast.FramingMeta, atom)
			ast.order = append(ast.order, atomRef{1, len(ast.FramingMeta) - 1})
		} else {
			atom.Kind = "header"
			ast.Headers = append(ast.Headers, atom)
			ast.order = append(ast.order, atomRef{0, len(ast.Headers) - 1})
		}
	}
	return ast
}

// Render rebuilds the exact request bytes from the AST.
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
	for i, atom := range a.BodyChunks {
		if i > 0 {
			out.WriteString("\r\n")
		}
		out.Write(atom.Raw)
	}
	for i := 0; i < a.trailingBlankLines; i++ {
		out.WriteString("\r\n")
	}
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
	return len(a.Headers) + len(a.FramingMeta) + len(a.BodyChunks)
}

func (a RequestAST) refs() []atomRef {
	refs := make([]atomRef, 0, a.atomCount())
	for i := range a.Headers {
		refs = append(refs, atomRef{0, i})
	}
	for i := range a.FramingMeta {
		refs = append(refs, atomRef{1, i})
	}
	for i := range a.BodyChunks {
		refs = append(refs, atomRef{2, i})
	}
	return refs
}

func (a RequestAST) without(drop map[atomRef]bool) RequestAST {
	out := RequestAST{RequestLine: append([]byte(nil), a.RequestLine...), trailingBlankLines: a.trailingBlankLines}
	remap := make(map[atomRef]atomRef)
	copySection := func(section int, source []PayloadAtom, target *[]PayloadAtom) {
		for i, atom := range source {
			old := atomRef{section, i}
			if drop[old] {
				continue
			}
			remap[old] = atomRef{section, len(*target)}
			*target = append(*target, atom)
		}
	}
	copySection(0, a.Headers, &out.Headers)
	copySection(1, a.FramingMeta, &out.FramingMeta)
	copySection(2, a.BodyChunks, &out.BodyChunks)
	for _, ref := range a.order {
		if kept, ok := remap[ref]; ok {
			out.order = append(out.order, kept)
		}
	}
	return out
}

// MinimizeASTPayload applies ddmin to the removable atoms. The predicate must
// report whether a candidate still reproduces the anomaly; the request line is
// never removed. Each successful pass discards a whole subset, giving O(log n)
// probes instead of the O(n) greedy removals of a naive minimizer.
func MinimizeASTPayload(ast RequestAST, preserves func(RequestAST) bool) RequestAST {
	if preserves == nil {
		return ast
	}
	refs := ast.refs()
	// Work on a compact candidate list so removed atoms cannot be reconsidered.
	active := append([]atomRef(nil), refs...)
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
				if !preserves(ast.without(drop)) {
					continue
				}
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
				// No subset at any granularity preserves the predicate: the
				// current atom set is irreducible.
				break outer
			}
			granularity *= 2
			if granularity > len(active) {
				granularity = len(active)
			}
		}
	}
	drop := make(map[atomRef]bool, len(refs)-len(active))
	kept := make(map[atomRef]bool, len(active))
	for _, ref := range active {
		kept[ref] = true
	}
	for _, ref := range refs {
		if !kept[ref] {
			drop[ref] = true
		}
	}
	return ast.without(drop)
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

// HasFramingConflict reports whether the AST still carries both major framing
// declarations. It is the default reproduction invariant for differential-fuzz
// anomalies: dropping either declaration would change the tested ambiguity.
func HasFramingConflict(ast RequestAST) bool {
	hasCL, hasTE := false, false
	for _, atom := range ast.FramingMeta {
		lower := strings.ToLower(string(atom.Raw))
		if strings.HasPrefix(lower, "content-length:") {
			hasCL = true
		}
		if strings.HasPrefix(lower, "transfer-encoding:") {
			hasTE = true
		}
	}
	return hasCL && hasTE
}
