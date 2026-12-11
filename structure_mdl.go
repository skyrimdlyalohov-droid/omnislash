package omnislash

import (
	"bytes"
	"compress/flate"
	"math"
	"regexp"
	"sort"
	"strings"
)

// MDL / Jensen-Shannon layer on top of the value-free skeleton in structure.go.
//
// StructuralShift compares token *sets*. That is robust to rotating CSRF and
// timestamps but blind to a changed multiplicity or ordering of the same
// tokens, which is exactly what a confused-deputy or cache-key bug can produce.
// Here the skeleton is treated as a message and the baseline skeleton as a
// flate dictionary: L(sample | baseline) is measured directly, and the excess
// over L(sample | sample) is the conditional description-length penalty. A
// symmetric Jensen-Shannon divergence over structural tokens (including
// header names) adds a bounded 0..1 distributional metric. Neither estimator
// reads token values, so volatile values cannot create a false positive.

const (
	maxMDLBytes     = 8 << 10  // same bound as the NCD path in deception.go
	maxMDLDictBytes = 32 << 10 // flate dictionary window ceiling
)

// ConditionalCodeLength returns the deflate bit length of sample when the
// decoder is pre-seeded with dict. flate.NewWriterDict keeps the dictionary
// out of the stream, which makes this a direct measurement of conditional
// description length instead of zlib's self-contained stream size.
func ConditionalCodeLength(sample, dict []byte) int {
	sample = boundedBytes(sample)
	dict = boundedBytes(dict)
	var buf bytes.Buffer
	zw, err := flate.NewWriterDict(&buf, flate.BestCompression, dict)
	if err != nil {
		return 0
	}
	_, _ = zw.Write(sample)
	_ = zw.Close()
	return buf.Len() * 8
}

func boundedBytes(b []byte) []byte {
	if len(b) > maxMDLBytes {
		return b[:maxMDLBytes]
	}
	return b
}

func unconditionalCodeLength(sample []byte) int {
	var buf bytes.Buffer
	zw, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return 0
	}
	_, _ = zw.Write(boundedBytes(sample))
	_ = zw.Close()
	return buf.Len() * 8
}

func structureSkeleton(body []byte, contentType string) []byte {
	profile := AnalyzeStructure(body, contentType)
	if !profile.HasTokens() {
		return nil
	}
	return []byte(profile.Skeleton)
}

// MDLShift measures how much longer the sample skeleton becomes when it is
// encoded with the baseline as dictionary rather than with its own skeleton.
// Identical structures give 0; a newly introduced tag/key grows the excess.
func MDLShift(base, sample []byte, contentType string) float64 {
	baseSkeleton := structureSkeleton(base, contentType)
	sampleSkeleton := structureSkeleton(sample, contentType)
	if len(sampleSkeleton) == 0 {
		return 0
	}
	self := ConditionalCodeLength(sampleSkeleton, sampleSkeleton)
	if self <= 0 {
		return 0
	}
	cond := ConditionalCodeLength(sampleSkeleton, baseSkeleton)
	shift := float64(cond-self) / float64(self)
	return clampUnit(shift)
}

// MDLComparator is the endpoint-scoped minimum-description-length model. It
// freezes a dictionary of baseline skeletons (at most 32 KiB, the flate window
// ceiling) and reports the conditional description length of a new response in
// bits/byte. Volatile values never enter the dictionary because only the
// value-free skeleton is stored.
type MDLComparator struct {
	dict        []byte
	baselines   [][]byte
	baselineBPB float64
	frozen      bool
}

// NewMDLComparator builds a comparator from one or more baseline responses.
func NewMDLComparator(baselines ...[]byte) *MDLComparator {
	c := &MDLComparator{}
	for _, body := range baselines {
		c.ObserveBaseline(body)
	}
	return c
}

// ObserveBaseline extends the dictionary while the comparator is still being
// trained. Calls after the first measurement are ignored so the model stays
// fixed for the lifetime of a differential-fuzz run.
func (c *MDLComparator) ObserveBaseline(body []byte) {
	if c == nil || c.frozen {
		return
	}
	skeleton := mdlMessage(body)
	if len(skeleton) == 0 {
		return
	}
	room := maxMDLDictBytes - len(c.dict)
	if room <= 0 {
		return
	}
	if len(skeleton) > room {
		skeleton = skeleton[:room]
	}
	if len(c.dict) > 0 {
		c.dict = append(c.dict, '\n')
		// Keep the total at or below the flate window.
		if len(c.dict) > maxMDLDictBytes {
			c.dict = c.dict[:maxMDLDictBytes]
		}
	}
	c.dict = append(c.dict, skeleton...)
	c.baselines = append(c.baselines, append([]byte(nil), skeleton...))
}

// freeze fixes the dictionary and records the in-control bits/byte of the
// baseline skeletons under that same dictionary. This is the yardstick for
// detecting a newly introduced token: self-compression is not, because a
// short novel skeleton can compress better than the dictionary itself.
func (c *MDLComparator) freeze() {
	if c == nil || c.frozen {
		return
	}
	c.frozen = true
	total := 0.0
	for _, message := range c.baselines {
		total += bitsPerByte(message, c.dict)
	}
	if len(c.baselines) > 0 {
		c.baselineBPB = total / float64(len(c.baselines))
	}
}

func bitsPerByte(message, dict []byte) float64 {
	if len(message) == 0 {
		return 0
	}
	var buf bytes.Buffer
	zw, err := flate.NewWriterDict(&buf, flate.BestCompression, dict)
	if err != nil {
		return 0
	}
	_, _ = zw.Write(message)
	_ = zw.Close()
	return float64(buf.Len()*8) / float64(len(message))
}

var (
	textUUIDPattern = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	textHexPattern  = regexp.MustCompile(`(?i)\b[0-9a-f]{16,}\b`)
	textNumPattern  = regexp.MustCompile(`\b\d+\b`)
	textWordPattern = regexp.MustCompile(`[A-Za-z][A-Za-z0-9_]{2,63}`)
)

// maskDynamicText removes per-request values from a plain-text body before
// MDL/NCD/JSD. It is deliberately applied only when structureKind says the
// body has no JSON/HTML skeleton; JSON values are already ignored by
// AnalyzeStructure, and binary bodies must not be rewritten.
func maskDynamicText(body []byte) []byte {
	out := textUUIDPattern.ReplaceAll(body, []byte("{uuid}"))
	out = textHexPattern.ReplaceAll(out, []byte("{hex}"))
	out = textNumPattern.ReplaceAll(out, []byte("{num}"))
	return out
}

// mdlMessage strips volatile values when the body has a structural skeleton;
// plain-text bodies are masked instead of being used raw.
func mdlMessage(body []byte) []byte {
	if len(body) > maxMDLDictBytes {
		body = body[:maxMDLDictBytes]
	}
	if profile := AnalyzeStructure(body, ""); profile.HasTokens() {
		return []byte(profile.Skeleton)
	}
	if structureKind(body, "") == "text" {
		return maskDynamicText(body)
	}
	return body
}

// ConditionalBitsPerByte returns L(Y | D_base) / |Y| using flate with the
// frozen dictionary. Lower values mean the response is explainable by the
// baseline structure.
func (c *MDLComparator) ConditionalBitsPerByte(sample []byte) float64 {
	if c == nil {
		return 0
	}
	c.freeze()
	message := mdlMessage(sample)
	if len(message) == 0 {
		return 0
	}
	return bitsPerByte(message, c.dict)
}

// Shift compares the dictionary-conditioned code length with the sample's own
// self-code length. It is 0 when the baseline already explains the structure
// and approaches 1 when a new token/ordering must be described from scratch.
func (c *MDLComparator) Shift(sample []byte) float64 {
	if c == nil {
		return 0
	}
	message := mdlMessage(sample)
	if len(message) == 0 {
		return 0
	}
	cond := c.ConditionalBitsPerByte(sample)
	baseline := c.baselineBPB
	if baseline <= 0 || cond <= baseline {
		return 0
	}
	return clampUnit((cond - baseline) / baseline)
}

// DictionarySize is the number of dictionary bytes actually stored.
func (c *MDLComparator) DictionarySize() int {
	if c == nil {
		return 0
	}
	return len(c.dict)
}

func clampUnit(v float64) float64 {
	if math.IsNaN(v) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// JSDTokenSets returns sqrt(JS(P||Q)/ln 2) for two token multisets, so the
// result is in 0..1 and symmetric. A zero probability contributes zero to the
// KL terms; no pseudo-count is needed because the midpoint distribution has
// positive mass wherever either side does.
func JSDTokenSets(base, sample []string) float64 {
	if len(base) == 0 || len(sample) == 0 {
		return 0
	}
	left := make(map[string]float64, len(base))
	right := make(map[string]float64, len(sample))
	names := make(map[string]struct{}, len(base)+len(sample))
	for _, token := range base {
		token = strings.ToLower(strings.TrimSpace(token))
		if token == "" {
			continue
		}
		left[token]++
		names[token] = struct{}{}
	}
	for _, token := range sample {
		token = strings.ToLower(strings.TrimSpace(token))
		if token == "" {
			continue
		}
		right[token]++
		names[token] = struct{}{}
	}
	if len(names) == 0 {
		return 0
	}
	keys := make([]string, 0, len(names))
	for key := range names {
		keys = append(keys, key)
	}
	sort.Strings(keys) // deterministic summation order
	totalLeft, totalRight := 0.0, 0.0
	for _, key := range keys {
		totalLeft += left[key]
		totalRight += right[key]
	}
	if totalLeft == 0 || totalRight == 0 {
		return 0
	}
	var divergence float64
	for _, key := range keys {
		p := left[key] / totalLeft
		q := right[key] / totalRight
		m := (p + q) / 2
		if p > 0 {
			divergence += 0.5 * p * math.Log(p/m)
		}
		if q > 0 {
			divergence += 0.5 * q * math.Log(q/m)
		}
	}
	return clampUnit(math.Sqrt(divergence / math.Ln2))
}

// JSDTokens returns sqrt(JSD(P||Q)/ln 2) in 0..1 over value-free structural
// tokens extracted from two response bodies: HTML tag names, JSON keys and
// HTTP header names. Values (CSRF, timestamps, cookies, cache IDs) are never
// included, so rotating them cannot create a false positive.
func JSDTokens(baseBody, testBody []byte) float64 {
	baseTokens := structuralTokenNames(baseBody)
	testTokens := structuralTokenNames(testBody)
	if len(baseTokens) == 0 || len(testTokens) == 0 {
		return 0
	}
	return JSDTokenSets(baseTokens, testTokens)
}

func structuralTokenNames(body []byte) []string {
	profile := AnalyzeStructure(body, "")
	headerNames := httpHeaderNames(body)
	tokens := []string{}
	if profile.HasTokens() {
		for _, token := range strings.Split(profile.Skeleton, "|") {
			if token != "" && token != profile.Kind {
				tokens = append(tokens, token)
			}
		}
	} else if len(headerNames) == 0 && structureKind(body, "") == "text" {
		// A raw HTTP response carries header values that must never move JSD;
		// httpHeaderNames covers that case with names only.
		text := strings.ToLower(string(maskDynamicText(body)))
		seen := make(map[string]struct{})
		for _, token := range textWordPattern.FindAllString(text, 128) {
			if _, ok := seen[token]; ok {
				continue
			}
			seen[token] = struct{}{}
			tokens = append(tokens, token)
		}
	}
	tokens = append(tokens, headerNames...)
	return tokens
}

// httpHeaderNames reads only the name part of raw HTTP header lines. The body
// after the blank line and every header value are discarded.
func httpHeaderNames(body []byte) []string {
	if len(body) > maxMDLDictBytes {
		body = body[:maxMDLDictBytes]
	}
	head := body
	if idx := bytes.Index(head, []byte("\r\n\r\n")); idx >= 0 {
		head = head[:idx]
	} else if idx := bytes.Index(head, []byte("\n\n")); idx >= 0 {
		head = head[:idx]
	}
	if !bytes.Contains(head, []byte(":")) {
		return nil
	}
	names := make([]string, 0, 8)
	for _, line := range bytes.Split(head, []byte("\n")) {
		line = bytes.TrimSpace(line)
		idx := bytes.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(string(line[:idx])))
		if name == "" {
			continue
		}
		names = append(names, name)
	}
	return names
}

// StructureMDLShift combines both views: MDL catches ordering/multiplicity
// shifts of the same tokens, JSD catches a changed token distribution. Taking
// the larger keeps the detector sensitive without multiplying false alarms.
func StructureMDLShift(base, sample []byte, contentType string) float64 {
	mdl := MDLShift(base, sample, contentType)
	jsd := JSDTokens(base, sample)
	if jsd > mdl {
		return jsd
	}
	return mdl
}

// BDM (Block Decomposition Method) complements flate for short fragments such
// as response headers and 32..256-byte error bodies, where a dictionary
// compressor has too little context. Algorithmic complexity is approximated by
// the shortest run-length/periodic description of every n-bit block; repeated
// blocks pay only log2(multiplicity), so deterministic codes stay cheap while
// random tokens/hashes approach their raw bit length.
var (
	bdmK8  [1 << 8]float64
	bdmK12 [1 << 12]float64
)

func init() {
	for b := range bdmK8 {
		bdmK8[b] = blockDescriptionLength(uint64(b), 8)
	}
	for b := range bdmK12 {
		bdmK12[b] = blockDescriptionLength(uint64(b), 12)
	}
}

// blockDescriptionLength is the length in bits of the shortest description in
// a small family: literal, run-length encoding, or a repeated period. This is
// a computable upper bound on Kolmogorov complexity for these tiny blocks and
// is enough to separate structured parser codes from random byte strings.
func blockDescriptionLength(block uint64, width int) float64 {
	best := float64(width)
	// The reference machine has a 4-bit literal alphabet for printable HTTP
	// bytes; arbitrary bytes need the full 8-bit literal. This is an explicit,
	// domain-fixed code, not a learned dictionary, so the table stays stable.
	switch width {
	case 8:
		best = math.Min(best, byteLiteralCost(byte(block)))
	case 12:
		best = math.Min(best, byteLiteralCost(byte(block&0xff))+2)
	}
	// Run-length description: log2(width) to encode a run length alphabet plus
	// one bit and a length per run.
	runs := 1
	last := block & 1
	for i := 1; i < width; i++ {
		bit := (block >> uint(i)) & 1
		if bit != last {
			runs++
			last = bit
		}
	}
	rle := math.Log2(float64(width)) + float64(runs)*(1+math.Log2(float64(width)/float64(runs)))
	if rle < best {
		best = rle
	}
	// Periodic description: a shorter prefix repeated width/period times.
	for period := 1; period*2 <= width; period++ {
		if width%period != 0 {
			continue
		}
		prefix := block & ((uint64(1) << uint(period)) - 1)
		repeats := true
		for shift := period; shift < width; shift += period {
			if ((block >> uint(shift)) & ((uint64(1) << uint(period)) - 1)) != prefix {
				repeats = false
				break
			}
		}
		if repeats {
			candidate := blockDescriptionLength(prefix, period) + math.Log2(float64(width/period))
			if candidate < best {
				best = candidate
			}
		}
	}
	return best
}

// BDMScore returns a normalized 0..1 block-decomposition complexity of a short
// fragment. Higher values mean the bytes look algorithmically random; repeated
// status codes and parser markers score lower even when flate cannot help.
func BDMScore(sample []byte) float64 {
	if len(sample) == 0 {
		return 0
	}
	if len(sample) > 256 {
		sample = sample[:256]
	}
	width := 8
	if len(sample) >= 32 {
		width = 12
	}
	counts := make(map[uint64]int)
	blocks := 0
	if width == 8 {
		for _, value := range sample {
			counts[uint64(value)]++
			blocks++
		}
	} else {
		var accumulator uint64
		bits := 0
		for _, value := range sample {
			accumulator = accumulator<<8 | uint64(value)
			bits += 8
			for bits >= width {
				bits -= width
				counts[(accumulator>>uint(bits))&0xfff]++
				blocks++
			}
		}
	}
	if blocks == 0 {
		return 0
	}
	total := 0.0
	for block, count := range counts {
		weight := 0.0
		if width == 12 {
			weight = bdmK12[block]
		} else {
			weight = bdmK8[block]
		}
		total += weight + math.Log2(float64(count)+1)
	}
	return clampUnit(total / float64(blocks*width))
}

// BDMScore applies the block-decomposition estimator to the comparator path.
// It deliberately uses the raw bytes: headers and micro-bodies have no stable
// value-free skeleton, which is exactly where conditional flate is weakest.
func (c *MDLComparator) BDMScore(sample []byte) float64 {
	if c == nil {
		return 0
	}
	return BDMScore(sample)
}

func byteLiteralCost(value byte) float64 {
	if value >= 0x20 && value <= 0x7e {
		return 4
	}
	return 8
}
