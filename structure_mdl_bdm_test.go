package omnislash

import (
	"strings"
	"testing"
)

func TestBDMScoreSeparatesDeterministicHeaderFromRandomToken(t *testing.T) {
	// A deterministic parser/status fragment: repeated tokens and short codes.
	deterministic := strings.Repeat("x-parser-status: 200 OK; stage=parse; ", 2)
	// A hash-looking fragment of exactly the same length with unique blocks.
	random := make([]byte, len(deterministic))
	state := uint64(0x9e3779b97f4a7c15)
	for i := range random {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		random[i] = byte(state >> 24)
	}
	deterministicScore := BDMScore([]byte(deterministic))
	randomScore := BDMScore(random)
	if deterministicScore <= 0 || randomScore <= 0 {
		t.Fatalf("unexpected scores: deterministic=%.4f random=%.4f", deterministicScore, randomScore)
	}
	if randomScore <= deterministicScore {
		t.Fatalf("random token must be more complex: deterministic=%.4f random=%.4f", deterministicScore, randomScore)
	}
	if randomScore-deterministicScore < 0.05 {
		t.Fatalf("BDM contrast too weak: deterministic=%.4f random=%.4f", deterministicScore, randomScore)
	}
}

func TestMDLComparatorBDMScoreShortFragments(t *testing.T) {
	c := NewMDLComparator([]byte("HTTP/1.1 200 OK"))
	if got := c.BDMScore([]byte("x-error: parser-reject; code=400; stage=header; x-error: parser-reject")); got <= 0 || got >= 1 {
		t.Fatalf("short deterministic fragment score out of range: %.4f", got)
	}
	if got := c.BDMScore([]byte{0x9f, 0x3c, 0x21, 0xab, 0x7d, 0x0e, 0x48, 0x56, 0x1b, 0x92, 0xfa, 0x47, 0xde, 0x60, 0x31, 0x15, 0x88, 0x0d, 0x4c, 0x71, 0x2f, 0xa9, 0xe3, 0x05, 0xb7, 0x6a, 0xd1, 0x39, 0x42, 0x8e, 0xf0, 0x27}); got <= 0 || got > 1 {
		t.Fatalf("short random fragment score out of range: %.4f", got)
	}
	if got := c.BDMScore(nil); got != 0 {
		t.Fatalf("empty fragment must score zero, got %.4f", got)
	}
	var nilComparator *MDLComparator
	if got := nilComparator.BDMScore([]byte("abc")); got != 0 {
		t.Fatalf("nil comparator must score zero, got %.4f", got)
	}
}
