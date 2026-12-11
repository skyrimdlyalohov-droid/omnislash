package omnislash

import (
	"math"
	"testing"
)

func TestConditionalCodeLengthUsesBaselineDictionary(t *testing.T) {
	base := []byte(`{"admin_panel":true,"items":[{"name":"a"},{"name":"b"}]}`)
	cond := ConditionalCodeLength(base, base)
	plain := unconditionalCodeLength(base)
	if cond <= 0 || plain <= 0 {
		t.Fatalf("code lengths = %d/%d", cond, plain)
	}
	if cond >= plain {
		t.Fatalf("matching dictionary did not shorten the message: cond=%d plain=%d", cond, plain)
	}
	if got := ConditionalCodeLength(base, []byte("")); got <= 0 {
		t.Fatalf("empty dictionary code length = %d", got)
	}
}

func TestStructureMDLSuppressesVolatileValues(t *testing.T) {
	const contentType = "application/json"
	base := []byte(`{"admin_panel":true,"token":"AAAA","ts":100,"items":[{"name":"a"}]}`)
	rotated := []byte(`{"admin_panel":true,"token":"BBBB","ts":999,"items":[{"name":"b"}]}`)
	mdl := MDLShift(base, rotated, contentType)
	jsd := JSDTokens(base, rotated)
	if math.Abs(mdl) > 1e-9 || math.Abs(jsd) > 1e-9 {
		t.Fatalf("rotating token/timestamp shifted structure: mdl=%.3f jsd=%.3f", mdl, jsd)
	}
	if got := StructureMDLShift(base, rotated, contentType); got > 0.01 {
		t.Fatalf("combined structural shift = %.3f, want ~0", got)
	}
}

func TestStructureMDLDetectsNewKeyAndTokenDistribution(t *testing.T) {
	const contentType = "application/json"
	base := []byte(`{"admin_panel":true,"items":[{"name":"a"}]}`)
	changed := []byte(`{"admin_panel":true,"secret":"new","items":[{"name":"a"}]}`)
	if got := JSDTokens(base, changed); got <= 0 {
		t.Fatalf("new JSON key produced no JSD: %.3f", got)
	}
	if got := StructureMDLShift(base, changed, contentType); got <= 0 {
		t.Fatalf("new JSON key produced no MDL/JSD shift: %.3f", got)
	}
	if got := JSDTokens(changed, base); math.Abs(got-JSDTokens(base, changed)) > 1e-12 {
		t.Fatal("JSDTokens is not symmetric")
	}
	if got := JSDTokens([]byte("plain 12345"), []byte("plain 98765")); got != 0 {
		t.Fatalf("masked dynamic text should not invent structure: %.3f", got)
	}
	if got := JSDTokens([]byte("plain text"), []byte("other text")); got <= 0 {
		t.Fatalf("different text tokens produced no JSD: %.3f", got)
	}
}

func TestMDLComparatorFixedDictionaryAndHiddenKey(t *testing.T) {
	base := []byte(`{"admin_panel":true,"token":"AAAA","ts":100,"items":[{"name":"a"}]}`)
	c := NewMDLComparator(base, []byte(`{"admin_panel":true,"token":"BBBB","ts":101,"items":[{"name":"b"}]}`))
	if c.DictionarySize() == 0 || c.DictionarySize() > 32<<10 {
		t.Fatalf("dictionary size = %d, want 1..32768", c.DictionarySize())
	}
	rotated := []byte(`{"admin_panel":true,"token":"CCCC","ts":999,"items":[{"name":"c"}]}`)
	if got := c.Shift(rotated); got > 0.01 {
		t.Fatalf("rotated values changed MDL = %.3f", got)
	}
	hidden := []byte(`{"admin_panel":true,"secret":"new","token":"CCCC","ts":999,"items":[{"name":"c"}]}`)
	if mdl := c.Shift(hidden); mdl <= 0 {
		t.Fatalf("one hidden JSON key produced no MDL shift: %.3f (cond=%.3f rotated=%s hidden=%s)", mdl,
			c.ConditionalBitsPerByte(hidden), mdlMessage(rotated), mdlMessage(hidden))
	}
	if jsd := JSDTokens(rotated, hidden); jsd <= 0 {
		t.Fatalf("one hidden JSON key produced no JSD: %.3f", jsd)
	}
	if bits := c.ConditionalBitsPerByte(hidden); bits <= 0 {
		t.Fatalf("conditional bits/byte = %.3f", bits)
	}
	before := c.DictionarySize()
	c.ObserveBaseline(hidden)
	if c.DictionarySize() != before {
		t.Fatal("dictionary must stay fixed after the first measurement")
	}
}

func TestJSDTokensIncludesHeaderNamesButNotValues(t *testing.T) {
	base := []byte("HTTP/1.1 200 OK\r\nServer: edge-a\r\nX-Cache: HIT\r\n\r\n{}")
	rotated := []byte("HTTP/1.1 200 OK\r\nServer: edge-b\r\nX-Cache: MISS\r\n\r\n{}")
	if got := JSDTokens(base, rotated); got != 0 {
		t.Fatalf("header values must not move JSD: %.3f", got)
	}
	changed := []byte("HTTP/1.1 200 OK\r\nServer: edge-a\r\nVia: proxy-1\r\n\r\n{}")
	if got := JSDTokens(base, changed); got <= 0 {
		t.Fatalf("new header name produced no JSD: %.3f", got)
	}
}

func TestJSDTokenSetsBoundsAndVolatileHeaders(t *testing.T) {
	stable := []string{"x-forwarded-host", "x-forwarded-proto", "date", "set-cookie"}
	rotated := []string{"x-forwarded-host", "x-forwarded-proto", "date", "set-cookie"}
	if got := JSDTokenSets(stable, rotated); got != 0 {
		t.Fatalf("identical tokens JSD = %.3f", got)
	}
	changed := []string{"x-forwarded-host", "x-original-url", "date", "set-cookie"}
	if got := JSDTokenSets(stable, changed); got <= 0 || got > 1 {
		t.Fatalf("changed header tokens JSD = %.3f, want (0,1]", got)
	}
	if got := JSDTokenSets(nil, changed); got != 0 {
		t.Fatalf("empty side JSD = %.3f", got)
	}
}
