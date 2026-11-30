package obfuscation

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestH2BinaryCLMismatchFrameLayout(t *testing.T) {
	smuggled := []byte("GET /admin HTTP/1.1\r\nHost: target\r\n\r\n")
	raw, err := BuildH2BinarySmuggle(H2CLMismatch, H2BinaryOptions{
		Authority: "target", DeclaredLength: 3, Smuggled: smuggled,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(raw, []byte(h2ClientPreface)) {
		t.Fatal("stream does not start with the h2 client preface")
	}
	frames, err := ParseH2Frames(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 3 {
		t.Fatalf("frames = %d, want settings + headers + data (preface is skipped)", len(frames))
	}
	if frames[0].Type != frameSettings || len(frames[0].Payload) != 0 {
		t.Fatalf("settings frame = %+v", frames[0])
	}
	if frames[1].Type != frameHeaders || frames[1].Flags != flagEndHeaders || frames[1].StreamID != 1 {
		t.Fatalf("headers frame = %+v", frames[1])
	}
	if frames[2].Type != frameData || frames[2].Flags != flagEndStream {
		t.Fatalf("data frame = %+v", frames[2])
	}
	fields, err := DecodeH2HeaderFields(frames[1].Payload)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range fields {
		got[f[0]] = f[1]
	}
	if got["content-length"] != "3" {
		t.Fatalf("content-length = %q, want 3", got["content-length"])
	}
	if got[":path"] != "/" || got[":authority"] != "target" {
		t.Fatalf("pseudo headers = %v", got)
	}
	if !bytes.HasSuffix(frames[2].Payload, smuggled) {
		t.Fatalf("DATA does not carry the smuggled HTTP/1.1 request: %q", frames[2].Payload)
	}
	if bytes.Count(frames[2].Payload, smuggled) != 1 {
		t.Fatal("smuggled request duplicated")
	}
}

func TestH2BinaryTELowercaseHeader(t *testing.T) {
	raw, err := BuildH2BinarySmuggle(H2TELowercase, H2BinaryOptions{
		Smuggled: []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	frames, err := ParseH2Frames(raw)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := DecodeH2HeaderFields(frames[1].Payload)
	if err != nil {
		t.Fatal(err)
	}
	var te string
	for _, f := range fields {
		if f[0] == "transfer-encoding" {
			te = f[1]
		}
	}
	if te != "chunked" {
		t.Fatalf("transfer-encoding = %q, want lowercase chunked", te)
	}
	payload := string(frames[2].Payload)
	if !strings.Contains(payload, "\r\n0\r\n\r\n") {
		t.Fatalf("chunked terminator missing: %q", payload)
	}
}

func TestH2BinaryPseudoHeaderCRLF(t *testing.T) {
	for _, target := range []string{"path", "authority"} {
		raw, err := BuildH2BinarySmuggle(H2PseudoCRLF, H2BinaryOptions{
			PseudoTarget: target, Tag: "canary42",
			Smuggled: []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
		})
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		frames, err := ParseH2Frames(raw)
		if err != nil {
			t.Fatal(err)
		}
		fields, err := DecodeH2HeaderFields(frames[1].Payload)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range fields {
			if f[0] == ":"+target && strings.Contains(f[1], "\r\nX-Omni-Tag: canary42\r\n") {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: CRLF injection missing from pseudo header: %v", target, fields)
		}
	}
}

func TestH2BinaryDeterministicAndRejectsBadInput(t *testing.T) {
	opts := H2BinaryOptions{Authority: "a", DeclaredLength: 2}
	a, err := BuildH2BinarySmuggle(H2CLMismatch, opts)
	if err != nil {
		t.Fatal(err)
	}
	b, err := BuildH2BinarySmuggle(H2CLMismatch, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("generator is not deterministic")
	}
	if _, err := BuildH2BinarySmuggle(H2SmuggleMode("bogus"), opts); !errors.Is(err, ErrH2SmuggleMode) {
		t.Fatalf("bogus mode error = %v", err)
	}
	if _, err := BuildH2BinarySmuggle(H2CLMismatch, H2BinaryOptions{DeclaredLength: -1}); !errors.Is(err, ErrH2SmuggleInput) {
		t.Fatalf("negative length error = %v", err)
	}
	if _, err := BuildH2BinarySmuggle(H2PseudoCRLF, H2BinaryOptions{PseudoTarget: "method"}); !errors.Is(err, ErrH2SmuggleInput) {
		t.Fatalf("bad pseudo target error = %v", err)
	}
}

func TestH2BinaryLongHPACKString(t *testing.T) {
	long := strings.Repeat("x", 300)
	raw, err := BuildH2BinarySmuggle(H2CLMismatch, H2BinaryOptions{Path: long})
	if err != nil {
		t.Fatal(err)
	}
	frames, err := ParseH2Frames(raw)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := DecodeH2HeaderFields(frames[1].Payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fields {
		if f[0] == ":path" && f[1] == long {
			return
		}
	}
	t.Fatal("long HPACK string did not round-trip")
}

func TestIsH2SmuggleModeCanonicalizes(t *testing.T) {
	for _, mode := range []string{"h2.cl", " H2.TE ", "h2.pseudo-crlf"} {
		if !IsH2SmuggleMode(mode) {
			t.Fatalf("mode %q should be accepted", mode)
		}
	}
	if IsH2SmuggleMode("h2.bogus") || IsH2SmuggleMode("") {
		t.Fatal("unknown mode was accepted")
	}
}
