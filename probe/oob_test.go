package probe

import (
	"strings"
	"testing"
)

func TestOOBHostNormalization(t *testing.T) {
	t.Setenv(OOBHostEnv, "  OOB.Example.COM.  ")
	if got := OOBHost(); got != "oob.example.com" {
		t.Fatalf("OOBHost() = %q", got)
	}
	for _, bad := range []string{"", "https://oob.example.com/x", "oob.example.com:8080", "-bad.example.com", "a..example.com"} {
		t.Setenv(OOBHostEnv, bad)
		if got := OOBHost(); got != "" {
			t.Fatalf("OOBHost(%q) = %q, want empty", bad, got)
		}
	}
}

func TestOOBDomainDeterministic(t *testing.T) {
	const host = "oob.example.com"
	a := OOBDomain("/internal/metrics", "wcd|css", host)
	b := OOBDomain("/internal/metrics", "wcd|css", host)
	if a != b {
		t.Fatalf("non-deterministic domain %q vs %q", a, b)
	}
	if !strings.HasSuffix(a, "."+host) {
		t.Fatalf("domain %q does not end with %q", a, host)
	}
	parts := strings.Split(a, ".")
	if len(parts) != 2+len(strings.Split(host, ".")) || len(parts[0]) != 12 || parts[1] != "wcdxcss" {
		t.Fatalf("unexpected domain shape %q", a)
	}
	if OOBDomain("/pay", "idor", host) == a {
		t.Fatal("different routes produced the same subdomain")
	}
	if OOBDomain("/pay", "idor", "") != "" {
		t.Fatal("disabled detector produced a domain")
	}
}

func TestOOBHeadersRespectCapsules(t *testing.T) {
	t.Setenv(OOBHostEnv, "oob.example.com")
	target := Target{Headers: []Header{{Key: "Referer", Value: "https://authorized.example/"}}}
	headers := OOBHeaders(target, "/pay", "idor", "")
	names := map[string]string{}
	for _, h := range headers {
		names[strings.ToLower(h.Key)] = h.Value
	}
	for _, key := range []string{"x-forwarded-host", "forwarded", "x-original-url", "x-rewrite-url"} {
		if !strings.Contains(names[key], "oob.example.com") {
			t.Fatalf("header %s missing OOB domain: %v", key, names)
		}
	}
	if _, exists := names["referer"]; exists {
		t.Fatal("capsule Referer header was overwritten")
	}
}

func TestAppendOOBToSmuggled(t *testing.T) {
	raw := []byte("POST /x HTTP/1.1\r\nHost: target\r\nContent-Length: 4\r\n\r\nabcd")
	domain := "abc123.wcd.oob.example.com"
	out := AppendOOBToSmuggled(raw, domain)
	if !strings.Contains(string(out), "X-Forwarded-Host: "+domain) {
		t.Fatalf("OOB headers missing: %q", out)
	}
	if !strings.HasSuffix(string(out), "\r\n\r\nabcd") {
		t.Fatalf("body changed: %q", out)
	}
	if strings.Count(string(out), "\r\n\r\n") != 1 {
		t.Fatal("header terminator duplicated")
	}
	if got := AppendOOBToSmuggled([]byte("X-Forwarded-Host: old\r\n\r\n"), domain); string(got) != "X-Forwarded-Host: old\r\n\r\n" {
		t.Fatalf("existing header was rewritten: %q", got)
	}
}
