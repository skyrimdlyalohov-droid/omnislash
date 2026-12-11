package probe

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

// FuzzAnalyzeStructure keeps the value-free structural analyzer total on
// arbitrary bodies and content types. It must never panic or hang on a WAF
// captcha, an invalid JSON document, or a truncated HTML page.
func FuzzAnalyzeStructure(f *testing.F) {
	f.Add([]byte(`{"status":"ok","token":"abc","items":[1,2]}`), "application/json")
	f.Add([]byte(`<html><script>captcha()</script><body>blocked</body></html>`), "text/html")
	f.Add([]byte("\x00\xff\x00{\"a\":\x00}"), "")
	f.Add([]byte(""), "text/plain")

	f.Fuzz(func(t *testing.T, body []byte, contentType string) {
		if len(contentType) > 128 {
			contentType = contentType[:128]
		}
		profile := omnislash.AnalyzeStructure(body, contentType)
		_ = profile.Kind
		_ = profile.Skeleton
		_ = profile.Fingerprint
		_ = omnislash.StructuralShift(body, body, contentType)
		_ = omnislash.StructuralDistance(profile, profile)
	})
}

// FuzzHadamardDecode exercises the compressed-sensing decoder on arbitrary
// header candidates and measurement values. The callback is deterministic and
// bounded so the fuzzer can explore malformed aliases without network I/O.
func FuzzHadamardDecode(f *testing.F) {
	f.Add([]byte("X-Forwarded-Host\x00X-Rewrite-URL"))
	f.Add([]byte("host\x00x-forwarded-host\x00fastly-host\x00x-cache-key"))
	f.Add([]byte(""))
	f.Add([]byte("\x00\x00\n\t"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 128 {
			data = data[:128]
		}
		fields := strings.FieldsFunc(string(data), func(r rune) bool {
			return r == 0 || r == '\n' || r == ','
		})
		headers := make([]string, 0, 4)
		for _, field := range fields {
			field = strings.TrimSpace(field)
			if field == "" {
				continue
			}
			headers = append(headers, field)
			if len(headers) == 4 {
				break
			}
		}
		mux := NewHadamardCacheMux(headers)
		mux.Threshold = 0.25
		mux.Signature = func(active []string) ([]float64, error) {
			signature := []float64{1, 0.5, 0.25}
			for index, header := range active {
				for pos, value := range []byte(header) {
					signature[(index+pos)%len(signature)] += float64(value%7) / 7
				}
			}
			return signature, nil
		}
		_, _ = mux.Decode()
		_ = mux.Rows()
		_ = mux.Encode(31)
		_ = mux.Encode(32)
	})
}

// FuzzScopeValidation fuzzes IP literals, allow-host strings and the private
// override. It intentionally avoids DNS: hostnames are filtered out so the
// target never depends on resolver state. The invariant is total, fail-closed
// evaluation for every accepted target.
func FuzzScopeValidation(f *testing.F) {
	f.Add("127.0.0.1:80", "127.0.0.1", true, uint16(80))
	f.Add("[::ffff:127.0.0.1]:443", "::ffff:127.0.0.1", false, uint16(443))
	f.Add("169.254.169.254:80", "169.254.169.254", true, uint16(80))
	f.Add("10.0.0.1:8080", "10.0.0.1", false, uint16(8080))

	f.Fuzz(func(t *testing.T, target, allowHost string, allowPrivate bool, port uint16) {
		if len(target) > 256 || len(allowHost) > 128 {
			return
		}
		host, portText, err := net.SplitHostPort(target)
		if err != nil {
			return
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil {
			return
		}
		if port == 0 {
			port = 1
		}
		// Keep the target port consistent with the generated allow_ports so a
		// fuzzer mutation cannot make the test merely exercise a port reject.
		target = net.JoinHostPort(host, strconv.Itoa(int(port)))
		if _, err := strconv.Atoi(portText); err != nil {
			return
		}
		scope, err := omnislash.NewScope(omnislash.ScopeConfig{
			Enabled:      true,
			AllowHosts:   []string{allowHost},
			AllowPorts:   []int{int(port)},
			AllowPrivate: allowPrivate,
		})
		if err != nil {
			return
		}
		_, _ = scope.CheckTarget(context.Background(), target)
	})
}
