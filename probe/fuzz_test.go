package probe

import "testing"

// FuzzParseValidationError keeps the untrusted 400/422 body parser total: any
// byte slice must return bounded hints without panicking or unbounded names.
func FuzzParseValidationError(f *testing.F) {
	f.Add([]byte(`{"name":"x","age":"nope"}`))
	f.Add([]byte(`{"errors":[{"field":"email","type":"email"}]}`))
	f.Add([]byte(`missing required field: username`))
	f.Add([]byte(`{"a":`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, body []byte) {
		hints := ParseValidationError(body)
		for _, hint := range hints {
			if len(hint.Name) > 64 {
				t.Fatalf("unbounded hint name length %d", len(hint.Name))
			}
			if !validHintKinds[hint.Kind] {
				t.Fatalf("invalid hint kind %q", hint.Kind)
			}
		}
	})
}
