package daemon

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

type nilConnSource struct{}

func (nilConnSource) Dial(context.Context) (net.Conn, error) { return nil, io.EOF }

type denyAllScope struct{}

func (denyAllScope) CheckTarget(context.Context, string) (string, error) {
	return "", errors.New("not in allow_hosts")
}

func TestMutationFallbackRequiresScope(t *testing.T) {
	o := NewOrchestrator(nil, io.Discard)
	o.SetConnSource(nilConnSource{})
	if _, err := o.ExecuteMutationFallback(context.Background(), "example.com:443", "/", ""); err == nil ||
		!strings.Contains(err.Error(), "no scope") {
		t.Fatalf("fallback without scope = %v, want refusal", err)
	}
}

func TestMutationFallbackRejectsOutOfScopeTarget(t *testing.T) {
	o := NewOrchestrator(nil, io.Discard)
	o.SetConnSource(nilConnSource{})
	o.SetScope(denyAllScope{})
	if _, err := o.ExecuteMutationFallback(context.Background(), "example.com:443", "/", ""); err == nil ||
		!strings.Contains(err.Error(), "target denied") {
		t.Fatalf("fallback out of scope = %v, want denial", err)
	}
}
