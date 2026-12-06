package omnislash

import (
	"context"
	"testing"
	"time"
)

func TestValidateBatchPassesThroughWhenDisabled(t *testing.T) {
	proxies := []*Proxy{
		mustProxy(t, "http://127.0.0.1:8080"),
		mustProxy(t, "http://127.0.0.1:8081"),
	}
	v := &Validator{cfg: ValidationConfig{Enabled: false}}
	got, rejected := v.ValidateBatch(context.Background(), proxies, 2, time.Second, nil)
	if rejected != 0 {
		t.Fatalf("rejected = %d, want 0", rejected)
	}
	if len(got) != len(proxies) {
		t.Fatalf("accepted = %d, want %d", len(got), len(proxies))
	}
}

func TestValidateBatchNilValidatorPassesThrough(t *testing.T) {
	proxies := []*Proxy{mustProxy(t, "http://127.0.0.1:8080")}
	var v *Validator
	got, rejected := v.ValidateBatch(context.Background(), proxies, 1, time.Second, nil)
	if rejected != 0 || len(got) != 1 {
		t.Fatalf("got=%d rejected=%d, want 1/0", len(got), rejected)
	}
}

func TestValidateBatchEmpty(t *testing.T) {
	v := &Validator{cfg: ValidationConfig{Enabled: true}}
	got, rejected := v.ValidateBatch(context.Background(), nil, 4, time.Second, nil)
	if len(got) != 0 || rejected != 0 {
		t.Fatalf("got=%d rejected=%d, want 0/0", len(got), rejected)
	}
}
