package probe

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestSmugglingProbeMutationFailsClosedWithoutScope(t *testing.T) {
	base := []byte(mutatorBaseRequest)
	target := Target{Addr: "example.com:80", Host: "example.com"}
	cases := []*SmugglingProbe{
		{MutationMode: MutationTETab},
		{MutationMode: MutationTETab, Mutator: &PayloadMutator{Target: "example.com:80"}},
		{MutationMode: MutationTETab, Mutator: &PayloadMutator{Scope: denyScope{}, Target: "example.com:80"}},
	}
	for i, p := range cases {
		if _, err := p.mutatePayload(context.Background(), base, target); !errors.Is(err, ErrMutationScopeDenied) {
			t.Fatalf("case %d: err = %v, want ErrMutationScopeDenied", i, err)
		}
	}
}

func TestSmugglingProbeMutationUsesScopedCopy(t *testing.T) {
	p := &SmugglingProbe{
		MutationMode: MutationTETab,
		Mutator:      &PayloadMutator{Scope: allowScope{}, Target: "example.com:80"},
	}
	out, err := p.mutatePayload(context.Background(), []byte(mutatorBaseRequest), Target{Addr: "example.com:80"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "Transfer-Encoding\t: chunked") {
		t.Fatalf("mutated payload missing te_tab framing: %q", out)
	}
	if p.Mutator.Mode != "" || p.Mutator.Ctx != nil {
		t.Fatal("shared mutator policy was modified by a probe run")
	}
}
