package daemon

import (
	"fmt"
	"io"
	"testing"

	"github.com/skyrimdlyalohov-droid/omnislash/obfuscation"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

func TestClassifyOutcomeFrontendRejected(t *testing.T) {
	err := fmt.Errorf("probe: %w", probe.ErrFrontendRejected)
	got := classifyOutcome(nil, err)
	if got != OutcomeFrontendRejected {
		t.Fatalf("outcome = %q, want %q", got, OutcomeFrontendRejected)
	}
	if !got.Trainable() {
		t.Fatal("front-end rejection must remain target-side evidence, not proxy failure")
	}
}

func TestClassifyOutcomePlainEOFIsStillProxyFailed(t *testing.T) {
	if got := classifyOutcome(nil, io.EOF); got != OutcomeProxyFailed {
		t.Fatalf("outcome = %q, want %q", got, OutcomeProxyFailed)
	}
}

func TestClassifyOutcomeCEGISAbortIsInconclusive(t *testing.T) {
	err := fmt.Errorf("probe: %w", obfuscation.ErrCEGISAbort)
	got := classifyOutcome(nil, err)
	if got != OutcomeInconclusive {
		t.Fatalf("outcome = %q, want %q", got, OutcomeInconclusive)
	}
	if got.Trainable() {
		t.Fatal("transport/CEGIS abort must never train as a target verdict")
	}
}

func TestClassifyOutcomeNoUDPProxyIsSkipped(t *testing.T) {
	got := classifyOutcome(nil, probe.ErrNoUDPProxy)
	if got != OutcomeSkipped {
		t.Fatalf("outcome = %q, want %q", got, OutcomeSkipped)
	}
	if got.Trainable() {
		t.Fatal("a missing UDP capability must never train the model")
	}
}
