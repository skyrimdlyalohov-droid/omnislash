package daemon

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

type fakeConfirmer struct {
	res *probe.Result
	err error
}

func (f fakeConfirmer) Run(context.Context, probe.Target, probe.Probe, string) (*probe.Result, error) {
	return nil, nil
}

func (f fakeConfirmer) Confirm(context.Context, probe.Target, probe.Probe, string, string) (*probe.Result, error) {
	return f.res, f.err
}

func highResult(kind string) *probe.Result {
	return &probe.Result{
		Attribution: probe.Attribution{Proxy: "socks5://127.0.0.1:1080"},
		Findings:    []probe.Finding{{Kind: kind, Confidence: probe.ConfidenceHigh}},
	}
}

func confirmJob() *JobConfig { return &JobConfig{Probe: "smuggle"} }

func TestConfirmCrossExitDowngradesOnMismatch(t *testing.T) {
	d := &Daemon{
		exec: fakeConfirmer{res: highResult("some_other_kind")},
		log:  slog.Default(),
	}
	res := highResult("desync_confirmed")
	got := d.confirmCrossExit(context.Background(), confirmJob(), probe.Target{}, res, nil)
	if got.Findings[0].Confidence != probe.ConfidenceMedium {
		t.Fatalf("confidence = %q, want medium after a failed second exit", got.Findings[0].Confidence)
	}
	if !hasFindingKind(got, "cross_exit_unconfirmed") {
		t.Fatal("missing cross_exit_unconfirmed annotation")
	}
}

func TestConfirmCrossExitKeepsVerdictOnReproduction(t *testing.T) {
	d := &Daemon{
		exec: fakeConfirmer{res: highResult("desync_confirmed")},
		log:  slog.Default(),
	}
	res := highResult("desync_confirmed")
	got := d.confirmCrossExit(context.Background(), confirmJob(), probe.Target{}, res, nil)
	if got.Findings[0].Confidence != probe.ConfidenceHigh {
		t.Fatalf("confidence = %q, want high after reproduction", got.Findings[0].Confidence)
	}
}

func TestConfirmCrossExitDowngradesOnlyUnconfirmedKinds(t *testing.T) {
	primary := &probe.Result{
		Attribution: probe.Attribution{Proxy: "socks5://127.0.0.1:1080"},
		Findings: []probe.Finding{
			{Kind: "kind_a", Confidence: probe.ConfidenceHigh},
			{Kind: "kind_b", Confidence: probe.ConfidenceHigh},
		},
	}
	d := &Daemon{
		exec: fakeConfirmer{res: highResult("kind_a")},
		log:  slog.Default(),
	}
	got := d.confirmCrossExit(context.Background(), confirmJob(), probe.Target{}, primary, nil)
	if got.Findings[0].Confidence != probe.ConfidenceHigh {
		t.Fatalf("confirmed kind = %q, want high", got.Findings[0].Confidence)
	}
	if got.Findings[1].Confidence != probe.ConfidenceMedium {
		t.Fatalf("unconfirmed kind = %q, want medium", got.Findings[1].Confidence)
	}
}

func TestConfirmCrossExitSkipsWithoutSniper(t *testing.T) {
	d := &Daemon{
		exec: fakeConfirmer{err: omnislash.ErrNoSniper},
		log:  slog.Default(),
	}
	res := highResult("desync_confirmed")
	got := d.confirmCrossExit(context.Background(), confirmJob(), probe.Target{}, res, nil)
	if got.Findings[0].Confidence != probe.ConfidenceHigh {
		t.Fatalf("confidence = %q, want high when no sniper exists", got.Findings[0].Confidence)
	}
	if hasFindingKind(got, "cross_exit_unconfirmed") {
		t.Fatal("a missing sniper must not downgrade the finding")
	}
}

func TestConfirmCrossExitDowngradesOnRunError(t *testing.T) {
	d := &Daemon{
		exec: fakeConfirmer{res: highResult("desync_confirmed")},
		log:  slog.Default(),
	}
	res := highResult("desync_confirmed")
	runErr := errors.New("probe: dial for victim: context deadline exceeded")
	got := d.confirmCrossExit(context.Background(), confirmJob(), probe.Target{}, res, runErr)
	if got.Findings[0].Confidence != probe.ConfidenceMedium {
		t.Fatalf("confidence = %q, want medium when the run failed mid-flight", got.Findings[0].Confidence)
	}
	if !hasFindingKind(got, "cross_exit_unconfirmed") {
		t.Fatal("missing cross_exit_unconfirmed annotation for skipped confirmation")
	}
}

func hasFindingKind(res *probe.Result, kind string) bool {
	for _, f := range res.Findings {
		if f.Kind == kind {
			return true
		}
	}
	return false
}
