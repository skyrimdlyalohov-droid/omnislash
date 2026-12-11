package probe

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/skyrimdlyalohov-droid/omnislash/obfuscation"
)

type resetConnSource struct {
	dials int
}

func (s *resetConnSource) Dial(context.Context) (net.Conn, error) {
	s.dials++
	client, server := net.Pipe()
	_ = server.Close() // peer resets before the oracle can read a baseline
	return client, nil
}

// TestChaosCEGISAbortNeverEmitsBellCoupling pins the two layers apart: a
// transport-triggered CEGIS abort must stop the chain before the Bell queue
// oracle runs. A reset proxy is not evidence of response-queue coupling.
func TestChaosCEGISAbortNeverEmitsBellCoupling(t *testing.T) {
	bellCalled := false
	probe := &SmuggleChainProbe{
		Variant:  VariantCLTE,
		Attempts: 1,
		GrammarVerdict: func([]byte) (int, error) {
			return 0, obfuscation.ErrCEGISAbort
		},
		QueueProbe: func(BridgeSyncPlan, string, string) ([]BellSample, error) {
			bellCalled = true
			return nil, nil
		},
	}
	res, err := probe.ExecuteMulti(context.Background(),
		Target{Addr: "chaos.example:80", Host: "chaos.example"},
		&resetConnSource{})
	if !errors.Is(err, obfuscation.ErrCEGISAbort) {
		t.Fatalf("error = %v, want ErrCEGISAbort", err)
	}
	if bellCalled {
		t.Fatal("Bell queue oracle ran after a CEGIS abort")
	}
	if res != nil {
		for _, finding := range res.Findings {
			if finding.Kind == "bell_queue_coupling" {
				t.Fatalf("CEGIS abort produced a false Bell coupling: %+v", finding)
			}
		}
	}
}

func TestChaosOnlineCEGISResetDoesNotFabricateBellCoupling(t *testing.T) {
	source := &resetConnSource{}
	bellCalled := false
	probe := &SmuggleChainProbe{
		Variant:         VariantCLTE,
		Attempts:        1,
		OnlineCEGIS:     true,
		SuccessContains: "OMNI-CHAOS-NEVER",
		QueueProbe: func(BridgeSyncPlan, string, string) ([]BellSample, error) {
			bellCalled = true
			return nil, nil
		},
	}
	res, err := probe.ExecuteMulti(context.Background(),
		Target{Addr: "chaos.example:80", Host: "chaos.example"}, source)
	if !errors.Is(err, obfuscation.ErrCEGISAbort) {
		t.Fatalf("error = %v, want ErrCEGISAbort after a reset baseline", err)
	}
	if source.dials == 0 {
		t.Fatal("online CEGIS never attempted a baseline")
	}
	if bellCalled {
		t.Fatal("Bell queue oracle ran after an online CEGIS abort")
	}
	if res != nil {
		for _, finding := range res.Findings {
			if finding.Kind == "bell_queue_coupling" {
				t.Fatalf("reset proxy produced a false Bell coupling: %+v", finding)
			}
		}
	}
}
