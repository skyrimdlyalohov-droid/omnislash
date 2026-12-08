package daemon

import (
	"encoding/json"
	"testing"

	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

func TestCEGISJSONTag(t *testing.T) {
	var job JobConfig
	if err := json.Unmarshal([]byte(`{"probe":"smuggle-chain","cegis":true}`), &job); err != nil {
		t.Fatal(err)
	}
	if !job.CEGIS {
		t.Fatal("cegis JSON field did not decode")
	}
	var omitted JobConfig
	if err := json.Unmarshal([]byte(`{"probe":"smuggle-chain"}`), &omitted); err != nil {
		t.Fatal(err)
	}
	if omitted.CEGIS {
		t.Fatal("cegis defaulted to true")
	}
}

func TestCEGISRejectedForNonSmuggleChain(t *testing.T) {
	job := prefixJob("cegis-race", "lab.test:80")
	job.Probe = "race"
	job.CEGIS = true
	if err := validateProbeOptions(&job); err == nil {
		t.Fatal("cegis on race was accepted")
	}
}

func TestCEGISAcceptedForSmuggleChain(t *testing.T) {
	job := prefixJob("cegis-chain", "lab.test:80")
	job.Probe = "smuggle-chain"
	job.CEGIS = true
	if err := validateProbeOptions(&job); err != nil {
		t.Fatalf("cegis on smuggle-chain rejected: %v", err)
	}
}

func TestBuildProbeWiresOnlineCEGIS(t *testing.T) {
	p, err := buildProbe(&JobConfig{Probe: "smuggle-chain", CEGIS: true})
	if err != nil {
		t.Fatal(err)
	}
	chain, ok := p.(*probe.SmuggleChainProbe)
	if !ok {
		t.Fatalf("probe type = %T", p)
	}
	if !chain.OnlineCEGIS {
		t.Fatal("buildProbe did not wire OnlineCEGIS")
	}
}

func TestBuildProbeLeavesOnlineCEGISOffByDefault(t *testing.T) {
	p, err := buildProbe(&JobConfig{Probe: "smuggle-chain"})
	if err != nil {
		t.Fatal(err)
	}
	chain, ok := p.(*probe.SmuggleChainProbe)
	if !ok {
		t.Fatalf("probe type = %T", p)
	}
	if chain.OnlineCEGIS {
		t.Fatal("OnlineCEGIS enabled without the config flag")
	}
}
