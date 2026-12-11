package daemon

import (
	"testing"

	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

func TestBuildProbePassesPoisonHeaders(t *testing.T) {
	job := newProbeJob("cache", "cache-poison")
	job.PoisonHeaders = []string{"X-Forwarded-Host", "X-Rewrite-URL"}
	p, err := buildProbe(&job)
	if err != nil {
		t.Fatal(err)
	}
	cache, ok := p.(*probe.CachePoisonProbe)
	if !ok {
		t.Fatalf("probe type = %T, want *probe.CachePoisonProbe", p)
	}
	if len(cache.PoisonHeaders) != 2 || cache.PoisonHeaders[0].Key != "X-Forwarded-Host" {
		t.Fatalf("poison headers = %+v", cache.PoisonHeaders)
	}
}

func TestDaemonInheritsUnkeyedHeadersForCachePoison(t *testing.T) {
	d := &Daemon{unkeyedHeaders: make(map[string][]string)}
	d.rememberUnkeyedHeaders("Lab.Test", &probe.Result{
		UnkeyedHeaders: []string{"X-Forwarded-Host", "X-Rewrite-URL", "x-forwarded-host"},
	})

	job := &JobConfig{Probe: "cache-poison"}
	d.inheritUnkeyedHeaders(job, "lab.test")
	if len(job.PoisonHeaders) != 2 {
		t.Fatalf("poison headers = %v, want two deduplicated names", job.PoisonHeaders)
	}
	if job.PoisonHeaders[0] != "X-Forwarded-Host" || job.PoisonHeaders[1] != "X-Rewrite-URL" {
		t.Fatalf("poison headers = %v", job.PoisonHeaders)
	}

	explicit := &JobConfig{Probe: "cache-poison", PoisonHeaders: []string{"X-Operator"}}
	d.inheritUnkeyedHeaders(explicit, "lab.test")
	if len(explicit.PoisonHeaders) != 1 || explicit.PoisonHeaders[0] != "X-Operator" {
		t.Fatalf("explicit poison headers were overwritten: %v", explicit.PoisonHeaders)
	}

	other := &JobConfig{Probe: "cache-poison"}
	d.inheritUnkeyedHeaders(other, "other.test")
	if len(other.PoisonHeaders) != 0 {
		t.Fatalf("headers leaked to another host: %v", other.PoisonHeaders)
	}
}

func TestBuildProbePassesMPSPairWeights(t *testing.T) {
	job := newProbeJob("mps", "smuggle-chain")
	job.MPSPairWeights = map[string]float64{"chunk_ext|ows": 0.75}
	p, err := buildProbe(&job)
	if err != nil {
		t.Fatal(err)
	}
	smuggle, ok := p.(*probe.SmuggleChainProbe)
	if !ok {
		t.Fatalf("probe type = %T", p)
	}
	if smuggle.MPSPairWeights["chunk_ext|ows"] != 0.75 {
		t.Fatalf("MPS pair weights = %v", smuggle.MPSPairWeights)
	}
}
