package probe

import (
	"bytes"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"strings"
	"testing"

	"github.com/skyrimdlyalohov-droid/omnislash/obfuscation"
)

const (
	stressMonteCarlo       = 1000
	stressBellPerSetting   = 96
	stressBadProxySims     = 500
	stressCEGISHeaderCount = 20
)

func stressCapsuleTags(rng *rand.Rand) (string, string) {
	return fmt.Sprintf("A_%016x", rng.Uint64()), fmt.Sprintf("B_%016x", rng.Uint64())
}

func stressSign(values []float64) float64 {
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return sorted[n/2]
	}
	return (sorted[n/2-1] + sorted[n/2]) / 2
}

func stressHeavyLatency(rng *rand.Rand) float64 {
	if rng.Intn(2) == 0 {
		u := 0.001 + 0.998*rng.Float64()
		value := 100 + 20*math.Tan(math.Pi*(u-0.5))
		if value < 1 || value > 20000 {
			return 100
		}
		return value
	}
	// Pareto(alpha=1.5): a public-proxy retry tail without backend coupling.
	return math.Min(20000, 50+50*math.Pow(1-rng.Float64(), -1/1.5))
}

func stressWhiteLatency(rng *rand.Rand) float64 {
	return 100 + 8*rng.NormFloat64()
}

func stressLognormalLatency(rng *rand.Rand) float64 {
	return math.Min(20000, 100*math.Exp(0.30*rng.NormFloat64()))
}

func stressNoCouplingSamples(dist func(*rand.Rand) float64, rng *rand.Rand) []BellSample {
	samples := make([]BellSample, 0, 4*stressBellPerSetting)
	for settingA := 0; settingA < 2; settingA++ {
		for settingB := 0; settingB < 2; settingB++ {
			latencyA := make([]float64, stressBellPerSetting)
			latencyB := make([]float64, stressBellPerSetting)
			for i := range latencyA {
				latencyA[i] = dist(rng)
				latencyB[i] = dist(rng)
			}
			// Independent permutation of the UserB stream: orders change, coupling
			// does not. Median splits keep both marginals balanced at 50/50.
			rng.Shuffle(len(latencyA), func(i, j int) { latencyA[i], latencyA[j] = latencyA[j], latencyA[i] })
			rng.Shuffle(len(latencyB), func(i, j int) { latencyB[i], latencyB[j] = latencyB[j], latencyB[i] })
			medianA, medianB := stressSign(latencyA), stressSign(latencyB)
			for i := range latencyA {
				samples = append(samples, BellSample{
					SettingA: settingA, SettingB: settingB,
					OutcomeA: QueuePhaseOutcome(latencyA[i] - medianA),
					OutcomeB: QueuePhaseOutcome(latencyB[i] - medianB),
				})
			}
		}
	}
	return samples
}

func stressCoupledSamples(rng *rand.Rand) []BellSample {
	samples := make([]BellSample, 0, 4*stressBellPerSetting)
	const (
		queueShiftMS = 20.0
		jitterRatio  = 0.30
		correlation  = 1 / math.Sqrt2 // ideal |S| = 2*sqrt(2)
	)
	for settingA := 0; settingA < 2; settingA++ {
		for settingB := 0; settingB < 2; settingB++ {
			sign := correlation
			if settingA == 0 && settingB == 1 {
				sign = -correlation // CHSH E(a,b') term is subtracted
			}
			for i := 0; i < stressBellPerSetting; i++ {
				outcomeA := QueuePhaseOutcome(rng.NormFloat64())
				probB := (1 + sign*outcomeA) / 2
				outcomeB := 1.0
				if rng.Float64() > probB {
					outcomeB = -1
				}
				// 30% network jitter is relative to the queue-phase separation;
				// it changes delivery times but almost never flips a ±1 outcome.
				latencyA := 100 + queueShiftMS*outcomeA + jitterRatio*queueShiftMS*rng.NormFloat64()
				latencyB := 100 + queueShiftMS*outcomeB + jitterRatio*queueShiftMS*rng.NormFloat64()
				samples = append(samples, BellSample{
					SettingA: settingA, SettingB: settingB,
					OutcomeA: QueuePhaseOutcome(latencyA - 100),
					OutcomeB: QueuePhaseOutcome(latencyB - 100),
				})
			}
		}
	}
	return samples
}

func stressBellFalsePositives(dist func(*rand.Rand) float64, seed int64, t *testing.T) int {
	rng := rand.New(rand.NewSource(seed))
	falsePositives := 0
	for simulation := 0; simulation < stressMonteCarlo; simulation++ {
		tagA, tagB := stressCapsuleTags(rng)
		correlator := &BellQueueCorrelator{
			Samples: stressNoCouplingSamples(dist, rng), TagA: tagA, TagB: tagB,
		}
		violated, _, _, err := correlator.Violates()
		if err != nil {
			t.Fatalf("Bell simulation %d: %v", simulation, err)
		}
		if violated {
			falsePositives++
		}
	}
	return falsePositives
}

// TestBellQueueStressMonteCarlo calibrates FPR on three dirty-noise models and
// TPR on a genuinely coupled queue with 30% network jitter.
func TestBellQueueStressMonteCarlo(t *testing.T) {
	heavyFPR := stressBellFalsePositives(stressHeavyLatency, 1101, t)
	whiteFPR := stressBellFalsePositives(stressWhiteLatency, 1102, t)
	lognormalFPR := stressBellFalsePositives(stressLognormalLatency, 1103, t)

	rng := rand.New(rand.NewSource(1104))
	truePositives := 0
	const coupledSims = 100
	for simulation := 0; simulation < coupledSims; simulation++ {
		tagA, tagB := stressCapsuleTags(rng)
		correlator := &BellQueueCorrelator{
			Samples: stressCoupledSamples(rng), TagA: tagA, TagB: tagB,
		}
		violated, _, _, err := correlator.Violates()
		if err != nil {
			t.Fatalf("coupled simulation %d: %v", simulation, err)
		}
		if violated {
			truePositives++
		}
	}

	heavyRate := 100 * float64(heavyFPR) / stressMonteCarlo
	whiteRate := 100 * float64(whiteFPR) / stressMonteCarlo
	lognormalRate := 100 * float64(lognormalFPR) / stressMonteCarlo
	tpr := 100 * float64(truePositives) / coupledSims
	t.Logf("Bell Monte-Carlo: heavy-tail FPR=%.2f%% (%d/%d), white FPR=%.2f%% (%d/%d), lognormal FPR=%.2f%% (%d/%d), coupled TPR=%.2f%% (%d/%d)",
		heavyRate, heavyFPR, stressMonteCarlo, whiteRate, whiteFPR, stressMonteCarlo,
		lognormalRate, lognormalFPR, stressMonteCarlo, tpr, truePositives, coupledSims)

	if heavyRate >= 1 {
		t.Fatalf("heavy-tail FPR %.2f%% is not below 1%%", heavyRate)
	}
	if whiteFPR != 0 || lognormalFPR != 0 {
		t.Fatalf("clean noise produced false positives: white=%d lognormal=%d", whiteFPR, lognormalFPR)
	}
	if tpr <= 90 {
		t.Fatalf("coupled-queue TPR %.2f%% is not above 90%%", tpr)
	}
}

// TestCechPartialPoPPoisoningStress models two poisoned PoPs plus one node in a
// different cluster whose dynamic banner changes 5% of the signature bytes.
func TestCechPartialPoPPoisoningStress(t *testing.T) {
	rng := rand.New(rand.NewSource(2201))
	isolator := fmt.Sprintf("%016x", rng.Uint64())
	path := "/admin?_omni_cb=" + isolator
	baseline := make([]float64, 20)
	poisoned := make([]float64, 20)
	for i := range baseline {
		baseline[i] = 0.10
		poisoned[i] = 0.80
	}

	jittered := func(values []float64) []float64 {
		out := make([]float64, len(values))
		for i, value := range values {
			out[i] = value + (rng.Float64()-0.5)*0.04
		}
		return out
	}

	glued, localDivergence, isolationRefusal := 0, 0, 0
	for simulation := 0; simulation < stressMonteCarlo; simulation++ {
		dynamic := jittered(poisoned)
		dynamic[simulation%len(dynamic)] += 0.05 // exactly one of 20 bytes = 5%
		observations := []CechObservation{
			{Node: "pop-a", ASN: "AS1", PoP: "FRA", Path: path, Status: 200, Poisoned: true, Signature: jittered(poisoned)},
			{Node: "pop-b", ASN: "AS2", PoP: "AMS", Path: path, Status: 200, Poisoned: true, Signature: jittered(poisoned)},
			{Node: "pop-c", ASN: "AS3", PoP: "LHR", Path: path, Status: 200, Poisoned: true, Signature: dynamic},
		}
		glue := &CechCacheGlueing{Isolator: isolator, Baseline: baseline, Observations: observations}
		if ok, cocycle, detail := glue.Glue(); ok && cocycle <= 0.15 && strings.Contains(detail, "H0 section") {
			glued++
		}

		// A genuinely different cached section has a non-zero Čech 1-cocycle:
		// local divergence (H1), not a global section (H0). Drop the clean
		// baseline from this check so the pairwise cocycle itself is reported.
		observations[2].Signature = jittered(baseline)
		divergence := &CechCacheGlueing{Isolator: isolator, Observations: observations}
		if ok, cocycle, detail := divergence.Glue(); !ok && cocycle > 0.15 && strings.Contains(detail, "cocycle") {
			localDivergence++
		}

		observations[2].Signature = dynamic
		observations[2].Poisoned = false
		if ok, _, detail := glue.Glue(); !ok && strings.Contains(detail, "did not retain") {
			isolationRefusal++
		}
	}

	t.Logf("Čeh poisoning: H0 glue %d/%d, H1 local divergence %d/%d, canary refusal %d/%d",
		glued, stressMonteCarlo, localDivergence, stressMonteCarlo, isolationRefusal, stressMonteCarlo)
	if glued != stressMonteCarlo || localDivergence != stressMonteCarlo || isolationRefusal != stressMonteCarlo {
		t.Fatalf("Čeh operator confused local and global sections: glue=%d h1=%d refuse=%d",
			glued, localDivergence, isolationRefusal)
	}
}

// TestW2TDAAnytimeBadProxyStress runs 500 dirty public-proxy simulations: 20%
// of attempts time out at ~1.5s, and the surviving samples are noisier but
// structurally symmetric, i.e. proxy noise without a backend parser bug.
func TestW2TDAAnytimeBadProxyStress(t *testing.T) {
	rng := rand.New(rand.NewSource(3301))
	const (
		noiseThresholdMS = 2000.0 // 1.5s outage + jitter is the proxy noise floor
		sigmaMS          = 80.0
	)
	proxyNoise, tdaQuiet, csSteps := 0, 0, 0
	for simulation := 0; simulation < stressBadProxySims; simulation++ {
		// One paired quantile skeleton per exit: the bad proxy inflates the
		// transport scale, not the backend parser shape.
		clean := make([]float64, 16)
		mutated := make([]float64, 16)
		raw := make([]float64, 0, 20)
		skeleton := make([]float64, len(clean))
		for i := range skeleton {
			skeleton[i] = -1 + 2*float64(i)/float64(len(skeleton)-1) + (rng.Float64()-0.5)*0.02
		}
		sort.Float64s(skeleton)
		for i := range clean {
			clean[i] = 100 + 2*skeleton[i]
			mutated[i] = 100 + 40*skeleton[i] + 3*rng.NormFloat64()
			raw = append(raw, mutated[i])
			if rng.Float64() < 0.25 { // 4 of 20 attempts = 20% dropped to a 1.5s timeout
				raw = append(raw, 1500+50*rng.NormFloat64())
			}
		}

		if breakdown := Wasserstein2Decompose(clean, mutated); breakdown.Source == "proxy_noise" {
			proxyNoise++
		}
		if summary := ComputeTDA(raw, noiseThresholdMS); summary.Beta1 == 0 || summary.MaxPersistence < noiseThresholdMS {
			tdaQuiet++
		}

		cs := NewAnytimeValidCS(0.05, 1/(2*sigmaMS), sigmaMS)
		stoppedAt := 0
		for i := 0; i < len(clean) && stoppedAt == 0; i++ {
			cs.Observe(mutated[i] - clean[i])
			if stop, _ := cs.ShouldStop(3); stop {
				stoppedAt = cs.N
			}
		}
		if stoppedAt == 0 {
			stoppedAt = len(clean)
		}
		csSteps += stoppedAt
	}

	avgStop := float64(csSteps) / stressBadProxySims
	t.Logf("bad proxy: W2 proxy_noise %d/%d, TDA quiet %d/%d, anytime-CS avg stop %.2f steps",
		proxyNoise, stressBadProxySims, tdaQuiet, stressBadProxySims, avgStop)
	if proxyNoise != stressBadProxySims {
		t.Fatalf("W2 attributed %d/%d dirty-proxy samples to a backend bug", stressBadProxySims-proxyNoise, stressBadProxySims)
	}
	if tdaQuiet != stressBadProxySims {
		t.Fatalf("TDA found a persistent loop in %d/%d proxy-noise series", stressBadProxySims-tdaQuiet, stressBadProxySims)
	}
	if avgStop > 4 {
		t.Fatalf("anytime CS stopped empty series in %.2f steps, want <= 4", avgStop)
	}
}

func stressTwentyHeaderRequest() []byte {
	var request strings.Builder
	request.WriteString("POST /ast-stress HTTP/1.1\r\nHost: lab.test\r\n")
	for i := 0; i < stressCEGISHeaderCount; i++ {
		fmt.Fprintf(&request, "X-Noise-%02d: value-%02d\r\n", i, i)
	}
	request.WriteString("X-OWS \t: \tvalue\r\n")
	request.WriteString("X-Hidden: \x0bZ\r\n")
	request.WriteString("Content-Length: 32\r\n")
	request.WriteString("Transfer-Encoding: chunked\r\n\r\n")
	request.WriteString("5;x=1;y=2\r\nhello\r\n0\r\n\r\n")
	return []byte(request.String())
}

func stressASTParser(candidate []byte, bug []byte) int {
	lower := bytes.ToLower(candidate)
	if !bytes.Contains(candidate, []byte("\r\n\r\n")) ||
		!bytes.Contains(lower, []byte("content-length")) ||
		!bytes.Contains(lower, []byte("transfer-encoding")) {
		return 400
	}
	if bytes.Contains(candidate, bug) {
		return 500 // hidden two-byte parser bug is reproduced, not a syntax error
	}
	return 200
}

// TestASTDDminCEGISStress feeds a 20-header mutated request with nested
// chunk-extensions and OWS to ddmin and the CEGIS grammar loop. Both must keep
// the two-byte bug atom and a valid CL/TE framing conflict after reduction.
func TestASTDDminCEGISStress(t *testing.T) {
	raw := stressTwentyHeaderRequest()
	bug := []byte("\x0bZ")
	if !bytes.Contains(raw, []byte("5;x=1;y=2")) || !bytes.Contains(raw, []byte(" \t: \t")) {
		t.Fatalf("stress request lost nested chunk-ext or OWS: %q", raw)
	}

	ast := obfuscation.ParseRequestAST(raw)
	before := len(ast.Headers) + len(ast.FramingMeta) + len(ast.BodyChunks)
	minimal := obfuscation.MinimizeASTPayload(ast, func(candidate obfuscation.RequestAST) bool {
		rendered := candidate.Render()
		return stressASTParser(rendered, bug) != 400 && bytes.Contains(rendered, bug)
	})
	rendered := minimal.Render()
	after := len(minimal.Headers) + len(minimal.FramingMeta) + len(minimal.BodyChunks)
	if status := stressASTParser(rendered, bug); status != 500 {
		t.Fatalf("ddmin output status=%d, want the hidden-bug status 500: %q", status, rendered)
	}
	if after >= before || after > 4 {
		t.Fatalf("ddmin reduced %d atoms to %d, want a minimal CL/TE + bug atom: %q", before, after, rendered)
	}
	if !obfuscation.HasFramingConflict(minimal) {
		t.Fatalf("ddmin broke the framing conflict: %q", rendered)
	}

	cegisBug := []byte("\x0bchunked") // RuleCtlVTab emits VT before the TE value
	base := []byte("POST /cegis-stress HTTP/1.1\r\nHost: lab.test\r\n" +
		"X-OWS \t: \tvalue\r\nX-Noise: z\r\nContent-Length: 5\r\n" +
		"Transfer-Encoding: chunked\r\n\r\n5;x=1\r\nG\r\n\r\nG\r\n0\r\n\r\n")
	synth := &obfuscation.GrammarCEGISSynthesizer{
		Base: base,
		PairWeights: map[string]float64{
			"ctl_vtab|ows":  5.0,
			"chunk_ext|ows": 0.1,
		},
		Order: 3,
		Verdict: func(candidate []byte) (int, error) {
			return stressASTParser(candidate, cegisBug), nil
		},
		Signal: func(_, candidate []byte) obfuscation.GrammarSignal {
			if bytes.Contains(candidate, cegisBug) {
				return obfuscation.GrammarSignal{W2Sq: 0.80, TDA: 0.12}
			}
			return obfuscation.GrammarSignal{}
		},
	}
	result, err := synth.Synthesize()
	if err != nil {
		t.Fatal(err)
	}
	if !result.Positive || len(result.Minimized) == 0 {
		t.Fatalf("CEGIS did not confirm and minimize the bug: %+v", result)
	}
	if status := stressASTParser(result.Minimized, cegisBug); status == 400 || status != 500 {
		t.Fatalf("CEGIS minimized output status=%d, want 500: %q", status, result.Minimized)
	}
	if !bytes.Contains(result.Minimized, cegisBug) || !bytes.Contains(bytes.ToLower(result.Minimized), []byte("content-length")) ||
		!bytes.Contains(bytes.ToLower(result.Minimized), []byte("transfer-encoding")) {
		t.Fatalf("CEGIS ddmin dropped the bug atom or framing: %q", result.Minimized)
	}

	if len(result.Minimized) >= len(base) {
		t.Fatalf("unexpected CEGIS reduction: %d -> %d", len(base), len(result.Minimized))
	}
}
