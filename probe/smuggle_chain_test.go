package probe

import (
	"math"
	"math/rand"
	"strconv"
	"strings"
	"testing"
	"time"
)

func hasStep(d URIDeformation, step string) bool {
	for _, s := range d.Steps {
		if s == step {
			return true
		}
	}
	return false
}

func hasRewrite(d URIDeformation, key string) bool {
	for _, h := range d.Headers {
		if strings.EqualFold(h.Key, key) {
			return true
		}
	}
	return false
}

func TestURIDeformationLatticeComposesParserCollisions(t *testing.T) {
	lattice := &URIDeformationLattice{
		Routes:        []string{"/admin/reports", "／admin/reports"},
		InternalHosts: []string{"ledger.internal"},
		MaxDepth:      3,
		MaxVariants:   128,
	}
	variants := lattice.Build()
	if len(variants) < 10 {
		t.Fatalf("lattice produced only %d variants", len(variants))
	}

	var matrix, double, folded, internal, rewrite, combined bool
	for _, d := range variants {
		matrix = matrix || strings.Contains(d.Path, "..;")
		double = double || strings.Contains(d.Path, "%252f")
		folded = folded || strings.Contains(d.Path, "/admin")
		internal = internal || strings.EqualFold(d.Host, "ledger.internal")
		rewrite = rewrite || hasRewrite(d, "X-Rewrite-URL") || hasRewrite(d, "X-Accel-Redirect")
		combined = combined || (strings.Contains(d.Path, "..;") && strings.EqualFold(d.Host, "ledger.internal") &&
			(hasRewrite(d, "X-Rewrite-URL") || hasRewrite(d, "X-Accel-Redirect")))
	}
	for name, ok := range map[string]bool{
		"matrix-param": matrix, "double-encode": double, "nfkc-fold": folded,
		"internal-host": internal, "rewrite-header": rewrite, "composition": combined,
	} {
		if !ok {
			t.Errorf("lattice missed %s: %+v", name, variants)
		}
	}

	request, err := variants[0].Render("GET")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(request), "GET ") || !strings.Contains(string(request), "HTTP/1.1\r\n") {
		t.Fatalf("rendered deformation is not a request: %q", request)
	}
}

func TestInternalACLOracleDetectsMaskedBypassViaBDMAndJSD(t *testing.T) {
	baseline := defaultACLBaseline()
	internal := []byte("HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nX-Service: ledger\r\n\r\n" +
		`{"accounts":[{"id":"a17","balance":73129},{"id":"b42","balance":90210}],"regions":["eu-central","us-east"],"trace":"9f3c7a21"}`)
	lattice := &URIDeformationLattice{
		Routes:        []string{"/admin/reports"},
		InternalHosts: []string{"ledger.internal"},
		MaxDepth:      3,
		MaxVariants:   128,
	}

	calls := 0
	var bypassCall URIDeformation
	oracle := &InternalACLOracle{
		Lattice:  lattice,
		Baseline: baseline,
		Probe: func(d URIDeformation) (InternalACLResponse, error) {
			calls++
			if strings.EqualFold(d.Host, "ledger.internal") && strings.Contains(d.Path, "..;") &&
				(hasRewrite(d, "X-Rewrite-URL") || hasRewrite(d, "X-Accel-Redirect")) {
				bypassCall = d
				// The gateway masks the status as 404; only the body reveals it.
				return InternalACLResponse{Status: 404, Body: internal}, nil
			}
			return InternalACLResponse{Status: baseline.Status, Body: baseline.Body}, nil
		},
	}
	found, err := oracle.Evaluate()
	if err != nil {
		t.Fatal(err)
	}
	if found == nil {
		t.Fatalf("oracle missed the masked ACL bypass after %d deformations", calls)
	}
	if found.Status != 404 {
		t.Fatalf("bypass status = %d, want masked 404", found.Status)
	}
	if found.BDMShift <= 0.01 || found.JSD <= 0.02 || found.Score <= 0.12 {
		t.Fatalf("weak evidence BDM=%.3f JSD=%.3f score=%.3f", found.BDMShift, found.JSD, found.Score)
	}
	if !hasStep(bypassCall, "matrix-param") || !hasStep(bypassCall, "internal-host:ledger.internal") {
		t.Fatalf("bypass did not require composed deformation: %+v", bypassCall.Steps)
	}

	// Rotating only volatile values must stay on the baseline section.
	noise := &InternalACLOracle{
		Lattice:  lattice,
		Baseline: baseline,
		Probe: func(d URIDeformation) (InternalACLResponse, error) {
			body := []byte(strings.Replace(string(baseline.Body), "403 Forbidden", "403 Forbidden", 1))
			body = append(body, []byte("\r\nDate: Tue, 29 Nov 2026 12:00:00 GMT")...)
			return InternalACLResponse{Status: 403, Body: body}, nil
		},
	}
	if got, err := noise.Evaluate(); err != nil || got != nil {
		t.Fatalf("volatile baseline drift was mistaken for a bypass: %+v, %v", got, err)
	}

	// The rendered probe bytes must carry the composed internal Host and the
	// route-rewrite header that the mock ACL trusted.
	request, err := bypassCall.Render("GET")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(request), "Host: ledger.internal\r\n") {
		t.Fatalf("rendered bypass lost the internal host: %q", request)
	}
	foundRewrite := false
	for _, h := range bypassCall.Headers {
		if strings.EqualFold(h.Key, "X-Accel-Redirect") || strings.EqualFold(h.Key, "X-Rewrite-URL") {
			foundRewrite = true
		}
	}
	if !foundRewrite {
		t.Fatalf("rendered bypass lost the rewrite header: %q", request)
	}
}

func TestBrownianBridgeSyncPinsEndpointAndIsolatesCapsuleTags(t *testing.T) {
	horizon := 200 * time.Millisecond
	bridge := NewBrownianBridgeSync(12.0, horizon, 7)
	tagA, tagB := bridge.CapsuleTags()
	if !validCapsuleTag(tagA, "A") || !validCapsuleTag(tagB, "B") || tagA == tagB {
		t.Fatalf("queue tags are not isolated A/B capsules: %q, %q", tagA, tagB)
	}
	path := IsolateTagPath("/flush?_omni_tag=stale&x=1", tagA)
	if strings.Count(path, "_omni_tag=") != 1 || !strings.Contains(path, "_omni_tag="+tagA) {
		t.Fatalf("stale capsule marker survived: %q", path)
	}

	plan := bridge.Plan()
	if len(plan.Path) < 8 {
		t.Fatalf("bridge path has only %d samples", len(plan.Path))
	}
	if math.Abs(plan.Endpoint) > 1e-9 {
		t.Fatalf("controlled bridge endpoint = %.9f, want 0", plan.Endpoint)
	}
	if plan.Variance < 0 || plan.DelayA < 0 || plan.DelayA > horizon || plan.DelayB < 0 || plan.DelayB > horizon {
		t.Fatalf("invalid bridge schedule: variance=%.4f delayA=%s delayB=%s",
			plan.Variance, plan.DelayA, plan.DelayB)
	}
}

// mockQueueSamples models a mock response queue. With coupled=true the UserB
// marker follows the UserA prefix phase through a swapped keep-alive worker;
// with coupled=false both capsules see independent network noise.
func mockQueueSamples(coupled bool, perSetting int, seed int64) []BellSample {
	rng := rand.New(rand.NewSource(seed))
	anglesA := []float64{0, math.Pi / 2}
	anglesB := []float64{math.Pi / 4, 3 * math.Pi / 4}
	samples := make([]BellSample, 0, 4*perSetting)
	const marker = "UserB-marker"
	for a := 0; a < 2; a++ {
		for b := 0; b < 2; b++ {
			correlation := 0.0
			if coupled {
				correlation = math.Cos(anglesA[a] - anglesB[b])
			}
			probability := (1 + correlation) / 2
			for k := 0; k < perSetting; k++ {
				phase := 1.0
				if rng.Intn(2) == 0 {
					phase = -1.0
				}
				// b equals the UserA phase with probability (1+cos)/2; the
				// marker is present only when b = +1.
				same := rng.Float64() < probability
				markerPresent := (phase > 0 && same) || (phase < 0 && !same)
				body := []byte("clean balancer stub")
				if markerPresent {
					body = []byte(marker + " " + strconv.FormatInt(rng.Int63(), 16))
				}
				samples = append(samples, BellSample{
					SettingA: a, SettingB: b,
					OutcomeA: QueuePhaseOutcome(phase),
					OutcomeB: QueueSignatureOutcome(body, marker, 0),
				})
			}
		}
	}
	return samples
}

func TestBellQueueCorrelatorSeparatesCouplingFromNoise(t *testing.T) {
	bridge := NewBrownianBridgeSync(12.0, 200*time.Millisecond, 11)
	tagA, tagB := bridge.CapsuleTags()

	coupled := &BellQueueCorrelator{
		Samples: mockQueueSamples(true, 250, 23),
		TagA:    tagA, TagB: tagB,
	}
	violated, s, margin, err := coupled.Violates()
	if err != nil {
		t.Fatal(err)
	}
	if s <= 2.0 {
		t.Fatalf("swapped mock queue produced S=%.3f, want > 2.0", s)
	}
	if !violated {
		t.Fatalf("CHSH S=%.3f did not clear the %.3f noise margin", s, margin)
	}

	noisy := &BellQueueCorrelator{
		Samples: mockQueueSamples(false, 250, 29),
		TagA:    tagA, TagB: tagB,
	}
	violated, ns, _, err := noisy.Violates()
	if err != nil {
		t.Fatal(err)
	}
	if violated || ns > 2.0 {
		t.Fatalf("independent noise was mistaken for coupling: S=%.3f", ns)
	}

	wrongCapsule := &BellQueueCorrelator{
		Samples: mockQueueSamples(true, 250, 23),
		TagA:    "C_" + tagA[2:], TagB: tagB,
	}
	if _, _, _, err := wrongCapsule.Violates(); err == nil {
		t.Fatal("queue correlation accepted a foreign capsule tag")
	}
}
