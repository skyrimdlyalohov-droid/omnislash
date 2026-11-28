package probe

import "testing"

func response(status int, body string) *Response {
	return &Response{Status: status, Body: body}
}

func TestCrossCapsuleBOLAAndBFLA(t *testing.T) {
	owner := AccessCapsule{ID: "UserA", Exchanges: []CapsuleExchange{{
		Capsule: "UserA", ObjectID: "order-1", Method: "GET", Route: "/v1/orders/1",
		Response: response(200, `{"id":"1","total":100,"email":"a@example.test"}`),
	}}}
	other := AccessCapsule{ID: "UserB", Exchanges: []CapsuleExchange{
		{
			Capsule: "UserB", ObjectID: "order-2", Method: "GET", Route: "/v1/orders/2",
			Response: response(200, `{"id":"2","total":5,"masked":true}`),
		},
		{
			Capsule: "UserB", ObjectID: "order-1", Method: "GET", Route: "/v1/orders/1",
			Response: response(200, `{"id":"1","total":100,"email":"a@example.test","role":"owner"}`),
		},
	}}

	findings := AnalyzeDualCapsule(owner, other, AccessOptions{})
	bola := false
	for _, finding := range findings {
		if finding.Kind == "BOLA" && finding.Score > 0.28 {
			bola = true
		}
	}
	if !bola {
		t.Fatalf("expected a BOLA finding from the cross-capsule body leak, got %+v", findings)
	}

	other.Exchanges[1].Method = "PATCH"
	findings = AnalyzeDualCapsule(owner, other, AccessOptions{})
	bfla := false
	for _, finding := range findings {
		if finding.Kind == "BFLA" {
			bfla = true
		}
	}
	if !bfla {
		t.Fatalf("expected BFLA for the foreign verb, got %+v", findings)
	}
}

func TestBlind403OracleSeparatesValidIDs(t *testing.T) {
	valid := []CapsuleExchange{{
		Capsule: "UserB", ObjectID: "order-1", Method: "GET", Route: "/v1/orders/1",
		Response: response(403, `{"error":"forbidden","trace":"alpha-beta-gamma-delta","audit":"valid-object-denied"}`),
		Timings:  []float64{18, 20, 19, 220, 240},
	}}
	invalid := []CapsuleExchange{{
		Capsule: "UserB", ObjectID: "", Method: "GET", Route: "/v1/orders/999999",
		Response: response(403, `forbidden`),
		Timings:  []float64{18, 19, 20, 21, 19},
	}}

	oracle := Blind403Oracle(valid, invalid, AccessOptions{})
	if !oracle.Discriminate {
		t.Fatalf("blind 403 oracle did not discriminate: %+v", oracle)
	}
	if oracle.MutualInfo < 0.04 {
		t.Fatalf("conditional MI too small: %f", oracle.MutualInfo)
	}
	if oracle.Clusters < 2 {
		t.Fatalf("HDP clustering collapsed the two response shapes: %d", oracle.Clusters)
	}
}

func TestAPIFunctorCheckProjectsBlockedVerb(t *testing.T) {
	blocked := []CapsuleExchange{{
		Capsule: "UserB", ObjectID: "order-1", Method: "PATCH", Route: "/v1/orders/1",
		Response: response(403, `{"error":"forbidden"}`),
	}}
	projected := []CapsuleExchange{{
		Capsule: "UserB", ObjectID: "order-1", Method: "PATCH", Route: "/v2/orders/1",
		Response: response(200, `{"id":"1","status":"updated"}`),
	}}

	findings := APIFunctorCheck(blocked, projected, AccessOptions{})
	if len(findings) != 1 || findings[0].Kind != "FUNCTOR_BYPASS" {
		t.Fatalf("expected one functor bypass, got %+v", findings)
	}
	if findings[0].Confidence == ConfidenceLow {
		t.Fatalf("functor bypass confidence too low: %+v", findings[0])
	}
}

func TestAnalyzeAccessEmitsBlindOracleFinding(t *testing.T) {
	owner := AccessCapsule{ID: "A", Exchanges: []CapsuleExchange{{
		Capsule: "A", ObjectID: "order-1", Response: response(403, `{"error":"forbidden","trace":"alpha-beta-gamma-delta","audit":"valid-object-denied"}`),
		Timings: []float64{18, 20, 19, 220, 240},
	}}}
	other := AccessCapsule{ID: "B", Exchanges: []CapsuleExchange{{
		Capsule: "B", ObjectID: "", Response: response(403, `forbidden`),
		Timings: []float64{18, 19, 20, 21, 19},
	}}}

	findings, oracle := AnalyzeAccess(owner, other, nil, nil, AccessOptions{})
	if !oracle.Discriminate {
		t.Fatalf("oracle should discriminate: %+v", oracle)
	}
	blind := false
	for _, finding := range findings {
		if finding.Kind == "BLIND_403" && finding.MutualInfo > 0 {
			blind = true
		}
	}
	if !blind {
		t.Fatalf("expected BLIND_403 finding, got %+v", findings)
	}
}
