package daemon

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

func bizLogicTestDaemon(enabled bool) *Daemon {
	return &Daemon{
		cfg: Config{BizLogic: BizLogicConfig{
			Enabled:  enabled,
			Isolator: "4e7b0d92a1f6c835",
			Capsules: []CapsuleConfig{{ID: "user_a"}, {ID: "user_b"}},
			Features: BizLogicFeatures{KripkeJoyal: true, Octagon: true, SCM: true},
		}},
		bizExchanges: make(map[string][]probe.CapsuleExchange, 2),
	}
}

func bizLogicTestResult(body string) *probe.Result {
	return &probe.Result{
		Probe:  "differential-fuzz",
		Target: "127.0.0.1:3001",
		Exchanges: []probe.Exchange{{
			Seq: 1,
			Raw: "GET /v1/orders?_omni_cb=4e7b0d92a1f6c835 HTTP/1.1\r\n" +
				"Authorization: Bearer AUDIT_LEAK_SENTINEL\r\n\r\n",
		}},
		Responses: []probe.Response{{
			Seq: 1, Status: 200, Body: body, At: 2 * time.Millisecond,
		}},
	}
}

func TestBizLogicAuditPromotesScoresWithoutCredentials(t *testing.T) {
	d := bizLogicTestDaemon(true)
	aJob := &JobConfig{Name: "user_a"}
	bJob := &JobConfig{Name: "user_b"}

	first := d.observeBizLogic(aJob, bizLogicTestResult(`{"ok":true}`))
	if first == nil || first.Capsule != "user_a" || first.Exchanges != 1 {
		t.Fatalf("unexpected first capsule audit: %+v", first)
	}
	if first.Commutativity != nil {
		t.Fatal("one capsule cannot produce a cross-capsule comparison")
	}

	second := d.observeBizLogic(bJob, bizLogicTestResult(`{"ok":true,"trace":"aabbccdd"}`))
	if second == nil || second.PairCount != 1 {
		t.Fatalf("expected one matched pair, got %+v", second)
	}
	if second.Commutativity == nil || second.Commutativity.ObjectID == "" {
		t.Fatalf("commutativity metrics not promoted: %+v", second)
	}
	if second.BlindOracle == nil {
		t.Fatal("blind oracle result must be present for a matched pair")
	}
	if len(second.Features) != 3 {
		t.Fatalf("feature list must reflect config, got %v", second.Features)
	}

	encoded, err := json.Marshal(struct {
		BizLogic *BizLogicAudit `json:"bizlogic"`
	}{BizLogic: second})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "AUDIT_LEAK_SENTINEL") || strings.Contains(string(encoded), "Authorization") {
		t.Fatalf("credentials leaked into audit: %s", encoded)
	}
	if strings.Contains(string(encoded), "HTTP/1.1") {
		t.Fatalf("raw request line leaked into audit: %s", encoded)
	}
}

func TestBizLogicAuditIsInertWhenDisabled(t *testing.T) {
	d := bizLogicTestDaemon(false)
	if got := d.observeBizLogic(&JobConfig{Name: "user_a"}, bizLogicTestResult(`{}`)); got != nil {
		t.Fatalf("disabled contour must not emit audit metrics: %+v", got)
	}
}

func TestBizLogicEGraphUsesCapturedJSONWithoutLeakingValues(t *testing.T) {
	d := bizLogicTestDaemon(true)
	d.cfg.BizLogic.Features.EGraphJSON = true
	res := bizLogicTestResult(`{"ok":true}`)
	res.Exchanges[0].Raw = "POST /v1/orders HTTP/1.1\r\n" +
		"Content-Type: application/json\r\n\r\n" +
		`{"role":"user","count":1,"token":"AUDIT_SECRET_VALUE"}`

	audit := d.observeBizLogic(&JobConfig{Name: "user_a", Target: TargetConfig{Host: "lab.test"}}, res)
	if audit == nil || audit.EGraphNodes == 0 || audit.EGraphClasses == 0 || len(audit.EGraphKinds) == 0 {
		t.Fatalf("egraph metrics missing: %+v", audit)
	}
	encoded, err := json.Marshal(audit)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"AUDIT_SECRET_VALUE", `"role"`, `"count"`} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("egraph audit leaked request values or keys: %s", encoded)
		}
	}
}

func TestBizLogicEGraphFailsClosedOutsideScope(t *testing.T) {
	d := bizLogicTestDaemon(true)
	d.cfg.BizLogic.Features.EGraphJSON = true
	scope, err := omnislash.NewScope(omnislash.ScopeConfig{
		Enabled: true, AllowHosts: []string{"allowed.test"}, AllowPorts: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	d.ui = omnislash.UIOptions{
		Scope:  scope,
		Config: &omnislash.Config{Scope: omnislash.ScopeConfig{Enabled: true, AllowHosts: []string{"allowed.test"}}},
	}
	res := bizLogicTestResult(`{"ok":true}`)
	res.Exchanges[0].Raw = "POST /v1/orders HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"role\":\"user\"}"
	audit := d.observeBizLogic(&JobConfig{Name: "user_a", Target: TargetConfig{Host: "evil.test"}}, res)
	if audit == nil || audit.EGraphNodes != 0 || len(audit.EGraphKinds) != 0 {
		t.Fatalf("out-of-scope target generated egraph data: %+v", audit)
	}
}

func TestBizLogicProbeFindingsPromotesAccessVerdicts(t *testing.T) {
	findings := bizLogicProbeFindings([]BizLogicFinding{
		{Kind: "BOLA", Confidence: probe.ConfidenceHigh, Detail: "foreign object leaked", Score: 0.8},
		{Kind: "BFLA", Confidence: probe.ConfidenceMedium, Detail: "verb mismatch", Score: 0.4},
	}, &BizLogicBlindOracle{MutualInfo: 0.7, Clusters: 2, Discriminate: true})
	if len(findings) != 3 {
		t.Fatalf("findings = %+v, want BOLA, BFLA and blind_403", findings)
	}
	byKind := map[string]probe.Finding{}
	for _, finding := range findings {
		byKind[finding.Kind] = finding
	}
	if byKind["bola"].Confidence != probe.ConfidenceHigh || byKind["bfla"].Confidence != probe.ConfidenceMedium {
		t.Fatalf("confidence mapping = %+v", byKind)
	}
	if byKind["blind_403"].Confidence != probe.ConfidenceHigh {
		t.Fatalf("blind_403 confidence = %+v", byKind["blind_403"])
	}
	encoded, _ := json.Marshal(findings)
	if strings.Contains(string(encoded), "Authorization") || strings.Contains(string(encoded), "cookie") {
		t.Fatalf("findings leaked credentials: %s", encoded)
	}
}
