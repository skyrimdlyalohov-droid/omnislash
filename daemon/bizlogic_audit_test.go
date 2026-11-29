package daemon

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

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
