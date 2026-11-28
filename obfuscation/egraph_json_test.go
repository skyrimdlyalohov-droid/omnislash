package obfuscation

import (
	"strings"
	"testing"
)

func TestDuplicateKeyBypassesFirstWinsValidator(t *testing.T) {
	base := []byte(`{"role":"user","amount":100}`)
	graph := BuildJSONEGraph(base, nil)
	if len(graph.Nodes) < 3 {
		t.Fatalf("expected base, unicode and duplicate nodes, got %d", len(graph.Nodes))
	}
	var duplicate []byte
	for _, node := range graph.Nodes {
		if node.Kind == "duplicate_key" {
			duplicate = node.Body
		}
	}
	if duplicate == nil {
		t.Fatal("duplicate_key collision was not generated")
	}
	if !ParserDisagreement(duplicate) {
		t.Fatalf("duplicate key body has no parser disagreement: %s", duplicate)
	}
	if got := FieldValue(duplicate, "role", "first"); got != "user" {
		t.Fatalf("first-wins validator saw %v, want user", got)
	}
	if got := FieldValue(duplicate, "role", "last"); got != "admin" {
		t.Fatalf("last-wins validator saw %v, want admin", got)
	}
	if strings.Count(string(duplicate), `"role"`) != 2 {
		t.Fatalf("expected two role keys in %s", duplicate)
	}
}

func TestUnicodeEscapeIsSemanticallyEquivalent(t *testing.T) {
	base := []byte(`{"role":"user","amount":100}`)
	graph := BuildJSONEGraph(base, nil)
	baseSemantic := graph.Nodes[0].LastSemantic
	found := false
	for _, node := range graph.Nodes {
		if node.Kind != "unicode_escape" {
			continue
		}
		found = true
		if !strings.Contains(string(node.Body), `\u0072ole`) {
			t.Fatalf("unicode escape missing: %s", node.Body)
		}
		if node.LastSemantic != baseSemantic {
			t.Fatalf("unicode variant changed semantics: %q vs %q", node.LastSemantic, baseSemantic)
		}
		if ParserDisagreement(node.Body) {
			t.Fatalf("a single escaped key must not create a duplicate-key disagreement")
		}
	}
	if !found {
		t.Fatal("unicode_escape collision was not generated")
	}
}

func TestNumericBoundaryCollision(t *testing.T) {
	base := []byte(`{"role":"user","amount":100}`)
	graph := BuildJSONEGraph(base, nil)
	boundaries := 0
	for _, node := range graph.Nodes {
		if node.Kind != "numeric_boundary" {
			continue
		}
		boundaries++
		if strings.Contains(string(node.Body), "9007199254740993") && !FloatIntCollision(node.Body, "amount") {
			t.Fatalf("int64/float64 boundary was not detected: %s", node.Body)
		}
	}
	if boundaries < 4 {
		t.Fatalf("expected four numeric boundary variants, got %d", boundaries)
	}
}

func TestMassAssignmentFromProfile(t *testing.T) {
	base := []byte(`{"role":"user","amount":100}`)
	profile := []byte(`{"role":"user","is_admin":false,"balance":0,"nickname":"n"}`)
	graph := BuildJSONEGraph(base, profile)
	mass := make(map[string]string)
	for _, node := range graph.Nodes {
		if node.Kind == "mass_assignment" {
			mass[node.ID] = string(node.Body)
		}
	}
	if len(mass) < 2 {
		t.Fatalf("expected mass-assignment variants, got %v", mass)
	}
	if body := mass["mass-role"]; !strings.Contains(body, `"role":"admin"`) {
		t.Fatalf("role was not mass-assigned: %s", body)
	}
	if body := mass["mass-is_admin"]; !strings.Contains(body, `"is_admin":true`) {
		t.Fatalf("is_admin was not mass-assigned: %s", body)
	}
}

func TestGraphQLAliasCollision(t *testing.T) {
	base := []byte(`{"query":"query { viewer { role } }"}`)
	graph := BuildJSONEGraph(base, nil)
	found := false
	for _, node := range graph.Nodes {
		if node.Kind == "graphql_alias" && strings.Contains(string(node.Body), `a: viewer`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("graphql alias collision missing in %+v", graph.Nodes)
	}
}
