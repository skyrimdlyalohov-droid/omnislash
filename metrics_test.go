package omnislash

import (
	"strings"
	"testing"
)

func TestRenderMetricsIncludesPoolCircuitAndModelStatus(t *testing.T) {
	stats := Stats{
		Total:      3,
		Available:  2,
		InCooldown: 1,
		Disabled:   0,
		Circuit: &CircuitState{
			Tripped:      true,
			Total:        9,
			RecentBlocks: 5,
			Threshold:    5,
		},
		Scraper: &ScraperStats{Candidates: 120, Accepted: 4},
	}
	out := renderMetrics(stats, map[string]any{"status": "neutral_incompatible"})
	for _, want := range []string{
		"omnislash_proxies_total 3",
		"omnislash_proxies_available 2",
		"omnislash_proxies_in_cooldown 1",
		"omnislash_circuit_open 1",
		"omnislash_circuit_blocks_total 9",
		"omnislash_circuit_blocks_recent 5",
		"omnislash_circuit_threshold 5",
		"omnislash_scraper_candidates 120",
		"omnislash_scraper_accepted 4",
		`omnislash_model_loaded{status="neutral_incompatible"} 1`,
		"omnislash_goroutines",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics missing %q\n%s", want, out)
		}
	}
}

func TestRenderMetricsOmitsAbsentSections(t *testing.T) {
	out := renderMetrics(Stats{Total: 1, Available: 1}, nil)
	if strings.Contains(out, "omnislash_circuit_open") {
		t.Fatalf("unexpected circuit metric:\n%s", out)
	}
	if strings.Contains(out, "omnislash_model_loaded") {
		t.Fatalf("unexpected model metric:\n%s", out)
	}
	if !strings.Contains(out, "omnislash_proxies_available 1") {
		t.Fatalf("missing pool metric:\n%s", out)
	}
}

func TestEscapePrometheusLabel(t *testing.T) {
	got := escapePrometheusLabel("a\"b\nc\\d")
	want := `a\"b\nc\\d`
	if got != want {
		t.Fatalf("escape = %q, want %q", got, want)
	}
}
