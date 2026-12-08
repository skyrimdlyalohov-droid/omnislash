package omnislash

import (
	"fmt"
	"runtime"
	"strings"
)

// renderMetrics emits a dependency-free Prometheus exposition snapshot for the
// pool/circuit/model health signals. It deliberately avoids per-proxy labels so
// cardinality stays bounded; detailed per-proxy data remains in /stats.
func renderMetrics(stats Stats, model any) string {
	var b strings.Builder
	writeGauge := func(name, help string, value float64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %v\n", name, help, name, name, value)
	}
	writeCounter := func(name, help string, value float64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s counter\n%s %v\n", name, help, name, name, value)
	}

	writeGauge("omnislash_proxies_total", "Configured proxies in the pool.", float64(stats.Total))
	writeGauge("omnislash_proxies_available", "Proxies currently available.", float64(stats.Available))
	writeGauge("omnislash_proxies_in_cooldown", "Proxies in cooldown.", float64(stats.InCooldown))
	writeGauge("omnislash_proxies_disabled", "Proxies disabled by the pool.", float64(stats.Disabled))
	if stats.Circuit != nil {
		open := 0.0
		if stats.Circuit.Tripped {
			open = 1.0
		}
		writeGauge("omnislash_circuit_open", "Global circuit breaker state (1=open).", open)
		writeCounter("omnislash_circuit_blocks_total", "Configured block statuses observed.", float64(stats.Circuit.Total))
		writeGauge("omnislash_circuit_blocks_recent", "Block statuses inside the sliding window.", float64(stats.Circuit.RecentBlocks))
		writeGauge("omnislash_circuit_threshold", "Block threshold that opens the circuit.", float64(stats.Circuit.Threshold))
	}
	if stats.Scraper != nil {
		writeGauge("omnislash_scraper_candidates", "Scraper candidates seen in the last refresh.", float64(stats.Scraper.Candidates))
		writeGauge("omnislash_scraper_accepted", "Scraper candidates accepted by admission.", float64(stats.Scraper.Accepted))
	}
	writeGauge("omnislash_goroutines", "Live goroutines in the process.", float64(runtime.NumGoroutine()))

	status := modelStatusValue(model)
	if status != "" {
		fmt.Fprintf(&b, "# HELP omnislash_model_loaded Meta-ML model load state (1=current state).\n")
		fmt.Fprintf(&b, "# TYPE omnislash_model_loaded gauge\n")
		fmt.Fprintf(&b, "omnislash_model_loaded{status=\"%s\"} 1\n", escapePrometheusLabel(status))
	}
	return b.String()
}

func modelStatusValue(model any) string {
	switch value := model.(type) {
	case nil:
		return ""
	case string:
		return value
	case map[string]any:
		if status, ok := value["status"].(string); ok {
			return status
		}
	case map[string]string:
		return value["status"]
	}
	return ""
}

func escapePrometheusLabel(value string) string {
	replacer := strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\"", "\\\"")
	return replacer.Replace(value)
}
