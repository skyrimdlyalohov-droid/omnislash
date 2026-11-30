package daemon

import (
	"os"
	"strings"

	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

// bizLogicSecrets collects the values that must never reach JSONL or stderr.
// Capsule header values are already environment-expanded at config load; the
// named token/cookie variables are also included so a value that is not
// referenced by a header is still redacted if it appears in a response echo.
func bizLogicSecrets(cfg *Config) []string {
	if cfg == nil || !cfg.BizLogic.Enabled {
		return nil
	}
	out := make([]string, 0, 8)
	seen := make(map[string]bool, 8)
	add := func(value string) {
		value = strings.TrimSpace(value)
		if len(value) < 4 || seen[value] {
			return
		}
		seen[value] = true
		out = append(out, value)
	}
	for _, capsule := range cfg.BizLogic.Capsules {
		for _, value := range capsule.Headers {
			add(value)
		}
		for _, env := range []string{capsule.TokenEnv, capsule.CookieEnv} {
			if env == "" {
				continue
			}
			add(os.Getenv(env))
		}
	}
	return out
}

// secretValues is the daemon-level accessor used by every serialization path.
func (d *Daemon) secretValues() []string {
	if d == nil {
		return nil
	}
	return bizLogicSecrets(&d.cfg)
}

// redactResult returns a sanitized copy for JSONL/Caido export. The in-memory
// Result keeps the real bytes so solvers and replay files stay usable.
func (d *Daemon) redactResult(res *probe.Result) *probe.Result {
	return probe.RedactResult(res, d.secretValues())
}

func (d *Daemon) redactText(text string) string {
	return probe.RedactText(text, d.secretValues())
}

func (d *Daemon) redactBytes(raw []byte) []byte {
	return probe.RedactBytes(raw, d.secretValues())
}
