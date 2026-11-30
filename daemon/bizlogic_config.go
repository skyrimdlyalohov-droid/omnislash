package daemon

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

// CapsuleConfig declares one authorized test identity. Secrets are never
// stored in the file: TokenEnv/CookieEnv name variables that must be present
// in the process environment, and header values may reference the same four
// whitelisted variables with ${NAME} placeholders.
type CapsuleConfig struct {
	ID        string            `json:"id"`
	TokenEnv  string            `json:"token_env,omitempty"`
	CookieEnv string            `json:"cookie_env,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
}

// BizLogicFeatures names the post-capture solvers enabled for an authorized
// business-logic audit. Every solver consumes already recorded traffic;
// none of them opens a socket.
type BizLogicFeatures struct {
	KripkeJoyal  bool `json:"kripke_joyal,omitempty"`
	LeraySerre   bool `json:"leray_serre,omitempty"`
	Octagon      bool `json:"octagon,omitempty"`
	EGraphJSON   bool `json:"egraph_json,omitempty"`
	MyersonPacer bool `json:"myerson_pacer,omitempty"`
	DMRGQUBO     bool `json:"dmrg_qubo,omitempty"`
	SCM          bool `json:"scm,omitempty"`
}

// BizLogicConfig is the two-capsule contour. Isolator is a 16-hex cache key
// forced into every capsule job path as _omni_cb; an empty value generates a
// fresh one at load time.
type BizLogicConfig struct {
	Enabled  bool             `json:"enabled,omitempty"`
	Isolator string           `json:"isolator,omitempty"`
	Capsules []CapsuleConfig  `json:"capsules,omitempty"`
	Features BizLogicFeatures `json:"features,omitempty"`
}

var (
	bizLogicEnvVar = regexp.MustCompile(`\$\{(OMNI_(?:TOKEN|COOKIE)_(?:A|B)|OMNI_OOB_HOST)\}`)
	bizLogicAnyVar = regexp.MustCompile(`\$\{[A-Za-z_][A-Za-z0-9_]*\}`)
	bizLogicHex16  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	// A job may carry a seam suffix (user_a.v1_login) so a single config can
	// pair both capsules on several routes while job names stay unique.
	bizLogicJobName = regexp.MustCompile(`^user_([ab])(?:\.[a-z0-9][a-z0-9_-]{0,31})?$`)
)

// capsuleForJob maps both a bare capsule name and a suffixed seam name to the
// capsule that owns the job. Names outside the two-capsule contour return "".
func capsuleForJob(name string) string {
	match := bizLogicJobName.FindStringSubmatch(strings.TrimSpace(name))
	if match == nil {
		return ""
	}
	return "user_" + match[1]
}

// allowedBizLogicEnv names only the four capsule secrets. A collision domain
// may appear in a header template but must never be mistaken for a capsule
// token source, so it is whitelisted for expansion only.
var allowedBizLogicEnv = map[string]bool{
	"OMNI_TOKEN_A":  true,
	"OMNI_TOKEN_B":  true,
	"OMNI_COOKIE_A": true,
	"OMNI_COOKIE_B": true,
}

var allowedBizLogicPlaceholders = map[string]bool{
	"OMNI_TOKEN_A":  true,
	"OMNI_TOKEN_B":  true,
	"OMNI_COOKIE_A": true,
	"OMNI_COOKIE_B": true,
	"OMNI_OOB_HOST": true,
}

// expandBizLogicEnv replaces only the whitelisted OMNI_* variables in the raw
// config JSON: four capsule secrets plus the optional OOB collision host.
// Values are JSON-escaped before substitution, so a token
// containing quotes or backslashes cannot break the document. Unknown names
// and missing values are hard errors: a template must never be run with
// literal placeholders or with an unrelated environment variable.
func expandBizLogicEnv(raw []byte) ([]byte, error) {
	var problem string
	out := bizLogicEnvVar.ReplaceAllFunc(raw, func(m []byte) []byte {
		name := string(m[2 : len(m)-1])
		value := os.Getenv(name)
		if !allowedBizLogicPlaceholders[name] {
			if problem == "" {
				problem = fmt.Sprintf("unsupported environment placeholder %s", name)
			}
			return m
		}
		if value == "" {
			if problem == "" {
				problem = fmt.Sprintf("environment variable %s is required but empty", name)
			}
			return m
		}
		quoted := strconv.Quote(value)
		return []byte(quoted[1 : len(quoted)-1])
	})
	if problem == "" {
		for _, m := range bizLogicAnyVar.FindAll(raw, -1) {
			name := string(m[2 : len(m)-1])
			if !allowedBizLogicPlaceholders[name] {
				problem = fmt.Sprintf("unsupported environment placeholder %s", name)
				break
			}
		}
	}
	if problem != "" {
		return nil, fmt.Errorf("daemon: bizlogic secrets: %s", problem)
	}
	return out, nil
}

// applyBizLogic validates the two-capsule declaration and forces the cache
// isolator into the paths of the jobs named after those capsules. It rejects
// unresolved placeholders so a header cannot silently carry a literal
// ${OMNI_...} string into an authorized run.
func applyBizLogic(cfg *Config) error {
	bc := &cfg.BizLogic
	if !bc.Enabled {
		return nil
	}
	seen := make(map[string]bool, len(bc.Capsules))
	for i, capsule := range bc.Capsules {
		if capsule.ID != "user_a" && capsule.ID != "user_b" {
			return fmt.Errorf("daemon: bizlogic.capsules[%d].id must be user_a or user_b", i)
		}
		if seen[capsule.ID] {
			return fmt.Errorf("daemon: duplicate bizlogic capsule %q", capsule.ID)
		}
		seen[capsule.ID] = true
		for _, pair := range []struct{ field, value string }{
			{"token_env", capsule.TokenEnv},
			{"cookie_env", capsule.CookieEnv},
		} {
			if !allowedBizLogicEnv[pair.value] {
				return fmt.Errorf("daemon: capsule %q: %s must name a whitelisted OMNI_* variable", capsule.ID, pair.field)
			}
			if os.Getenv(pair.value) == "" {
				return fmt.Errorf("daemon: capsule %q: %s is not set", capsule.ID, pair.value)
			}
		}
		for name, value := range capsule.Headers {
			if strings.Contains(value, "${") {
				return fmt.Errorf("daemon: capsule %q: unresolved placeholder in header %q", capsule.ID, name)
			}
			if !validCapsuleHeaderName(name) {
				return fmt.Errorf("daemon: capsule %q: invalid header name %q", capsule.ID, name)
			}
			if strings.ContainsAny(value, "\r\n") {
				return fmt.Errorf("daemon: capsule %q: header %q contains a line break", capsule.ID, name)
			}
		}
	}
	if len(seen) != 2 {
		return fmt.Errorf("daemon: bizlogic requires both user_a and user_b capsules")
	}
	if bc.Isolator == "" {
		bc.Isolator = probe.CacheBuster()
	} else if !bizLogicHex16.MatchString(bc.Isolator) {
		return fmt.Errorf("daemon: bizlogic.isolator must be 16 lowercase hex digits")
	}
	for i := range cfg.Jobs {
		job := &cfg.Jobs[i]
		if capsuleForJob(job.Name) == "" {
			continue
		}
		job.Target.Path = forceCacheBuster(job.Target.Path, bc.Isolator)
		if job.Path != "" {
			job.Path = forceCacheBuster(job.Path, bc.Isolator)
		}
		job.Target.Headers = capsuleHeaderList(bc, capsuleForJob(job.Name))
	}
	return nil
}

// validCapsuleHeaderName rejects names that could split the header block or
// smuggle a second request into an authorized capsule.
func validCapsuleHeaderName(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.', r == '!', r == '#', r == '$', r == '%',
			r == '&', r == '\'', r == '*', r == '+', r == '^', r == '`', r == '|', r == '~':
		default:
			return false
		}
	}
	return true
}

// capsuleHeaderList converts the map into an ordered []probe.Header. Order is
// deterministic so the exact request bytes are reproducible across runs.
func capsuleHeaderList(bc *BizLogicConfig, id string) []probe.Header {
	if bc == nil || id == "" {
		return nil
	}
	for _, capsule := range bc.Capsules {
		if capsule.ID != id {
			continue
		}
		keys := make([]string, 0, len(capsule.Headers))
		for key := range capsule.Headers {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out := make([]probe.Header, 0, len(keys))
		for _, key := range keys {
			out = append(out, probe.Header{Key: key, Value: capsule.Headers[key]})
		}
		return out
	}
	return nil
}

// forceCacheBuster replaces any stale _omni_cb value with the configured one
// and preserves the rest of the query and fragment.
func forceCacheBuster(rawPath, isolator string) string {
	path := rawPath
	if path == "" {
		path = "/"
	}
	u, err := url.Parse(path)
	if err != nil {
		return path + "?_omni_cb=" + isolator
	}
	q := u.Query()
	q.Set("_omni_cb", isolator)
	u.RawQuery = q.Encode()
	return u.String()
}
