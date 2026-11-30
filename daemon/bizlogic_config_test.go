package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeBizLogicConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "daemon.bizlogic.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func bizLogicJSON(headers string) string {
	return `{
  "omnislash_config": "config.lab.json",
  "proxies": "",
  "log_file": "",
  "poll_interval": "1s",
  "concurrency": 1,
  "control_addr": "",
  "bizlogic": {
    "enabled": true,
    "isolator": "4e7b0d92a1f6c835",
    "capsules": [
      {"id":"user_a","token_env":"OMNI_TOKEN_A","cookie_env":"OMNI_COOKIE_A","headers":` + headers + `},
      {"id":"user_b","token_env":"OMNI_TOKEN_B","cookie_env":"OMNI_COOKIE_B","headers":{}}
    ],
    "features": {"kripke_joyal":true,"leray_serre":true,"octagon":true,
                 "egraph_json":true,"myerson_pacer":true,"dmrg_qubo":true,"scm":true}
  },
  "jobs": [
    {"name":"user_a","target":{"addr":"127.0.0.1:3000","host":"127.0.0.1","path":"/v1/orders?_omni_cb=stale"},"tls":"h1","probe":"gadget","gadget_mode":"standalone"},
    {"name":"user_b","target":{"addr":"127.0.0.1:8080","host":"127.0.0.1","path":"/v1/orders"},"tls":"h1","probe":"gadget","gadget_mode":"standalone"}
  ]
}`
}

func TestBizLogicConfigReadsSecretsFromEnvironmentOnly(t *testing.T) {
	const tokenA = `tok"en\A`
	t.Setenv("OMNI_TOKEN_A", tokenA)
	t.Setenv("OMNI_COOKIE_A", "sid=abcdef")
	t.Setenv("OMNI_TOKEN_B", "token-b")
	t.Setenv("OMNI_COOKIE_B", "sid=fedcba")

	headers := `{"Authorization":"Bearer ${OMNI_TOKEN_A}","Cookie":"${OMNI_COOKIE_A}"}`
	path := writeBizLogicConfig(t, bizLogicJSON(headers))
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	got := cfg.BizLogic.Capsules[0].Headers["Authorization"]
	if got != "Bearer "+tokenA {
		t.Fatalf("token placeholder not expanded: %q", got)
	}
	if cfg.BizLogic.Capsules[0].Headers["Cookie"] != "sid=abcdef" {
		t.Fatal("cookie placeholder not expanded")
	}
	if !cfg.BizLogic.Features.KripkeJoyal || !cfg.BizLogic.Features.DMRGQUBO || !cfg.BizLogic.Features.SCM {
		t.Fatal("feature toggles were not decoded")
	}
	for i := range cfg.Jobs {
		if !strings.Contains(cfg.Jobs[i].Target.Path, "_omni_cb=4e7b0d92a1f6c835") {
			t.Fatalf("job %q path lacks forced isolator: %q", cfg.Jobs[i].Name, cfg.Jobs[i].Target.Path)
		}
		if strings.Contains(cfg.Jobs[i].Target.Path, "stale") {
			t.Fatalf("job %q kept a stale isolator", cfg.Jobs[i].Name)
		}
	}

	onDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(onDisk), tokenA) || strings.Contains(string(onDisk), "Bearer tok") {
		t.Fatal("secret was persisted to the config file")
	}
}

func TestBizLogicConfigFailsClosedWithoutSecrets(t *testing.T) {
	t.Setenv("OMNI_TOKEN_A", "")
	t.Setenv("OMNI_COOKIE_A", "sid=abcdef")
	t.Setenv("OMNI_TOKEN_B", "token-b")
	t.Setenv("OMNI_COOKIE_B", "sid=fedcba")
	path := writeBizLogicConfig(t, bizLogicJSON(`{}`))
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "OMNI_TOKEN_A") {
		t.Fatalf("missing token must fail closed, got %v", err)
	}
}

func TestBizLogicConfigRejectsUnlistedPlaceholder(t *testing.T) {
	t.Setenv("OMNI_TOKEN_A", "a")
	t.Setenv("OMNI_COOKIE_A", "a")
	t.Setenv("OMNI_TOKEN_B", "b")
	t.Setenv("OMNI_COOKIE_B", "b")
	path := writeBizLogicConfig(t, bizLogicJSON(`{"X-Secret":"${HOME}"}`))
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "unsupported environment placeholder") {
		t.Fatalf("unlisted env placeholder must be rejected, got %v", err)
	}
}

func TestBizLogicTemplateLoadsWithEnvironment(t *testing.T) {
	t.Setenv("OMNI_TOKEN_A", "token-a")
	t.Setenv("OMNI_COOKIE_A", "cookie-a")
	t.Setenv("OMNI_TOKEN_B", "token-b")
	t.Setenv("OMNI_COOKIE_B", "cookie-b")
	cfg, err := LoadConfig("../examples/daemon/daemon-bizlogic.template.json")
	if err != nil {
		t.Fatalf("template must be a valid daemon config: %v", err)
	}
	if !cfg.BizLogic.Enabled || len(cfg.BizLogic.Capsules) != 2 {
		t.Fatal("template must declare two enabled capsules")
	}
	if cfg.BizLogic.Capsules[0].Headers["Authorization"] != "Bearer token-a" {
		t.Fatal("template must read token A from the environment")
	}
	for i := range cfg.Jobs {
		if !strings.Contains(cfg.Jobs[i].Target.Path, "_omni_cb="+cfg.BizLogic.Isolator) {
			t.Fatalf("template job %q lacks the forced isolator", cfg.Jobs[i].Name)
		}
	}
}

func TestCapsuleForJobMapsSeamSuffixes(t *testing.T) {
	cases := map[string]string{
		"user_a":              "user_a",
		"user_b":              "user_b",
		"user_a.v1_login":     "user_a",
		"user_b.graphql":      "user_b",
		"user_a.sso-redirect": "user_a",
		"standalone-gadget":   "",
		"user_c.v1":           "",
		"user_a.":             "",
		"user_a.bad name":     "",
	}
	for name, want := range cases {
		if got := capsuleForJob(name); got != want {
			t.Errorf("capsuleForJob(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestBizLogicSuffixedJobsGetIsolator(t *testing.T) {
	t.Setenv("OMNI_TOKEN_A", "token-a")
	t.Setenv("OMNI_COOKIE_A", "cookie-a")
	t.Setenv("OMNI_TOKEN_B", "token-b")
	t.Setenv("OMNI_COOKIE_B", "cookie-b")
	var raw map[string]any
	if err := json.Unmarshal([]byte(bizLogicJSON(`{}`)), &raw); err != nil {
		t.Fatal(err)
	}
	base := raw["jobs"].([]any)[0].(map[string]any)
	jobs := []any{}
	for _, seam := range []struct{ name, path string }{
		{"user_a.v1_login", "/api/v1/users/login"},
		{"user_b.v1_login", "/api/v1/users/login"},
		{"user_a.graphql", "/graphql/users"},
		{"user_b.graphql", "/graphql/users"},
	} {
		job := map[string]any{}
		for k, v := range base {
			job[k] = v
		}
		job["name"] = seam.name
		job["target"] = map[string]any{
			"addr": "127.0.0.1:3000", "host": "127.0.0.1", "path": seam.path,
		}
		jobs = append(jobs, job)
	}
	raw["jobs"] = jobs
	body, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(writeBizLogicConfig(t, string(body)))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if len(cfg.Jobs) != 4 {
		t.Fatalf("jobs = %d, want 4", len(cfg.Jobs))
	}
	for i := range cfg.Jobs {
		if capsuleForJob(cfg.Jobs[i].Name) == "" {
			t.Fatalf("job %q lost its capsule mapping", cfg.Jobs[i].Name)
		}
		if !strings.Contains(cfg.Jobs[i].Target.Path, "_omni_cb=4e7b0d92a1f6c835") {
			t.Fatalf("job %q path lacks forced isolator: %q", cfg.Jobs[i].Name, cfg.Jobs[i].Target.Path)
		}
	}
}

func TestBizLogicConfigIsDisabledByDefault(t *testing.T) {
	path := writeBizLogicConfig(t, strings.Replace(bizLogicJSON(`{}`), `"enabled": true`, `"enabled": false`, 1))
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.BizLogic.Enabled {
		t.Fatal("disabled bizlogic contour must be inert")
	}
	for i := range cfg.Jobs {
		if strings.Contains(cfg.Jobs[i].Target.Path, "_omni_cb=4e7b0d92a1f6c835") {
			t.Fatalf("disabled contour must not rewrite job %q", cfg.Jobs[i].Name)
		}
	}
}

func TestBizLogicConfigExpandsOOBHostPlaceholder(t *testing.T) {
	t.Setenv("OMNI_TOKEN_A", "token-a")
	t.Setenv("OMNI_COOKIE_A", "cookie-a")
	t.Setenv("OMNI_TOKEN_B", "token-b")
	t.Setenv("OMNI_COOKIE_B", "cookie-b")
	t.Setenv("OMNI_OOB_HOST", "oob.example.test")

	headers := `{"X-Collision":"${OMNI_OOB_HOST}"}`
	cfg, err := LoadConfig(writeBizLogicConfig(t, bizLogicJSON(headers)))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if got := cfg.BizLogic.Capsules[0].Headers["X-Collision"]; got != "oob.example.test" {
		t.Fatalf("OOB placeholder not expanded: %q", got)
	}
	if !allowedBizLogicPlaceholders["OMNI_OOB_HOST"] || allowedBizLogicEnv["OMNI_OOB_HOST"] {
		t.Fatal("OOB host must expand but must not be usable as a capsule token source")
	}
}
