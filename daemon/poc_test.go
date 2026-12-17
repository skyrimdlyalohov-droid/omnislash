package daemon

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

func TestPoCExportRedactsSecretsAndKeepsRequestBytes(t *testing.T) {
	secret := "Bearer capsule-token-SECRET123"
	cfg := testConfig(prefixJob("wcd-metrics", "metrics.example.test:443"))
	cfg.BizLogic.Enabled = true
	cfg.BizLogic.Capsules = []CapsuleConfig{{
		ID:      "user_a",
		Headers: map[string]string{"Authorization": secret},
	}}
	dir := t.TempDir()
	cfg.PoCDir = dir
	d, err := New(cfg, &orderExec{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := "GET /metrics?v=1 HTTP/1.1\r\nHost: metrics.example.test\r\nAuthorization: " + secret + "\r\n\r\n"
	res := &probe.Result{
		Probe: "wcd-path-delimiter",
		RawPair: &probe.RawPair{
			Clean: raw, Mutated: raw, Minimal: raw, Mutation: "wcd",
		},
		Responses: []probe.Response{{Seq: 1, Status: 200}, {Seq: 2, Status: 301}},
		Findings: []probe.Finding{
			{
				Kind: "wcd_cache_poisoned", Confidence: probe.ConfidenceHigh,
				Detail: "token=" + secret + " status 200 -> 301",
			},
			{
				Kind: "combined_weak_shift", Confidence: probe.ConfidenceMedium,
				Detail: "mahalanobis=1.200 dims=5", Score: probe.CombinedShiftScore(1.2),
			},
		},
	}

	d.maybeExportPoC(&cfg.Jobs[0], res)
	files, err := filepath.Glob(filepath.Join(dir, "*.http"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Fatalf("PoC files = %v, want exactly one", files)
	}
	name := filepath.Base(files[0])
	wantName := regexp.MustCompile(`^wcd-metrics_[0-9]{8}T[0-9]{6}\.[0-9]{9}Z\.http$`)
	if !wantName.MatchString(name) {
		t.Fatalf("PoC name = %q, want <job>_<timestamp>.http", name)
	}
	body, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if strings.Contains(text, secret) {
		t.Fatalf("PoC leaked the capsule secret: %s", text)
	}
	for _, want := range []string{
		"[REDACTED]",
		"# job=wcd-metrics probe=wcd-path-delimiter",
		"# baseline_status=200 mutated_status=301",
		"# request=AST-ddmin minimal",
		"# finding=wcd_cache_poisoned confidence=high",
		"# shift=cache isolator retained the mutated response",
		"GET /metrics?v=1 HTTP/1.1\r\nHost: metrics.example.test\r\nAuthorization: [REDACTED]\r\n\r\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("PoC missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "# finding=combined_weak_shift") {
		t.Fatalf("below-threshold combined shift must not be exported:\n%s", text)
	}
	info, err := os.Stat(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("PoC mode = %o, want 600", info.Mode().Perm())
	}
}

func TestPoCExportScoreGateAndExactExchangeFallback(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(prefixJob("h2bin-metrics", "metrics.example.test:443"))
	cfg.PoCDir = dir
	d, err := New(cfg, &orderExec{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	job := &cfg.Jobs[0]

	low := &probe.Result{
		Probe:     "differential-fuzz",
		Findings:  []probe.Finding{{Kind: "combined_weak_shift", Detail: "mahalanobis=2.0 dims=5"}},
		Exchanges: []probe.Exchange{{Seq: 1, Raw: "GET /low HTTP/1.1\r\nHost: x\r\n\r\n"}},
	}
	d.maybeExportPoC(job, low)
	if files, _ := filepath.Glob(filepath.Join(dir, "*.http")); len(files) != 0 {
		t.Fatalf("low-score finding wrote %v", files)
	}

	// A downgraded (medium) desync_confirmed is a lead, not a confirmed
	// reproduction: it must not produce a PoC either.
	mediumDesync := &probe.Result{
		Probe: "differential-fuzz",
		Findings: []probe.Finding{
			{Kind: "desync_confirmed", Confidence: probe.ConfidenceMedium, Detail: "downgraded by confirmCrossExit"},
		},
		Exchanges: []probe.Exchange{
			{Seq: 1, Raw: "GET /baseline HTTP/1.1\r\nHost: x\r\n\r\n"},
			{Seq: 2, Raw: "POST /mutated HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nBAD "},
		},
		Responses: []probe.Response{{Seq: 1, Status: 200}, {Seq: 2, Status: 400}},
	}
	d.maybeExportPoC(job, mediumDesync)
	if files, _ := filepath.Glob(filepath.Join(dir, "*.http")); len(files) != 0 {
		t.Fatalf("medium desync_confirmed wrote %v", files)
	}

	high := &probe.Result{
		Probe: "differential-fuzz",
		Findings: []probe.Finding{
			{Kind: "combined_weak_shift", Detail: "mahalanobis=21.334 dims=5"},
			{Kind: "desync_confirmed", Confidence: probe.ConfidenceHigh, Detail: "FSM verdict"},
			{Kind: "extra_response", Confidence: probe.ConfidenceHigh, Detail: "victim marker echoed"},
		},
		Exchanges: []probe.Exchange{
			{Seq: 1, Raw: "GET /baseline HTTP/1.1\r\nHost: x\r\n\r\n"},
			{Seq: 2, Raw: "POST /mutated HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
		},
		Responses: []probe.Response{{Seq: 1, Status: 200}, {Seq: 2, Status: 400}},
	}
	d.maybeExportPoC(job, high)
	files, err := filepath.Glob(filepath.Join(dir, "*.http"))
	if err != nil || len(files) != 1 {
		t.Fatalf("PoC files = %v, err=%v, want one", files, err)
	}
	body, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, want := range []string{
		"# finding=combined_weak_shift confidence=- score=0.877",
		"# finding=desync_confirmed confidence=high",
		"# request=exact socket bytes",
		"POST /mutated HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("PoC missing %q:\n%s", want, text)
		}
	}
}

// TestPoCExportMediumObjectiveKindsStayOut locks the arbiter round-2 ruling
// for sibling kinds: a non-high finding of any confirmed kind must never be
// listed in a byte-exact PoC, even when a high finding from the same result
// opens the export. The evidence-only smuggled_response_observed stays
// exempt (its medium form is a real parser differential).
func TestPoCExportMediumObjectiveKindsStayOut(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(prefixJob("h2bin-metrics", "metrics.example.test:443"))
	cfg.PoCDir = dir
	d, err := New(cfg, &orderExec{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	job := &cfg.Jobs[0]
	exchange := []probe.Exchange{
		{Seq: 1, Raw: "GET /baseline HTTP/1.1\r\nHost: x\r\n\r\n"},
		{Seq: 2, Raw: "POST /mutated HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
	}
	responses := []probe.Response{{Seq: 1, Status: 200}, {Seq: 2, Status: 400}}

	// Medium smuggle_confirmed alone must not export anything.
	mediumOnly := &probe.Result{
		Probe: "differential-fuzz",
		Findings: []probe.Finding{
			{Kind: "smuggle_confirmed", Confidence: probe.ConfidenceMedium, Detail: "downgraded mid-flight"},
		},
		Exchanges: exchange,
		Responses: responses,
	}
	d.maybeExportPoC(job, mediumOnly)
	if files, _ := filepath.Glob(filepath.Join(dir, "*.http")); len(files) != 0 {
		t.Fatalf("medium smuggle_confirmed wrote %v", files)
	}

	// A high finding opens the export, but the medium sibling must not be
	// listed in the file.
	mixed := &probe.Result{
		Probe: "differential-fuzz",
		Findings: []probe.Finding{
			{Kind: "desync_confirmed", Confidence: probe.ConfidenceHigh, Detail: "victim marker echoed"},
			{Kind: "extra_response", Confidence: probe.ConfidenceHigh, Detail: "victim marker echoed"},
			{Kind: "smuggle_confirmed", Confidence: probe.ConfidenceMedium, Detail: "downgraded mid-flight"},
		},
		Exchanges: exchange,
		Responses: responses,
	}
	d.maybeExportPoC(job, mixed)
	files, _ := filepath.Glob(filepath.Join(dir, "*.http"))
	if len(files) != 1 {
		t.Fatalf("mixed PoC files = %v, want one", files)
	}
	body, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if strings.Contains(text, "# finding=smuggle_confirmed confidence=medium") {
		t.Fatalf("medium smuggle_confirmed leaked into the PoC:\n%s", text)
	}
	if !strings.Contains(text, "# finding=desync_confirmed confidence=high") {
		t.Fatalf("high desync_confirmed missing from the PoC:\n%s", text)
	}

	// The evidence-only smuggled_response_observed keeps its medium export.
	evidenceOnly := &probe.Result{
		Probe: "differential-fuzz",
		Findings: []probe.Finding{
			{Kind: "smuggled_response_observed", Confidence: probe.ConfidenceMedium, Detail: "parser differential"},
		},
		Exchanges: exchange,
		Responses: responses,
	}
	d.maybeExportPoC(job, evidenceOnly)
	files, _ = filepath.Glob(filepath.Join(dir, "*.http"))
	if len(files) != 2 {
		t.Fatalf("smuggled_response_observed PoC files = %v, want two total", files)
	}
}

func TestLoadConfigDefaultPoCDirNextToLogFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "daemon.json")
	doc := `{
		"omnislash_config": "config.json",
		"log_file": "logs/audit.jsonl",
		"jobs": [{"name":"j","target":{"addr":"x.test:443","host":"x.test","path":"/"},"probe":"smuggle-chain","variant":"cl.te"}]
	}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "logs", "poc"); cfg.PoCDir != want {
		t.Fatalf("PoCDir = %q, want %q", cfg.PoCDir, want)
	}
	if want := filepath.Join(dir, "logs", "audit.jsonl"); cfg.LogFile != want {
		t.Fatalf("LogFile = %q, want %q", cfg.LogFile, want)
	}
}

func TestPoCExportBellQueueAndScopeBlock(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(prefixJob("bell", "metrics.example.test:443"))
	cfg.PoCDir = dir
	d, err := New(cfg, &orderExec{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw := "GET /queue HTTP/1.1\r\nHost: metrics.example.test\r\n\r\n"
	res := &probe.Result{
		Probe:     "smuggle-chain",
		RawPair:   &probe.RawPair{Clean: raw, Mutated: raw, Minimal: raw, Mutation: "bell"},
		Exchanges: []probe.Exchange{{Seq: 1, Raw: raw}},
		Responses: []probe.Response{{Seq: 1, Status: 200}},
		Findings: []probe.Finding{{
			Kind: "bell_queue_coupling", Confidence: probe.ConfidenceHigh,
			Detail: "CHSH S=2.6 tags=A/B", Score: 1,
		}},
	}
	d.maybeExportPoC(&cfg.Jobs[0], res)
	files, _ := filepath.Glob(filepath.Join(dir, "*.http"))
	if len(files) != 1 {
		t.Fatalf("bell PoC files = %v, want one", files)
	}
	if err := os.Remove(files[0]); err != nil {
		t.Fatal(err)
	}

	scope, err := omnislash.NewScope(omnislash.ScopeConfig{
		Enabled: true, AllowHosts: []string{"other.test"}, AllowPorts: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	d.ui = omnislash.UIOptions{
		Scope:  scope,
		Config: &omnislash.Config{Scope: omnislash.ScopeConfig{Enabled: true, AllowHosts: []string{"other.test"}}},
	}
	d.maybeExportPoC(&cfg.Jobs[0], res)
	if files, _ := filepath.Glob(filepath.Join(dir, "*.http")); len(files) != 0 {
		t.Fatalf("out-of-scope bell PoC was exported: %v", files)
	}
}
