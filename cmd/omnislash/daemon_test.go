package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skyrimdlyalohov-droid/omnislash/daemon"
)

func TestParseOptionsRejectsUnknownFlag(t *testing.T) {
	if _, err := parseOptions([]string{"-does-not-exist"}); err == nil {
		t.Fatal("unknown flag was accepted")
	}
}

func TestParseOptionsCollectsRepeatablePlaybooks(t *testing.T) {
	opts, err := parseOptions([]string{"-config", "daemon.json", "-playbook", "a.json", "-playbook", "b.json"})
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.playbookPaths) != 2 || opts.playbookPaths[0] != "a.json" || opts.playbookPaths[1] != "b.json" {
		t.Fatalf("playbooks = %v", opts.playbookPaths)
	}
	if opts.configPath != "daemon.json" {
		t.Fatalf("configPath = %q", opts.configPath)
	}
}

func TestOptionsValidate(t *testing.T) {
	cases := []struct {
		name string
		opts options
		want bool // true = valid
	}{
		{"missing config", options{}, false},
		{"daemon mode", options{configPath: "c.json"}, true},
		{"once", options{configPath: "c.json", once: true}, true},
		{"job", options{configPath: "c.json", jobName: "j"}, true},
		{"prefix", options{configPath: "c.json", jobPrefix: "p"}, true},
		{"job and once", options{configPath: "c.json", jobName: "j", once: true}, false},
		{"job and prefix", options{configPath: "c.json", jobName: "j", jobPrefix: "p"}, false},
		{"all one-shot", options{configPath: "c.json", jobName: "j", jobPrefix: "p", once: true}, false},
		{"full-auto", options{configPath: "c.json", fullAuto: true}, true},
		{"full-auto with once", options{configPath: "c.json", fullAuto: true, once: true}, false},
		{"full-auto with job", options{configPath: "c.json", fullAuto: true, jobName: "j"}, false},
		{"force-impact alone", options{configPath: "c.json", forceImpact: true}, false},
		{"force-impact with full-auto", options{configPath: "c.json", fullAuto: true, forceImpact: true}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.opts.validate()
			if tc.want && err != nil {
				t.Fatalf("validate() = %v, want nil", err)
			}
			if !tc.want && err == nil {
				t.Fatal("validate() = nil, want error")
			}
		})
	}
}

func TestApplyOnlineFlag(t *testing.T) {
	cfg := &daemon.Config{}
	if err := applyOnlineFlag(cfg, "  "); err != nil {
		t.Fatalf("empty flag: %v", err)
	}
	if cfg.OnlineLearning != nil {
		t.Fatal("empty flag changed OnlineLearning")
	}
	if err := applyOnlineFlag(cfg, "true"); err != nil || cfg.OnlineLearning == nil || !*cfg.OnlineLearning {
		t.Fatalf("true flag: err=%v value=%v", err, cfg.OnlineLearning)
	}
	if err := applyOnlineFlag(cfg, "false"); err != nil || cfg.OnlineLearning == nil || *cfg.OnlineLearning {
		t.Fatalf("false flag: err=%v value=%v", err, cfg.OnlineLearning)
	}
	if err := applyOnlineFlag(cfg, "maybe"); err == nil {
		t.Fatal("invalid bool was accepted")
	}
}

func TestOpenAudit(t *testing.T) {
	file, closeFn, err := openAudit("")
	if err != nil || file != nil {
		t.Fatalf("empty path: file=%v err=%v", file, err)
	}
	closeFn()

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	file, closeFn, err = openAudit(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("{\"kind\":\"test\"}\n"); err != nil {
		t.Fatal(err)
	}
	closeFn()
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		t.Fatalf("audit not written: %v", err)
	}

	if _, _, err := openAudit(filepath.Join(t.TempDir(), "missing", "audit.jsonl")); err == nil {
		t.Fatal("unwritable audit path was accepted")
	}
}

func TestRunOnceReportsJobFailure(t *testing.T) {
	dir := t.TempDir()
	transportPath := filepath.Join(dir, "transport.json")
	daemonPath := filepath.Join(dir, "daemon.json")
	writeFile(t, transportPath, `{
  "trust_tier": "trusted",
  "allow_direct": true,
  "default_scheme": "http",
  "max_dial_attempts": 1,
  "scope": {"enabled": true, "allow_hosts": ["127.0.0.1"], "allow_ports": [1], "allow_private": true},
  "health": {"enabled": false}
}`)
	writeFile(t, daemonPath, `{
  "omnislash_config": "`+transportPath+`",
  "log_file": "",
  "poll_interval": "1h",
  "concurrency": 1,
  "exit_on_success": true,
  "control_addr": "",
  "online_learning": false,
  "online_paths": {"weights_path": "`+filepath.Join(dir, "missing-weights.json")+`"},
  "jobs": [{
    "name": "will-fail",
    "target": {"addr": "127.0.0.1:1", "host": "127.0.0.1", "path": "/"},
    "probe": "smuggle",
    "success_contains": "never",
    "attempts": 1,
    "timeout": "100ms",
    "interval": "1h"
  }]
}`)

	withArgs(t, "omnislash", "-config", daemonPath, "-once")
	err := cmdDaemon(os.Args[1:])
	if err == nil || !strings.Contains(err.Error(), "will-fail") {
		t.Fatalf("run() once error = %v, want job failure", err)
	}
}

func TestRunDaemonModeStopsOnSignalContext(t *testing.T) {
	dir := t.TempDir()
	transportPath := filepath.Join(dir, "transport.json")
	daemonPath := filepath.Join(dir, "daemon.json")
	auditPath := filepath.Join(dir, "audit.jsonl")
	writeFile(t, transportPath, `{
  "trust_tier": "trusted",
  "allow_direct": true,
  "default_scheme": "http",
  "max_dial_attempts": 1,
  "scope": {"enabled": true, "allow_hosts": ["127.0.0.1"], "allow_ports": [1], "allow_private": true},
  "health": {"enabled": false}
}`)
	writeFile(t, daemonPath, `{
  "omnislash_config": "`+transportPath+`",
  "log_file": "`+auditPath+`",
  "poll_interval": "1h",
  "concurrency": 1,
  "exit_on_success": false,
  "control_addr": "127.0.0.1:0",
  "online_learning": false,
  "online_paths": {"weights_path": "`+filepath.Join(dir, "missing-weights.json")+`"},
  "jobs": [{
    "name": "noop",
    "target": {"addr": "127.0.0.1:1", "host": "127.0.0.1", "path": "/"},
    "probe": "smuggle",
    "success_contains": "x",
    "attempts": 1,
    "timeout": "100ms",
    "interval": "1h"
  }]
}`)

	previous := notifyContext
	notifyContext = func(parent context.Context, _ ...os.Signal) (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(parent)
		cancel() // simulate SIGTERM immediately after startup
		return ctx, cancel
	}
	t.Cleanup(func() { notifyContext = previous })

	withArgs(t, "omnislash", "-config", daemonPath)
	if err := cmdDaemon(os.Args[1:]); err != nil {
		t.Fatalf("run() daemon shutdown: %v", err)
	}
}

func TestRunRejectsBadTransportConfig(t *testing.T) {
	dir := t.TempDir()
	daemonPath := filepath.Join(dir, "daemon.json")
	writeFile(t, daemonPath, `{"omnislash_config":"`+filepath.Join(dir, "missing-transport.json")+`","jobs":[]}`)
	withArgs(t, "omnislash", "-config", daemonPath)
	if err := cmdDaemon(os.Args[1:]); err == nil {
		t.Fatal("run() accepted missing transport config")
	}
}

func TestRunRejectsMissingProxiesFile(t *testing.T) {
	dir := t.TempDir()
	transportPath := filepath.Join(dir, "transport.json")
	daemonPath := filepath.Join(dir, "daemon.json")
	writeFile(t, transportPath, `{
  "trust_tier": "trusted", "allow_direct": true, "default_scheme": "http", "max_dial_attempts": 1,
  "scope": {"enabled": true, "allow_hosts": ["127.0.0.1"], "allow_ports": [80], "allow_private": true},
  "health": {"enabled": false}
}`)
	writeFile(t, daemonPath, `{
  "omnislash_config": "`+transportPath+`",
  "proxies": "`+filepath.Join(dir, "missing-proxies.txt")+`",
  "jobs": []
}`)
	withArgs(t, "omnislash", "-config", daemonPath, "-once")
	if err := cmdDaemon(os.Args[1:]); err == nil {
		t.Fatal("run() accepted missing proxies file")
	}
}

func TestRunRejectsMissingPlaybook(t *testing.T) {
	dir := t.TempDir()
	transportPath := filepath.Join(dir, "transport.json")
	daemonPath := filepath.Join(dir, "daemon.json")
	writeFile(t, transportPath, `{
  "trust_tier": "trusted", "allow_direct": true, "default_scheme": "http", "max_dial_attempts": 1,
  "scope": {"enabled": true, "allow_hosts": ["127.0.0.1"], "allow_ports": [80], "allow_private": true},
  "health": {"enabled": false}
}`)
	writeFile(t, daemonPath, `{"omnislash_config":"`+transportPath+`","jobs":[]}`)
	withArgs(t, "omnislash", "-config", daemonPath, "-once", "-playbook", filepath.Join(dir, "missing.json"))
	if err := cmdDaemon(os.Args[1:]); err == nil {
		t.Fatal("run() accepted missing playbook")
	}
}

func TestRunRejectsInvalidOnlineFlag(t *testing.T) {
	dir := t.TempDir()
	transportPath := filepath.Join(dir, "transport.json")
	daemonPath := filepath.Join(dir, "daemon.json")
	writeFile(t, transportPath, `{
  "trust_tier": "trusted", "allow_direct": true, "default_scheme": "http", "max_dial_attempts": 1,
  "scope": {"enabled": true, "allow_hosts": ["127.0.0.1"], "allow_ports": [80], "allow_private": true},
  "health": {"enabled": false}
}`)
	writeFile(t, daemonPath, `{"omnislash_config":"`+transportPath+`","jobs":[]}`)
	withArgs(t, "omnislash", "-config", daemonPath, "-online-learning", "maybe")
	if err := cmdDaemon(os.Args[1:]); err == nil {
		t.Fatal("run() accepted invalid -online-learning")
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRunRejectsMissingConfig(t *testing.T) {
	withArgs(t, "omnislash")
	if err := cmdDaemon(os.Args[1:]); err == nil {
		t.Fatal("run() accepted a missing -config")
	}
}

func TestRunVersionExitsCleanly(t *testing.T) {
	withArgs(t, "omnislash", "-version")
	if err := cmdDaemon(os.Args[1:]); err != nil {
		t.Fatalf("run() -version = %v", err)
	}
}

func TestRunLoadsConfigBeforeDialing(t *testing.T) {
	withArgs(t, "omnislash", "-config", filepath.Join(t.TempDir(), "missing.json"))
	if err := cmdDaemon(os.Args[1:]); err == nil {
		t.Fatal("run() accepted a missing config file")
	}
}

// withArgs swaps os.Args for the duration of a test and restores it afterwards.
// The tests in this file are not parallel, so the global is not contended.
func withArgs(t *testing.T, args ...string) {
	t.Helper()
	previous := os.Args
	os.Args = args
	t.Cleanup(func() { os.Args = previous })
}

func TestNewLoggerLevels(t *testing.T) {
	ctx := context.Background()
	logger := newLogger("debug")
	if logger == nil || !logger.Enabled(ctx, slog.LevelDebug) {
		t.Fatal("debug logger does not enable debug")
	}
	logger = newLogger("error")
	if logger.Enabled(ctx, slog.LevelInfo) {
		t.Fatal("error logger enabled info")
	}
	// An unknown level falls back to info instead of failing.
	logger = newLogger("not-a-level")
	if logger == nil || !logger.Enabled(ctx, slog.LevelInfo) {
		t.Fatal("unknown level did not fall back to info")
	}
}
