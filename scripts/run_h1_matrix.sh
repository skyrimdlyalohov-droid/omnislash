#!/usr/bin/env bash
# Reproduce the H1 negative-control matrix against the local Docker stacks.
# Requires: docker compose -f sandbox/docker-compose.stacks.yml up -d
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
RUN="$ROOT/benchdata/run"
mkdir -p "$RUN"

python3 - "$RUN" <<'PY'
import json, sys
run = sys.argv[1]
config = {
  "default_scheme": "socks5", "strategy": "round_robin", "trust_tier": "trusted",
  "allow_direct": True,
  "scope": {"enabled": True, "allow_hosts": ["127.0.0.1"],
            "allow_ports": [18080, 18081, 18082, 18001, 18002],
            "allow_private": True, "resolve_locally": True},
  "audit": {"enabled": True, "path": run + "/h1matrix-audit.jsonl"},
  "safety": {"enabled": False},
}
json.dump(config, open(run + "/h1matrix.config.json", "w"), indent=2)
jobs = []
for fe, port in (("nginx", 18080), ("haproxy", 18081), ("envoy", 18082)):
    for variant in ("cl.te", "te.cl", "te.te"):
        for method in ("GET", "POST"):
            jobs.append({
                "name": f"bench-{fe}-{variant}-{method.lower()}", "enabled": True,
                "target": {"addr": f"127.0.0.1:{port}", "host": "127.0.0.1", "path": "/"},
                "tls": "none", "probe": "smuggle-chain", "variant": variant,
                "victim_method": method, "victim_path": "/",
                "attempts": 1, "timeout": "5s", "idle": "300ms", "until_success": False,
            })
cfg = {"omnislash_config": run + "/h1matrix.config.json", "proxies": "",
       "log_file": run + "/h1matrix-audit.jsonl", "poll_interval": "1s",
       "concurrency": 1, "exit_on_success": False, "jobs": jobs,
       "generated_scope": {"allow_hosts": ["127.0.0.1"], "allow_private": True}}
json.dump(cfg, open(run + "/h1matrix.jobs.json", "w"), indent=2)
print("jobs", len(jobs))
PY

go build -o "$RUN/omnislash" ./cmd/omnislash
rm -f "$RUN/h1matrix-audit.jsonl"
"$RUN/omnislash" daemon -config "$RUN/h1matrix.jobs.json" -once >"$RUN/h1matrix.stdout.log" 2>&1 || true
python3 - "$RUN/h1matrix-audit.jsonl" <<'PY'
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1], errors="replace") if line.strip()]
high = sum(1 for r in rows for f in (r.get("findings") or []) if f.get("confidence") in ("high", "medium"))
print(f"records={len(rows)} high_medium={high} fpr={high/len(rows) if rows else 0:.4f}")
PY
