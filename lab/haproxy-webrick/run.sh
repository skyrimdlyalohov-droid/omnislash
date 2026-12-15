#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DIR"

KEEP=0
TRIALS_POS="${TRIALS_POS:-5}"
TRIALS_NEG="${TRIALS_NEG:-3}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep)
      KEEP=1
      shift
      ;;
    --trials-positive)
      TRIALS_POS="$2"
      shift 2
      ;;
    --trials-negative)
      TRIALS_NEG="$2"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
Usage: run.sh [--keep] [--trials-positive N] [--trials-negative N]

Builds the pinned HAProxy/WEBrick matrix in docker-compose.yml, runs the
loopback-only PoC and negative controls, writes raw evidence under evidence/,
and tears the containers down unless --keep is given.
EOF
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

for n in "$TRIALS_POS" "$TRIALS_NEG"; do
  if ! [[ "$n" =~ ^[1-9][0-9]*$ ]]; then
    echo "trials must be positive integers, got: $n" >&2
    exit 2
  fi
done

COMPOSE=(docker compose -f "$DIR/docker-compose.yml")
EVIDENCE="$DIR/evidence"
mkdir -p "$EVIDENCE"

cleanup() {
  if [[ "$KEEP" -eq 0 ]]; then
    "${COMPOSE[@]}" down -v >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "[1/5] building and starting pinned containers"
"${COMPOSE[@]}" up -d --build --force-recreate

echo "[2/5] waiting for loopback frontends on 18223-18227"
python3 - <<'PY'
import socket
import sys
import time

ports = [18223, 18224, 18225, 18226, 18227]
pending = set(ports)
deadline = time.time() + 120
while time.time() < deadline:
    for port in list(pending):
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=0.5)
            try:
                sock.sendall(
                    b"GET /ready HTTP/1.1\r\nhost: lab\r\nconnection: close\r\n\r\n"
                )
                data = sock.recv(256)
            finally:
                sock.close()
            if data.startswith(b"HTTP/1.1 200"):
                pending.discard(port)
        except OSError:
            pass
    if not pending:
        sys.exit(0)
    time.sleep(0.5)
print(f"frontends not ready: {sorted(pending)}", file=sys.stderr)
sys.exit(1)
PY

run_case() {
  local name="$1"
  local port="$2"
  local mode="$3"
  local trials="$4"
  echo "[3/5] case $name (127.0.0.1:$port, mode=$mode, trials=$trials)"
  # Remove stale artifacts so a crashed case cannot be masked by a previous PASS.
  rm -f "$EVIDENCE/$name.json" "$EVIDENCE/$name.md"
  python3 "$DIR/poc.py" \
    --host 127.0.0.1 \
    --port "$port" \
    --mode "$mode" \
    --trials "$trials" \
    --label "$name" \
    --output "$EVIDENCE/$name.json" \
    --markdown "$EVIDENCE/$name.md"
}

CASE_FAILED=0
run_case vuln-vuln 18223 positive "$TRIALS_POS" || CASE_FAILED=1
run_case webrick-fixed 18224 reject "$TRIALS_NEG" || CASE_FAILED=1
run_case haproxy-fixed 18225 reject "$TRIALS_NEG" || CASE_FAILED=1
run_case fixed-fixed 18226 reject "$TRIALS_NEG" || CASE_FAILED=1
run_case no-reuse 18227 no-reuse "$TRIALS_NEG" || CASE_FAILED=1

echo "[4/5] capturing provenance and container logs"
{
  echo "generated_at_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo
  for svc in haproxy-vuln haproxy-fixed; do
    cid="$("${COMPOSE[@]}" ps -q "$svc")"
    if [[ -z "$cid" ]]; then
      echo "no container id for $svc" >&2
      exit 1
    fi
    echo "== $svc =="
    echo "container_id: $cid"
    echo "image: $(docker inspect --format '{{.Config.Image}}' "$cid")"
    echo "image_id: $(docker inspect --format '{{.Image}}' "$cid")"
    echo "image_revision: $(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$cid")"
    # awk consumes all input, avoiding a SIGPIPE/pipefail race from early-closing head.
    "${COMPOSE[@]}" exec -T "$svc" haproxy -vv 2>&1 | awk 'NR <= 12'
    echo
  done
  for svc in webrick-vuln webrick-fixed; do
    cid="$("${COMPOSE[@]}" ps -q "$svc")"
    if [[ -z "$cid" ]]; then
      echo "no container id for $svc" >&2
      exit 1
    fi
    echo "== $svc =="
    echo "container_id: $cid"
    echo "image: $(docker inspect --format '{{.Config.Image}}' "$cid")"
    echo "image_id: $(docker inspect --format '{{.Image}}' "$cid")"
    echo "image_revision: $(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$cid")"
    "${COMPOSE[@]}" exec -T "$svc" ruby -e \
      'gem "webrick", "= 1.8.1"; require "webrick"; puts "ruby #{RUBY_VERSION} webrick #{WEBrick::VERSION}"'
    echo
  done
} > "$EVIDENCE/provenance.txt"

"${COMPOSE[@]}" logs --no-color > "$EVIDENCE/container-logs.txt"

echo "[5/5] writing summary"
python3 - "$DIR" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
evidence = root / "evidence"
cases = [
    ("vuln-vuln", 18223, "positive"),
    ("webrick-fixed", 18224, "reject"),
    ("haproxy-fixed", 18225, "reject"),
    ("fixed-fixed", 18226, "reject"),
    ("no-reuse", 18227, "no-reuse"),
]
lines = [
    "# HAProxy -> WEBrick local lab summary",
    "",
    "| Case | Port | Mode | Trials | Expected | Cross-user observed | Same backend peer port | Result |",
    "|---|---:|---|---:|---:|---:|---:|---|",
]
all_ok = True
for name, port, mode in cases:
    data = json.loads((evidence / f"{name}.json").read_text(encoding="utf-8"))
    summary = data["summary"]
    ok = bool(summary["all_expected"])
    all_ok = all_ok and ok
    lines.append(
        f"| [{name}]({name}.md) | {port} | `{mode}` | {summary['trials']} | "
        f"{summary['expectation_met']} | {summary['cross_user_observed']} | "
        f"{summary['backend_peer_port_same']} | {'PASS' if ok else 'FAIL'} |"
    )
lines.extend(
    [
        "",
        f"Overall: **{'PASS' if all_ok else 'FAIL'}**",
        "",
        "Note: `no-reuse` keeps the attacker-side parser desync (outer 200) but uses a separate backend connection for the victim, so no cross-client effect is observed.",
        "Note: `webrick-fixed` and `haproxy-fixed` reject the attacker request with 400 and leave the victim response clean.",
        "",
        "Raw byte evidence: [`vuln-vuln.json`](vuln-vuln.json) and the other `*.json` files.",
        "Provenance: [`provenance.txt`](provenance.txt).",
        "Container logs: [`container-logs.txt`](container-logs.txt).",
        "",
    ]
)
(evidence / "summary.md").write_text("\n".join(lines), encoding="utf-8")
if not all_ok:
    raise SystemExit(1)
PY

if [[ "$CASE_FAILED" -ne 0 ]]; then
  echo "one or more cases failed (summary written to $EVIDENCE/summary.md)" >&2
  exit 1
fi

echo "lab evidence written to $EVIDENCE/summary.md"
if [[ "$KEEP" -eq 1 ]]; then
  echo "containers left running (--keep); stop with: docker compose -f $DIR/docker-compose.yml down -v"
fi
