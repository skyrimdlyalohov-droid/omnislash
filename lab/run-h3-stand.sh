#!/usr/bin/env bash
# Bring up the local HTTP/3 stand (Caddy H3 front-end -> HTTP/1.1 origin) and
# run the frame-level differential probe against it.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ADDR="${H3_ADDR:-127.0.0.1:8443}"
HOST="${H3_HOST:-localhost}"
PATH_UNDER_TEST="${H3_PATH:-/stand}"
DOWN=0
KEEP=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --addr) ADDR="$2"; shift 2;;
    --down) DOWN=1; shift;;
    --keep) KEEP=1; shift;;
    *) echo "unknown arg: $1" >&2; exit 2;;
  esac
done

COMPOSE=(docker compose -f sandbox/h3/docker-compose.yml)
RUN_DIR="$ROOT/runs/h3-stand"
mkdir -p "$RUN_DIR"

log() { printf '[h3-stand] %s\n' "$*"; }

if [[ "$DOWN" -eq 1 ]]; then
  "${COMPOSE[@]}" down -v
  exit 0
fi

cleanup() {
  if [[ "$KEEP" -eq 0 ]]; then
    "${COMPOSE[@]}" down -v >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

log "starting Caddy H3 front-end on $ADDR (origin logs -> $RUN_DIR/raw.log)"
"${COMPOSE[@]}" up -d --build

log "waiting for the safe Caddy H3 handshake"
ready=0
for attempt in $(seq 1 30); do
  if go run ./cmd/h3-probe -addr "$ADDR" -host "$HOST" -path "$PATH_UNDER_TEST" \
      -timeout 3s -insecure -mode differential -out "$RUN_DIR/safe-differential.json" \
      > "$RUN_DIR/safe-differential.stdout.log" 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
if [[ "$ready" -ne 1 ]]; then
  log "safe probe never completed a handshake; last output:"
  cat "$RUN_DIR/safe-differential.stdout.log" >&2 || true
  "${COMPOSE[@]}" logs --no-color caddy >&2 || true
  exit 1
fi

log "safe Caddy: frame differential"
cat "$RUN_DIR/safe-differential.stdout.log"
log "safe Caddy: H3.CL probe (must stay NO_EFFECT)"
go run ./cmd/h3-probe -addr "$ADDR" -host "$HOST" -path "$PATH_UNDER_TEST" \
  -timeout 5s -insecure -mode cl -out "$RUN_DIR/safe-cl.json" \
  | tee "$RUN_DIR/safe-cl.stdout.log"

VULN_ADDR="${H3_VULN_ADDR:-127.0.0.1:9443}"
log "vulnerable translator: H3.CL probe ($VULN_ADDR)"
vuln_ready=0
for attempt in $(seq 1 15); do
  if go run ./cmd/h3-probe -addr "$VULN_ADDR" -host "$HOST" -path "$PATH_UNDER_TEST" \
      -timeout 5s -insecure -mode cl -out "$RUN_DIR/vuln-cl.json" \
      > "$RUN_DIR/vuln-cl.stdout.log" 2>&1; then
    vuln_ready=1
    break
  fi
  sleep 2
done
if [[ "$vuln_ready" -eq 1 ]]; then
  cat "$RUN_DIR/vuln-cl.stdout.log"
else
  log "vulnerable probe did not complete:"
  cat "$RUN_DIR/vuln-cl.stdout.log" >&2 || true
  "${COMPOSE[@]}" logs --no-color vuln >&2 || true
fi

log "safe origin raw bytes:"
if [[ -f "$RUN_DIR/raw.log" ]]; then
  tail -20 "$RUN_DIR/raw.log"
else
  log "safe origin log is empty"
fi

log "vulnerable origin raw bytes (victim glued into candidate body):"
if [[ -f "$RUN_DIR/vuln-raw.log" ]]; then
  tail -60 "$RUN_DIR/vuln-raw.log"
else
  log "vulnerable origin log is empty"
fi
