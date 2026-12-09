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

log "waiting for an H3 handshake"
ready=0
for attempt in $(seq 1 30); do
  if go run ./cmd/h3-probe -addr "$ADDR" -host "$HOST" -path "$PATH_UNDER_TEST" \
      -timeout 3s -insecure -out "$RUN_DIR/probe.json" > "$RUN_DIR/probe.stdout.log" 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
if [[ "$ready" -ne 1 ]]; then
  log "probe never completed a handshake; last output:"
  cat "$RUN_DIR/probe.stdout.log" >&2 || true
  "${COMPOSE[@]}" logs --no-color caddy >&2 || true
  exit 1
fi

cat "$RUN_DIR/probe.stdout.log"
log "origin raw bytes:"
if [[ -f "$RUN_DIR/raw.log" ]]; then
  tail -40 "$RUN_DIR/raw.log"
else
  log "origin log is empty (no request reached the HTTP/1.1 backend)"
fi
