#!/usr/bin/env bash
# Opt-in matrix: verify SOCKS5 UDP ASSOCIATE and a real 1200-byte QUIC Initial
# through external proxies. Not part of CI and never opens a direct fallback.
#
# Usage:
#   SOCKS5_UDP_PROXIES="socks5://u:p@host:1080 socks5://host:1080" \
#     UDP_TARGET=cloudflare.com:443 lab/udp_proxy_matrix.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TARGET="${UDP_TARGET:-cloudflare.com:443}"
PROXIES="${SOCKS5_UDP_PROXIES:-}"
PROXY_FILE="${UDP_PROXY_FILE:-}"
TIMEOUT="${UDP_TIMEOUT:-25s}"
OUT_DIR="${UDP_OUT_DIR:-$ROOT/runs}"
mkdir -p "$OUT_DIR"
OUT="$OUT_DIR/udp-proxy-matrix-$(date -u +%Y%m%dT%H%M%SZ).jsonl"

if [[ -z "$PROXIES" && -n "$PROXY_FILE" ]]; then
  [[ -f "$PROXY_FILE" ]] || { echo "proxy file not found: $PROXY_FILE" >&2; exit 2; }
  PROXIES="$(grep -vE '^\s*(#|$)' "$PROXY_FILE" | tr '\n' ' ')"
fi
if [[ -z "$PROXIES" ]]; then
  echo "set SOCKS5_UDP_PROXIES or UDP_PROXY_FILE" >&2
  exit 2
fi

log() { printf '[udp-matrix] %s\n' "$*"; }
log "target=$TARGET proxies=$(wc -w <<<"$PROXIES")"
: > "$OUT"

ok=0
fail=0
for proxy in $PROXIES; do
  log "probing $proxy"
  if timeout 60s go run ./cmd/udp-probe \
      -proxy "$proxy" -addr "$TARGET" -timeout "$TIMEOUT" \
      >> "$OUT" 2> "$OUT_DIR/udp-proxy-matrix.stderr.log"; then
    ok=$((ok + 1))
  else
    fail=$((fail + 1))
  fi
done

log "results: ok=$ok fail=$fail log=$OUT"
if [[ "$ok" -gt 0 ]]; then
  sed -n '1,5p' "$OUT"
fi
[[ "$fail" -eq 0 ]]
