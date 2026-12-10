#!/usr/bin/env bash
# Refresh the free SOCKS5 pool and split it by capability:
#   tcp_only.txt  -> SOCKS5 proxies that pass TCP CONNECT
#   tcp_udp.txt   -> SOCKS5 proxies that pass TCP CONNECT + UDP ASSOCIATE
# benchdata/ is gitignored; these lists are never committed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
OUT="${FREE_SOCKS5_DIR:-$ROOT/benchdata/free-socks5}"
RAW="$OUT/raw"
mkdir -p "$RAW"

sources=(
  "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt"
  "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt"
  "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt"
  "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt"
  "https://raw.githubusercontent.com/zloi-user/hideip.me/main/socks5.txt"
)

: > "$OUT/merged.txt"
for url in "${sources[@]}"; do
  name="$(basename "$url")"
  if curl -fsSL --max-time 25 "$url" -o "$RAW/$name"; then
    printf 'fetched %-55s %s lines\n' "$url" "$(wc -l < "$RAW/$name")"
  else
    printf 'skipped %-55s\n' "$url"
  fi
done

python3 - "$RAW" "$OUT/merged.txt" <<'PY'
import os, re, sys
raw, out = sys.argv[1], sys.argv[2]
seen = set()
pattern = re.compile(r'^(?:socks5h?://)?([A-Za-z0-9_.-]+):(\d{1,5})$')
with open(out, 'a', encoding='utf-8') as dst:
    for name in sorted(os.listdir(raw)):
        path = os.path.join(raw, name)
        if not os.path.isfile(path):
            continue
        for line in open(path, encoding='utf-8', errors='replace'):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            m = pattern.match(line)
            if not m:
                continue
            host, port = m.group(1), int(m.group(2))
            if port < 1 or port > 65535:
                continue
            key = f'{host}:{port}'
            if key in seen:
                continue
            seen.add(key)
            print(f'socks5://{key}', file=dst)
PY

printf 'merged: %s unique socks5 candidates\n' "$(grep -vc '^\s*$' "$OUT/merged.txt" || true)"
go run ./cmd/proxy-audit \
  -proxies "$OUT/merged.txt" \
  -concurrency 32 -timeout 4s \
  -tcp-out "$OUT/tcp_only.txt" \
  -udp-out "$OUT/tcp_udp.txt"
printf 'tcp_only: %s\n' "$(grep -vc '^\s*$' "$OUT/tcp_only.txt" 2>/dev/null || echo 0)"
printf 'tcp_udp : %s\n' "$(grep -vc '^\s*$' "$OUT/tcp_udp.txt" 2>/dev/null || echo 0)"
printf 'files   : %s\n' "$OUT"
