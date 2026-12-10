#!/usr/bin/env bash
# Fetch the external industrial-benchmark corpora into benchdata/external/.
# benchdata/ is gitignored; these files are never committed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="$ROOT/benchdata/external"
mkdir -p "$DEST"

clone() {
  local name="$1" url="$2" want="${3:-}"
  if [[ -d "$DEST/$name/.git" ]]; then
    printf '%-12s %s\n' "$name" "$(git -C "$DEST/$name" rev-parse HEAD)"
    return
  fi
  echo "cloning $name"
  git clone --depth 1 "$url" "$DEST/$name" >/dev/null 2>&1
  local got
  got="$(git -C "$DEST/$name" rev-parse HEAD)"
  printf '%-12s %s\n' "$name" "$got"
  if [[ -n "$want" && "$got" != "$want" ]]; then
    echo "WARN: $name HEAD $got, expected $want" >&2
  fi
}

clone h2spec     https://github.com/summerwind/h2spec            af83a65f0b6273ef38bf778d400d98892e7653d8
clone qifs       https://github.com/qpackers/qifs               da52cd936b3e34dac7ac12aa8066fc57676af106
clone t-reqs     https://github.com/bahruzjabiyev/t-reqs        b90f97e4f39afbe39c66ecfe99fae1b832b20f62
clone smuggler   https://github.com/defparam/smuggler           2be871e6151ce85167a277fab21c74c851d8b20b
clone http2smugl https://github.com/neex/http2smugl             ccdf77278776327f58c74fdf9d41a36ad3deadfc
clone gotestwaf  https://github.com/wallarm/gotestwaf           5daeba073823a57e79ba922beef0c2d92a8dd776
clone waffled    https://github.com/sa-akhavani/waffled         ba3ad9b696ef4e357b78e53cc6e513bed654eaf7
