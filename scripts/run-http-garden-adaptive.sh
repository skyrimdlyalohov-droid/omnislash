#!/bin/bash
# Local http-garden adaptive campaign.
#
# Prerequisites: the 15 front-end -> backend links are published on
# 127.0.0.1:18101..18115 and the TLS/H2 origin on 127.0.0.1:18116.
# The script never edits /tmp/http-garden and never writes production state.
set -euo pipefail

cd "$(dirname "$0")/.."

WORK=/tmp/http-garden-adaptive
mkdir -p "$WORK"

if [ "${RESET:-0}" = "1" ]; then
  rm -f "$WORK/audit.jsonl" "$WORK/online_offset.json" "$WORK/online_status.json" "$WORK/learned_weights.json"
  rm -rf "$WORK/poc"
fi

# The online loop rewrites the weights file. Use a lab copy so the production
# state/learned_weights.json (and its gate hash) is never modified.
if [ ! -f "$WORK/learned_weights.json" ]; then
  cp state/learned_weights.json "$WORK/learned_weights.json"
fi
# Step 8 rollback baseline: compare_loop_metrics.py restores this copy when a
# closed-loop campaign degrades against its open-loop reference.
if [ ! -f "$WORK/learned_weights.baseline.json" ]; then
  cp "$WORK/learned_weights.json" "$WORK/learned_weights.baseline.json"
fi

missing=0
for port in $(seq 18101 18116); do
  if ! timeout 1 bash -c "</dev/tcp/127.0.0.1/$port" 2>/dev/null; then
    echo "missing lab port 127.0.0.1:$port" >&2
    missing=1
  fi
done
if [ "$missing" -ne 0 ]; then
  echo "start the http-garden matrix first; see /tmp/http_garden_report.json for the link table" >&2
  exit 1
fi

exec ./bin/omnislash daemon \
  -config examples/daemon/http-garden-adaptive.json \
  -once \
  -orchestrator
