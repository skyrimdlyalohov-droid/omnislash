#!/usr/bin/env bash
# Native, Docker-free calibration of OmniSlash's autonomous inference brain.
#
# Inputs are deterministic local Python cascade simulations and a deterministic
# localhost proxy/backend corpus with forced-negative WAF stub templates.
# Historical runs/* are NOT ingested by default: those audits may contain
# pre-P0 false negatives and must be re-reviewed before use. Set
# CALIBRATE_RUNS=/path/to/reviewed/runs to opt in explicitly.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WEIGHTS="${WEIGHTS:-state/learned_weights.json}"
NATIVE_CORPUS="${NATIVE_CORPUS:-state/native_pair_corpus.jsonl}"
REPORT="${REPORT:-state/train_corpus_report.json}"
HOLDOUT_FRACTION="${HOLDOUT_FRACTION:-0.2}"
ALPHA="${ALPHA:-0.3}"
EXACT_WEIGHT="${EXACT_WEIGHT:-0.8}"

mkdir -p "$(dirname "$WEIGHTS")" "$(dirname "$NATIVE_CORPUS")"

RUNS_DIR="${CALIBRATE_RUNS:-}"
EMPTY_RUNS=""
if [[ -z "$RUNS_DIR" ]]; then
  EMPTY_RUNS="$(mktemp -d)"
  trap 'rm -rf "$EMPTY_RUNS"' EXIT
  RUNS_DIR="$EMPTY_RUNS"
fi

cmd=(
  python3 research/train_corpus.py
  --runs "$RUNS_DIR"
  --weights "$WEIGHTS"
  --report "$REPORT"
  --alpha "$ALPHA"
  --exact-weight "$EXACT_WEIGHT"
  --holdout "$HOLDOUT_FRACTION"
)

echo "== Native brain calibration (no Docker) =="
# Starts 127.0.0.1-only Python http.server proxy/backend pairs plus a
# stdlib-only Go net/http backend (both on ephemeral ports), emits
# TrainingExample JSONL, then shuts every local server down cleanly.
python3 research/native_pair_corpus.py --out "$NATIVE_CORPUS"
"${cmd[@]}"

python3 - "$WEIGHTS" "$NATIVE_CORPUS" <<'PY'
import json
import sys

path = sys.argv[1]
native_path = sys.argv[2]
with open(path, "r", encoding="utf-8") as handle:
    weights = json.load(handle)
holdout = set((weights.get("holdout") or {}).get("hosts") or [])
trained = set((weights.get("hosts") or {}).keys())
overlap = holdout & trained
if overlap:
    raise SystemExit("holdout leaked hosts into training: %s" % sorted(overlap))
native_examples = 0
try:
    with open(native_path, "r", encoding="utf-8") as handle:
        native_examples = sum(1 for line in handle if line.strip())
except FileNotFoundError:
    pass
negative = weights.get("negative") or {}
metrics = (weights.get("holdout") or {}).get("metrics") or {}
print("CALIBRATION_OK", json.dumps({
    "weights": path,
    "examples": weights.get("examples"),
    "validation_examples": (weights.get("holdout") or {}).get("validation_examples"),
    "holdout_accuracy": metrics.get("accuracy"),
    "global_cells": len(weights.get("global") or {}),
    "native_pair_examples": native_examples,
    "trained_hosts": sorted(trained),
    "holdout_hosts": sorted(holdout),
    "negative_cl": negative.get("cl") or [],
    "holdout_metrics": (weights.get("holdout") or {}).get("metrics"),
}, ensure_ascii=False, sort_keys=True))
PY
