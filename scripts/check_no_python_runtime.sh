#!/usr/bin/env bash
# CI guardrail: Go owns the engine. This fails the build if a runtime file
# references a deleted Python module or launches Python outside the two
# approved external utilities.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

status=0

# 1. No references to the removed duplicate-engine modules anywhere in Go,
#    shell entrypoints or the Makefile. Documentation may describe the removal.
deleted='self_learning|semantic_analyzer|adaptive_prober|game_arbitrage|meta_controller|state_and_chains|waf_inference|oracle\.py|verifier\.py|layer_analyzer|global_projector'
refs="$(grep -RInE "$deleted" --include='*.go' --include='*.sh' --include='Makefile' . 2>/dev/null | grep -v '^\./vendor/' | grep -v '^./scripts/check_no_python_runtime.sh' || true)"
if [[ -n "$refs" ]]; then
  echo "ERROR: reference to a removed Python engine module:" >&2
  echo "$refs" >&2
  status=1
fi

# 2. No Python subprocess in the Go runtime, except:
#    - semantic.go: loopback-only research/semantic_service.py normalizer
#    - ui.go:       osint/caido_bridge.py external handoff utility
#    - online.go:   stdlib-only research/online_loop.py worker (bounded timeout)
python="$(grep -RInE 'exec\.Command(Context)?\([^)]*"python[0-9.]*"' --include='*.go' . 2>/dev/null \
  | grep -v '_test.go' \
  | grep -v '^\./vendor/' \
  | grep -vE '^\./(semantic|ui|online)\.go:' || true)"
if [[ -n "$python" ]]; then
  echo "ERROR: unapproved Python subprocess in the Go runtime:" >&2
  echo "$python" >&2
  status=1
fi

if [[ "$status" -eq 0 ]]; then
  echo "OK: no removed Python engine references and no unapproved Python subprocess"
fi
exit "$status"
