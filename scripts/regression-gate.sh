#!/usr/bin/env bash
# regression-gate.sh — one repeatable gate for before/after comparison.
#
# Usage:
#   bash scripts/regression-gate.sh baseline
#   bash scripts/regression-gate.sh after
#
# Every stage runs even when an earlier stage fails, so the summary is
# comparable. Artifacts land in $GATE_OUT/<label>/ (default benchdata/gate).
# A machine-readable summary.txt and a human diff target are written there.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

LABEL="${1:-run}"
OUT="${GATE_OUT:-$ROOT/benchdata/gate}/$LABEL"
mkdir -p "$OUT"

SUMMARY="$OUT/summary.txt"
: > "$SUMMARY"

STARTED="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
GIT_REV="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
GIT_DIRTY="$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')"

{
  echo "gate_version=1"
  echo "label=$LABEL"
  echo "git_rev=$GIT_REV"
  echo "git_dirty_files=$GIT_DIRTY"
  echo "started_utc=$STARTED"
  echo "root=$ROOT"
} >> "$SUMMARY"

FAILED=0
declare -a STAGE_NAMES=()
declare -a STAGE_RESULTS=()
declare -a STAGE_SECONDS=()

run_stage() {
  local name="$1"; shift
  local log="$OUT/$name.log"
  local began ended rc
  began="$(date +%s)"
  printf 'stage=%s ... ' "$name"
  "$@" >"$log" 2>&1
  rc=$?
  ended="$(date +%s)"
  local elapsed=$((ended - began))
  local result=PASS
  if [ "$rc" -ne 0 ]; then
    result=FAIL
    FAILED=1
  fi
  STAGE_NAMES+=("$name")
  STAGE_RESULTS+=("$result")
  STAGE_SECONDS+=("$elapsed")
  printf '%s (%ss)\n' "$result" "$elapsed"
  {
    echo "stage_${name}_result=$result"
    echo "stage_${name}_seconds=$elapsed"
    echo "stage_${name}_rc=$rc"
    echo "stage_${name}_log=$log"
  } >> "$SUMMARY"
}

stage_build()       { go build ./...; }
stage_vet()         { go vet ./...; }
stage_python_runtime() { bash scripts/check_no_python_runtime.sh; }

stage_gofmt() {
  local files
  files="$(git ls-files '*.go' | grep -v '^benchdata/external/' || true)"
  [ -z "$files" ] && return 0
  local out
  out="$(gofmt -l $files)"
  if [ -n "$out" ]; then
    echo "$out"
    return 1
  fi
}

stage_staticcheck() {
  go run honnef.co/go/tools/cmd/staticcheck@2026.2.2 ./...
}

stage_go_test() {
  go test ./... -count=1
}

stage_go_race() {
  go test -race ./... -count=1
}

stage_osint() {
  python3 -m unittest discover -s osint -p 'test_*.py'
}

stage_research() {
  python3 -m unittest discover -s research -p 'test_*.py'
}

stage_weights() {
  sha256sum state/learned_weights.json
}

run_stage build            stage_build
run_stage vet              stage_vet
run_stage python_runtime   stage_python_runtime
run_stage gofmt            stage_gofmt
run_stage staticcheck      stage_staticcheck
run_stage go_test          stage_go_test
run_stage go_race          stage_go_race
run_stage osint            stage_osint
run_stage research         stage_research
run_stage weights          stage_weights

# Package-level counts from the plain go test log. These are the values that
# make two runs comparable even when individual test timings differ.
count_pkg() { grep -cE "$1" "$OUT/$2.log" 2>/dev/null || true; }
{
  echo "go_test_ok_packages=$(count_pkg '^ok[[:space:]]' go_test)"
  echo "go_test_fail_packages=$(count_pkg '^FAIL[[:space:]]' go_test)"
  echo "go_test_no_test_packages=$(count_pkg 'no test files' go_test)"
  echo "go_race_ok_packages=$(count_pkg '^ok[[:space:]]' go_race)"
  echo "go_race_fail_packages=$(count_pkg '^FAIL[[:space:]]' go_race)"
  echo "weights_sha256=$(awk '{print $1}' "$OUT/weights.log" 2>/dev/null || true)"
  echo "finished_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [ "$FAILED" -eq 0 ]; then echo "overall=PASS"; else echo "overall=FAIL"; fi
} >> "$SUMMARY"

printf '\n%-16s %-6s %s\n' "STAGE" "RESULT" "SECONDS"
for i in "${!STAGE_NAMES[@]}"; do
  printf '%-16s %-6s %s\n' "${STAGE_NAMES[$i]}" "${STAGE_RESULTS[$i]}" "${STAGE_SECONDS[$i]}"
done
printf '\nsummary: %s\n' "$SUMMARY"

if [ "$FAILED" -ne 0 ]; then
  exit 1
fi
