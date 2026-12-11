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
  echo "go_version=$(go version | awk '{print $3}')"
  echo "x_net_version=$(go list -m golang.org/x/net 2>/dev/null | awk '{print $2}')"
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

stage_build() {
  mkdir -p bin
  go build ./...
  go build -trimpath -o bin/omnislash ./cmd/omnislash
  go build -trimpath -o bin/omnislashd ./cmd/omnislashd
}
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

stage_govulncheck() {
  go run golang.org/x/vuln/cmd/govulncheck@latest ./...
}

stage_go_test() {
  go test ./... -count=1
}

stage_go_test_json() {
  go test ./... -count=1 -json
}

stage_feature() {
  local pattern='TestNewUDPSession|TestNewSniperSession|TestRecordTargetSafety|TestConfirmCrossExit|TestAttribution|TestPoolAcquireSniper'
  local listed
  listed="$(go test . ./probe ./daemon -list "$pattern" 2>/dev/null || true)"
  if ! printf '%s\n' "$listed" | grep -q '^Test'; then
    echo "feature tests not present (pre-change baseline)"
    return 0
  fi
  go test . ./probe ./daemon -count=1 -v -run "$pattern"
}

stage_go_race() {
  # Match the CI command exactly: shuffle and the full vet suite catch
  # order-dependent flakes and analyzers that the default subset skips.
  HTTP_PROXY="" HTTPS_PROXY="" ALL_PROXY="" NO_PROXY="127.0.0.1,localhost" \
    go test -race -shuffle=on -vet=all ./... -count=1
}

stage_osint() {
  python3 -m unittest discover -s osint -p 'test_*.py'
}

stage_research() {
  python3 -m unittest discover -s research -p 'test_*.py'
}

# Reference snapshot: the committed brain must carry mps_pair_weights and a
# Mondrian conformal manifest. Update this hash only after rerunning
# `python3 research/train_corpus.py` and reviewing the generated sections.
EXPECTED_WEIGHTS_SHA256="3db3d8192a5b5aa3a83622b408c4116297a78f59f3e97be00ef23e725b7a2618"

stage_weights() {
  sha256sum state/learned_weights.json
  actual="$(sha256sum state/learned_weights.json | awk '{print $1}')"
  echo "expected_weights_sha256=$EXPECTED_WEIGHTS_SHA256"
  echo "actual_weights_sha256=$actual"
  [ "$actual" = "$EXPECTED_WEIGHTS_SHA256" ]
}

run_stage build            stage_build
run_stage vet              stage_vet
run_stage python_runtime   stage_python_runtime
run_stage gofmt            stage_gofmt
run_stage staticcheck      stage_staticcheck
run_stage govulncheck      stage_govulncheck
run_stage go_test          stage_go_test
run_stage go_test_json     stage_go_test_json
run_stage feature          stage_feature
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
  echo "weights_sha256=$(awk '/actual_weights_sha256=/{sub("actual_weights_sha256=",""); print; exit}' "$OUT/weights.log" 2>/dev/null || true)"
  echo "expected_weights_sha256=$(awk '/expected_weights_sha256=/{sub("expected_weights_sha256=",""); print; exit}' "$OUT/weights.log" 2>/dev/null || true)"
  echo "finished_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [ "$FAILED" -eq 0 ]; then echo "overall=PASS"; else echo "overall=FAIL"; fi
} >> "$SUMMARY"

# Count individual tests, not only packages. The package-level PASS/FAIL view
# is too coarse to show that the test set actually changed.
python3 - "$OUT" "$SUMMARY" <<'PY'
import json
import pathlib
import sys

out = pathlib.Path(sys.argv[1])
summary = pathlib.Path(sys.argv[2])
actions = {}
log = out / "go_test_json.log"
if log.exists():
    for line in log.read_text(errors="replace").splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        name = event.get("Test")
        action = event.get("Action")
        if name and action in {"pass", "fail", "skip"}:
            actions[name] = action

counts = {"pass": 0, "fail": 0, "skip": 0}
for action in actions.values():
    counts[action] = counts.get(action, 0) + 1

feature = {"pass": 0, "fail": 0}
flog = out / "feature.log"
if flog.exists():
    for line in flog.read_text(errors="replace").splitlines():
        if line.startswith("--- PASS:"):
            feature["pass"] += 1
        elif line.startswith("--- FAIL:"):
            feature["fail"] += 1

with summary.open("a") as fh:
    fh.write(f"go_test_tests_total={len(actions)}\n")
    fh.write(f"go_test_tests_passed={counts['pass']}\n")
    fh.write(f"go_test_tests_failed={counts['fail']}\n")
    fh.write(f"go_test_tests_skipped={counts['skip']}\n")
    fh.write(f"feature_tests_passed={feature['pass']}\n")
    fh.write(f"feature_tests_failed={feature['fail']}\n")
PY

printf '\n%-16s %-6s %s\n' "STAGE" "RESULT" "SECONDS"
for i in "${!STAGE_NAMES[@]}"; do
  printf '%-16s %-6s %s\n' "${STAGE_NAMES[$i]}" "${STAGE_RESULTS[$i]}" "${STAGE_SECONDS[$i]}"
done
printf '\nsummary: %s\n' "$SUMMARY"

if [ "$FAILED" -ne 0 ]; then
  exit 1
fi
