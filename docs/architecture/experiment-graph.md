# Experiment dependency graph

Status: Step 6–9 integration. This document is the source of truth for allowed
and forbidden dependency edges. Code must not reintroduce a second owner for a
concern listed here.

## Target flow

```text
cmd/omnislash (daemon)
  -> daemon.execute                 (campaign FSM, main loop)
       -> Profile                   (probe: wire facts)
       -> Plan                      (probe: carrier/victim/connection plan)
       -> Runner.Exchange           (probe: sole connection owner)
            -> root transport/session/scope/audit
            -> probe payload builder
            -> type-specific Judge  (smuggling/cache/H2/race/IDOR)
       -> Verdict                   (probe: evidence/scope/PoC/objective)
       -> daemon.poc                (Verdict.Carrier + PoCAllowed)
       -> SmuggleReplayProbe / RawReplayProbe
       -> daemon.reward             (ObjectiveMet + ReplayPassed only)
       -> daemon.learning/online/orchestrator
       -> Plan                      (priors change selection only)
```

## Owners

| Concern | Owner |
|---|---|
| poison/victim lifecycle | `Runner.Exchange` |
| victim rendering | one renderer in `probe` |
| confirmation | type-specific `Judge` (`probe/judges.go`: smuggling/H2/cache/race/IDOR/bizlogic) |
| evidence / scope / severity / PoC / objective | `probe.Verdict` |
| success | `daemon.jobSucceeded` -> `daemon.verdictReplayed` -> `ObjectiveMet && ReplayPassed` |
| PoC export | `daemon.maybeExportPoC` -> `Verdict.PoCAllowed`; the narrow conformal `ml_meta_anomaly` exception exports evidence without granting `PoCAllowed` |
| replay | `SmuggleReplayProbe`/`RawReplayProbe` (H1 exact bytes) and typed two-run replay (`daemon.replayTyped`) |
| reward / priors | `daemon.reward`, `online_loop.py`, `orchestrator` |
| profile | `probe.Profiler` |
| plan selection | `daemon.execute` |

## Verdict axes

- `EvidenceState`: observed / reproduced / local_fault
- `Scope`: none / self / same-client / cross-client / cross-user / global
- `Severity`: info / low / medium / high
- `Confidence`: evidence confidence, independent of severity
- `PoCAllowed`: exact bytes should be exported
- `ReplayPassed`: the same wire evidence was reproduced
- `ObjectiveMet`: the campaign objective (cross-user/global impact) was met

A high-confidence `parser_differential` is `poc_allowed=true`,
`objective_met=false`. It must never be projected into `request_smuggling`.

## Allowed edges

- `daemon -> probe.Runner` (control)
- `probe -> root transport` (lifecycle)
- `probe -> obfuscation` (data)
- `probe -> root math` (data)
- `daemon -> math_telemetry/meta_ml` (data, not truth)
- `Verdict -> poc/replay/reward` (truth)
- `ReplayPassed -> reward` (feedback)
- `reward -> priors -> plan` (feedback)

## Forbidden edges

- `Judge -> priors`
- `priors -> Judge`
- `probe -> its own Judge`
- `daemon -> probe internal dial`
- `learning -> confirmed`
- `PoC -> reward` without replay
- `engine_fault -> reward`
- `Target Response -> success`
- `parser_differential -> request_smuggling`
- two owners for connection, victim, success or grammar

## Step 7 migrations

Completed; these edges must not regress:

1. Probes and `OnlineGrammarOracle` acquire connections only through
   `Runner.Exchange`; no probe calls `ConnSource.Dial` directly.
2. Grammar rules and mutation selection are projected from the single
   `obfuscation/grammar_catalog.go` catalog.
3. Edge/engine faults are classified by `probe/faults.go` for smuggling,
   `Runner` and `daemon`.
4. `full_auto` and `matrix_scheduler` execute `JobConfig` plans through
   `daemon.execute` as the single plan executor; their orchestration only
   stages jobs and schedules hosts. Matrix `Run` callbacks remain only for
   generic dispatch/tests and must not become a second probe owner.
5. Type-specific Judges live in `probe/judges.go`; `VerdictFromResult` promotes
   an objective only through `JudgeForFinding`/`confirmViaJudge`. Judges receive
   the probe's typed `ExchangePlan.Findings` and responses, never priors.
6. `daemon.replayVerdict` dispatches by verdict/finding type: raw marker replay
   only for `universal_key_confirmed`, byte-exact carrier/victim replay for H1
   smuggling (emitting the original high-confidence finding kind, never a
   marker fallback), and a two-run typed replay (`daemon.replayTyped`) for H2,
   cache, race, IDOR and bizlogic. Bizlogic replay re-runs both capsule jobs in
   a detached observation map so live daemon state is neither read nor
   mutated. `ReplayPassed` is set only after the same high-confidence finding
   kind is reproduced twice.
7. FSM parser evidence is promoted once before replay by
   `daemon.promoteParserEvidence`; the audit line, PoC and success gate all see
   the same final finding set.
8. `go run ./cmd/archcheck .` (`make arch`) enforces the forbidden imports and
   edges: probe never imports daemon/cmd, judges/replay never reference
   priors/learning, only `probe/exchange.go` calls `Dial`, composition root is
   `cmd`, `verdictReplayed` is the single success predicate, `ReplayPassed` is
   granted only in `daemon/replay.go` (RefreshVerdict only preserves it), the
   grammar catalog is unique in
   `obfuscation/grammar_catalog.go`, and the garden matrix covers 18101..18116
   without raw payload hints.
9. `daemon.execute` attaches a `plan_audit` object to every attempt record with
   the effective probe/variant/TLS and the reason the plan was selected
   (`declared`, `priors`, `exploration`, `orchestrator`).

## Step 9 integration

Completed; these edges and invariants must not regress:

1. ddmin accumulation: `obfuscation.MinimizeASTPayload` returns the last
   predicate-accepted AST, or the original input when no candidate is accepted,
   and only removes removable auxiliary headers; Host, Content-Length,
   Transfer-Encoding and the raw body remain pinned (`obfuscation/ddmin_ast.go`).
2. Wire completeness: `readResponse` marks partial reads with `Truncated`;
   `responseCompleteForShift` rejects missing/truncated/CL-short responses and
   `shiftOracle` counts only complete responses toward an extra-response shift
   (`probe/wire.go`, `probe/smuggle_chain.go`). A partial `Response` is never
   compared as victim wire evidence.
3. Conformal meta-ML PoC exception: `daemon.maybeExportPoC` may export an
   `ml_meta_anomaly` finding when its score >= 0.5 and its detail carries the
   `conformal=true` marker emitted by `upsertMetaMLFinding` from the conformal
   calibration pass; when `PoCAllowed` is false, every exportable finding must
   be `ml_meta_anomaly` (`daemon/poc.go`: `hasConformalPoCContext`,
   `significantPoCFindings`, `conformalMetaMLOnly`). The `ml_meta_anomaly`
   verdict shape keeps `PoCAllowed=false` and `ObjectiveMet=false`;
   `RefreshVerdict` only preserves any existing `ReplayPassed` and never sets
   it, and `replayVerdict` returns early because `PoCAllowed` is false. The
   exception therefore grants no replay and does not change reward
   (`daemon.verdictReplayed`) or the success predicate.
4. Stale-test migration and the partial-response FP regression test keep the
   Step 8 success/replay gate and the wire-completeness invariant covered;
   `go test ./...` must stay green together with `go build ./...`,
   `go vet ./...` and `go run ./cmd/archcheck .`.

## Step 8 feedback rule

- Full reward: `ObjectiveMet && ReplayPassed` (`daemon.verdictReplayed`).
- `parser_differential`: evidence only, zero positive reward.
- `engine_fault`, `target_rejected`, `transport_retry`: prune/negative, never
  positive.
- `online_loop.py` reads `result.verdict`; old records without a verdict use the
  legacy label for compatibility.
- Priors never affect `Judge` or `ReplayPassed`.
- `scripts/compare_loop_metrics.py --open <audit> --closed <audit>` compares
  attempts-to-confirm, TPR/FPR, replay 2/2 rate, high engine faults and audit
  size. On degradation it prints the reasons and, when `--weights` and
  `--baseline-weights` are supplied (the lab runner snapshots
  `learned_weights.baseline.json`), atomically restores the baseline priors.
