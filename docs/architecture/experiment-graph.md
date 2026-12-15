# Experiment dependency graph

Status: Step 6–8 integration. This document is the source of truth for allowed
and forbidden dependency edges. Code must not reintroduce a second owner for a
concern listed here.

## Target flow

```text
cmd/omnislashd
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
| confirmation | type-specific `Judge` |
| evidence / scope / severity / PoC / objective | `probe.Verdict` |
| success | `daemon.jobSucceeded` -> `ObjectiveMet && ReplayPassed` |
| PoC export | `daemon.maybeExportPoC` -> `Verdict.PoCAllowed` |
| replay | `SmuggleReplayProbe` (marker-free) / `RawReplayProbe` (marker) |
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

## Step 8 feedback rule

- Full reward: `ObjectiveMet && ReplayPassed`.
- `parser_differential`: evidence only, zero positive reward.
- `engine_fault`, `target_rejected`, `transport_retry`: prune/negative, never
  positive.
- `online_loop.py` reads `result.verdict`; old records without a verdict use the
  legacy label for compatibility.
- Priors never affect `Judge` or `ReplayPassed`.
