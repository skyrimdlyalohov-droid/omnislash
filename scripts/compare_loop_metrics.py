#!/usr/bin/env python3
"""Step 8 feedback comparison: open-loop vs closed-loop audit journals.

Both inputs are JSONL audit logs written by omnislash daemon. The script is
stdlib-only and read-only unless --weights/--baseline-weights are supplied.
Metrics follow docs/architecture/experiment-graph.md:

- attempts_to_confirm: mean attempt index of the first objective+replay
  success per job (None when nothing was confirmed);
- tpr: confirmed jobs / labeled positive jobs (only when --positive is given);
- fpr: confirmed jobs / labeled clean jobs (only when --negative is given);
- replay_2of2: objective_met records with replay_passed=true / objective_met
  records (the daemon only sets replay_passed after the replay reproduced the
  same evidence);
- engine_fault_high: high-confidence engine_fault findings + Engine Fault
  outcome records;
- audit_size: journal bytes and line count.

Degradation rules: lower TPR, higher FPR, lower replay_2of2, higher
engine_fault_high or higher attempts_to_confirm than open-loop. On degradation
the baseline weights are restored atomically over the closed-loop weights when
both paths are supplied.
"""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from typing import Any, Dict, List, Optional


def load_journal(path: str) -> tuple[List[Dict[str, Any]], int, int]:
    records: List[Dict[str, Any]] = []
    lines = 0
    with open(path, "rb") as handle:
        data = handle.read()
    size = len(data)
    for raw in data.splitlines():
        if not raw.strip():
            continue
        lines += 1
        try:
            item = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            continue
        if isinstance(item, dict):
            records.append(item)
    return records, lines, size


def verdict_of(record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    result = record.get("result")
    if isinstance(result, dict) and isinstance(result.get("verdict"), dict):
        return result["verdict"]
    if isinstance(record.get("verdict"), dict):
        return record["verdict"]
    return None


def objective_met(record: Dict[str, Any]) -> bool:
    verdict = verdict_of(record)
    return bool(verdict and verdict.get("objective_met") is True)


def confirmed(record: Dict[str, Any]) -> bool:
    verdict = verdict_of(record)
    return bool(
        verdict
        and verdict.get("objective_met") is True
        and verdict.get("replay_passed") is True
    )


def matches_any(record: Dict[str, Any], patterns: List[str]) -> bool:
    if not patterns:
        return False
    target = str(record.get("target") or "")
    job = str(record.get("job") or "")
    return any(p in target or p in job for p in patterns)


def metrics(
    records: List[Dict[str, Any]],
    lines: int,
    size: int,
    positives: List[str],
    negatives: List[str],
) -> Dict[str, Any]:
    jobs: Dict[str, List[Dict[str, Any]]] = {}
    for record in records:
        jobs.setdefault(str(record.get("job") or "?"), []).append(record)

    attempts: List[float] = []
    for name in sorted(jobs):
        for index, record in enumerate(jobs[name]):
            if confirmed(record):
                attempt = record.get("attempt")
                try:
                    attempts.append(float(attempt))
                except (TypeError, ValueError):
                    attempts.append(float(index + 1))
                break

    objective_records = [r for r in records if objective_met(r)]
    replay_records = [r for r in objective_records if confirmed(r)]
    replay_rate: Optional[float]
    if objective_records:
        replay_rate = len(replay_records) / len(objective_records)
    else:
        replay_rate = None

    engine_fault_high = 0
    for record in records:
        outcome = str(record.get("outcome") or "").lower()
        if "engine fault" in outcome or outcome == "engine_fault":
            engine_fault_high += 1
        for finding in record.get("findings") or []:
            if (
                isinstance(finding, dict)
                and str(finding.get("kind") or "") == "engine_fault"
                and str(finding.get("confidence") or "").lower() == "high"
            ):
                engine_fault_high += 1

    def labeled_rate(patterns: List[str]) -> Optional[float]:
        if not patterns:
            return None
        selected = [r for r in records if matches_any(r, patterns)]
        if not selected:
            return None
        selected_jobs: Dict[str, bool] = {}
        for record in selected:
            name = str(record.get("job") or "?")
            selected_jobs[name] = selected_jobs.get(name, False) or confirmed(record)
        if not selected_jobs:
            return None
        return sum(1 for hit in selected_jobs.values() if hit) / len(selected_jobs)

    return {
        "records": len(records),
        "lines": lines,
        "audit_bytes": size,
        "attempts_to_confirm": (sum(attempts) / len(attempts)) if attempts else None,
        "confirmed_jobs": sum(
            1 for records_for_job in jobs.values() if any(confirmed(r) for r in records_for_job)
        ),
        "tpr": labeled_rate(positives),
        "fpr": labeled_rate(negatives),
        "replay_2of2": replay_rate,
        "engine_fault_high": engine_fault_high,
    }


def degradation(open_metrics: Dict[str, Any], closed_metrics: Dict[str, Any]) -> List[str]:
    reasons: List[str] = []
    if (
        open_metrics.get("tpr") is not None
        and closed_metrics.get("tpr") is not None
        and closed_metrics["tpr"] < open_metrics["tpr"]
    ):
        reasons.append("tpr_degraded")
    if (
        open_metrics.get("fpr") is not None
        and closed_metrics.get("fpr") is not None
        and closed_metrics["fpr"] > open_metrics["fpr"]
    ):
        reasons.append("fpr_degraded")
    if (
        open_metrics.get("replay_2of2") is not None
        and closed_metrics.get("replay_2of2") is not None
        and closed_metrics["replay_2of2"] < open_metrics["replay_2of2"]
    ):
        reasons.append("replay_degraded")
    if closed_metrics.get("engine_fault_high", 0) > open_metrics.get("engine_fault_high", 0):
        reasons.append("engine_fault_increased")
    if (
        open_metrics.get("attempts_to_confirm") is not None
        and closed_metrics.get("attempts_to_confirm") is not None
        and closed_metrics["attempts_to_confirm"] > open_metrics["attempts_to_confirm"]
    ):
        reasons.append("attempts_to_confirm_increased")
    return reasons


def restore_weights(weights_path: str, baseline_path: str) -> None:
    with open(baseline_path, "rb") as handle:
        payload = handle.read()
    directory = os.path.dirname(os.path.abspath(weights_path)) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".weights-rollback-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        os.replace(tmp_path, weights_path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare open-loop and closed-loop feedback journals")
    parser.add_argument("--open", required=True, help="open-loop audit JSONL")
    parser.add_argument("--closed", required=True, help="closed-loop audit JSONL")
    parser.add_argument("--positive", action="append", default=[], help="target/job substring for positive labels")
    parser.add_argument("--negative", action="append", default=[], help="target/job substring for clean labels")
    parser.add_argument("--weights", default="", help="closed-loop weights file eligible for rollback")
    parser.add_argument("--baseline-weights", default="", help="baseline weights copied back on degradation")
    parser.add_argument("--strict", action="store_true", help="exit 1 when degradation is detected")
    args = parser.parse_args()

    open_records, open_lines, open_size = load_journal(args.open)
    closed_records, closed_lines, closed_size = load_journal(args.closed)
    open_metrics = metrics(open_records, open_lines, open_size, args.positive, args.negative)
    closed_metrics = metrics(closed_records, closed_lines, closed_size, args.positive, args.negative)
    reasons = degradation(open_metrics, closed_metrics)
    rolled_back = False
    if reasons and args.weights and args.baseline_weights:
        restore_weights(args.weights, args.baseline_weights)
        rolled_back = True
    report = {
        "schema": "feedback-compare/v1",
        "open": open_metrics,
        "closed": closed_metrics,
        "degraded": bool(reasons),
        "reasons": reasons,
        "rolled_back": rolled_back,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    if reasons and args.strict:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
