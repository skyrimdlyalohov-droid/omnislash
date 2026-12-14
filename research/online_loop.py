#!/usr/bin/env python3
"""Stdlib-only streaming feedback worker for OmniSlash.

The daemon writes one JSONL record per attempt. This worker reads only the
bytes after the persisted offset, updates the contextual mutation weights with
LinUCB (Sherman-Morrison inverse update), gates the learning rate through the
existing RenyiBudget, and atomically rewrites the weights/offset/status files.
It never opens a network socket and never imports a third-party package.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

try:
    from research.offline_primitives import (
        MPSInteractionModel,
        OUTCOME_TARGET_REJECTED,
        RenyiBudget,
        atomic_write_json,
        extract_cl,
        feature_key,
        load_weights,
        outcome_label,
        trainable_outcome,
    )
except ImportError:  # pragma: no cover - direct script execution
    from offline_primitives import (  # type: ignore
        MPSInteractionModel,
        OUTCOME_TARGET_REJECTED,
        RenyiBudget,
        atomic_write_json,
        extract_cl,
        feature_key,
        load_weights,
        outcome_label,
        trainable_outcome,
    )

SCHEMA = "omnislash.online-loop/v1"
HISTORY_LIMIT = 50
CONTEXT_DIM = 4
ARM_LIMIT = 256
# A branch is pruned only after the same target has answered 400/501 three
# times with no parser divergence. The threshold mirrors the differential
# probe's minRobustPairs and keeps a single noisy rejection from deleting a
# class that another request recovers.
PRUNE_MIN_REJECTIONS = 3
PRUNE_REJECT_STATUSES = {400, 501}


def _load_json(path: str, default: Any) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def _blank_cell() -> Dict[str, Any]:
    return {"attempts": 0, "successes": 0.0, "ema": 0.0, "sources": []}


def _update_cell(table: Dict[str, Any], key: str, label: float) -> Dict[str, Any]:
    cell = table.setdefault(key, _blank_cell())
    cell["attempts"] = int(cell.get("attempts") or 0) + 1
    cell["successes"] = float(cell.get("successes") or 0.0) + label
    cell["ema"] = 0.3 * label + 0.7 * float(cell.get("ema") or 0.0)
    cell["alpha"] = float(cell.get("alpha") or 1.0) + label
    cell["beta"] = float(cell.get("beta") or 1.0) + (1.0 - label)
    sources = list(cell.get("sources") or [])
    if "online-audit" not in sources:
        sources.append("online-audit")
    cell["sources"] = sources[-8:]
    return cell


def _cell_score(cell: Dict[str, Any]) -> float:
    attempts = float(cell.get("attempts") or 0)
    if attempts <= 0:
        return 0.5
    rate = float(cell.get("successes") or 0.0) / attempts
    return 0.5 * float(cell.get("ema") or 0.0) + 0.5 * rate


def _context(features: Dict[str, str]) -> List[float]:
    keys = set(features)
    return [
        1.0,
        1.0 if "tls:h2" in keys else 0.0,
        1.0 if any(k.startswith(("framing:", "mutation:", "variant:")) for k in keys) else 0.0,
        1.0 if any(k.startswith(("gadget:", "finding:")) for k in keys) else 0.0,
    ]


def _identity(size: int) -> List[List[float]]:
    return [[1.0 if i == j else 0.0 for j in range(size)] for i in range(size)]


def _mat_vec(matrix: List[List[float]], vector: List[float]) -> List[float]:
    return [sum(row[j] * vector[j] for j in range(len(vector))) for row in matrix]


def _sherman_morrison(a_inv: List[List[float]], x: List[float]) -> List[List[float]]:
    ax = _mat_vec(a_inv, x)
    denom = 1.0 + sum(x[i] * ax[i] for i in range(len(x)))
    if denom <= 0 or not math.isfinite(denom):
        return a_inv
    return [
        [a_inv[i][j] - (ax[i] * ax[j]) / denom for j in range(len(x))]
        for i in range(len(x))
    ]


def _linucb_update(weights: Dict[str, Any], features: Dict[str, str], arm: str, reward: float) -> None:
    if not arm:
        arm = "default"
    state = weights.setdefault("linucb", {
        "schema": "linucb/v1",
        "dim": CONTEXT_DIM,
        "alpha": 0.5,
        "arms": {},
    })
    arms = state.setdefault("arms", {})
    if arm not in arms and len(arms) >= ARM_LIMIT:
        arm = "default"
    data = arms.setdefault(arm, {
        "A_inv": _identity(CONTEXT_DIM),
        "b": [0.0] * CONTEXT_DIM,
        "attempts": 0,
        "rewards": [],
    })
    # RenyiBudget controls how aggressively a noisy arm can move.
    budget = RenyiBudget(alpha=2.0, threshold=0.5, bins=8)
    rewards = list(data.get("rewards") or [])
    rewards.append(float(reward))
    rewards = rewards[-32:]
    data["rewards"] = rewards
    divergence = budget.divergence(
        budget.histogram(rewards, budget.bins), [1.0 / budget.bins] * budget.bins
    )
    scale = budget.aggressiveness(divergence)
    x = _context(features)
    data["A_inv"] = _sherman_morrison([[float(v) for v in row] for row in data["A_inv"]], x)
    b = [float(v) for v in data["b"]]
    for index in range(CONTEXT_DIM):
        b[index] += scale * reward * x[index]
    data["b"] = b
    data["attempts"] = int(data.get("attempts") or 0) + 1
    state["arms"][arm] = data
    weights["linucb"] = state


def _record_features(record: Dict[str, Any]) -> Tuple[str, str, Dict[str, str], float]:
    learning = record.get("learning") or {}
    host = str(learning.get("host") or record.get("host") or record.get("target") or "*")
    tech = str(learning.get("tls") or record.get("tls") or "")
    features: Dict[str, str] = {}
    probe = str(learning.get("probe") or record.get("probe") or "")
    variant = str(learning.get("variant") or "")
    mutation = str(learning.get("mutation") or "")
    if probe:
        features[feature_key("probe", probe)] = "1"
    if variant:
        features[feature_key("variant", variant)] = "1"
    if mutation:
        features[feature_key("mutation", mutation)] = "1"
    result = record.get("result") or {}
    endpoints = result.get("exchanges") or []
    raw = ""
    if endpoints:
        raw = str((endpoints[0] or {}).get("raw") or "")
        cl = extract_cl(raw)
        if cl:
            features[feature_key("cl", cl)] = "1"
    for finding in record.get("findings") or result.get("findings") or []:
        kind = str((finding or {}).get("kind") or "")
        if kind:
            features[feature_key("finding", kind)] = "1"
    outcome = outcome_label(record)
    if outcome:
        features[feature_key("outcome", outcome)] = "1"
    verdict = result.get("verdict") if isinstance(result, dict) else None
    if isinstance(verdict, dict):
        # The daemon's objective gate is authoritative: a parser differential or
        # a raw finding is not a confirmed success unless it was replayed.
        label = 1.0 if verdict.get("objective_met") is True and verdict.get("replay_passed") is True else 0.0
    else:
        label = 1.0 if record.get("success") is True and outcome == "Target Response" else 0.0
        if any(str((f or {}).get("kind") or "") in {
            "smuggle_confirmed", "h2_cl_confirmed", "h3_cl_desync", "cache_poisoned",
            "bell_queue_coupling", "bola", "bfla", "blind_403",
        } and str((f or {}).get("confidence") or "") == "high"
               for f in (record.get("findings") or result.get("findings") or [])):
            label = 1.0
    return host, tech, features, label


def _record_target(record: Dict[str, Any]) -> str:
    return str(record.get("target") or "").strip()


def _is_stable_rejection(record: Dict[str, Any]) -> bool:
    """True for a 400/501 front-end rejection that did not change parser state.

    A confirmed structural finding is never treated as a branch to prune; only
    a plain target rejection with no parser divergence qualifies.
    """
    if outcome_label(record) != OUTCOME_TARGET_REJECTED:
        return False
    if str(record.get("parser_divergence") or "").strip():
        return False
    statuses = []
    for value in record.get("statuses") or []:
        try:
            statuses.append(int(value))
        except (TypeError, ValueError):
            continue
    if statuses and not any(status in PRUNE_REJECT_STATUSES for status in statuses):
        return False
    for finding in record.get("findings") or []:
        confidence = str((finding or {}).get("confidence") or "").lower()
        if confidence in {"high", "medium"}:
            return False
    return True


def _prune_rejection(weights: Dict[str, Any], record: Dict[str, Any]) -> None:
    _, _, features, _ = _record_features(record)
    keys = [key for key in features if key.startswith(("mutation:", "variant:"))]
    if not keys:
        return
    target = _record_target(record) or "*"
    negative = weights.setdefault("negative", {})
    counts = negative.setdefault("reject_counts", {}).setdefault(target, {})
    pruned = negative.setdefault("pruned", {}).setdefault(target, [])
    for key in keys:
        counts[key] = int(counts.get(key) or 0) + 1
        if counts[key] >= PRUNE_MIN_REJECTIONS and key not in pruned:
            pruned.append(key)
    pruned.sort()


def _record_reward(record: Dict[str, Any], label: float) -> float:
    if label <= 0.5:
        return 0.5
    for finding in record.get("findings") or []:
        if str((finding or {}).get("confidence") or "").lower() == "high":
            return 1.0
    return 0.75


def _update_mps(weights: Dict[str, Any], records: Iterable[Dict[str, Any]]) -> None:
    """Online MPS update, only when the offline trainer exported its cores.

    Without cores the pair weights are the trainer's prior and must not be
    replaced by a randomly initialised model.
    """
    state = weights.get("mps")
    if not isinstance(state, dict) or not state.get("cores"):
        return
    model = MPSInteractionModel.from_dict(state)
    updated = 0
    for record in records:
        if not trainable_outcome(outcome_label(record)):
            continue
        _, _, features, label = _record_features(record)
        if not features:
            continue
        model.update(features, label, reward=_record_reward(record, label))
        updated += 1
    if updated:
        weights["mps"] = model.to_dict()
        weights["mps_pair_weights"] = model.pair_weights()


def _read_new_records(path: str, offset: int) -> Tuple[List[Dict[str, Any]], int]:
    if not path or not os.path.exists(path):
        return [], offset
    records: List[Dict[str, Any]] = []
    position = offset
    with open(path, "rb") as handle:
        handle.seek(position)
        for line in handle:
            if not line.endswith(b"\n"):
                break  # keep a partial line for the next pass
            position += len(line)
            try:
                item = json.loads(line.decode("utf-8", "replace"))
            except ValueError:
                continue
            if isinstance(item, dict):
                records.append(item)
    return records, position


def _status_snapshot(weights: Dict[str, Any], processed: int, accuracy: float,
                     delta: float, state: str, active: bool,
                     outcomes: Dict[str, int]) -> Dict[str, Any]:
    history = list(weights.get("online_history") or [])
    history.append({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "accuracy": round(accuracy, 6)})
    history = history[-HISTORY_LIMIT:]
    weights["online_history"] = history
    return {
        "schema": SCHEMA,
        "state": state,
        "active": active,
        "processed": processed,
        "holdout_skipped": 0,
        "accuracy": round(accuracy, 6),
        "accuracy_delta": round(delta, 6),
        "accuracy_history": history,
        "examples": int(weights.get("examples") or 0),
        "jobs": {"strike": 0, "candidates": 0},
        "outcomes": outcomes,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def run_once(audit: str, weights_path: str, offset_path: str, status_path: str,
             control_path: str) -> Tuple[Dict[str, Any], int, int]:
    control = _load_json(control_path, {})
    if isinstance(control, dict) and control.get("enabled") is False:
        weights = load_weights(weights_path)
        status = _status_snapshot(weights, 0, 0.0, 0.0, "PAUSED", False, {})
        atomic_write_json(status_path, status)
        return status, int(_load_json(offset_path, {}).get("offset") or 0), 0

    weights = load_weights(weights_path)
    offset_state = _load_json(offset_path, {})
    offset = int(offset_state.get("offset") or 0) if isinstance(offset_state, dict) else 0
    records, new_offset = _read_new_records(audit, offset)
    global_cells = weights.setdefault("global", {})
    host_cells = weights.setdefault("hosts", {})
    tech_cells = weights.setdefault("tech", {})
    processed = 0
    accuracy = float((weights.get("online_accuracy") or 0.5))
    outcomes: Dict[str, int] = {}
    trainable: List[Dict[str, Any]] = []
    for record in records:
        outcome = outcome_label(record)
        if _is_stable_rejection(record):
            # A repeated 400/501 with no parser change is a dead branch for
            # this exact target. Record the count and let the Go ranker drop
            # the class from the next attempt's candidate list. The normal
            # negative Beta update below still runs: pruning is about budget,
            # not about hiding the rejection from the posterior.
            _prune_rejection(weights, record)
        if not trainable_outcome(outcome):
            continue
        host, tech, features, label = _record_features(record)
        keys = list(features.keys())
        if not keys:
            continue
        for key in keys:
            _update_cell(global_cells, key, label)
            if host and host != "*":
                _update_cell(host_cells.setdefault(host, {}), key, label)
            if tech:
                _update_cell(tech_cells.setdefault(tech, {}), key, label)
        arm = ""
        learning = record.get("learning") or {}
        for candidate in (learning.get("mutation"), learning.get("variant"), learning.get("probe")):
            if candidate:
                arm = str(candidate)
                break
        _linucb_update(weights, features, arm, 1.0 if label > 0.5 else -1.0)
        accuracy = 0.9 * accuracy + 0.1 * label
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
        processed += 1
        trainable.append(record)
    _update_mps(weights, trainable)
    weights["online_accuracy"] = round(accuracy, 6)
    weights["online_processed"] = int(weights.get("online_processed") or 0) + processed
    weights["examples"] = int(weights.get("examples") or 0) + processed
    weights["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    atomic_write_json(weights_path, weights)
    atomic_write_json(offset_path, {
        "offset": new_offset,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    })
    status = _status_snapshot(
        weights, int(weights.get("online_processed") or 0), accuracy, 0.0,
        "ACTIVE", True, outcomes,
    )
    atomic_write_json(status_path, status)
    return status, new_offset, processed


def apply_feedback(weights_path: str, status_path: str, control_path: str,
                   request: Dict[str, Any]) -> Dict[str, Any]:
    weights = load_weights(weights_path)
    label = 1.0 if str(request.get("kind") or "").lower() == "confirm" else 0.0
    features = {str(k): str(v) for k, v in (request.get("features") or {}).items()}
    host = str(request.get("host") or "")
    tech = str(request.get("tech") or "")
    if request.get("finding"):
        features[feature_key("finding", request["finding"])] = "1"
    keys = list(features.keys()) or ["manual:feedback"]
    before = _cell_score((weights.get("global") or {}).get(keys[0], _blank_cell()))
    for key in keys:
        _update_cell(weights.setdefault("global", {}), key, label)
        if host and host != "*":
            _update_cell(weights.setdefault("hosts", {}).setdefault(host, {}), key, label)
        if tech:
            _update_cell(weights.setdefault("tech", {}).setdefault(tech, {}), key, label)
    _linucb_update(weights, features or {"manual:feedback": "1"},
                   str(request.get("finding") or request.get("kind") or "manual"),
                   2.0 if label > 0.5 else -2.0)
    weights["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    atomic_write_json(weights_path, weights)
    after = _cell_score((weights.get("global") or {}).get(keys[0], _blank_cell()))
    atomic_write_json(status_path, _status_snapshot(weights, 1, after, after - before, "ACTIVE", True, {}))
    return {
        "weights": os.path.basename(weights_path),
        "action": "confirm" if label > 0.5 else "false-positive",
        "applied": True,
        "score_before": round(before, 6),
        "score_after": round(after, 6),
        "score_delta": round(after - before, 6),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="OmniSlash stdlib online loop")
    parser.add_argument("--audit", default="")
    parser.add_argument("--weights", required=True)
    parser.add_argument("--offset", default="")
    parser.add_argument("--status", default="")
    parser.add_argument("--control", default="")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--feedback", action="store_true")
    args = parser.parse_args(argv)

    if args.feedback:
        try:
            request = json.load(sys.stdin)
        except ValueError as exc:
            print(f"online_loop: invalid feedback json: {exc}", file=sys.stderr)
            return 2
        if not isinstance(request, dict):
            print("online_loop: feedback must be a JSON object", file=sys.stderr)
            return 2
        result = apply_feedback(args.weights, args.status, args.control, request)
        print(json.dumps(result, ensure_ascii=False))
        return 0

    if not args.audit or not args.offset or not args.status:
        print("online_loop: --audit, --offset and --status are required", file=sys.stderr)
        return 2
    status, _, _ = run_once(args.audit, args.weights, args.offset, args.status, args.control)
    print(json.dumps(status, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
