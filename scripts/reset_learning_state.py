#!/usr/bin/env python3
"""Reset the online/Thompson priors that predate the P0 #1 outcome fix.

The old Python loop and the old ``finishAll`` path could label a transport
failure or a bare 400 as a positive/negative target outcome. Those EMA and Beta
cells live in ``state/learned_weights.json`` and would keep teaching the model
the same false lessons after the runtime Python engine is gone.

This tool archives the current files, then rebuilds the weights from the
deterministic synthetic corpus only. Old ``runs/*`` audits are deliberately not
ingested: they are the potentially poisoned source. Re-add a clean local corpus
after reviewing it, not automatically.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from research.train_corpus import train_corpus  # noqa: E402

RESET_FILES = (
    "learned_weights.json",
    "train_corpus_report.json",
    "gbdt_forest.json",
    "iso_forest.json",
)
STALE_RUNTIME_FILES = (
    "online_offset.json",
    "online_status.json",
    "online_control.json",
)


def count_cells(weights: dict) -> dict:
    return {
        "global": len(weights.get("global") or {}),
        "hosts": sum(len(v) for v in (weights.get("hosts") or {}).values()),
        "tech": sum(len(v) for v in (weights.get("tech") or {}).values()),
        "beta": len(weights.get("beta") or {}),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", default=str(REPO_ROOT / "state"))
    parser.add_argument("--archive-dir", default="")
    parser.add_argument("--weights", default="")
    parser.add_argument("--report", default="")
    parser.add_argument("--scenarios", type=int, default=1200)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--alpha", type=float, default=0.3)
    parser.add_argument("--exact-weight", type=float, default=0.8)
    parser.add_argument("--holdout", type=float, default=0.2)
    args = parser.parse_args(argv)

    state = Path(args.state_dir).resolve()
    weights_path = Path(args.weights).resolve() if args.weights else state / "learned_weights.json"
    report_path = Path(args.report).resolve() if args.report else state / "train_corpus_report.json"
    archive = (
        Path(args.archive_dir).resolve()
        if args.archive_dir
        else state / "archive" / ("pre-p0-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    )
    archive.mkdir(parents=True, exist_ok=True)

    before = {}
    if weights_path.exists():
        try:
            before = count_cells(json.loads(weights_path.read_text(encoding="utf-8")))
        except Exception:
            before = {"error": "unreadable"}
    for name in RESET_FILES:
        src = state / name
        if src.exists():
            shutil.copy2(src, archive / name)
    for name in STALE_RUNTIME_FILES:
        src = state / name
        if src.exists():
            shutil.copy2(src, archive / name)
            src.unlink()

    with tempfile.TemporaryDirectory(prefix="omnislash-clean-runs-") as empty_runs:
        report = train_corpus(
            runs_dir=empty_runs,
            local_dirs=[],
            weights_path=str(weights_path),
            report_path=str(report_path),
            scenarios=args.scenarios,
            seed=args.seed,
            alpha=args.alpha,
            exact_weight=args.exact_weight,
            holdout=args.holdout,
            include_default_local=False,
            validate_gate=True,
        )

    after = count_cells(json.loads(weights_path.read_text(encoding="utf-8")))
    print(json.dumps({
        "archive": str(archive),
        "weights": str(weights_path),
        "before": before,
        "after": after,
        "corpus_sha256": report.get("corpus_sha256"),
        "examples": report.get("examples"),
        "runs_ingested": report.get("runs"),
    }, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
