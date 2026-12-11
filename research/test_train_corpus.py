#!/usr/bin/env python3
"""Tests for the deterministic offline warmup corpus trainer.

All files are temporary. The real ``runs/`` and ``state/`` trees are never
written; ``runs/active/*`` must remain excluded from every corpus.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from research.train_corpus import (  # noqa: E402
    MIN_SCENARIOS,
    build_synthetic_scenarios,
    collect_jsonl_files,
    ingest_runs,
    read_local_sources,
    train_corpus,
)


def write_jsonl(path, records):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, sort_keys=True) + "\n")


def training_record(name, host="corpus-host-a"):
    return {
        "host": host,
        "tech": "h2",
        "features": {
            "probe": "h2-cl",
            "tls:h2": "1",
            "framing:h2-cl": "1",
            "path:/resources": "1",
            "shape:QUEUE_SHIFTED_REDIRECT": "1",
        },
        "label": 1.0,
        "source": "test:" + name,
        "confidence": 1.0,
    }


def audit_record(attempt):
    return {
        "time": "2026-11-30T00:00:%02dZ" % attempt,
        "job": "warmup-audit",
        "attempt": attempt,
        "probe": "h2-cl",
        "tls": "h2",
        "learning": {"host": "archived-host", "tech_stack": "h2", "mutation": "cl=5"},
        "result": {
            "exchanges": [{
                "raw": "GET /resources HTTP/1.1\r\nContent-Length: 5\r\n\r\n",
                "seq": 1,
            }],
            "responses": [
                {"status": 200, "headers": [], "body": "baseline"},
                {
                    "status": 302,
                    "headers": [{"key": "location", "value": "https://exploit.invalid/resources"}],
                    "body": "",
                },
            ],
        },
        "findings": [{"kind": "h2_cl_confirmed", "confidence": "high"}],
    }


class CorpusIngestionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="omnislash-train-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.runs = self.root / "runs"
        self.runs.mkdir()

    def test_collect_jsonl_files_skips_active_tree(self):
        write_jsonl(self.runs / "archive" / "a.jsonl", [])
        write_jsonl(self.runs / "active" / "b.jsonl", [])
        write_jsonl(self.runs / "active" / "nested" / "c.jsonl", [])

        included, skipped = collect_jsonl_files(self.runs)
        self.assertEqual([path.name for path in included], ["a.jsonl"])
        self.assertEqual(
            sorted(path.name for path in skipped), ["b.jsonl", "c.jsonl"]
        )

    def test_ingest_runs_reads_archives_but_not_active(self):
        write_jsonl(
            self.runs / "archive" / "examples.jsonl",
            [training_record("archived"), audit_record(1)],
        )
        write_jsonl(
            self.runs / "active" / "daemon.active.jsonl",
            [training_record("active-only", host="must-not-train")],
        )

        examples, stats = ingest_runs(self.runs)
        self.assertEqual(stats["jsonl_files"], 1)
        self.assertEqual(stats["active_files_skipped"], 1)
        self.assertEqual(stats["active_names"], ["active/daemon.active.jsonl"])
        self.assertTrue(any("test:archived" in ex.source for ex in examples))
        self.assertTrue(any(ex.host == "archived-host" for ex in examples))
        self.assertFalse(any(ex.host == "must-not-train" for ex in examples))

    def test_missing_local_dirs_are_tolerated(self):
        missing = str(self.root / "does-not-exist")
        examples, stats = read_local_sources([missing])
        self.assertEqual(examples, [])
        self.assertEqual(stats["missing"], [missing])
        self.assertEqual(stats["examples_by_kind"], {})

    def test_local_har_and_template_examples_are_ingested(self):
        local = self.root / "local-refs"
        local.mkdir()
        har = {
            "log": {
                "entries": [{
                    "request": {
                        "method": "GET",
                        "url": "http://lab.example.test/api/orders/42",
                        "httpVersion": "HTTP/1.1",
                    },
                    "response": {
                        "status": 404,
                        "headers": [{"name": "Server", "value": "lab"}],
                        "content": {"text": "<html>404 Not Found</html>"},
                    },
                }],
            },
        }
        (local / "capture.har").write_text(json.dumps(har), encoding="utf-8")
        (local / "nuclei-template.yaml").write_text(
            "id: order-status-probe\npath: /api/orders/42\n",
            encoding="utf-8",
        )

        examples, stats = read_local_sources([str(local)])
        self.assertTrue(any(ex.features.get("probe") == "har" for ex in examples))
        self.assertTrue(any(ex.host == "lab.example.test" for ex in examples))
        self.assertTrue(any(
            ex.features.get("probe") == "nuclei"
            and any(key.startswith("template:") for key in ex.features)
            for ex in examples
        ))
        self.assertEqual(stats["examples_by_kind"]["har"], 1)
        self.assertGreaterEqual(stats["examples_by_kind"]["nuclei"], 1)
        for example in examples:
            self.assertNotIn(self.tmp.name, example.source)


class CalibrationGuardTests(unittest.TestCase):
    def test_calibration_script_does_not_ingest_runs_by_default(self):
        script = (Path(REPO_ROOT) / "lab" / "calibrate-brain.sh").read_text(encoding="utf-8")
        self.assertNotIn("--runs runs", script)
        self.assertIn("CALIBRATE_RUNS", script)

    def test_bare_trainer_cli_does_not_default_to_historical_runs(self):
        source = (Path(REPO_ROOT) / "research" / "train_corpus.py").read_text(encoding="utf-8")
        self.assertIn('parser.add_argument("--runs", default=""', source)


class SyntheticCorpusTests(unittest.TestCase):
    def test_scenarios_are_large_deterministic_and_balanced(self):
        count = MIN_SCENARIOS + 24
        first = build_synthetic_scenarios(count)
        second = build_synthetic_scenarios(count)
        self.assertEqual(len(first), MIN_SCENARIOS + 24)
        self.assertEqual(
            [item.as_dict() for item in first],
            [item.as_dict() for item in second],
        )
        self.assertTrue(any(item.label > 0.0 for item in first))
        self.assertTrue(any(item.label <= 0.0 for item in first))
        for item in first:
            self.assertTrue(any(key.startswith("tls:") for key in item.features))
            self.assertTrue(any(key.startswith("framing:") for key in item.features))
            self.assertTrue(any(key.startswith("path:") for key in item.features))
            self.assertTrue(any(key.startswith("shape:") for key in item.features))

    def test_trainer_is_byte_deterministic_and_skips_active(self):
        with tempfile.TemporaryDirectory(prefix="omnislash-train-run-") as first_root, \
                tempfile.TemporaryDirectory(prefix="omnislash-train-run-") as second_root:
            outputs = []
            reports = []
            for root in (first_root, second_root):
                runs = Path(root) / "runs"
                write_jsonl(
                    runs / "archive" / "audit.jsonl",
                    [training_record("archived"), audit_record(2)],
                )
                write_jsonl(
                    runs / "active" / "daemon.active.jsonl",
                    [training_record("active-only", host="must-not-train")],
                )
                weights_path = Path(root) / "out" / "weights.json"
                report_path = Path(root) / "out" / "report.json"
                report = train_corpus(
                    runs_dir=runs,
                    local_dirs=[],
                    weights_path=weights_path,
                    report_path=report_path,
                    scenarios=MIN_SCENARIOS,
                    include_default_local=False,
                )
                outputs.append((weights_path.read_bytes(), report_path.read_bytes()))
                reports.append(report)

            self.assertEqual(outputs[0][0], outputs[1][0])
            self.assertEqual(outputs[0][1], outputs[1][1])
            saved = json.loads(outputs[0][0].decode("utf-8"))
            self.assertIn("mps_pair_weights", saved)
            self.assertIsInstance(saved["mps_pair_weights"], dict)
            self.assertIn("conformal", saved["model_manifest"])
            self.assertIn("0.01", saved["model_manifest"]["conformal"]["alphas"])
            self.assertIn("conformal", report["models"]["meta_ml"])
            for report in reports:
                self.assertGreaterEqual(report["counts"]["synthetic_scenarios"], MIN_SCENARIOS)
                self.assertEqual(report["runs"]["active_files_skipped"], 1)
                self.assertFalse(report["causal_graph"]["verdict"])
                self.assertFalse(report["causal_graph"]["live_impact_claim"])
                self.assertTrue(report["models"]["dmrg"]["verified"])
                self.assertGreater(report["counts"]["mps_updates"], 0)
                self.assertNotIn("must-not-train", report["weights"]["holdout_hosts"])


    def test_failed_gate_does_not_write_weights(self):
        with tempfile.TemporaryDirectory(prefix="omnislash-gate-fail-") as root:
            runs = Path(root) / "runs"
            write_jsonl(
                runs / "archive" / "audit.jsonl",
                [training_record("archived"), audit_record(2)],
            )
            weights_path = Path(root) / "out" / "weights.json"
            report_path = Path(root) / "out" / "report.json"
            failed_gate = {
                "fpr_cauchy": 0.0,
                "fpr_gbdt": 0.0,
                "tpr_gbdt": 0.0,
                "fpr_iso": 0.0,
                "tpr_iso": 0.0,
                "iso_smoke": True,
                "passed": False,
            }
            with patch("research.train_corpus.RegressionGate") as gate_cls:
                gate_cls.return_value.validate.return_value = failed_gate
                with self.assertRaisesRegex(RuntimeError, "regression gate failed"):
                    train_corpus(
                        runs_dir=runs,
                        local_dirs=[],
                        weights_path=weights_path,
                        report_path=report_path,
                        scenarios=MIN_SCENARIOS,
                        include_default_local=False,
                    )
            self.assertFalse(weights_path.exists())
            self.assertFalse(report_path.exists())


if __name__ == "__main__":
    unittest.main()
