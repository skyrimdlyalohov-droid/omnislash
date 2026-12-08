#!/usr/bin/env python3
"""Unit tests for the stdlib-only load/soak harness.

These do not spawn processes; they pin the pure helpers (percentiles, report
math, config generation) so the regression gate itself cannot drift.
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from scripts.load_soak import (  # noqa: E402
    _counts,
    _delta,
    _within,
    percentile,
    summarize_latency,
    write_config,
)


class TestLoadSoakHelpers(unittest.TestCase):
    def test_percentile_interpolates_and_handles_edges(self):
        values = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0]
        self.assertAlmostEqual(percentile(values, 50), 5.5)
        self.assertAlmostEqual(percentile(values, 99), 9.91)
        self.assertEqual(percentile(values, 0), 1.0)
        self.assertEqual(percentile(values, 100), 10.0)
        self.assertEqual(percentile([], 95), 0.0)

    def test_summarize_latency_shape(self):
        summary = summarize_latency([5.0, 1.0, 3.0, 2.0, 4.0])
        self.assertEqual(summary["min"], 1.0)
        self.assertEqual(summary["p50"], 3.0)
        self.assertEqual(summary["max"], 5.0)
        self.assertEqual(summary["mean"], 3.0)

    def test_status_counts(self):
        self.assertEqual(_counts([200, 200, 502]), {"200": 2, "502": 1})
        self.assertEqual(_counts([]), {})

    def test_growth_helpers(self):
        self.assertIsNone(_delta(None, 5))
        self.assertEqual(_delta(2, 5), 3)
        self.assertTrue(_within(None, 10))
        self.assertTrue(_within(10, 10))
        self.assertFalse(_within(11, 10))

    def test_write_config_applies_overrides_and_keeps_safety_defaults(self):
        with tempfile.TemporaryDirectory(prefix="omnislash-load-test-") as tmp:
            path = write_config(
                Path(tmp),
                "unit",
                allow_direct=False,
                scope={"enabled": True, "allow_ports": [1234]},
            )
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertFalse(data["allow_direct"])
            self.assertEqual(data["scope"]["allow_ports"], [1234])
            self.assertTrue(data["safety"]["enabled"])
            self.assertFalse(data["online_learning"])
            self.assertTrue(data["audit"]["path"].endswith("unit-audit.jsonl"))
            # Proxy lists are loopback-only in the harness.
            self.assertEqual(data["scope"]["allow_hosts"], ["127.0.0.1"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
