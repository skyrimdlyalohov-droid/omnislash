#!/usr/bin/env python3
"""Regression tests for the OWASP benchmark dataset.

The original benchmark reported TPR/FPR/F1 = 100/0/100 on a linearly
separable synthetic set, which hid the real detection ceiling. These tests
pin the adversarial stratum so that an "ideal" score cannot silently return.
"""
import os
import random
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from scripts.industry_benchmark import (  # noqa: E402
    _gen_adversarial_negatives,
    _gen_adversarial_positives,
    run_standard_1_owasp,
)


class TestOwaspBenchmark(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_standard_1_owasp(seed=7)

    def test_dataset_has_both_strata(self):
        dataset = self.report["dataset"]
        self.assertGreater(dataset["easy"], 0)
        self.assertGreaterEqual(dataset["adversarial"], dataset["easy"] // 2)
        strata = self.report["strata"]
        self.assertEqual(set(strata), {"easy", "adversarial"})
        for name in ("easy", "adversarial"):
            self.assertGreater(strata[name]["test"], 0)
            self.assertIn("metrics", strata[name])
            self.assertIn("confusion", strata[name])

    def test_benchmark_is_deterministic(self):
        again = run_standard_1_owasp(seed=7)
        self.assertEqual(self.report["metrics"], again["metrics"])
        self.assertEqual(self.report["confusion"], again["confusion"])
        self.assertEqual(self.report["threshold"], again["threshold"])

    def test_scores_are_not_suspiciously_perfect(self):
        metrics = self.report["metrics"]
        perfect = (
            metrics["TPR"] == 1.0
            and metrics["FPR"] == 0.0
            and metrics["F1"] == 1.0
        )
        self.assertFalse(
            perfect,
            "overall TPR/FPR/F1 is 100/0/100 again; the dataset regressed to "
            "a trivially separable synthetic set",
        )

    def test_adversarial_stratum_is_harder_than_easy(self):
        easy = self.report["strata"]["easy"]["metrics"]
        adv = self.report["strata"]["adversarial"]["metrics"]
        self.assertLess(
            adv["Youden_J"],
            easy["Youden_J"],
            "adversarial cases are not harder than the easy stratum",
        )
        adv_conf = self.report["strata"]["adversarial"]["confusion"]
        self.assertGreater(
            adv_conf["fn"] + adv_conf["fp"],
            0,
            "adversarial stratum produced no errors; it is not stressful",
        )

    def test_adversarial_generators_cover_noise_and_boundaries(self):
        positives = _gen_adversarial_positives(random.Random(1), 25)
        negatives = _gen_adversarial_negatives(random.Random(2), 25)
        self.assertEqual({item["label"] for item in positives}, {1})
        self.assertEqual({item["label"] for item in negatives}, {0})
        positive_kinds = {item["kind"] for item in positives}
        negative_kinds = {item["kind"] for item in negatives}
        self.assertIn("adv_weak_signal", positive_kinds)
        self.assertIn("adv_boundary", positive_kinds)
        self.assertIn("adv_proxy_jitter", negative_kinds)
        self.assertIn("adv_benign_chunked", negative_kinds)


if __name__ == "__main__":
    unittest.main(verbosity=2)
