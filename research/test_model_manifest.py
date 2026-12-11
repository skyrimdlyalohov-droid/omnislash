#!/usr/bin/env python3
"""Manifest integrity tests for the serialised meta-ML forests."""
import hashlib
import json
import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from research.meta_ml import (
    FEATURE_NAMES,
    IsolationForest,
    MODEL_MANIFEST_SCHEMA,
    ShallowGBDT,
    SplitConformal,
    build_model_manifest,
)


class TestModelManifest(unittest.TestCase):
    def setUp(self):
        gbdt = ShallowGBDT(n_estimators=2, max_depth=1, lr=0.15, seed=7)
        gbdt.fit([[0.0, 1.0], [1.0, 0.0], [0.2, 0.8], [0.9, 0.1]], [0.0, 1.0, 0.0, 1.0])
        iso = IsolationForest(n_trees=3, subsample=4, seed=7)
        iso.fit([[0.0, 1.0], [1.0, 0.0], [0.2, 0.8], [0.9, 0.1]])
        self.gbdt = gbdt
        self.iso = iso

    def test_manifest_pins_tree_counts_and_feature_contract(self):
        manifest = build_model_manifest(self.gbdt, self.iso)
        self.assertEqual(manifest["schema"], MODEL_MANIFEST_SCHEMA)
        self.assertEqual(manifest["gbdt_trees"], len(self.gbdt.trees))
        self.assertEqual(manifest["iso_trees"], len(self.iso.trees))
        self.assertEqual(manifest["feature_count"], len(FEATURE_NAMES))
        self.assertEqual(manifest["feature_names"], list(FEATURE_NAMES))
        self.assertEqual(len(manifest["model_id"]), 64)

    def test_manifest_is_deterministic_and_hashes_payloads(self):
        first = build_model_manifest(self.gbdt, self.iso)
        second = build_model_manifest(self.gbdt, self.iso)
        self.assertEqual(first["model_id"], second["model_id"])
        self.assertEqual(first["gbdt_sha256"], second["gbdt_sha256"])
        payload = json.dumps(
            self.gbdt.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        self.assertEqual(first["gbdt_sha256"], hashlib.sha256(payload).hexdigest())

    def test_changed_tree_changes_model_id(self):
        before = build_model_manifest(self.gbdt, self.iso)["model_id"]
        self.gbdt.trees = list(self.gbdt.trees[:-1])
        after = build_model_manifest(self.gbdt, self.iso)["model_id"]
        self.assertNotEqual(before, after)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestSplitConformal(unittest.TestCase):
    def test_p_value_is_monotone_in_nonconformity(self):
        calibration = [0.1, 0.2, 0.3, 0.4, 0.5]
        low = SplitConformal.p_value(0.15, calibration)
        high = SplitConformal.p_value(0.45, calibration)
        self.assertGreater(low, high)
        self.assertGreaterEqual(low, high)

    def test_mondrian_strata_are_exported(self):
        scores = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6]
        noise = [0.1, 0.2, 1.0, 1.2, 5.0, 6.0]
        conformal = SplitConformal().calibrate(scores, noise)
        self.assertIn("strata", conformal)
        self.assertIn("low", conformal["strata"])
        self.assertIn("high", conformal["strata"])
        self.assertEqual(conformal["noise_buckets"]["low_max"], 0.5)
        self.assertIn("threshold", conformal["strata"]["high"]["0.01"])

    def test_manifest_carries_quantiles_per_alpha(self):
        conformal = SplitConformal().calibrate([0.1, 0.2, 0.3, 0.4, 0.5])
        gbdt = ShallowGBDT(n_estimators=1, max_depth=1, lr=0.15, seed=7)
        gbdt.fit([[0.0], [1.0]], [0.0, 1.0])
        iso = IsolationForest(n_trees=1, subsample=2, seed=7)
        iso.fit([[0.0], [1.0]])
        manifest = build_model_manifest(gbdt, iso, conformal=conformal)
        self.assertIn("conformal", manifest)
        self.assertIn("0.01", manifest["conformal"]["alphas"])
        self.assertGreaterEqual(manifest["conformal"]["alphas"]["0.01"]["threshold"], 0.0)
