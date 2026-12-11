#!/usr/bin/env python3
"""Phase 4 tests: tensor interaction, active-information reward and stealth budget."""

import itertools
import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from research.offline_primitives import BALDTracker, MPSInteractionModel, RenyiBudget, structural_skeleton


class TensorInteractionTests(unittest.TestCase):
    def test_bond_dimension_learns_hidden_three_factor_combination(self):
        # The target is "exactly two of three factors are on". It is not a
        # product of independent unary weights, so a rank-1 (bond_dim=1) model
        # cannot separate it while a small MPS can carry the interaction.
        factors = list(itertools.product(("h2", "h1"), ("te", "cl"), ("on", "off")))

        def features(combination):
            alpn, framing, gadget = combination
            return {
                "alpn:" + alpn: "1",
                "framing:" + framing: "1",
                "path:constant": "1",
                "gadget:" + gadget: "1",
            }

        def label(combination):
            return int(
                (combination[0] == "h2")
                + (combination[1] == "te")
                + (combination[2] == "on")
                == 2
            )

        results = {}
        for bond_dim in (1, 6):
            model = MPSInteractionModel(bond_dim=bond_dim, learning_rate=0.05, seed=11)
            for _ in range(100):
                for combination in factors:
                    model.update(features(combination), label(combination), reward=1.0)
            probabilities = [model.probability(features(c)) for c in factors]
            accuracy = sum(
                1 for c, p in zip(factors, probabilities) if int(p >= 0.5) == label(c)
            )
            margin = max(abs(p - 0.5) for p in probabilities)
            results[bond_dim] = (accuracy, margin, probabilities)

        rank1_accuracy, rank1_margin, _ = results[1]
        mps_accuracy, mps_margin, _ = results[6]
        self.assertLessEqual(rank1_accuracy, 7, "rank-1 model must miss the interaction")
        self.assertLess(rank1_margin, 0.1, "rank-1 model should stay near chance")
        self.assertEqual(mps_accuracy, 8, "bond_dim=6 must learn the hidden combination")
        self.assertGreater(mps_margin, 0.4, "MPS must be confident, not merely lucky")

    def test_mps_state_round_trips(self):
        model = MPSInteractionModel(bond_dim=6, learning_rate=0.05, seed=3)
        features = {"alpn:h2": "1", "framing:te": "1", "path:/v2": "1", "gadget:canary": "1"}
        model.update(features, 1.0, reward=1.0)
        restored = MPSInteractionModel.from_dict(model.to_dict())
        self.assertAlmostEqual(model.probability(features), restored.probability(features), places=6)


class InformationRewardTests(unittest.TestCase):
    def test_bald_reward_is_positive_only_when_entropy_drops(self):
        before = {"parser-reject": 3.0, "queue-shift": 3.0}
        after = {"parser-reject": 5.0, "queue-shift": 1.0}
        gain = BALDTracker.reward(before, after)
        self.assertGreater(gain, 0.0)
        self.assertEqual(BALDTracker.reward(before, dict(before)), 0.0)
        self.assertEqual(BALDTracker.reward({}, after), 0.0)


class StealthBudgetTests(unittest.TestCase):
    def test_renyi_budget_reduces_aggressiveness_and_rotates(self):
        budget = RenyiBudget(alpha=2.0, threshold=0.5, bins=8)
        browser = [0.7 / 8.0 + 0.3 * b for b in (0.55, 0.25, 0.12, 0.05, 0.03, 0, 0, 0)]
        low_probe = list(browser)
        high_probe = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0]
        low = budget.divergence(low_probe, browser)
        high = budget.divergence(high_probe, browser)
        self.assertGreater(high, low)
        self.assertEqual(budget.aggressiveness(low), 1.0)
        self.assertFalse(budget.rotate_node(low))
        self.assertEqual(budget.aggressiveness(high), 0.25)
        self.assertTrue(budget.rotate_node(high))



if __name__ == "__main__":
    unittest.main()


class MPSPairWeightTests(unittest.TestCase):
    def test_exports_exact_grammar_rule_pairs(self):
        model = MPSInteractionModel(bond_dim=2, seed=5)
        model.cores[0]["mutation:chunk_ext"] = [[0.8, 0.1], [0.2, 0.9]]
        model.cores[1]["mutation:ows"] = [[0.7, 0.3], [0.4, 0.8]]
        weights = model.pair_weights()
        self.assertIn("chunk_ext|ows", weights)
        self.assertGreater(weights["chunk_ext|ows"], 0.0)


class StructuralSkeletonTextTests(unittest.TestCase):
    def test_dynamic_text_values_produce_the_same_shape(self):
        left = "event 550e8400-e29b-41d4-a716-446655440000 hash 0123456789abcdef0123456789abcdef id=12345"
        right = "event 11111111-2222-3333-4444-555555555555 hash fedcba9876543210fedcba9876543210 id=98765"
        self.assertEqual(
            structural_skeleton(left, "text/plain"),
            structural_skeleton(right, "text/plain"),
        )
