#!/usr/bin/env python3
"""Deterministic stress tests for the SCM/do-calculus and DMRG math contour.

The audit journal is simulated with 25% contradictory/noisy records. No file
outside this test is written and no network/database call is made.
"""

import math
import random
import signal
import time
import unittest

from research.offline_primitives import (
    DMRGChainOptimizer,
    QUBOProblem,
    StructuralCausalModel,
    counterfactual_chain_check,
)


TRUE_CHAIN = [0, 2, 4, 1, 3]
BASELINE_CHAIN = [0, 1, 2, 3, 4]
STEPS = len(TRUE_CHAIN)
ACTIONS = 5
NOISE_SHARE = 0.25
AUDIT_RECORDS = 1000


def _vote_counts(rng, steps, actions, target):
    """1000 audit votes per step, exactly 25% of them contradictory."""
    counts = []
    wrong_share = NOISE_SHARE / (actions - 1)
    for step in range(steps):
        row = []
        for action in range(actions):
            probability = 1.0 - NOISE_SHARE if action == target[step] else wrong_share
            row.append(int(round(AUDIT_RECORDS * probability)))
        counts.append(row)
    return counts


def _qubo_from_noisy_audit(seed):
    rng = random.Random(seed)
    counts = _vote_counts(rng, STEPS, ACTIONS, TRUE_CHAIN)
    linear = {}
    quadratic = {}

    for step in range(STEPS):
        for action in range(ACTIONS):
            share = counts[step][action] / AUDIT_RECORDS
            linear[(step, action)] = -3.0 * share + 0.2 * (1.0 - share)
        for left in range(ACTIONS):
            for right in range(left + 1, ACTIONS):
                quadratic[((step, left), (step, right))] = 4.0

    for step in range(STEPS - 1):
        for previous in range(ACTIONS):
            for following in range(ACTIONS):
                probability = (
                    1.0 - NOISE_SHARE
                    if (previous, following) == (TRUE_CHAIN[step], TRUE_CHAIN[step + 1])
                    else NOISE_SHARE / (ACTIONS * ACTIONS - 1)
                )
                quadratic[((step, previous), (step + 1, following))] = -2.0 * probability
    return QUBOProblem(STEPS, ACTIONS, linear, quadratic)


def _noisy_digital_twin():
    true_key = tuple(TRUE_CHAIN)
    baseline_key = tuple(BASELINE_CHAIN)
    # 75% clean audit records, 25% contradictory records: the do-intervention
    # must still separate the real five-step chain from the random baseline.
    return (
        StructuralCausalModel(seed=11)
        .add_node(
            "Chain",
            (),
            lambda parents, rng: {true_key: 0.75, baseline_key: 0.25},
            domain=(true_key, baseline_key),
        )
        .add_node(
            "Y",
            ("Chain",),
            lambda parents, rng: {
                1: 0.85 if parents["Chain"] == true_key else 0.15,
                0: 0.15 if parents["Chain"] == true_key else 0.85,
            },
        )
    )


class MathStressTests(unittest.TestCase):
    def _solve_with_deadline(self, problem, seed):
        """DMRG must terminate quickly even with contradictory audit votes."""
        optimizer = DMRGChainOptimizer(bond_dim=6, sweeps=2, seed=seed)

        def raise_timeout(_signum, _frame):
            raise TimeoutError("DMRGChainOptimizer did not terminate")

        previous_handler = signal.getsignal(signal.SIGALRM)
        signal.signal(signal.SIGALRM, raise_timeout)
        signal.setitimer(signal.ITIMER_REAL, 5.0)
        started = time.monotonic()
        try:
            result = optimizer.solve(problem)
            elapsed = time.monotonic() - started
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous_handler)
        return result, elapsed

    def test_dmrg_ranks_true_five_step_chain_above_noisy_random_chains(self):
        rng = random.Random(9001)
        random_chains = []
        for _ in range(400):
            chain = [rng.randrange(ACTIONS) for _ in range(STEPS)]
            if chain != TRUE_CHAIN:
                random_chains.append(chain)
        random_best = None

        for seed in range(20):
            problem = _qubo_from_noisy_audit(7000 + seed)
            result, elapsed = self._solve_with_deadline(problem, seed)
            self.assertLess(elapsed, 5.0, "DMRG did not terminate")
            self.assertLessEqual(result.sweeps, 2)
            self.assertEqual(result.steps, TRUE_CHAIN, "DMRG lost the true chain under 25% noisy records")
            self.assertTrue(result.verified)
            self.assertAlmostEqual(result.energy, problem.energy(TRUE_CHAIN), places=9)

            best_random = min(problem.energy(chain) for chain in random_chains)
            if random_best is None or best_random > random_best:
                random_best = best_random
            self.assertLess(result.energy, best_random, "random chain outranked the audited chain")

        self.assertTrue(math.isfinite(random_best))
        print("DMRG noisy-audit stress: 20/20 true chains, best random energy %.4f" % random_best)

    def test_scm_do_calculus_survives_contradictory_records(self):
        scm = _noisy_digital_twin()
        verdict = counterfactual_chain_check(
            scm, TRUE_CHAIN, baseline=BASELINE_CHAIN
        )
        self.assertEqual(verdict["chain"], TRUE_CHAIN)
        self.assertAlmostEqual(verdict["probability"], 0.85, places=9)
        self.assertAlmostEqual(verdict["baseline"], 0.15, places=9)
        self.assertGreater(verdict["lift"], 0.5)
        self.assertTrue(verdict["verified"])

        # Backdoor adjustment over the noisy observational distribution must
        # agree with the graph-surgery answer instead of flipping sign.
        effect = scm.backdoor_effect(
            "Chain", "Y", value1=tuple(TRUE_CHAIN), value0=tuple(BASELINE_CHAIN)
        )
        self.assertGreater(effect, 0.5)
        self.assertEqual(scm.backdoor_set("Chain", "Y"), ())
        print("SCM noisy-audit stress: do-lift %.2f, backdoor effect %.2f" % (
            verdict["lift"], effect))


if __name__ == "__main__":
    unittest.main()
