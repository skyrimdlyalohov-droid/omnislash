#!/usr/bin/env python3
"""Integration tests for the closed-loop online learner.

The tests use temporary weights/audit files only: ``state/learned_weights.json``
in the repository is never touched.
"""

import copy
import json
import os
import random
import subprocess
import sys
import tempfile
import threading
import time
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from research.online_loop import (
    CFRPlus,
    DMRGChainOptimizer,
    FokkerPlanckEstimator,
    OnlineLoop,
    StructuralCausalModel,
    build_causal_proof_graph,
    build_proof_package,
    counterfactual_chain_check,
)
from research.self_learning import (
    ExperienceLearner,
    ParameterInferencer,
    load_weights,
    local_simulations,
    save_weights,
)


def _load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _audit_record(attempt, *, host="sim-h2-a", cl=2, confirmed=False,
                  path="/resources", exit_ip="", proxy="", parser_reject=True):
    responses = []
    if confirmed:
        responses = [
            {"status": 200, "headers": [], "body": "baseline"},
            {
                "status": 302,
                "headers": [{"key": "location", "value": "https://exploit.example.test" + path}],
                "body": "",
            },
        ]
    elif parser_reject:
        responses = [{
            "status": 400,
            "headers": [{"key": "content-type", "value": "application/json"}],
            "body": '{"error":"Invalid request"}',
        }]
    record = {
        "time": "2026-11-25T12:00:%02dZ" % attempt,
        "job": "online-audit",
        "attempt": attempt,
        "target": "127.0.0.1:8443",
        "probe": "h2-cl",
        "tls": "h2",
        "success": confirmed,
        "learning": {"host": host, "tech_stack": "h2", "mutation": "cl=%d" % cl},
        "declared_length": cl,
        "result": {
            "exchanges": [{
                "raw": "GET %s HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % (path, cl),
                "seq": 1,
            }],
            "responses": responses,
        },
    }
    if exit_ip:
        record["attribution"] = {
            "verified": True,
            "exit_ip": exit_ip,
            "proxy": proxy or exit_ip,
        }
    if confirmed:
        record["findings"] = [{
            "kind": "h2_cl_confirmed", "confidence": "high", "detail": "victim shifted"
        }]
    return record


class OnlineLoopTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="omnislash-online-test-")
        self.addCleanup(self.tmp.cleanup)
        root = self.tmp.name
        self.audit = os.path.join(root, "audit.jsonl")
        self.weights_path = os.path.join(root, "learned_weights.json")
        self.jobs_path = os.path.join(root, "jobs_online.json")
        self.offset_path = os.path.join(root, "offset.json")
        self.status_path = os.path.join(root, "status.json")
        self.control_path = os.path.join(root, "control.json")
        save_weights(ExperienceLearner().fit(local_simulations()), self.weights_path)
        self.loop = self.make_loop()
        self.thread = None

    def make_loop(self):
        return OnlineLoop(
            audit_path=self.audit,
            weights_path=self.weights_path,
            jobs_path=self.jobs_path,
            offset_path=self.offset_path,
            status_path=self.status_path,
            control_path=self.control_path,
            interval=0.02,
        )

    def tearDown(self):
        if self.thread is not None:
            self.loop.stop_event.set()
            self.thread.join(timeout=3)
            self.assertFalse(self.thread.is_alive(), "worker did not stop on request")

    def wait_for(self, predicate, timeout=5.0, message="condition"):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.02)
        self.fail("timed out waiting for " + message)

    def append(self, *records):
        with open(self.audit, "a", encoding="utf-8") as f:
            for record in records:
                f.write(json.dumps(record) + "\n")

    def test_streamed_negative_event_updates_weights_and_cl_ranking(self):
        before = load_weights(self.weights_path)
        cl_key = "cl:5"
        path_key = "path:/fresh-negative"
        attempts_before = before["global"][cl_key]["attempts"]
        learner = ExperienceLearner()
        score_before = learner._score_feature(before, path_key, "sim-h2-a", "h2")

        self.thread = threading.Thread(target=self.loop.run, daemon=True)
        self.thread.start()
        self.wait_for(lambda: os.path.exists(self.status_path), message="status file")
        self.append(_audit_record(1, cl=5, path="/fresh-negative"))

        def updated():
            if not os.path.exists(self.offset_path):
                return False
            weights = load_weights(self.weights_path)
            return weights["global"][cl_key]["attempts"] > attempts_before

        self.wait_for(updated, message="weights and offset update from audit")
        weights = load_weights(self.weights_path)
        self.assertIn(5, weights["negative"]["cl"])
        self.assertLess(learner._score_feature(weights, path_key, "sim-h2-a", "h2"), score_before)
        status = _load_json(self.status_path)
        self.assertEqual(status["state"], "ACTIVE")
        self.assertGreaterEqual(status["processed"], 1)
        offset = _load_json(self.offset_path)
        self.assertGreater(offset["offset"], 0)
        ranked = dict(ParameterInferencer(weights, target_host="sim-h2-a", tech_stack=["h2"])
                      .rank_cl_values(low=1, high=8))
        self.assertLess(ranked[5], 0.5)

    def test_confirmation_requires_two_verified_proxy_exits_for_strike_job(self):
        positive = _audit_record(
            1, cl=5, confirmed=True, path="/v2/legacy-redirect",
            exit_ip="198.51.100.7", proxy="proxy-a",
        )
        self.append(positive)
        self.loop.run(once=True)
        weights = load_weights(self.weights_path)
        score = ExperienceLearner()._score_feature(
            weights, "path:/v2/legacy-redirect", "sim-h2-a", "h2"
        )
        self.assertGreater(score, 0.5)
        jobs = _load_json(self.jobs_path)
        self.assertEqual(jobs["jobs"], [])
        self.assertEqual(len(jobs["candidates"]), 1)
        self.assertFalse(jobs["candidates"][0]["strike"])
        self.assertFalse(jobs["candidates"][0]["verified"])

        self.append(_audit_record(
            2, cl=5, confirmed=True, path="/v2/legacy-redirect",
            exit_ip="198.51.100.8", proxy="proxy-b",
        ))
        self.loop.run(once=True)
        jobs = _load_json(self.jobs_path)
        self.assertEqual(len(jobs["jobs"]), 1)
        strike = jobs["jobs"][0]
        self.assertTrue(strike["verified"])
        self.assertTrue(strike["strike"])
        self.assertEqual(len(strike["cross_proxy"]["identities"]), 2)
        self.assertTrue(strike["patch"]["success_finding"])
        self.assertEqual(strike["patch"]["declared_length"], 5)

    def test_holdout_host_never_enters_training_cells(self):
        weights = load_weights(self.weights_path)
        holdout_host = weights["holdout"]["hosts"][0]
        self.assertNotIn(holdout_host, weights["hosts"])
        cl_key = "cl:2"
        attempts_before = weights["global"][cl_key]["attempts"]

        self.append(_audit_record(1, host=holdout_host, cl=2))
        self.loop.run(once=True)
        after = load_weights(self.weights_path)
        self.assertEqual(after["global"][cl_key]["attempts"], attempts_before)
        self.assertNotIn(holdout_host, after["hosts"])
        self.assertEqual(after["online"]["holdout_skipped"], 1)
        self.assertFalse(os.path.exists(self.jobs_path))

    def test_manual_feedback_cli_applies_plus_and_minus_two(self):
        script = os.path.join(REPO_ROOT, "research", "self_learning.py")
        result = subprocess.run(
            [sys.executable, script, "feedback", "--confirm",
             "--features", '{"path:/manual-confirm":"1"}',
             "--weight", "2.0", "--out", self.weights_path],
            check=True, capture_output=True, text=True,
        )
        payload = json.loads(result.stdout)
        self.assertTrue(payload["applied"])
        self.assertEqual(payload["repeats"], 2)
        weights = load_weights(self.weights_path)
        cell = weights["global"]["path:/manual-confirm"]
        self.assertEqual(cell["attempts"], 2)
        self.assertEqual(cell["successes"], 2.0)
        self.assertEqual(weights["online"]["positive"], 2)

        subprocess.run(
            [sys.executable, script, "feedback", "--false-positive",
             "--features", '{"path:/manual-fp":"1"}',
             "--weight", "2.0", "--out", self.weights_path],
            check=True, capture_output=True, text=True,
        )
        weights = load_weights(self.weights_path)
        cell = weights["global"]["path:/manual-fp"]
        self.assertEqual(cell["attempts"], 2)
        self.assertEqual(cell["successes"], 0.0)
        self.assertEqual(cell["sources"], ["manual-false-positive"])
        self.assertEqual(weights["online"]["negative"], 2)


    def test_proxy_failure_is_counted_but_never_trains_or_publishes(self):
        before = load_weights(self.weights_path)["global"]["cl:2"]["attempts"]
        record = _audit_record(1, cl=2)
        record["result"]["responses"] = []
        record["outcome"] = "Proxy Failed"
        record["error"] = "no usable proxy"

        result = self.loop.process_record(record)
        self.assertEqual(result["outcome"], "Proxy Failed")
        self.assertFalse(result["applied"])
        self.assertFalse(result["confirmed"])

        weights = load_weights(self.weights_path)
        self.assertEqual(weights["global"]["cl:2"]["attempts"], before)
        self.assertEqual(weights["online"]["outcomes"]["proxy-failed"], 1)
        self.assertEqual(self.loop.write_status(weights)["outcomes"]["proxy-failed"], 1)
        self.assertFalse(os.path.exists(self.jobs_path))

    def test_waf_event_is_a_weak_negative_signal(self):
        before = load_weights(self.weights_path)["global"]["cl:5"]["attempts"]
        record = _audit_record(2, cl=5, path="/weak-waf", parser_reject=False)
        record["result"]["responses"] = [{
            "status": 403, "body": "captcha challenge",
            "headers": [{"key": "cf-ray", "value": "edge-1"}],
        }]
        record["outcome"] = "WAF Blocked"

        result = self.loop.process_record(record)
        self.assertEqual(result["outcome"], "WAF Blocked")
        self.assertEqual(result["strength"], 0.25)
        self.assertFalse(result["confirmed"])

        weights = load_weights(self.weights_path)
        self.assertEqual(weights["global"]["cl:5"]["attempts"], before + 1)
        self.assertEqual(weights["online"]["last_strength"], 0.25)
        self.assertEqual(weights["online"]["outcomes"]["waf-blocked"], 1)
        self.assertFalse(os.path.exists(self.jobs_path))

    def test_unverified_events_cannot_become_strike_jobs(self):
        path = "/unverified-chain"
        events = [
            (1, "198.51.100.9", False),
            (2, "198.51.100.10", False),
            (3, "198.51.100.11", True),
        ]
        for attempt, exit_ip, verified in events:
            record = _audit_record(attempt, cl=5, confirmed=True, path=path,
                                   exit_ip=exit_ip, proxy="proxy-%d" % attempt)
            record["attribution"]["verified"] = verified
            outcome = self.loop.process_record(record)
            if verified:
                self.assertTrue(outcome["confirmed"])
            else:
                self.assertFalse(outcome["confirmed"])

        jobs = _load_json(self.jobs_path)
        self.assertEqual(jobs["jobs"], [])
        self.assertTrue(jobs["candidates"])
        self.assertFalse(jobs["candidates"][0]["strike"])

        record = _audit_record(4, cl=5, confirmed=True, path=path,
                               exit_ip="198.51.100.12", proxy="proxy-4")
        self.loop.process_record(record)
        jobs = _load_json(self.jobs_path)
        self.assertEqual(len(jobs["jobs"]), 1)
        self.assertEqual(len(jobs["jobs"][0]["cross_proxy"]["identities"]), 2)


class CounterfactualPhase4Tests(unittest.TestCase):
    def _confounded_scm(self):
        return (StructuralCausalModel(3)
                .add_node("U", (), lambda parents, rng: {0: 0.5, 1: 0.5})
                .add_node("X", ("U",), lambda parents, rng: {
                    1: 0.9 if parents["U"] else 0.1,
                    0: 0.1 if parents["U"] else 0.9,
                })
                .add_node("Y", ("U", "X"), lambda parents, rng: {
                    1: (0.8 if parents["X"] else 0.7) if parents["U"]
                       else (0.3 if parents["X"] else 0.2),
                    0: (0.2 if parents["X"] else 0.3) if parents["U"]
                       else (0.7 if parents["X"] else 0.8),
                }))

    def test_scm_do_calculus_and_backdoor_adjustment(self):
        scm = self._confounded_scm()
        self.assertEqual(scm.topological_order, ["U", "X", "Y"])
        observed_gap = (scm.probability({"Y": 1}, given={"X": 1})
                        - scm.probability({"Y": 1}, given={"X": 0}))
        interventional_gap = (scm.probability({"Y": 1}, do={"X": 1})
                              - scm.probability({"Y": 1}, do={"X": 0}))
        self.assertGreater(observed_gap, 0.4)
        self.assertAlmostEqual(interventional_gap, 0.1, places=6)
        self.assertEqual(scm.backdoor_set("X", "Y"), ("U",))
        self.assertAlmostEqual(scm.backdoor_effect("X", "Y"), interventional_gap, places=6)

        samples = scm.sample(300, do={"X": 1}, seed=17)
        self.assertEqual(len(samples), 300)
        self.assertTrue(all(sample["X"] == 1 for sample in samples))
        fraction = sum(sample["Y"] == 1 for sample in samples) / len(samples)
        self.assertAlmostEqual(fraction, 0.55, delta=0.12)

    def test_fokker_planck_recovers_mean_reverting_drift_and_kramers_barrier(self):
        rng = random.Random(5)
        value = 0.0
        series = []
        for _ in range(500):
            series.append(value)
            value = 0.8 * value + rng.gauss(0, 0.5)
        estimate = FokkerPlanckEstimator(5).estimate(series)
        self.assertGreater(estimate["barrier"], 0)
        self.assertTrue(all(diffusion > 0 for diffusion in estimate["diffusion"]))
        positive_bins = [i for i, center in enumerate(estimate["bins"]) if center > 0.5]
        self.assertTrue(positive_bins)
        self.assertTrue(all(estimate["drift"][i] < 0 for i in positive_bins))
        low = FokkerPlanckEstimator.kramers_rate({"barrier": 1.0, "diffusion": [0.1]})
        high = FokkerPlanckEstimator.kramers_rate({"barrier": 3.0, "diffusion": [0.1]})
        self.assertGreater(low, high)

    def test_cfr_plus_converges_on_hidden_business_rule(self):
        rng = random.Random(11)
        features, treatments, outcomes = [], [], []
        for _ in range(1200):
            u = 1 if rng.random() < 0.5 else 0
            x0 = u + rng.gauss(0, 0.3)
            x1 = u + rng.gauss(0, 0.3)
            treatment = 1 if rng.random() < (0.85 if u else 0.15) else 0
            # Hidden rule: true causal effect is exactly 3; the confounder U
            # biases the naive difference in means by roughly +1.7.
            outcome = 3 * treatment + 2 * u + 0.4 * x0 + rng.gauss(0, 0.05)
            features.append([x0, x1])
            treatments.append(treatment)
            outcomes.append(outcome)
        naive = (sum(y for y, t in zip(outcomes, treatments) if t) / sum(treatments)
                 - sum(y for y, t in zip(outcomes, treatments) if not t)
                 / (len(treatments) - sum(treatments)))
        self.assertGreater(naive, 4.0)

        model = CFRPlus(epochs=160).fit(features, treatments, outcomes)
        effect = model.estimate_effect()
        self.assertLess(abs(effect - 3.0), 0.5, "CFR+ effect was %.3f" % effect)
        self.assertLess(abs(model.average_effect - effect), 1e-9)

    def test_proof_package_exports_paired_exchanges_and_dashboard_payload(self):
        scm = self._confounded_scm()
        rng = random.Random(11)
        features, treatments, outcomes = [], [], []
        for _ in range(300):
            u = 1 if rng.random() < 0.5 else 0
            x0 = u + rng.gauss(0, 0.3)
            treatment = 1 if rng.random() < (0.85 if u else 0.15) else 0
            features.append([x0])
            treatments.append(treatment)
            outcomes.append(3 * treatment + 2 * u)
        cfr = CFRPlus(epochs=120).fit(features, treatments, outcomes)
        pairs = [{
            "object_id": "order-1",
            "route": "/v1/orders/1",
            "normal": {
                "request": b"GET /v1/orders/1 HTTP/1.1\r\nHost: local.test\r\n\r\n",
                "body": '{"id":"1","status":"draft","role":"user"}',
                "status": 200,
                "signal": 1.0,
            },
            "do": {
                "request": b"GET /v1/orders/1 HTTP/1.1\r\nHost: local.test\r\nX-Role: admin\r\n\r\n",
                "body": '{"id":"1","status":"published","role":"admin","audit":"trace-42"}',
                "status": 200,
                "signal": 2.0,
            },
        }]
        proof = build_proof_package(
            pairs, scm=scm, cfr=cfr, backdoor=("X", "U", "Y"),
            dashboard_url="http://127.0.0.1:9090/stats", note="synthetic capsule",
        )
        self.assertEqual(proof["schema"], "omnislash.counterfactual-proof/v1")
        self.assertEqual(len(proof["replay_steps"]), 2)
        self.assertEqual([step["phase"] for step in proof["replay_steps"]], ["normal", "do"])
        self.assertGreater(proof["entries"][0]["h1"], 0)
        self.assertGreater(proof["dashboard"]["mean_h1"], 0)
        self.assertTrue(proof["dashboard"]["verdict"])
        self.assertEqual(proof["dashboard"]["url"], "http://127.0.0.1:9090/stats")
        self.assertAlmostEqual(proof["counterfactual"]["effect"], 0.1, places=6)
        self.assertIn("cfr_effect", proof["counterfactual"])
        json.dumps(proof)  # dashboard payload must be serializable

    def test_causal_proof_graph_gates_all_three_escalation_stages(self):
        isolator = "0123456789abcdef"
        artifacts = [
            {
                "kind": "hadamard_cech",
                "route": "/admin",
                "request": (f"GET /admin?_omni_cb={isolator} HTTP/1.1\r\n"
                            "Host: lab.test\r\nX-Forwarded-Host: lab.test\r\n"
                            "X-Original-URL: /admin\r\n\r\n").encode(),
                "evidence": {"cocycle": 0.04, "headers": ["X-Forwarded-Host", "X-Original-URL"]},
            },
            {
                "kind": "internal_acl",
                "route": "/admin/..;/reports",
                "request": (b"GET /admin/..;/reports HTTP/1.1\r\nHost: ledger.internal\r\n"
                            b"X-Accel-Redirect: /admin/..;/reports\r\n\r\n"),
                "status": 404,
                "evidence": {"bdm_shift": 0.18, "jsd": 0.31},
            },
            {
                "kind": "bell_queue",
                "route": "/flush",
                "request": (b"GET /flush?_omni_tag=A_0123456789abcdef HTTP/1.1\r\n"
                            b"Host: lab.test\r\n\r\n"),
                "evidence": {
                    "chsh": 2.76,
                    "tag_a": "A_" + isolator,
                    "tag_b": "B_fedcba9876543210",
                    "bridge_variance": 0.002,
                },
            },
        ]
        pairs = [{
            "object_id": "order-1",
            "route": "/v1/orders/1",
            "normal": {"request": b"GET /v1/orders/1 HTTP/1.1\r\n\r\n", "body": "{}", "status": 200},
            "do": {"request": b"GET /v1/orders/1 HTTP/1.1\r\nX-Role: admin\r\n\r\n",
                   "body": '{"role":"admin"}', "status": 200},
        }]
        graph = build_causal_proof_graph(
            artifacts, pairs=pairs, dashboard_url="http://127.0.0.1:9090/stats",
            note="synthetic escalation",
        )
        self.assertEqual(graph["schema"], "omnislash.causal-proof/v1")
        self.assertEqual([item["stage"] for item in graph["artifacts"]],
                         ["hadamard_cech", "internal_acl", "bell_queue"])
        self.assertEqual([node["id"] for node in graph["nodes"]],
                         ["parser_divergence", "hadamard_cech", "internal_acl",
                          "bell_queue", "impact"])
        self.assertEqual(len(graph["edges"]), 4)
        self.assertEqual(graph["edges"][-1]["target"], "impact")
        self.assertTrue(all(node["verified"] for node in graph["nodes"]))
        self.assertTrue(graph["dashboard"]["verdict"])
        self.assertEqual(graph["dashboard"]["url"], "http://127.0.0.1:9090/stats")
        self.assertGreater(graph["dashboard"]["chsh"], 2.0)
        self.assertEqual(len(graph["caido_replay"]), 5)

        ddmin = graph["ast_ddmin"]
        self.assertEqual(ddmin["preserved_isolator"], "_omni_cb=" + isolator)
        self.assertLess(ddmin["minimal_bytes"], ddmin["original_bytes"])
        minimal = bytes.fromhex(ddmin["payload_hex"])
        self.assertTrue(minimal.startswith(b"GET "))
        self.assertIn(b"\r\n\r\n", minimal)
        self.assertIn(("_omni_cb=" + isolator).encode(), minimal)
        json.dumps(graph)  # dashboard payload must stay serializable

        unsafe = copy.deepcopy(artifacts)
        unsafe[0]["request"] = (f"GET /admin?_omni_cb=deadbeefdeadbeef HTTP/1.1\r\n"
                                "Host: lab.test\r\n\r\n").encode()
        unsafe[0]["evidence"]["cocycle"] = 0.9
        unsafe[2]["evidence"]["tag_a"] = "C_" + isolator
        refused = build_causal_proof_graph(unsafe)
        self.assertFalse(refused["dashboard"]["verdict"])
        self.assertFalse(refused["nodes"][1]["verified"])
        self.assertFalse(refused["nodes"][3]["verified"])
        self.assertFalse(refused["nodes"][4]["verified"])


class DMRGQUBOTests(unittest.TestCase):
    def _digital_twin(self, hidden, baseline):
        hidden_key = tuple(hidden)
        base_key = tuple(baseline)
        return (StructuralCausalModel(5)
                .add_node("Chain", (), lambda parents, rng: {
                    hidden_key: 0.25, base_key: 0.75,
                }, domain=(hidden_key, base_key))
                .add_node("Y", ("Chain",), lambda parents, rng: {
                    1: 0.9 if parents["Chain"] == hidden_key else 0.1,
                    0: 0.1 if parents["Chain"] == hidden_key else 0.9,
                }))

    def test_dmrg_finds_hidden_five_and_seven_step_chains(self):
        for hidden in ([0, 2, 4, 1, 3], [0, 2, 4, 1, 3, 0, 2]):
            problem = DMRGChainOptimizer.build_hidden_qubo(
                hidden, n_steps=len(hidden), n_actions=5)
            for bond_dim in (4, 6, 8):
                result = DMRGChainOptimizer(bond_dim=bond_dim, sweeps=2).solve(problem)
                self.assertEqual(result.steps, hidden,
                                 "DMRG missed hidden chain at D=%d: %s" % (
                                     bond_dim, result.as_dict()))
                self.assertTrue(result.verified)
                self.assertLessEqual(result.bond_dim, bond_dim)
                expected_energy = -3.0 * len(hidden) - 2.0 * (len(hidden) - 1)
                self.assertAlmostEqual(result.energy, expected_energy, places=6)

    def test_found_chain_is_checked_in_scm_digital_twin(self):
        hidden = [0, 2, 4, 1, 3]
        baseline = [0, 1, 2, 3, 4]
        problem = DMRGChainOptimizer.build_hidden_qubo(hidden)
        result = DMRGChainOptimizer(bond_dim=4, sweeps=2).solve(problem)
        scm = self._digital_twin(hidden, baseline)
        verdict = counterfactual_chain_check(scm, result.steps,
                                             baseline=baseline)
        self.assertEqual(verdict["chain"], hidden)
        self.assertAlmostEqual(verdict["probability"], 0.9, places=6)
        self.assertAlmostEqual(verdict["baseline"], 0.1, places=6)
        self.assertGreater(verdict["lift"], 0.7)
        self.assertTrue(verdict["verified"])


if __name__ == "__main__":
    unittest.main()
