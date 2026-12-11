#!/usr/bin/env python3
"""Stdlib tests for the incremental online loop and LinUCB updates."""

import json
import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from research import online_loop


def _record(host, mutation, success=True):
    return {
        "success": success,
        "outcome": "Target Response" if success else "Target Rejected",
        "learning": {"host": host, "tls": "h2", "mutation": mutation, "probe": "differential-fuzz"},
        "result": {
            "exchanges": [{"raw": "POST /api HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\n"}],
            "responses": [{"status": 200 if success else 400}],
        },
        "findings": [{"kind": "h2_cl_confirmed", "confidence": "high"}] if success else [],
    }


class OnlineLoopTests(unittest.TestCase):
    def test_incremental_offset_weights_and_linucb(self):
        with tempfile.TemporaryDirectory() as td:
            audit = os.path.join(td, "audit.jsonl")
            weights = os.path.join(td, "weights.json")
            offset = os.path.join(td, "offset.json")
            status = os.path.join(td, "status.json")
            control = os.path.join(td, "control.json")
            with open(weights, "w", encoding="utf-8") as handle:
                json.dump({"global": {}, "hosts": {}, "tech": {}, "examples": 0}, handle)
            with open(audit, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(_record("a.test", "chunk_ext")) + "\n")
                handle.write(json.dumps(_record("b.test", "ows", success=False)) + "\n")
            first, new_offset, processed = online_loop.run_once(
                audit, weights, offset, status, control
            )
            self.assertEqual(processed, 2)
            self.assertGreater(new_offset, 0)
            with open(weights, encoding="utf-8") as handle:
                saved = json.load(handle)
            self.assertIn("mutation:chunk_ext", saved["global"])
            self.assertIn("linucb", saved)
            self.assertTrue(saved["linucb"]["arms"])
            self.assertEqual(saved["global"]["mutation:chunk_ext"]["attempts"], 1)
            second, same_offset, processed_again = online_loop.run_once(
                audit, weights, offset, status, control
            )
            self.assertEqual(processed_again, 0)
            self.assertEqual(same_offset, new_offset)

            result = online_loop.apply_feedback(
                weights, status, control,
                {"kind": "confirm", "host": "a.test", "tech": "h2",
                 "finding": "h2_cl_confirmed", "features": {"mutation:chunk_ext": "1"}},
            )
            self.assertTrue(result["applied"])
            self.assertGreater(result["score_after"], result["score_before"])

    def test_control_pause_does_not_advance_offset(self):
        with tempfile.TemporaryDirectory() as td:
            audit = os.path.join(td, "audit.jsonl")
            weights = os.path.join(td, "weights.json")
            offset = os.path.join(td, "offset.json")
            status = os.path.join(td, "status.json")
            control = os.path.join(td, "control.json")
            with open(weights, "w", encoding="utf-8") as handle:
                handle.write('{"global":{},"hosts":{},"tech":{}}')
            with open(audit, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(_record("a.test", "ows")) + "\n")
            with open(control, "w", encoding="utf-8") as handle:
                json.dump({"enabled": False}, handle)
            status_data, offset_value, processed = online_loop.run_once(
                audit, weights, offset, status, control
            )
            self.assertEqual(processed, 0)
            self.assertEqual(offset_value, 0)
            self.assertEqual(status_data["state"], "PAUSED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
