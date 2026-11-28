#!/usr/bin/env python3
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import caido_bridge  # noqa: E402


class FakeClient:
    def __init__(self):
        self.calls = []

    def graphql(self, query, variables=None):
        self.calls.append((query, variables))
        return {"session": {"id": "s1"}}


class TestCaidoBridge(unittest.TestCase):
    def test_confirmed_finding_creates_replay_payload(self):
        rec = {
            "time": "2026-11-22T00:00:00Z",
            "job": "lab-clte",
            "target": "example.com:443",
            "probe": "smuggle-chain",
            "tls": "h1",
            "success": True,
            "statuses": [200],
            "attribution": {"proxy": "socks5://p1:1080"},
            "findings": [{"kind": "smuggle_confirmed", "confidence": "high"}],
            "result": {"responses": [{"raw": "HTTP/1.1 200 OK\r\n\r\nok"}]},
        }
        client = FakeClient()
        out = caido_bridge.process_records([rec], client)
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0]["ok"])
        self.assertEqual(out[0]["payload"]["proxy_label"], "socks5://p1:1080")
        self.assertEqual(out[0]["payload"]["finding"]["kind"], "smuggle_confirmed")

    def test_replay_tab_uses_host_path_and_confirmed_kind(self):
        rec = {
            "time": "2026-11-29T00:00:00Z",
            "job": "full-auto/differential-fuzz",
            "target": "mt.avito.ru:443",
            "host": "mt.avito.ru",
            "path": "/api/v1/items",
            "success": True,
            "findings": [{"kind": "cache_poisoned", "confidence": "high"}],
            "result": {"exchanges": [{"seq": 1, "raw": "GET /api/v1/items HTTP/1.1\r\n\r\n"}]},
        }
        client = FakeClient()
        out = caido_bridge.process_records([rec], client)
        self.assertEqual(len(out), 1)
        payload = out[0]["payload"]
        self.assertEqual(payload["title"], "[OMNISLASH] mt.avito.ru/api/v1/items - cache_poisoned")
        self.assertEqual(payload["host"], "mt.avito.ru")
        self.assertEqual(payload["path"], "/api/v1/items")
        query, variables = client.calls[0]
        self.assertIn("createReplaySession", query)
        self.assertEqual(variables["name"], payload["title"])
        self.assertEqual(variables["host"], "mt.avito.ru")
        self.assertEqual(variables["path"], "/api/v1/items")
        self.assertEqual(payload["raw_exchange"][0]["raw"], "GET /api/v1/items HTTP/1.1\r\n\r\n")

    def test_gadget_prefix_any_kind_is_confirmed(self):
        rec = {
            "success": True,
            "job": "full-auto/gadget",
            "target": "lab.test:443",
            "findings": [{"kind": "gadget_stop", "confidence": "high"}],
        }
        out = caido_bridge.process_records([rec], FakeClient())
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["payload"]["title"], "[OMNISLASH] lab.test/ - gadget_stop")

    def test_unverified_finding_skipped(self):
        rec = {
            "success": True,
            "job": "j1",
            "target": "t",
            "attribution": {"proxy": "p"},
            "findings": [{"kind": "cache_poisoned", "unverified": True}],
        }
        client = FakeClient()
        out = caido_bridge.process_records([rec], client)
        self.assertEqual(out, [])
        self.assertEqual(client.calls, [])

    def test_dedup_same_finding(self):
        rec = {
            "time": "t1",
            "success": True,
            "job": "j1",
            "target": "t",
            "attribution": {"proxy": "p"},
            "findings": [{"kind": "smuggle_confirmed"}],
        }
        client = FakeClient()
        seen = set()
        out1 = caido_bridge.process_records([rec], client, seen=seen)
        out2 = caido_bridge.process_records([rec], client, seen=seen)
        self.assertEqual(len(out1), 1)
        self.assertEqual(len(out2), 0)

    def test_unsuccessful_record_ignored(self):
        rec = {
            "success": False,
            "job": "j1",
            "target": "t",
            "attribution": {"proxy": "p"},
            "findings": [{"kind": "smuggle_confirmed"}],
        }
        client = FakeClient()
        out = caido_bridge.process_records([rec], client)
        self.assertEqual(out, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)