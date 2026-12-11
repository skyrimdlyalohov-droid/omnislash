#!/usr/bin/env python3
"""Omnislash OSIS — unit tests for scoring/sanitization/cache logic."""

import importlib.util
import ipaddress
import json
import os
import sys
import tempfile
import unittest
from unittest import mock


def _load_engine():
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    engine_path = os.path.join(repo_root, "osint", "engine.py")
    spec = importlib.util.spec_from_file_location("omnislash_osint_engine", engine_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


engine = _load_engine()


class TestSanitizeHosts(unittest.TestCase):
    def test_strips_canary_and_wildcard(self):
        found = {"crtsh": {"good.example.com", "canarytokens.com", "*.wild.example.com"}}
        out = engine.sanitize_hosts(found)
        self.assertEqual(out["crtsh"], {"good.example.com"})


class TestSeedHosts(unittest.TestCase):
    def test_parses_lines_urls_and_ports(self):
        raw = """
        # subfinder output
        a.example.com
        https://b.example.com/api?x=1
        c.example.com:8443
        *.wild.example.com
        a.example.com
        """
        self.assertEqual(
            engine.parse_seed_hosts(raw),
            ["a.example.com", "b.example.com", "c.example.com"],
        )

    def test_reads_file(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "hosts.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("one.example.com\ntwo.example.com\n")
            self.assertEqual(
                engine.parse_seed_hosts(path),
                ["one.example.com", "two.example.com"],
            )


class TestMultiRecordAttribution(unittest.TestCase):
    def _httpx(self, td):
        path = os.path.join(td, "httpx.jsonl")
        rows = [
            {"host": "a.example.com", "url": "https://a.example.com/",
             "tech": ["Nginx"], "status_code": 200,
             "header": {"X-Cache": "HIT", "Server": "nginx"}, "port": "443"},
            {"host": "b.example.com", "url": "https://b.example.com:8443/",
             "tech": ["Cloudflare", "h2"], "status_code": 200,
             "header": {"Server": "cloudflare"}, "port": "8443"},
        ]
        with open(path, "w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row) + "\n")
        return path

    def test_httpx_records_are_keyed_per_host(self):
        with tempfile.TemporaryDirectory() as td:
            records = engine.parse_httpx_records(self._httpx(td))
        self.assertEqual(set(records), {"a.example.com", "b.example.com"})
        self.assertEqual(records["a.example.com"]["cache_headers"].get("x-cache"), "HIT")
        self.assertEqual(records["a.example.com"]["known_ports"], [443])
        self.assertIn("h2", records["b.example.com"]["tech"])
        self.assertEqual(records["b.example.com"]["known_ports"], [8443])

    def test_records_do_not_share_host_signals(self):
        host_ips = {"a.example.com": {"1.1.1.1"}, "b.example.com": {"2.2.2.2"}}
        hx = {
            "a.example.com": {"cache_headers": {"x-cache": "HIT"}, "tech": ["Nginx"],
                              "known_ports": [443]},
            "b.example.com": {"cache_headers": {}, "tech": ["Cloudflare", "h2"],
                              "known_ports": [8443]},
        }
        a = engine.build_target_record("a.example.com", "example.com", host_ips, {}, [], [], hx, {})
        b = engine.build_target_record("b.example.com", "example.com", host_ips, {}, [], [], hx, {})
        self.assertEqual(a["target"], "a.example.com")
        self.assertEqual(a["root_domain"], "example.com")
        self.assertEqual(a["ip"], "1.1.1.1")
        self.assertEqual(a["cache_headers"].get("x-cache"), "HIT")
        self.assertEqual(b["ip"], "2.2.2.2")
        self.assertEqual(b["cache_headers"], {})
        self.assertIn("h2", b["tech"])
        self.assertEqual(b["known_ports"], [8443])

    def test_main_emits_one_record_per_scoped_host(self):
        with tempfile.TemporaryDirectory() as td:
            hosts = os.path.join(td, "hosts.txt")
            with open(hosts, "w", encoding="utf-8") as handle:
                handle.write("a.example.com\nb.example.com\n")
            httpx = self._httpx(td)
            out = os.path.join(td, "targets.json")
            ips = {
                "example.com": {"3.3.3.3"},
                "a.example.com": {"1.1.1.1"},
                "b.example.com": {"2.2.2.2"},
            }
            with mock.patch.object(engine, "stage1_discovery", return_value={
                    "crtsh": {"a.example.com", "evil.other.com", "canarytokens.com"}}), \
                 mock.patch.object(engine, "resolve_host_ips", side_effect=lambda h: ips.get(h, set())), \
                 mock.patch.object(engine, "stage3_enrich", return_value={}):
                engine.main(["--domain", "example.com", "--targets", hosts,
                             "--httpx-json", httpx, "--out", out])
            with open(out, encoding="utf-8") as handle:
                payload = json.load(handle)
        self.assertIsInstance(payload, list)
        by_host = {item["target"]: item for item in payload}
        self.assertEqual(set(by_host), {"example.com", "a.example.com", "b.example.com"})
        self.assertNotIn("evil.other.com", by_host)
        self.assertNotIn("canarytokens.com", by_host)
        self.assertEqual(by_host["a.example.com"]["cache_headers"].get("x-cache"), "HIT")
        self.assertEqual(by_host["a.example.com"]["ip"], "1.1.1.1")
        self.assertEqual(by_host["b.example.com"]["cache_headers"], {})
        self.assertIn("h2", by_host["b.example.com"]["tech"])
        self.assertEqual(by_host["b.example.com"]["ip"], "2.2.2.2")


class TestScoring(unittest.TestCase):
    def test_two_verified_sources_confirmed(self):
        score = engine.score_confidence(["shodan", "censys"], [], False)
        self.assertEqual(score, 2)

    def test_single_source_weakly_confirmed(self):
        score = engine.score_confidence(["shodan"], [], False)
        self.assertEqual(score, 1)

    def test_honeypot_penalized(self):
        score = engine.score_confidence([], ["shodan"], False)
        self.assertEqual(score, -5)

    def test_waf_reduces_score(self):
        score = engine.score_confidence(["shodan"], [], True)
        self.assertEqual(score, -2)  # +1 confirmation - 3 behind_waf

    def test_behind_waf_detection(self):
        self.assertTrue(engine.is_behind_waf("104.16.0.5"))
        self.assertFalse(engine.is_behind_waf("8.8.8.8"))
        self.assertFalse(engine.is_behind_waf("not-an-ip"))


class TestDeceptionDetection(unittest.TestCase):
    def test_honeypot_source_flagged_high(self):
        is_hp, risk = engine.detect_deception("example.com", ["shodan"], {})
        self.assertTrue(is_hp)
        self.assertEqual(risk, "high")

    def test_suspicious_hostname_flagged_medium(self):
        is_hp, risk = engine.detect_deception("honeypot.example.com", [], {})
        self.assertTrue(is_hp)
        self.assertEqual(risk, "medium")

    def test_clean_domain_low_risk(self):
        is_hp, risk = engine.detect_deception("example.com", [], {})
        self.assertFalse(is_hp)
        self.assertEqual(risk, "low")


class TestCache(unittest.TestCase):
    def test_set_get_roundtrip_with_ttl(self):
        with tempfile.TemporaryDirectory() as td:
            engine.DB_PATH = os.path.join(td, "cache.sqlite3")
            engine.TTL_DAYS = 7
            engine.cache_set("k", {"crtsh": ["a.example.com"]})
            self.assertEqual(engine.cache_get("k"), {"crtsh": ["a.example.com"]})
            self.assertIsNone(engine.cache_get("missing"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
