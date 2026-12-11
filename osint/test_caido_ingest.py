#!/usr/bin/env python3
"""Offline unit tests for osint/caido_ingest.py (no network, no live daemon files)."""

import base64
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import caido_ingest as ci  # noqa: E402


class FakeClient:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def graphql(self, query, variables=None):
        self.calls.append((query, dict(variables or {})))
        after = (variables or {}).get("after")
        index = 0 if after is None else int(after)
        return self.pages[index]


def write_scope(directory, hosts=("mt.avito.ru",), enabled=True):
    path = os.path.join(directory, "config.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"scope": {"enabled": enabled, "allow_hosts": list(hosts)}}, handle)
    return path


def write_template(directory):
    path = os.path.join(directory, "template.json")
    template = {
        "omnislash_config": "config.active-research.json",
        "proxies": "../../proxies_new.txt",
        "full_auto": {"enabled": True, "gadget_headers": ["X-Forwarded-Host"]},
        "jobs": [],
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(template, handle)
    return path


class TestNormalization(unittest.TestCase):
    def test_host_path_and_group_normalization(self):
        self.assertEqual(ci.normalize_host("https://user:pw@MT.AVITO.RU:443/api?x=1"), "mt.avito.ru")
        self.assertEqual(ci.normalize_host("[::1]:443"), "::1")
        self.assertEqual(ci.sanitize_path("https://mt.avito.ru/api/v1/x?token=SECRET#frag"), "/api/v1/x")
        self.assertEqual(ci.group_path("/api/v1/users/42"), "/api/v1/users/{id}")
        self.assertEqual(ci.group_path("/api/v1/users/550e8400-e29b-41d4-a716-446655440000"), "/api/v1/users/{id}")
        self.assertEqual(ci.group_path("/api/v1/users/0123456789abcdef0123456789abcdef"), "/api/v1/users/{id}")
        # Version segments must survive grouping: /v1 and /v2 are different APIs.
        self.assertNotEqual(ci.group_path("/api/v1/users/1"), ci.group_path("/api/v2/users/2"))

    def test_noise_filter(self):
        self.assertTrue(ci.is_noise("OPTIONS", "/api/v1"))
        self.assertTrue(ci.is_noise("GET", "/static/app.js"))
        self.assertTrue(ci.is_noise("GET", "/img/logo.WEBP"))
        self.assertTrue(ci.is_noise("GET", "/pixel"))
        self.assertTrue(ci.is_noise("GET", "/track/telemetry"))
        self.assertTrue(ci.is_noise("GET", "/favicon.ico"))
        self.assertFalse(ci.is_noise("GET", "/api/v1/items"))

    def test_scope_is_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            scope = ci.load_scope(write_scope(directory, enabled=False))
            self.assertFalse(scope.allows("mt.avito.ru"))
            scope = ci.load_scope(write_scope(directory, hosts=()))
            self.assertFalse(scope.allows("mt.avito.ru"))
            scope = ci.load_scope(write_scope(directory, hosts=("*.avito.ru",)))
            self.assertTrue(scope.allows("MT.AVITO.RU"))
            self.assertFalse(scope.allows("avito.ru.evil.test"))
            with self.assertRaises(ci.IngestError):
                ci.load_scope(os.path.join(directory, "missing.json"))

    def test_katana_endpoint_and_status_code(self):
        record = {
            "request": {
                "method": "GET",
                "endpoint": "https://mt.avito.ru/api/v1/items?page=2",
                "headers": {"Host": "mt.avito.ru", "X-Trace-Id": "abc"},
            },
            "response": {
                "status_code": 200,
                "headers": {"Server": "nginx", "X-Cache": "HIT"},
            },
        }
        obs = ci.normalize_record(record)
        self.assertIsNotNone(obs)
        self.assertEqual(obs.host, "mt.avito.ru")
        self.assertEqual(obs.path, "/api/v1/items")
        self.assertEqual(obs.status, 200)
        self.assertIn("x-trace-id", obs.custom_headers)
        self.assertTrue(obs.proxy_header)


class TestIngest(unittest.TestCase):
    def test_offline_json_har_jsonl_and_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            scope = ci.load_scope(write_scope(directory))
            json_path = os.path.join(directory, "export.json")
            har_path = os.path.join(directory, "export.har")
            jsonl_path = os.path.join(directory, "export.jsonl")
            with open(json_path, "w", encoding="utf-8") as handle:
                json.dump({"requests": [
                    {"host": "mt.avito.ru", "method": "GET", "path": "/api/v1/items", "statusCode": 200},
                    {"host": "evil.test", "method": "GET", "path": "/api/v1/items"},
                ]}, handle)
            with open(har_path, "w", encoding="utf-8") as handle:
                json.dump({"log": {"entries": [{
                    "request": {"method": "POST", "url": "https://mt.avito.ru/auth/login",
                                "headers": [{"name": "X-Forwarded-Host", "value": "x"}]},
                    "response": {"status": 401, "headers": [{"name": "Server", "value": "nginx"}]},
                }]}}, handle)
            with open(jsonl_path, "w", encoding="utf-8") as handle:
                handle.write(json.dumps({"host": "mt.avito.ru", "method": "GET", "path": "/graphql"}) + "\n")
                handle.write("not json\n")

            routes, stats = ci.ingest_paths([json_path, har_path, jsonl_path], scope)
            paths = {route["path"]: route for route in routes}
            self.assertEqual(set(paths), {"/api/v1/items", "/auth/login", "/graphql"})
            self.assertEqual(paths["/auth/login"]["score"], 70)  # 40 high + 20 nginx + 10 X-*
            self.assertEqual(stats["out_of_scope"], 1)
            self.assertEqual(stats["unique_routes"], 3)

    def test_dedup_ids_uuid_hash_keeps_one_real_path(self):
        scope = ci.Scope(frozenset({"mt.avito.ru"}), ())
        records = [
            {"host": "mt.avito.ru", "method": "GET", "path": "/api/v1/users/42", "statusCode": 200},
            {"host": "mt.avito.ru", "method": "GET", "path": "/api/v1/users/99", "statusCode": 403,
             "headers": {"X-Cache": "HIT", "X-Trace-Id": "t"}},
            {"host": "mt.avito.ru", "method": "GET",
             "path": "/api/v1/users/550e8400-e29b-41d4-a716-446655440000"},
            {"host": "mt.avito.ru", "method": "GET",
             "path": "/api/v1/users/0123456789abcdef0123456789abcdef"},
        ]
        routes, stats = ci.ingest_records(records, scope)
        self.assertEqual(len(routes), 1)
        route = routes[0]
        self.assertIn(route["path"], {r["path"] for r in records})  # real path retained
        self.assertEqual(route["group_key"], "/api/v1/users/{id}")
        self.assertEqual(route["statuses"], [200, 403])
        self.assertEqual(route["score"], 100)  # 40 + 30 + 20 + 10, clamped
        self.assertEqual(stats["accepted"], 4)

    def test_sanitizer_drops_secrets_and_keeps_custom_header_names(self):
        scope = ci.Scope(frozenset({"mt.avito.ru"}), ())
        raw = (
            "POST /login HTTP/1.1\r\nHost: mt.avito.ru:443\r\n"
            "Cookie: sid=TOPSECRET\r\nAuthorization: Bearer TOPSECRET\r\n"
            "X-Session-Token: s3cr3t\r\nX-Forwarded-Host: ignored-value\r\n\r\n"
        )
        record = {"raw": raw, "response": {
            "status": 401,
            "headers": [{"name": "Set-Cookie", "value": "sid=TOPSECRET"}],
        }}
        routes, _ = ci.ingest_records([record], scope)
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0]["host"], "mt.avito.ru")
        self.assertEqual(routes[0]["path"], "/login")
        self.assertEqual(routes[0]["gadget_headers"], ["x-forwarded-host"])
        self.assertEqual(routes[0]["method"], "POST")
        serialized = json.dumps(routes)
        for secret in ("TOPSECRET", "Bearer", "s3cr3t", "Cookie", "Authorization", "ignored-value"):
            self.assertNotIn(secret, serialized)

    def test_scoring_components(self):
        scope = ci.Scope(frozenset({"mt.avito.ru"}), ())
        cases = [
            ({"/auth/login": [200]}, {}, 40),
            ({"/api/v1/items": [200]}, {}, 30),
            ({"/graphql": [200]}, {"x-cache"}, 50),
            ({"/graphql": [200]}, {"x-cache", "x-forwarded-host"}, 60),
            ({"/admin": [401]}, {"server-nginx", "x-custom"}, 50),  # no nginx *value*, but X-* still counts
        ]
        for paths, headers, expected in cases:
            with self.subTest(paths=paths, headers=headers):
                records = []
                for path, statuses in paths.items():
                    for status in statuses:
                        records.append({"host": "mt.avito.ru", "method": "GET",
                                        "path": path, "statusCode": status, "headers": dict.fromkeys(headers, "v")})
                routes, _ = ci.ingest_records(records, scope)
                self.assertEqual(routes[0]["score"], expected)

        # A real nginx Server value contributes the balancer/cache bonus.
        record = {"host": "mt.avito.ru", "method": "GET", "path": "/admin", "statusCode": 401,
                  "headers": {"Server": "nginx/1.25", "X-Trace": "v"}}
        routes, _ = ci.ingest_records([record], scope)
        self.assertEqual(routes[0]["score"], 70)

    def test_output_config_is_new_file_from_template(self):
        with tempfile.TemporaryDirectory() as directory:
            template = write_template(directory)
            with open(template, "rb") as handle:
                before = handle.read()
            routes = [{
                "host": "mt.avito.ru", "method": "GET", "path": "/api/v1/items",
                "score": 60, "statuses": [200], "gadget_headers": ["x-forwarded-host", "x-cache"],
                "group_key": "/api/v1/items",
            }]
            output = os.path.join(directory, "daemon.ingested.json")
            ci.build_daemon_config(template, output, routes)
            with open(template, "rb") as handle:
                self.assertEqual(handle.read(), before)
            with open(output, encoding="utf-8") as handle:
                cfg = json.load(handle)
            self.assertEqual(cfg["full_auto"]["routes"], [
                {"addr": "mt.avito.ru:443", "host": "mt.avito.ru", "path": "/api/v1/items"}
            ])
            self.assertEqual(cfg["full_auto"]["gadget_headers"], [
                "X-Forwarded-Host", "x-cache"
            ])
            # Temp output lives outside the repo, so paths must be absolute.
            self.assertEqual(cfg["omnislash_config"], os.path.join(ci.REPO_ROOT, "runs", "active", "config.json"))
            self.assertEqual(cfg["proxies"], os.path.join(ci.REPO_ROOT, "proxies_new.txt"))
            self.assertEqual(cfg["control_addr"], "127.0.0.1:7780")
            with self.assertRaises(ci.IngestError):
                ci.build_daemon_config(template, ci.PROTECTED_DAEMON_CONFIG, routes)

    def test_live_pagination_and_pat_from_env_file(self):
        client = FakeClient([
            {"requestsByHTTPQL": {"nodes": [
                {"host": "mt.avito.ru", "method": "GET", "path": "/api/one"},
                {"host": "mt.avito.ru", "method": "GET", "path": "/api/two"},
            ], "pageInfo": {"endCursor": "1", "hasNextPage": True}}},
            {"requestsByHTTPQL": {"nodes": [
                {"host": "mt.avito.ru", "method": "POST", "path": "/auth/login"},
            ], "pageInfo": {"endCursor": "2", "hasNextPage": False}}},
        ])
        nodes = list(ci.fetch_live_records(client, httpql="resp.status>=400", page_size=2))
        self.assertEqual([node["path"] for node in nodes], ["/api/one", "/api/two", "/auth/login"])
        self.assertEqual(len(client.calls), 2)
        self.assertIsNone(client.calls[0][1]["after"])
        self.assertEqual(client.calls[1][1]["after"], "1")
        self.assertEqual(client.calls[0][1]["httpql"], "resp.status>=400")

        with tempfile.TemporaryDirectory() as directory:
            env_file = os.path.join(directory, ".env")
            with open(env_file, "w", encoding="utf-8") as handle:
                handle.write("# local\nCAIDO_PAT='file-only-pat'\n")
            with mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(ci.load_caido_pat(env_file), "file-only-pat")
                os.environ["CAIDO_PAT"] = "env-pat"
                self.assertEqual(ci.load_caido_pat(env_file), "env-pat")

    def test_benchmark_1200_records_under_200ms(self):
        with tempfile.TemporaryDirectory() as directory:
            scope = ci.load_scope(write_scope(directory))
            path = os.path.join(directory, "bulk.jsonl")
            with open(path, "w", encoding="utf-8") as handle:
                for index in range(1200):
                    handle.write(json.dumps({
                        "host": "mt.avito.ru", "method": "GET",
                        "path": f"/api/v1/items/{index}", "statusCode": 200,
                        "headers": {"X-Forwarded-Host": "h"},
                    }) + "\n")
            started = time.perf_counter()
            routes, stats = ci.ingest_paths([path], scope)
            elapsed = time.perf_counter() - started
            self.assertEqual(stats["accepted"], 1200)
            self.assertEqual(len(routes), 1)
            self.assertLess(elapsed, 0.2, f"1200 records took {elapsed:.3f}s")


class TestSpectralClustering(unittest.TestCase):
    def test_graph_and_laplacian_helpers(self):
        left = {"h:x-cache", "s:2xx", "p:api"}
        right = {"h:x-cache", "s:2xx", "p:sso"}
        self.assertAlmostEqual(ci.route_similarity(left, right), 2 / 4)
        self.assertEqual(ci.path_tokens("/API/v1/orders"), {"api", "v1", "orders"})
        weights = [[1.0, 0.3, 0.0], [0.3, 1.0, 0.0], [0.0, 0.0, 1.0]]
        self.assertFalse(ci._graph_connected(weights))
        weights[1][2] = weights[2][1] = 0.2
        self.assertTrue(ci._graph_connected(weights))

    def test_boundary_microservice_gets_bonus(self):
        scope = ci.Scope(frozenset({"mt.avito.ru", "pro32.avito.ru"}), ())
        cache_headers = {"X-Cache": "MISS", "X-Forwarded-For": "203.0.113.7"}
        app_headers = {"X-Trace-Id": "t", "X-Request-Id": "r"}
        records = [
            {"host": "mt.avito.ru", "path": "/api/v1/orders", "statusCode": 200, "headers": cache_headers},
            {"host": "mt.avito.ru", "path": "/api/v1/users", "statusCode": 200, "headers": cache_headers},
            {"host": "pro32.avito.ru", "path": "/sso/login", "statusCode": 200, "headers": app_headers},
            {"host": "pro32.avito.ru", "path": "/sso/callback", "statusCode": 200, "headers": app_headers},
            {  # junction of both stacks
                "host": "pro32.avito.ru", "path": "/api/edge", "statusCode": 200,
                "headers": dict(cache_headers, **app_headers),
            },
        ]
        routes, stats = ci.ingest_records(records, scope)
        by_path = {route["path"]: route for route in routes}
        self.assertEqual(stats["unique_routes"], 5)
        self.assertEqual(stats["spectral_clusters"], 2)
        self.assertGreaterEqual(stats["spectral_boundaries"], 1)
        self.assertTrue(by_path["/api/edge"]["boundary"])
        self.assertNotEqual(by_path["/api/edge"]["cluster"], by_path["/api/v1/orders"]["cluster"])
        self.assertGreaterEqual(by_path["/api/edge"]["score"], 85)
        self.assertFalse(by_path["/api/v1/orders"]["boundary"])
        for secret in ("203.0.113.7", "MISS"):
            self.assertNotIn(secret, json.dumps(routes))

    def test_spectral_graph_uses_server_via_xcache_and_status_profile(self):
        scope = ci.Scope(frozenset({"mt.avito.ru", "pro32.avito.ru"}), ())

        def record(host, path, status, server, via, cache):
            return {
                "host": host,
                "path": path,
                "response": {
                    "statusCode": status,
                    "headers": {
                        "Server": server, "Via": via, "X-Cache": cache,
                        "X-Trace-Id": "trace",
                    },
                },
            }

        records = [
            record("mt.avito.ru", "/api/alpha", 200, "nginx/1.24", "edge-a", "HIT"),
            record("mt.avito.ru", "/api/beta", 200, "nginx/1.25", "edge-a", "MISS"),
            record("mt.avito.ru", "/api/gamma", 200, "nginx/1.24", "edge-a", "HIT"),
            record("pro32.avito.ru", "/sso/login", 302, "envoy/1.9", "edge-b", "HIT"),
            record("pro32.avito.ru", "/sso/callback", 302, "envoy/1.9", "edge-b", "MISS"),
            record("pro32.avito.ru", "/api/bridge", 200, "nginx/1.24", "edge-a", "HIT"),
        ]
        routes, stats = ci.ingest_records(records, scope)
        by_path = {route["path"]: route for route in routes}
        self.assertEqual(stats["unique_routes"], 6)
        self.assertEqual(stats["spectral_clusters"], 2)
        self.assertEqual(
            by_path["/api/alpha"]["cluster"], by_path["/api/gamma"]["cluster"]
        )
        self.assertNotEqual(
            by_path["/api/alpha"]["cluster"], by_path["/sso/login"]["cluster"]
        )
        self.assertIn("server:nginx-*-*", by_path["/api/alpha"]["response_stack"])
        self.assertIn("via:edge-a", by_path["/api/alpha"]["response_stack"])
        self.assertIn("x-cache:hit", by_path["/api/alpha"]["response_stack"])
        serialized = json.dumps(routes)
        self.assertNotIn("nginx/1.24", serialized)
        self.assertNotIn("203.0.113.7", serialized)

    def test_small_and_disconnected_graphs_are_noop(self):
        self.assertEqual(ci.spectral_boundaries([]), ([], set(), 0.0))
        self.assertEqual(ci.spectral_boundaries([
            {"host": "a.test", "path": "/a"}, {"host": "b.test", "path": "/b"},
        ])[1], set())
        routes = [
            {"host": "a.test", "path": "/one", "gadget_headers": ["x-one"], "statuses": [200]},
            {"host": "b.test", "path": "/two", "gadget_headers": ["x-two"], "statuses": [404], "score": 40},
            {"host": "c.test", "path": "/three", "gadget_headers": ["x-three"], "statuses": [500], "score": 50},
        ]
        labels, boundary, _ = ci.spectral_boundaries(routes)
        self.assertEqual(len(labels), 3)
        self.assertEqual(boundary, set())  # no edges -> no cut -> no false bonus


class TestTokenSynthesis(unittest.TestCase):
    def test_sygu_extractors_from_taint_hypergraph(self):
        scope = ci.Scope(frozenset({"mt.avito.ru"}), ())
        access = "ACCESS.SECRET.123456"
        refresh = "REFRESH.SECRET.654321"
        csrf = "CSRFSECRET42"
        encoded = base64.b64encode(csrf.encode("ascii")).decode("ascii")
        records = [
            {
                "host": "mt.avito.ru",
                "method": "POST",
                "path": "/auth/login",
                "response": {
                    "statusCode": 200,
                    "body": json.dumps({
                        "data": {
                            "access_token": access,
                            "refresh_token": refresh,
                            "csrf_token": csrf,
                            "encoded_csrf": encoded,
                        }
                    }),
                    "headers": {"Set-Cookie": f"refresh_token={refresh}; Path=/"},
                },
            },
            {
                "host": "mt.avito.ru",
                "method": "GET",
                "path": "/api/v1/profile",
                "request": {
                    "headers": {
                        "Authorization": f"Bearer {access}",
                        "X-CSRF-Token": csrf,
                        "Cookie": f"refresh_token={refresh}",
                    }
                },
            },
        ]

        rules, stats = ci.synthesize_token_extractors(records, scope)
        targets = {rule["target"] for rule in rules}
        self.assertTrue({"access_token", "refresh_token", "csrf"} <= targets)
        self.assertGreater(stats["hyperedges"], 0)
        self.assertGreaterEqual(stats["rules"], 3)

        access_rules = [rule for rule in rules if rule["target"] == "access_token"]
        self.assertTrue(any(
            "concat(prefix=Bearer ,suffix=)" in rule["ops"] or "regex(token)" in rule["ops"]
            for rule in access_rules
        ))
        refresh_rules = [rule for rule in rules if rule["target"] == "refresh_token"]
        self.assertTrue(any(any(op.startswith("cookie(name=") for op in rule["ops"]) for rule in refresh_rules))
        csrf_rules = [rule for rule in rules if rule["target"] == "csrf"]
        self.assertTrue(any("base64_decode" in rule["ops"] for rule in csrf_rules))

        serialized = json.dumps(rules, ensure_ascii=False)
        for secret in (access, refresh, csrf, encoded):
            self.assertNotIn(secret, serialized)

    def test_synthesis_is_fail_closed_for_out_of_scope(self):
        scope = ci.Scope(frozenset({"mt.avito.ru"}), ())
        records = [{
            "host": "evil.test",
            "path": "/auth/login",
            "response": {"body": json.dumps({"access_token": "SOMESECRETVALUE123"})},
        }]
        rules, stats = ci.synthesize_token_extractors(records, scope)
        self.assertEqual(rules, [])
        self.assertEqual(stats["out_of_scope"], 1)


if __name__ == "__main__":
    unittest.main()
