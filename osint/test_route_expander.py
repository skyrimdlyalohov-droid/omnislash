#!/usr/bin/env python3
"""Offline tests for the autonomous route expander (no network, no live files)."""

import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import caido_ingest as ci  # noqa: E402
import route_expander as rx  # noqa: E402


def scope_for(*hosts):
    return ci.Scope(frozenset(hosts), ())


def write(directory, name, content):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
    return path


JS_BUNDLE = r"""
const API = "/api/v1/users";
fetch("/api/v2/users", {
  method: "POST",
  headers: { "X-Trace-Id": "SECRET_X_TRACE_VALUE" },
  body: JSON.stringify({ userId: 42, displayName: "SECRET_DISPLAY" })
});
axios.get("/graphql", { params: { query: "{ __typename }" } });
const auditPath = "/internal/audit";
const leak = "Authorization: Bearer SECRET_TOKEN_VALUE";
"""

HTML_PAGE = """<html><body>
<a href="/oauth/authorize?client_id=SECRET_CLIENT_ID">continue</a>
<form action="/sso/login" method="post"></form>
<script>fetch("/api/v3/orders", { method: "POST" });</script>
</body></html>"""

OPENAPI = {
    "openapi": "3.0.0",
    "servers": [{"url": "https://api.example.test"}],
    "paths": {
        "/api/v1/items": {
            "get": {
                "parameters": [
                    {"name": "limit", "in": "query"},
                    {"name": "X-Request-Id", "in": "header"},
                ],
                "responses": {"200": {"content": {"application/json": {
                    "schema": {"properties": {"itemId": {}, "title": {}}}
                }}}},
            }
        },
        "/admin/health": {"post": {"responses": {"200": {"description": "ok"}}}},
    },
}

GRAPHQL_SDL = """type Query {
  user(id: ID!): User
  order: Order
}
type Mutation {
  createOrder(input: OrderInput): Order
}
"""


class TestRouteExtraction(unittest.TestCase):
    def test_js_bundle_paths_methods_fields_and_headers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write(directory, "bundle.js", JS_BUNDLE)
            endpoints, stats = rx.extract_endpoints([path], scope_for("app.example.test"))
        paths = {item.path for item in endpoints}
        self.assertIn("/api/v1/users", paths)
        self.assertIn("/api/v2/users", paths)
        self.assertIn("/graphql", paths)
        self.assertIn("/internal/audit", paths)
        post = next(item for item in endpoints if item.path == "/api/v2/users")
        self.assertEqual(post.method, "POST")
        self.assertIn("userId", post.fields)
        self.assertIn("displayName", post.fields)
        self.assertIn("x-trace-id", post.headers)
        self.assertEqual(stats["files"], 1)
        payload = json.dumps([item.as_dict() for item in endpoints])
        for secret in ("SECRET_X_TRACE_VALUE", "SECRET_DISPLAY", "SECRET_TOKEN_VALUE"):
            self.assertNotIn(secret, payload)
        self.assertNotIn("authorization", payload.lower())

    def test_html_links_forms_and_inline_script(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write(directory, "page.html", HTML_PAGE)
            endpoints, stats = rx.extract_endpoints([path], scope_for("app.example.test"))
        paths = {item.path for item in endpoints}
        self.assertIn("/oauth/authorize", paths)
        self.assertIn("/sso/login", paths)
        self.assertIn("/api/v3/orders", paths)
        self.assertGreaterEqual(stats["html_attrs"], 2)
        self.assertNotIn("SECRET_CLIENT_ID", json.dumps([item.as_dict() for item in endpoints]))

    def test_openapi_operations_headers_and_schema_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write(directory, "openapi.json", json.dumps(OPENAPI))
            endpoints, stats = rx.extract_endpoints([path], scope_for("api.example.test"))
        items = {item.path: item for item in endpoints}
        self.assertIn("/api/v1/items", items)
        self.assertEqual(items["/api/v1/items"].method, "GET")
        self.assertIn("x-request-id", items["/api/v1/items"].headers)
        self.assertIn("itemId", items["/api/v1/items"].fields)
        self.assertIn("title", items["/api/v1/items"].fields)
        self.assertEqual(items["/admin/health"].method, "POST")
        self.assertEqual(items["/api/v1/items"].host, "api.example.test")
        self.assertGreaterEqual(stats["openapi_ops"], 2)

    def test_graphql_sdl_becomes_graphql_endpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write(directory, "schema.graphql", GRAPHQL_SDL)
            endpoints, stats = rx.extract_endpoints([path], scope_for("app.example.test"))
        graphql = [item for item in endpoints if item.path == "/graphql"]
        self.assertEqual(len(graphql), 2)
        field_sets = [set(item.fields) for item in graphql]
        self.assertTrue(any({"user", "order"} <= fields for fields in field_sets))
        self.assertTrue(any("createOrder" in fields for fields in field_sets))
        self.assertEqual(stats["graphql_types"], 2)

    def test_out_of_scope_host_is_dropped(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write(directory, "bundle.js", 'const u = "https://evil.test/api/v1/x";')
            endpoints, stats = rx.extract_endpoints([path], scope_for("app.example.test"))
        self.assertEqual(endpoints, [])
        self.assertGreaterEqual(stats["out_of_scope"], 1)


class TestProjectionsAndRanking(unittest.TestCase):
    def test_version_neighbours_and_rest_graphql_projections(self):
        endpoints = [
            rx.Endpoint("app.test", "GET", "/api/v1/users", "js", ("userId",), (), "v1"),
            rx.Endpoint("app.test", "GET", "/api/v2/users", "js", (), (), "v2"),
            rx.Endpoint("app.test", "POST", "/graphql", "sdl", ("order",), (), ""),
        ]
        projections = rx.generate_projections(endpoints)
        kinds = {item.kind for item in projections}
        self.assertIn("version_neighbor", kinds)
        self.assertIn("rest_to_graphql", kinds)
        self.assertIn("graphql_to_rest", kinds)
        v2_targets = [item.target_path for item in projections
                      if item.kind == "version_neighbor" and item.source_path == "/api/v1/users"]
        self.assertIn("/api/v2/users", v2_targets)
        self.assertTrue(all(item["check"] == "APIFunctorCheck"
                            for item in [projection.as_dict() for projection in projections]))

    def test_laplacian_ranking_marks_boundary_and_caps_routes(self):
        routes = [
            {"host": "a.test", "method": "GET", "path": "/api/v1/users",
             "gadget_headers": ["x-edge-a"], "response_stack": ["server:nginx-*"],
             "statuses": [200], "score": 80, "version": "v1", "projection": False},
            {"host": "b.test", "method": "GET", "path": "/api/v1/orders",
             "gadget_headers": ["x-edge-b"], "response_stack": ["server:envoy-*"],
             "statuses": [200], "score": 40, "version": "v1", "projection": False},
            {"host": "a.test", "method": "GET", "path": "/internal/bridge",
             "gadget_headers": ["x-edge-a", "x-edge-b"],
             "response_stack": ["server:nginx-*", "server:envoy-*"],
             "statuses": [200], "score": 50, "version": "", "projection": False},
        ]
        ranked, stats = rx.rank_routes(routes, limit=3)
        self.assertEqual(stats["selected"], 3)
        self.assertGreaterEqual(stats["clusters"], 2)
        bridge = next(route for route in ranked if route["path"] == "/internal/bridge")
        self.assertTrue(bridge["boundary"])
        self.assertGreater(bridge["score"], 50)
        self.assertEqual([route["path"] for route in ranked][0], "/api/v1/users")

    def test_expand_routes_merges_existing_routes_and_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            js = write(directory, "bundle.js", JS_BUNDLE)
            html = write(directory, "page.html", HTML_PAGE)
            routes, report = rx.expand_routes(
                [js, html], scope_for("app.example.test"),
                base_routes=[{"host": "app.example.test", "method": "GET",
                              "path": "/api/v1/legacy", "gadget_headers": [],
                              "statuses": [], "response_stack": [], "score": 10}],
                limit=25,
            )
        self.assertLessEqual(len(routes), 25)
        self.assertGreaterEqual(report["endpoints"], 5)
        self.assertGreater(report["projections"], 0)
        self.assertIn("clusters", report)
        paths = {route["path"] for route in routes}
        self.assertIn("/api/v1/legacy", paths)


class TestWideConfig(unittest.TestCase):
    def test_build_wide_config_writes_priority_routes_and_refuses_live_config(self):
        with tempfile.TemporaryDirectory() as directory:
            template = write(directory, "template.json", json.dumps({
                "full_auto": {"enabled": True, "endpoints": ["/"]},
            }))
            output = os.path.join(directory, "wide.json")
            routes = [{
                "host": "app.example.test", "method": "GET", "path": f"/api/v1/r{i}",
                "gadget_headers": ["x-trace-id"], "statuses": [], "score": 50,
                "cluster": 0, "boundary": False,
            } for i in range(35)]
            written = rx.build_wide_config(template, output, routes)
            self.assertEqual(written, output)
            with open(output, encoding="utf-8") as handle:
                cfg = json.load(handle)
            self.assertEqual(len(cfg["full_auto"]["routes"]), 35)
            self.assertIn("x-trace-id", cfg["full_auto"]["gadget_headers"])
            with self.assertRaises(ci.IngestError):
                rx.build_wide_config(template, ci.PROTECTED_DAEMON_CONFIG, routes)

    def test_caido_ingest_cli_can_enable_expansion(self):
        with tempfile.TemporaryDirectory() as directory:
            js = write(directory, "bundle.js", JS_BUNDLE)
            write(directory, "empty.jsonl", "")
            scope = write(directory, "scope.json", json.dumps({
                "scope": {"enabled": True, "allow_hosts": ["app.example.test"]},
            }))
            template = write(directory, "template.json", json.dumps({
                "full_auto": {"enabled": True, "endpoints": ["/"]},
            }))
            output = os.path.join(directory, "daemon.wide.json")
            with mock.patch("sys.stdout", new_callable=io.StringIO) as captured:
                code = ci.main([
                    "-i", os.path.join(directory, "empty.jsonl"),
                    "--scope", scope, "--template", template, "--output", output,
                    "--expand-routes", "--expander-input", js, "--max-expanded-routes", "30",
                ])
            self.assertEqual(code, 0)
            report = json.loads(captured.getvalue())
            self.assertGreater(report["route_expansion"]["endpoints"], 0)
            self.assertLessEqual(report["routes"], 30)
            with open(output, encoding="utf-8") as handle:
                cfg = json.load(handle)
            self.assertEqual(len(cfg["full_auto"]["routes"]), report["routes"])
            self.assertNotIn("SECRET_X_TRACE_VALUE", captured.getvalue())


if __name__ == "__main__":
    unittest.main()
