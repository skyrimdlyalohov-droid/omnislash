#!/usr/bin/env python3
"""Автономный расширитель карты маршрутов на локальных слепках.

Вход: JS-бандлы, HTML-страницы, OpenAPI/GraphQL-схемы и уже нормализованные
HAR/JSONL-журналы. Сеть не используется: модуль только читает файлы и пишет
новый конфиг демона (никогда не ``runs/active/daemon.json``).

Безопасность: в результат попадают только имена полей и имена ``X-*`` заголовков.
Значения заголовков, cookies, токены и строки запросов отбрасываются.

Ранжирование использует уже имеющийся в ``caido_ingest`` спектральный
лапласиан L_sym = I - D^-1/2 W D^-1/2; пограничные стыки кластеров получают
дополнительный вес и попадают в верхнюю часть широкого конфига.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

try:  # executed as a script from osint/
    import caido_ingest as ingest
except ImportError:  # imported as osint.route_expander from the repo root
    from osint import caido_ingest as ingest


DEFAULT_OUTPUT = os.path.join(os.environ.get("TMPDIR", "/tmp"), "omnislash-wide.json")
DEFAULT_ROUTE_LIMIT = 50
MAX_ENDPOINTS_PER_FILE = 400
MAX_FIELDS_PER_ENDPOINT = 12
MAX_HEADERS_PER_ENDPOINT = 12

METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
HTTP_METHOD_RE = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", re.IGNORECASE)

# Only interesting API surface; static assets and analytics are ignored.
INTERESTING_RE = re.compile(
    r"^/(?:api(?:/v[1-4])?|graphql(?:/[a-z0-9_-]+)?|internal|admin|oauth|sso|auth|login|"
    r"users?|profiles?|redirect|callback|upload)(?:[/?]|$)",
    re.IGNORECASE,
)
VERSION_RE = re.compile(r"/v([1-4])(?=/|$)", re.IGNORECASE)
SAFE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
QUOTED_PATH_RE = re.compile(r"([\"'`])(/(?!/)[^\s\"'`\\]{2,240})\1")
ABS_URL_RE = re.compile(r"https?://[^\s\"'`<>]{2,240}", re.IGNORECASE)
JS_FIELD_RE = re.compile(r"[\"']?([A-Za-z_][A-Za-z0-9_]{1,31})[\"']?\s*:")
X_HEADER_RE = re.compile(r"\bX-[A-Za-z0-9-]{2,40}\b", re.IGNORECASE)
HTML_ATTR_RE = re.compile(
    r"(?:href|src|action|data-url|data-api|formaction)\s*=\s*([\"'])([^\"']{1,240})\1",
    re.IGNORECASE,
)
INLINE_SCRIPT_RE = re.compile(r"<script\b[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)
GRAPHQL_TYPE_RE = re.compile(r"type\s+(Query|Mutation)\s*\{([^{}]*)\}", re.IGNORECASE | re.DOTALL)
GRAPHQL_FIELD_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]*\))?\s*:", re.MULTILINE)

SENSITIVE_NAME_RE = re.compile(
    r"(?:token|secret|password|passwd|pwd|cookie|session|authorization|bearer|apikey|api-key|csrf)",
    re.IGNORECASE,
)
TEXT_SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".html", ".htm", ".graphql", ".gql", ".txt"})
RECORD_SUFFIXES = frozenset({".json", ".har", ".jsonl"})


@dataclass(frozen=True)
class Endpoint:
    """One discovered route. Only names are retained, never values."""

    host: str
    method: str
    path: str
    source: str
    fields: Tuple[str, ...] = ()
    headers: Tuple[str, ...] = ()
    version: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "method": self.method,
            "path": self.path,
            "source": self.source,
            "fields": list(self.fields),
            "headers": list(self.headers),
            "version": self.version,
        }


@dataclass(frozen=True)
class Projection:
    """A candidate natural transformation for APIFunctorCheck."""

    kind: str
    source_path: str
    target_path: str
    target_method: str
    fields: Tuple[str, ...] = ()

    def as_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "check": "APIFunctorCheck",
            "source_path": self.source_path,
            "target_path": self.target_path,
            "target_method": self.target_method,
            "fields": list(self.fields),
        }


def _safe_name(raw: Any) -> str:
    name = str(raw or "").strip()
    if not SAFE_NAME_RE.match(name) or SENSITIVE_NAME_RE.search(name):
        return ""
    return name


def _clean_path(raw: Any) -> str:
    """Normalize a discovered path without ever preserving query values."""
    path = ingest.sanitize_path(raw)
    if not INTERESTING_RE.match(path):
        return ""
    if ingest.is_noise("GET", path):
        return ""
    return path


def _version_of(path: str) -> str:
    match = VERSION_RE.search(path)
    return "v" + match.group(1) if match else ""


def _infer_method(text: str, start: int) -> str:
    window = text[max(0, start - 200): start + 60]
    explicit = HTTP_METHOD_RE.search(window)
    if explicit:
        return explicit.group(1).upper()
    if re.search(r"\.(?:get|post|put|patch|delete)\s*\(", window, re.IGNORECASE):
        verb = re.search(r"\.(get|post|put|patch|delete)\s*\(", window, re.IGNORECASE).group(1)
        return verb.upper()
    return "GET"


def _nearby_names(text: str, start: int, limit: int) -> Tuple[str, ...]:
    window = text[start: start + 900]
    names: List[str] = []
    for match in JS_FIELD_RE.finditer(window):
        name = _safe_name(match.group(1))
        if name and name not in names:
            names.append(name)
        if len(names) >= limit:
            break
    return tuple(names)


def _headers_in(text: str) -> Tuple[str, ...]:
    names: List[str] = []
    for match in X_HEADER_RE.finditer(text):
        name = match.group(0).lower()
        if not SENSITIVE_NAME_RE.search(name) and name not in names:
            names.append(name)
            if len(names) >= MAX_HEADERS_PER_ENDPOINT:
                break
    return tuple(names)


def _choose_host(scope: Optional[Any], default_host: str, raw_host: str = "") -> str:
    host = ingest.normalize_host(raw_host or default_host)
    if not host and scope is not None:
        allowed = sorted(str(value) for value in getattr(scope, "hosts", ()))
        host = allowed[0] if allowed else ""
    if host and scope is not None and not scope.allows(host):
        return ""
    return host


def _emit(endpoints: List[Endpoint], stats: Counter, host: str, method: str,
          path: str, source: str, fields: Sequence[str] = (),
          headers: Sequence[str] = ()) -> None:
    if not host or not path:
        return
    if len(endpoints) >= MAX_ENDPOINTS_PER_FILE:
        stats["cap_reached"] += 1
        return
    endpoints.append(Endpoint(
        host=host,
        method=method if method in METHODS else "GET",
        path=path,
        source=source,
        fields=tuple(dict.fromkeys(fields))[:MAX_FIELDS_PER_ENDPOINT],
        headers=tuple(dict.fromkeys(headers))[:MAX_HEADERS_PER_ENDPOINT],
        version=_version_of(path),
    ))


def _from_text(text: str, source: str, scope: Optional[Any],
               default_host: str, endpoints: List[Endpoint], stats: Counter) -> None:
    headers = _headers_in(text)
    seen: set = set()
    for match in QUOTED_PATH_RE.finditer(text):
        path = _clean_path(match.group(2))
        if not path or path in seen:
            continue
        seen.add(path)
        method = _infer_method(text, match.start(2))
        _emit(endpoints, stats, _choose_host(scope, default_host), method, path,
              source, _nearby_names(text, match.end(2), MAX_FIELDS_PER_ENDPOINT), headers)
    for match in ABS_URL_RE.finditer(text):
        parts = urlsplit(match.group(0))
        path = _clean_path(parts.path or "/")
        if not path:
            continue
        host = _choose_host(scope, default_host, parts.hostname or "")
        if not host:
            stats["out_of_scope"] += 1
            continue
        _emit(endpoints, stats, host, _infer_method(text, match.start()), path,
              source, (), headers)


def _from_html(text: str, source: str, scope: Optional[Any],
               default_host: str, endpoints: List[Endpoint], stats: Counter) -> None:
    headers = _headers_in(text)
    for match in HTML_ATTR_RE.finditer(text):
        raw = match.group(2)
        if raw.startswith(("data:", "javascript:", "mailto:", "#")):
            continue
        parts = urlsplit(raw)
        path = _clean_path(parts.path or "/")
        if not path:
            continue
        host = _choose_host(scope, default_host, parts.hostname or "")
        if parts.hostname and not host:
            stats["out_of_scope"] += 1
            continue
        _emit(endpoints, stats, host, "GET", path, source, (), headers)
        stats["html_attrs"] += 1
    for script in INLINE_SCRIPT_RE.finditer(text):
        _from_text(script.group(1), source + ":inline", scope, default_host, endpoints, stats)


def _from_openapi(obj: Dict[str, Any], source: str, scope: Optional[Any],
                  default_host: str, endpoints: List[Endpoint], stats: Counter) -> bool:
    paths = obj.get("paths")
    if not isinstance(paths, dict) or not obj.get("openapi") and not obj.get("swagger"):
        return False
    hosts: List[str] = []
    for server in obj.get("servers") or []:
        if isinstance(server, dict) and server.get("url"):
            hosts.append(ingest.normalize_host(str(server["url"])))
    if not hosts and obj.get("host"):
        hosts.append(ingest.normalize_host(str(obj["host"])))
    host = ""
    for candidate in hosts:
        host = _choose_host(scope, default_host, candidate)
        if host:
            break
    if not host:
        host = _choose_host(scope, default_host)
    for raw_path, item in paths.items():
        path = _clean_path(raw_path)
        if not path or not isinstance(item, dict):
            stats["skipped_path"] += 1
            continue
        for raw_method, operation in item.items():
            method = str(raw_method).upper()
            if method not in METHODS or not isinstance(operation, dict):
                continue
            fields: List[str] = []
            headers: List[str] = []
            for parameter in operation.get("parameters") or []:
                if not isinstance(parameter, dict):
                    continue
                name = _safe_name(parameter.get("name"))
                if not name:
                    continue
                if str(parameter.get("in", "")).lower() == "header":
                    if name.lower().startswith("x-") and name.lower() not in headers:
                        headers.append(name.lower())
                elif name not in fields:
                    fields.append(name)
            bodies = [(operation.get("requestBody") or {}).get("content", {})]
            for response in (operation.get("responses") or {}).values():
                bodies.append((response or {}).get("content", {}))
            for content in bodies:
                for media in (content or {}).values():
                    for name in (media.get("schema") or {}).get("properties") or {}:
                        safe = _safe_name(name)
                        if safe and safe not in fields:
                            fields.append(safe)
            _emit(endpoints, stats, host, method, path, source, fields, headers)
            stats["openapi_ops"] += 1
    return True


def _from_graphql(text: str, source: str, scope: Optional[Any],
                  default_host: str, endpoints: List[Endpoint], stats: Counter) -> None:
    host = _choose_host(scope, default_host)
    for match in GRAPHQL_TYPE_RE.finditer(text):
        method = "POST" if match.group(1).lower() == "mutation" else "GET"
        fields = []
        for field in GRAPHQL_FIELD_RE.finditer(match.group(2)):
            safe = _safe_name(field.group(1))
            if safe and safe not in fields:
                fields.append(safe)
        _emit(endpoints, stats, host, method, "/graphql", source, fields, _headers_in(text))
        stats["graphql_types"] += 1


def _from_records(path: str, scope: Optional[Any],
                  endpoints: List[Endpoint], stats: Counter) -> None:
    for record in ingest.iter_paths([path]):
        obs = ingest.normalize_record(record)
        if obs is None:
            stats["malformed"] += 1
            continue
        host = _choose_host(scope, "", obs.host)
        if not host:
            stats["out_of_scope"] += 1
            continue
        route_path = _clean_path(obs.path)
        if not route_path:
            stats["noise"] += 1
            continue
        _emit(endpoints, stats, host, obs.method, route_path, "har",
              (), tuple(sorted(name for name in obs.custom_headers if name.startswith("x-"))))
        stats["har_records"] += 1


def extract_endpoints(paths: Iterable[str], scope: Optional[Any] = None,
                      default_host: str = "") -> Tuple[List[Endpoint], Counter]:
    """Read local snapshots and return sanitized endpoints plus counters."""
    endpoints: List[Endpoint] = []
    stats: Counter = Counter()
    for path in paths:
        suffix = os.path.splitext(str(path))[1].lower()
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError:
            stats["read_error"] += 1
            continue
        stats["files"] += 1
        if suffix in (".graphql", ".gql"):
            _from_graphql(text, os.path.basename(str(path)), scope, default_host, endpoints, stats)
        elif suffix in TEXT_SUFFIXES:
            if suffix in (".html", ".htm"):
                _from_html(text, os.path.basename(str(path)), scope, default_host, endpoints, stats)
            else:
                _from_text(text, os.path.basename(str(path)), scope, default_host, endpoints, stats)
        elif suffix in RECORD_SUFFIXES:
            parsed: Any = None
            if suffix == ".jsonl":
                parsed = None
            else:
                try:
                    parsed = json.loads(text)
                except ValueError:
                    parsed = None
            if isinstance(parsed, dict) and _from_openapi(
                    parsed, os.path.basename(str(path)), scope, default_host, endpoints, stats):
                stats["openapi_files"] += 1
                continue
            _from_records(str(path), scope, endpoints, stats)
        else:
            stats["skipped_suffix"] += 1
    return endpoints, stats


def generate_projections(endpoints: Sequence[Endpoint]) -> List[Projection]:
    """Build v1<->v2 neighbours and REST<->GraphQL functor candidates."""
    projections: List[Projection] = []
    seen: set = set()
    versions = ["v1", "v2", "v3", "v4"]

    def add(kind: str, source: str, target: str, method: str,
            fields: Sequence[str] = ()) -> None:
        key = (kind, source, target, method)
        if key in seen or source == target:
            return
        seen.add(key)
        projections.append(Projection(kind, source, target, method, tuple(fields[:8])))

    for endpoint in endpoints:
        version = endpoint.version
        if version:
            for other in versions:
                if other == version:
                    continue
                target = VERSION_RE.sub("/" + other, endpoint.path, count=1)
                add("version_neighbor", endpoint.path, target, endpoint.method, endpoint.fields)
        if endpoint.path.startswith("/api"):
            field = next((name for name in endpoint.fields if name.lower() not in {"id", "limit", "offset"}), "item")
            add("rest_to_graphql", endpoint.path, "/graphql", "POST", (field,))
        elif endpoint.path == "/graphql":
            for field in endpoint.fields[:3]:
                add("graphql_to_rest", endpoint.path, "/api/v1/" + field.lower(), "GET", (field,))
    return projections


def route_dicts(endpoints: Sequence[Endpoint],
                projections: Sequence[Projection] = ()) -> List[Dict[str, Any]]:
    """Convert endpoints/projections to the caido_ingest route schema."""
    merged: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    def add(host: str, method: str, path: str, source: str,
            fields: Sequence[str], headers: Sequence[str], projection: bool) -> None:
        key = (host, method, path)
        route = merged.setdefault(key, {
            "host": host,
            "method": method,
            "path": path,
            "source": source,
            "fields": [],
            "gadget_headers": [],
            "response_stack": [],
            "statuses": [],
            "version": _version_of(path),
            "projection": False,
        })
        for name in fields:
            if name not in route["fields"]:
                route["fields"].append(name)
        for name in headers:
            if name not in route["gadget_headers"]:
                route["gadget_headers"].append(name)
        route["projection"] = route["projection"] or projection

    for endpoint in endpoints:
        add(endpoint.host, endpoint.method, endpoint.path, endpoint.source,
            endpoint.fields, endpoint.headers, False)
    for projection in projections:
        hosts = sorted({endpoint.host for endpoint in endpoints})
        host = hosts[0] if hosts else ""
        add(host, projection.target_method, projection.target_path,
            "projection", projection.fields, (), True)
    routes = list(merged.values())
    for route in routes:
        route["fields"] = route["fields"][:MAX_FIELDS_PER_ENDPOINT]
        route["gadget_headers"] = route["gadget_headers"][:MAX_HEADERS_PER_ENDPOINT]
        route["score"] = ingest.score_route(
            route["path"], set(route["statuses"]), set(route["gadget_headers"]), False
        )
    return routes


def _boundary_indices(routes: Sequence[Dict[str, Any]], labels: Sequence[int]) -> set:
    """Cross-cluster affinity boundary; single-host graphs still have stacks."""
    count = len(routes)
    if count < 3 or len(set(labels)) < 2:
        return set()
    profiles = [ingest.route_profile(route) for route in routes]
    boundary: set = set()
    for i in range(count):
        same = cross = 0.0
        for j in range(count):
            if i == j:
                continue
            weight = ingest.route_similarity(profiles[i], profiles[j])
            if weight < ingest.SPECTRAL_MIN_EDGE:
                continue
            if labels[j] == labels[i]:
                same += weight
            else:
                cross += weight
        if cross > 0 and cross >= same:
            boundary.add(i)
    return boundary


def rank_routes(routes: Sequence[Dict[str, Any]],
                limit: int = DEFAULT_ROUTE_LIMIT) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Rank by L_sym clusters and boundary junctions, then cut to ``limit``."""
    ranked = [dict(route) for route in routes]
    stats: Dict[str, Any] = {"candidates": len(ranked)}
    for route in ranked:
        route["cluster"] = -1
        route["boundary"] = False
    if len(ranked) <= ingest.SPECTRAL_MAX_ROUTES:
        labels, _, eigenvalue = ingest.spectral_boundaries(ranked)
        boundary = _boundary_indices(ranked, labels)
        for index, route in enumerate(ranked):
            route["cluster"] = labels[index]
            route["boundary"] = index in boundary
        stats.update({
            "clusters": len(set(labels)),
            "boundaries": len(boundary),
            "fiedler": round(eigenvalue, 6),
        })
    else:
        stats["spectral_skipped"] = len(ranked)
    for route in ranked:
        score = int(route.get("score") or 0)
        if route["boundary"]:
            score += 15
        if route.get("version"):
            score += 5
        if route.get("projection"):
            score += 3
        route["score"] = min(score, 100)
    ranked.sort(key=lambda route: (-route["score"], route["host"], route["path"]))
    if limit > 0:
        ranked = ranked[:limit]
    stats["selected"] = len(ranked)
    return ranked, stats


def expand_routes(inputs: Iterable[str], scope: Optional[Any] = None,
                  base_routes: Optional[Sequence[Dict[str, Any]]] = None,
                  default_host: str = "",
                  limit: int = DEFAULT_ROUTE_LIMIT) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Full offline pipeline: extract -> project -> L_sym rank -> top routes."""
    endpoints, counters = extract_endpoints(inputs, scope, default_host)
    projections = generate_projections(endpoints)
    candidates = route_dicts(endpoints, projections)
    for route in base_routes or []:
        if all((route.get("host"), route.get("method"), route.get("path")) !=
               (item.get("host"), item.get("method"), item.get("path")) for item in candidates):
            candidates.append(dict(route))
    ranked, rank_stats = rank_routes(candidates, limit)
    report: Dict[str, Any] = {
        "endpoints": len(endpoints),
        "projections": len(projections),
        "projection_samples": [item.as_dict() for item in projections[:5]],
        "counters": dict(counters),
    }
    report.update(rank_stats)
    return ranked, report


def build_wide_config(template: str, output: str,
                      routes: Sequence[Dict[str, Any]]) -> str:
    """Write a fresh daemon config; protected live configs are refused."""
    return ingest.build_daemon_config(template, output, routes)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("-i", "--input", action="append", default=[],
                        help="local JS/HTML/OpenAPI/GraphQL/HAR snapshot (repeatable)")
    parser.add_argument("--output", default=DEFAULT_OUTPUT, help="new daemon config")
    parser.add_argument("--scope", default=ingest.DEFAULT_SCOPE, help="transport config (read-only)")
    parser.add_argument("--template", default=ingest.DEFAULT_TEMPLATE, help="authorization-safe template")
    parser.add_argument("--host", default="", help="default host for relative paths")
    parser.add_argument("--max-routes", type=int, default=DEFAULT_ROUTE_LIMIT,
                        help="30-50 priority routes; 0 keeps all")
    args = parser.parse_args(argv)
    if not args.input:
        parser.error("at least one --input snapshot is required")
    try:
        scope = ingest.load_scope(args.scope)
        routes, report = expand_routes(args.input, scope, default_host=args.host,
                                       limit=args.max_routes)
        written = build_wide_config(args.template, args.output, routes)
    except ingest.IngestError as exc:
        print(f"route_expander: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({
        "output": written,
        "routes": len(routes),
        "stats": report,
        "top_routes": [
            {"host": r["host"], "path": r["path"], "method": r["method"],
             "score": r["score"], "cluster": r["cluster"], "boundary": r["boundary"]}
            for r in routes[:10]
        ],
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
