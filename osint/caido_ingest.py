#!/usr/bin/env python3
"""Deterministic, offline-first ingest of Caido request surface into OmniSlash.

Inputs
  Mode A (default): exported Caido files -- .json, .har, .jsonl (files or dirs).
  Mode B (--live only): paginated GraphQL read from the LOCAL Caido endpoint with
    CAIDO_PAT taken from env or runs/.env. No network code is reached in mode A.

Safety contract
  - runs/active/config.json is opened read-only; scope.allow_hosts is
    fail-closed (empty/disabled scope allows nothing).
  - Only host, method, path, status codes and *names* of custom X-* headers are
    kept. Header values, cookies, authorization, tokens and raw traffic are
    never written to the output config.
  - The only file this tool writes is --output (default
    runs/active/daemon.ingested.json), based on the authorization-safe example
    template. The live daemon.json is never read or modified.
"""

from __future__ import annotations

import argparse
import base64
import json
import math
import os
import re
import sys
from collections import Counter, deque
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote, urlsplit

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_SCOPE = os.path.join(REPO_ROOT, "runs", "active", "config.json")
DEFAULT_TEMPLATE = os.path.join(REPO_ROOT, "examples", "daemon", "daemon-active-research.json")
DEFAULT_OUTPUT = os.path.join(REPO_ROOT, "runs", "active", "daemon.ingested.json")
DEFAULT_ENV_FILE = os.path.join(REPO_ROOT, "runs", ".env")
PROTECTED_DAEMON_CONFIG = os.path.join(REPO_ROOT, "runs", "active", "daemon.json")

SUPPORTED_SUFFIXES = (".json", ".har", ".jsonl")
BLOCKED_EXTENSIONS = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2",
    ".ico", ".map", ".mp4", ".webp",
)
ANALYTICS_SEGMENTS = frozenset({"pixel", "telemetry", "favicon.ico"})
CACHE_HEADER_NAMES = frozenset({"x-cache", "cf-cache-status", "age", "via"})
STACK_HEADER_NAMES = ("server", "via", "x-cache")
STACK_VALUE_RE = re.compile(r"[^a-z0-9]+")
STACK_DIGITS_RE = re.compile(r"\d+")
SENSITIVE_HEADER_HINT = (
    "cookie", "authorization", "token", "secret", "session", "apikey", "api-key",
    "csrf", "password", "passwd", "pwd", "bearer",
)
METHOD_RE = re.compile(r"^[A-Z]{3,10}$")
SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
HASH_RE = re.compile(r"(?<![0-9a-f])[0-9a-f]{16,}(?![0-9a-f])", re.IGNORECASE)
ID_RE = re.compile(r"(?<![A-Za-z0-9])[0-9]+(?![A-Za-z0-9])")
PROXY_SERVER_RE = re.compile(r"envoy|nginx", re.IGNORECASE)

HIGH_PATH_RE = re.compile(
    r"/(?:auth|oauth|sso|login|admin|internal|users?|profiles?)(?:[/.\-]|$)", re.IGNORECASE
)
MID_PATH_RE = re.compile(
    r"/(?:api|v1|v2|graphql|redirect|callback|go|upload)(?:[/.\-]|$)", re.IGNORECASE
)

LIVE_QUERY = """
query CaidoIngest($httpql: String!, $first: Int!, $after: String) {
  requestsByHTTPQL(httpql: $httpql, first: $first, after: $after) {
    nodes { id host path method statusCode headers raw }
    pageInfo { endCursor hasNextPage }
  }
}
"""
LIVE_FALLBACK_QUERY = """
query CaidoIngestSearch($httpql: String!, $first: Int!, $after: String) {
  search(httpql: $httpql, first: $first, after: $after) {
    nodes { id host path method status statusCode headers raw }
    pageInfo { endCursor hasNextPage }
  }
}
"""


class IngestError(RuntimeError):
    """Fail-closed configuration or input error."""


@dataclass(frozen=True)
class Scope:
    hosts: frozenset
    suffixes: Tuple[str, ...]

    def allows(self, host: str) -> bool:
        h = normalize_host(host)
        if not h:
            return False
        if h in self.hosts:
            return True
        return any(h.endswith(suffix) for suffix in self.suffixes)


@dataclass(frozen=True)
class Observation:
    host: str
    method: str
    path: str
    status: Optional[int]
    custom_headers: frozenset
    proxy_header: bool
    response_stack: frozenset = frozenset()


# ---------------------------------------------------------------- scope / paths


def normalize_host(raw: Any) -> str:
    """Reduce host[:port], URL or Host header to a comparable hostname."""
    value = str(raw or "").strip()
    if not value:
        return ""
    value = SCHEME_RE.sub("", value)
    value = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in value:
        value = value.rsplit("@", 1)[1]
    if value.startswith("["):
        end = value.find("]")
        return value[1:end].lower().rstrip(".") if end > 1 else ""
    if value.count(":") == 1:
        value = value.split(":", 1)[0]
    if not value or any(c in value for c in " \t\r\n"):
        return ""
    return value.lower().rstrip(".")


def sanitize_path(raw: Any) -> str:
    """Keep only the path: query strings and fragments routinely carry tokens."""
    value = str(raw or "").strip()
    if not value:
        return ""
    if SCHEME_RE.match(value) or value.startswith("//"):
        value = urlsplit(value if "://" in value else "https:" + value).path
    value = value.split("#", 1)[0].split("?", 1)[0]
    if not value.startswith("/"):
        value = "/" + value
    return value


def group_path(path: str) -> str:
    """Collapse numeric IDs, UUIDs and hashes so /users/42 and /users/99 match."""
    # One shared placeholder keeps /users/42, /users/<uuid> and /users/<hash>
    # in the same group instead of producing three near-duplicate routes.
    value = UUID_RE.sub("{id}", path)
    value = HASH_RE.sub("{id}", value)
    return ID_RE.sub("{id}", value)


def is_noise(method: str, path: str) -> bool:
    if method == "OPTIONS":
        return True
    lowered = path.lower()
    if lowered in ANALYTICS_SEGMENTS:
        return True
    if any(segment in ANALYTICS_SEGMENTS for segment in lowered.split("/")):
        return True
    base = lowered.split("?", 1)[0]
    return base.endswith(BLOCKED_EXTENSIONS)


def load_scope(path: str = DEFAULT_SCOPE) -> Scope:
    """Read scope.allow_hosts read-only. Missing/disabled/empty scope = allow none."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            cfg = json.load(handle)
    except (OSError, ValueError) as exc:
        raise IngestError(f"cannot read scope config {path}: {exc}") from exc
    section = cfg.get("scope")
    if not isinstance(section, dict) or section.get("enabled") is not True:
        return Scope(frozenset(), ())
    hosts: Set[str] = set()
    suffixes: Set[str] = set()
    for raw in section.get("allow_hosts") or []:
        rule = str(raw or "").strip().lower().rstrip(".")
        if not rule or rule == "*":  # global wildcard is never accepted
            continue
        if rule.startswith("*.") and len(rule) > 2 and "*" not in rule[2:]:
            suffixes.add(rule[1:])  # ".example.com"
        elif "*" not in rule and "/" not in rule and " " not in rule:
            hosts.add(rule)
    return Scope(frozenset(hosts), tuple(sorted(suffixes)))


# ------------------------------------------------------------ record extraction


def parse_headers(headers: Any) -> Tuple[Set[str], bool]:
    """Return (custom X-* names, proxy/cache signal). Values are discarded."""
    custom: Set[str] = set()
    signal = False
    if isinstance(headers, dict):
        pairs = headers.items()
    elif isinstance(headers, (list, tuple)):
        pairs = []
        for item in headers:
            if isinstance(item, dict):
                name = item.get("name", item.get("key", ""))
                pairs.append((name, item.get("value", "")))
            elif isinstance(item, (tuple, list)) and len(item) == 2:
                pairs.append((item[0], item[1]))
            elif isinstance(item, str) and ":" in item:
                pairs.append(item.split(":", 1))
    else:
        pairs = ()
    for name, value in pairs:
        low = str(name or "").strip().lower()
        if not low or low in ("cookie", "set-cookie", "authorization", "proxy-authorization"):
            continue
        if low in CACHE_HEADER_NAMES:
            signal = True
        elif low == "server" and PROXY_SERVER_RE.search(str(value or "")):
            signal = True
        # Cache/balancer headers already earn their own +20 bucket; counting
        # them again as generic X-* would double-score the same signal.
        if (
            low.startswith("x-") and low not in CACHE_HEADER_NAMES
            and not any(hint in low for hint in SENSITIVE_HEADER_HINT)
        ):
            custom.add(low)
    return custom, signal


def parse_stack_headers(headers: Any) -> frozenset:
    """Sanitized Server/Via/X-Cache values used as backend-stack fingerprints.

    Values are lowercased, digit runs are collapsed and everything is bounded:
    only the stable stack identity is compared, never a request id or IP.
    """
    result: Set[str] = set()
    if isinstance(headers, dict):
        pairs = headers.items()
    elif isinstance(headers, (list, tuple)):
        pairs = []
        for item in headers:
            if isinstance(item, dict):
                pairs.append((item.get("name", item.get("key", "")), item.get("value", "")))
            elif isinstance(item, (tuple, list)) and len(item) == 2:
                pairs.append((item[0], item[1]))
            elif isinstance(item, str) and ":" in item:
                pairs.append(item.split(":", 1))
    else:
        pairs = ()
    for name, value in pairs:
        low = str(name or "").strip().lower()
        if low not in STACK_HEADER_NAMES:
            continue
        normalized = STACK_VALUE_RE.sub("-", str(value or "").lower()).strip("-")
        normalized = STACK_DIGITS_RE.sub("*", normalized)[:48]
        if normalized:
            result.add(f"{low}:{normalized}")
    return frozenset(result)


def parse_raw(raw: Any) -> Tuple[str, str, str, Any]:
    """Parse a raw HTTP request for method/path/Host/header names; keep no values."""
    if not isinstance(raw, str) or not raw:
        return "", "", "", ()
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    request_line = lines[0].strip().split()
    method, path = "", ""
    if len(request_line) >= 2 and METHOD_RE.match(request_line[0]):
        method, path = request_line[0], request_line[1]
    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if not line.strip():
            break
        if ":" in line:
            name, value = line.split(":", 1)
            headers.append((name.strip(), value.strip()))
    host = next((value for name, value in headers if name.lower() == "host"), "")
    return method, path, host, tuple(headers)


def _first(mapping: Dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = mapping.get(key)
        if value not in (None, "", [], {}):
            return value
    return None


def normalize_record(item: Any) -> Optional[Observation]:
    """Reduce one Caido/HAR/unified record to sanitized, scorable fields."""
    if not isinstance(item, dict):
        return None
    request = item.get("request") if isinstance(item.get("request"), dict) else {}
    response = item.get("response") if isinstance(item.get("response"), dict) else {}
    source = request or item
    raw_method, raw_path, raw_host, raw_headers = parse_raw(
        _first(source, "raw", "raw_request") or _first(item, "raw", "raw_request")
    )
    method = str(_first(source, "method", "verb") or raw_method or "GET").upper()
    if not METHOD_RE.match(method):
        method = "GET"
    # "endpoint" is the field Katana emits for a full request URL.
    raw_url = _first(source, "url", "uri", "endpoint") or _first(item, "url", "uri", "endpoint")
    path = sanitize_path(_first(source, "path") or raw_url or raw_path)
    host = normalize_host(_first(source, "host", "hostname", "authority") or raw_host)
    if not host and isinstance(raw_url, str):
        try:
            host = normalize_host(urlsplit(raw_url).hostname)
        except ValueError:
            host = ""
    if not host or not path:
        return None
    # "status_code" is Katana's response field; the others are HAR/Caido.
    status_raw = _first(response, "statusCode", "status", "code", "status_code") or _first(
        item, "statusCode", "status", "code", "status_code"
    )
    try:
        status = int(status_raw) if status_raw is not None else None
    except (TypeError, ValueError):
        status = None
    custom, signal = parse_headers(_first(source, "headers", "header") or raw_headers)
    response_headers = _first(response, "headers", "header")
    response_custom, response_signal = parse_headers(response_headers)
    custom.update(response_custom)
    stack = parse_stack_headers(response_headers)
    return Observation(
        host, method, path, status, frozenset(custom), signal or response_signal, stack
    )


def iter_records(obj: Any, depth: int = 0) -> Iterator[Dict[str, Any]]:
    """Walk an arbitrary exported JSON tree and yield plausible request records."""
    if depth > 12:
        return
    if isinstance(obj, dict):
        if (
            "request" in obj or "raw" in obj or "raw_request" in obj
            or ("host" in obj and "path" in obj)
            or ("method" in obj and ("path" in obj or "url" in obj))
        ):
            yield obj
            return
        for value in obj.values():
            yield from iter_records(value, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for value in obj:
            yield from iter_records(value, depth + 1)


def iter_paths(paths: Iterable[str]) -> Iterator[Dict[str, Any]]:
    for path in paths:
        suffix = os.path.splitext(path)[1].lower()
        if os.path.isdir(path):
            for root, _dirs, files in os.walk(path):
                for name in sorted(files):
                    if os.path.splitext(name)[1].lower() in SUPPORTED_SUFFIXES:
                        yield from read_export(os.path.join(root, name))
            continue
        if suffix not in SUPPORTED_SUFFIXES:
            print(f"caido_ingest: skipped unsupported file {path}", file=sys.stderr)
            continue
        yield from read_export(path)


def read_export(path: str) -> Iterator[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        if path.lower().endswith(".jsonl"):
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    value = json.loads(line)
                except ValueError:
                    continue
                yield from iter_records(value)
            return
        try:
            value = json.load(handle)
        except ValueError as exc:
            raise IngestError(f"invalid JSON export {path}: {exc}") from exc
        yield from iter_records(value)


# ------------------------------------------------------------- scoring / dedup


def score_route(path: str, statuses: Set[int], headers: Set[str], proxy_header: bool) -> int:
    score = 0
    if HIGH_PATH_RE.search(path) or any(code in (401, 403) for code in statuses):
        score += 40
    if MID_PATH_RE.search(path):
        score += 30
    if proxy_header or any(name in CACHE_HEADER_NAMES for name in headers):
        score += 20
    if any(name.startswith("x-") for name in headers):
        score += 10
    return min(score, 100)


# ------------------------------------------------------- spectral route graph
#
# Routes are nodes; edge weight is a deterministic Jaccard similarity of their
# sanitized profile (header names, status classes, path tokens -- never values).
# Spectral bisection of the normalised Laplacian L_sym = I - D^-1/2 W D^-1/2
# puts near-boundary routes (small |Fiedler component|) on the cut between two
# header/response stacks. Those junctions get +25: they are where different
# microservices meet and where confused-deputy / cache-key bugs tend to live.

SPECTRAL_MAX_ROUTES = 256
SPECTRAL_ITERATIONS = 400
SPECTRAL_MIN_EDGE = 0.12


def path_tokens(path: str) -> Set[str]:
    return {part for part in re.split(r"[^a-z0-9]+", path.lower()) if len(part) >= 2}


def route_profile(route: Dict[str, Any]) -> Set[str]:
    profile: Set[str] = set()
    for name in route.get("gadget_headers") or []:
        # The full header-name set (including Server/Via/X-Cache) is part of
        # the graph profile; values are added separately below.
        profile.add("h:" + str(name).lower())
    # Server / Via / X-Cache values fingerprint the backend stack.
    for value in route.get("response_stack") or []:
        profile.add("w:" + str(value).lower())
    for status in route.get("statuses") or []:
        profile.add(f"s:{int(status) // 100}xx")
    if not any(feature.startswith("s:") for feature in profile):
        profile.add("s:0xx")
    for token in path_tokens(str(route.get("path", ""))):
        profile.add("p:" + token)
    return profile


def route_similarity(left: Set[str], right: Set[str]) -> float:
    union = left | right
    if not union:
        return 0.0
    return len(left & right) / len(union)


def _graph_connected(weights: List[List[float]]) -> bool:
    seen = {0}
    queue = deque([0])
    while queue:
        node = queue.popleft()
        for other, weight in enumerate(weights[node]):
            if weight > 0 and other not in seen:
                seen.add(other)
                queue.append(other)
    return len(seen) == len(weights)


def spectral_boundaries(routes: Sequence[Dict[str, Any]]) -> Tuple[List[int], Set[int], float]:
    """Return (cluster labels, boundary indices, Fiedler eigenvalue of M).

    M = D^-1/2 W D^-1/2, so its second-largest eigenvector is the Fiedler
    vector of L_sym. Power iteration is deflated against the constant vector
    (eigenvalue 1 of a connected graph); no external numpy dependency.
    """
    count = len(routes)
    if count < 3:
        return [0] * count, set(), 0.0

    profiles = [route_profile(route) for route in routes]
    weights = [[0.0] * count for _ in range(count)]
    for i in range(count):
        weights[i][i] = 1.0
        for j in range(i + 1, count):
            score = route_similarity(profiles[i], profiles[j])
            if score >= SPECTRAL_MIN_EDGE:
                weights[i][j] = weights[j][i] = score
    if not _graph_connected(weights):
        return [0] * count, set(), 0.0

    degree = [sum(row) for row in weights]
    inv_sqrt = [1.0 / math.sqrt(value) for value in degree]
    norm = math.sqrt(sum(degree))
    constant = [math.sqrt(value) / norm for value in degree]

    # Deterministic seed: highest-degree node, projected off the constant vector.
    seed = max(range(count), key=lambda i: (degree[i], -i))
    vector = [1.0 if i == seed else 0.0 for i in range(count)]
    projection = sum(vector[i] * constant[i] for i in range(count))
    vector = [value - projection * ref for value, ref in zip(vector, constant)]
    length = math.sqrt(sum(value * value for value in vector))
    if length < 1e-12:
        return [0] * count, set(), 0.0
    vector = [value / length for value in vector]

    eigenvalue = 0.0
    for _ in range(SPECTRAL_ITERATIONS):
        product = [
            sum(weights[i][j] * inv_sqrt[i] * inv_sqrt[j] * vector[j] for j in range(count))
            for i in range(count)
        ]
        projection = sum(product[i] * constant[i] for i in range(count))
        candidate = [value - projection * ref for value, ref in zip(product, constant)]
        length = math.sqrt(sum(value * value for value in candidate))
        if length < 1e-12:
            break
        candidate = [value / length for value in candidate]
        delta = math.sqrt(sum((a - b) ** 2 for a, b in zip(candidate, vector)))
        vector = candidate
        if delta < 1e-12:
            break

    eigenvalue = sum(
        vector[i] * sum(weights[i][j] * inv_sqrt[i] * inv_sqrt[j] * vector[j] for j in range(count))
        for i in range(count)
    )
    labels = [0 if value >= 0 else 1 for value in vector]
    distinct_hosts = len({str(route.get("host", "")) for route in routes})
    if len(set(labels)) < 2 or distinct_hosts < 2:
        return labels, set(), eigenvalue

    # A junction is a node whose weighted affinity to the *other* side of the
    # cut is at least as large as its affinity to its own side. In a star-shaped
    # cut the bridge has the largest |Fiedler| component; using |v| instead of
    # cross-cluster affinity would mark its leaves, not the bridge itself.
    boundary: Set[int] = set()
    for i in range(count):
        same = 0.0
        cross = 0.0
        for j in range(count):
            if i == j or weights[i][j] <= 0:
                continue
            if labels[j] == labels[i]:
                same += weights[i][j]
            else:
                cross += weights[i][j]
        if cross > 0 and cross >= same:
            boundary.add(i)
    return labels, boundary, eigenvalue


# ----------------------------------------------- SyGuS token synthesis / taint

MAX_SYNTH_RECORDS = 2000
MAX_SYNTH_FIELDS = 20000
MAX_SYNTH_SEQUENCES = 64
TOKEN_RE = re.compile(r"(?i)(?:bearer\s+)?([A-Za-z0-9._~+/=-]{8,})")
COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
CLAIM_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,31}$")


@dataclass(frozen=True)
class _Field:
    """One taint node: a field in a response or a later request."""

    route: str
    side: str
    field: str
    value: str
    index: int


@dataclass(frozen=True)
class _TaintEdge:
    """A proven data flow source -> sink with the synthesized program."""

    source: _Field
    sink: _Field
    ops: Tuple[str, ...]
    confidence: float


def _record_context(raw: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any], Tuple[Tuple[str, str], ...]]:
    request = raw.get("request") if isinstance(raw.get("request"), dict) else {}
    source = request or raw
    raw_method, raw_path, raw_host, raw_headers = parse_raw(
        _first(source, "raw", "raw_request") or _first(raw, "raw", "raw_request")
    )
    del raw_method
    url = _first(source, "url", "uri") or _first(raw, "url", "uri")
    raw_value = _first(source, "path") or _first(raw, "path") or url or _first(raw, "url") or raw_path
    url = url or _first(raw, "url", "uri")
    host = normalize_host(_first(source, "host", "hostname", "authority") or _first(raw, "host", "hostname", "authority") or raw_host)
    if not host and isinstance(url, str):
        try:
            host = normalize_host(urlsplit(url).hostname)
        except ValueError:
            host = ""
    return host, group_path(sanitize_path(raw_value)) or "/", source, tuple(raw_headers)


def _header_items(section: Any) -> List[Tuple[str, str]]:
    if isinstance(section, dict):
        return [(str(name), str(value)) for name, value in section.items()]
    items: List[Tuple[str, str]] = []
    if isinstance(section, (list, tuple)):
        for item in section:
            if isinstance(item, dict):
                name = _first(item, "name", "key", "header")
                value = _first(item, "value", "val", "content")
                if name is not None:
                    items.append((str(name), str(value or "")))
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                items.append((str(item[0]), str(item[1])))
    return items


def _cookies(text: str) -> Iterator[Tuple[str, str]]:
    for chunk in str(text or "").split(";"):
        if "=" not in chunk:
            continue
        name, value = chunk.split("=", 1)
        name = name.strip()
        value = value.strip()
        if COOKIE_NAME_RE.match(name) and value:
            yield name, value


def _body_pairs(body: Any, prefix: str = "$", depth: int = 0) -> Iterator[Tuple[str, str]]:
    if depth > 8:
        return
    if isinstance(body, str):
        try:
            parsed = json.loads(body)
        except (TypeError, ValueError):
            yield prefix, body
        else:
            yield from _body_pairs(parsed, prefix, depth + 1)
    elif isinstance(body, dict):
        for key in sorted(body, key=str):
            yield from _body_pairs(body[key], prefix + "." + str(key), depth + 1)
    elif isinstance(body, (list, tuple)):
        for index, value in enumerate(body[:20]):
            yield from _body_pairs(value, prefix + f"[{index}]", depth + 1)
    elif isinstance(body, (int, float)) and prefix != "$":
        yield prefix, str(body)


def _fields_for_record(
    raw: Dict[str, Any], index: int, scope: Scope, stats: Counter
) -> List[_Field]:
    host, route, source, raw_headers = _record_context(raw)
    if not scope.allows(host):
        stats["out_of_scope"] += 1
        return []
    fields: List[_Field] = []

    def add(side: str, field: str, value: Any) -> None:
        if len(fields) >= MAX_SYNTH_FIELDS:
            stats["field_limit"] += 1
            return
        text = value if isinstance(value, str) else str(value)
        if 4 <= len(text) <= 4096:
            fields.append(_Field(route, side, field, text, index))

    response = raw.get("response") if isinstance(raw.get("response"), dict) else {}

    for name, value in _header_items(_first(source, "headers", "header") or raw_headers):
        lowered = name.lower()
        add("request", f"header:{name}", value)
        if lowered == "cookie":
            for cookie, cookie_value in _cookies(value):
                add("request", f"cookie:{cookie}", cookie_value)
    request_body = _first(source, "body", "postData", "data", "params")
    for path, value in _body_pairs(request_body):
        add("request", f"json_path:{path}", value)
    raw_value = _first(source, "path") or _first(source, "url") or ""
    query = urlsplit(str(raw_value)).query if "://" in str(raw_value) else str(raw_value).split("?", 1)[-1] if "?" in str(raw_value) else ""
    for part in query.split("&"):
        if "=" in part:
            name, value = part.split("=", 1)
            add("request", f"query:{name}", value)

    response_body = _first(response, "body", "content", "payload")
    if isinstance(response_body, dict):
        nested = _first(response_body, "text", "raw", "body", "content")
        pairs = list(_body_pairs(response_body))
        if nested is not None and all(path == "$" for path, _ in pairs):
            pairs = list(_body_pairs(nested))
    else:
        pairs = list(_body_pairs(response_body))
    for path, value in pairs:
        add("response", f"json_path:{path}", value)
    for name, value in _header_items(_first(response, "headers", "header")):
        lowered = name.lower()
        add("response", f"header:{name}", value)
        if lowered == "set-cookie":
            for cookie, cookie_value in _cookies(value):
                add("response", f"cookie:{cookie}", cookie_value)
    return fields


def _target_for(field: str) -> Optional[str]:
    lowered = field.lower()
    if "refresh" in lowered and "token" in lowered:
        return "refresh_token"
    if "csrf" in lowered or "xsrf" in lowered:
        return "csrf"
    if "authorization" in lowered or "bearer" in lowered:
        return "access_token"
    if "access" in lowered and "token" in lowered:
        return "access_token"
    return None


def _safe_literal(value: str) -> Optional[str]:
    if len(value) > 32:
        return None
    lowered = value.lower()
    if any(hint in lowered for hint in SENSITIVE_HEADER_HINT if hint != "bearer"):
        return None
    if len(value) >= 12 and TOKEN_RE.fullmatch(value):
        return None
    return value


def _derive_concat(source: str, sink: str) -> Tuple[Optional[str], Optional[str]]:
    if sink == source or not source:
        return None, None
    if sink.startswith(source):
        prefix, suffix = "", sink[len(source):]
    elif sink.endswith(source):
        prefix, suffix = sink[:-len(source)], ""
    else:
        return None, None
    safe_prefix = _safe_literal(prefix)
    safe_suffix = _safe_literal(suffix)
    if safe_prefix is None or safe_suffix is None:
        return None, None
    return safe_prefix, safe_suffix


def _jwt_payload(value: str) -> Optional[Dict[str, Any]]:
    parts = value.split(".")
    if len(parts) < 2:
        return None
    segment = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
    try:
        decoded = base64.urlsafe_b64decode(segment.encode("ascii"))
        payload = json.loads(decoded.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, TypeError):
        return None
    return payload if isinstance(payload, dict) else None


def _apply_op(value: str, op: str) -> Optional[str]:
    if op == "json_path":
        return value
    if op == "regex(token)":
        match = TOKEN_RE.search(value)
        return match.group(1) if match else value
    if op.startswith("cookie(name="):
        name = op[len("cookie(name="):-1]
        match = re.search(r"(?:^|;\s*)" + re.escape(name) + r"=([^;]+)", value)
        return match.group(1).strip() if match else value
    if op == "base64_decode":
        padded = value + "=" * ((4 - len(value) % 4) % 4)
        for decode in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                text = decode(padded.encode("ascii")).decode("utf-8")
            except (ValueError, UnicodeDecodeError, TypeError):
                continue
            if text.isprintable():
                return text
        return None
    if op == "base64_encode":
        return base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii")
    if op == "url_encode":
        return quote(value, safe="")
    if op.startswith("jwt_claim("):
        payload = _jwt_payload(value)
        if payload is None:
            return None
        claim = payload.get(op[len("jwt_claim("):-1])
        return None if claim is None else str(claim)
    if op.startswith("concat("):
        body = op[len("concat("):-1]
        prefix = ""
        suffix = ""
        for item in body.split(",", 1):
            if item.startswith("prefix="):
                prefix = item[len("prefix="):]
            elif item.startswith("suffix="):
                suffix = item[len("suffix="):]
        return prefix + value + suffix
    return None


def _candidate_ops(source_field: str, source: str, sink: str) -> List[Tuple[str, ...]]:
    base: Tuple[str, ...] = ("json_path",) if source_field.startswith("json_path:") else ()
    steps: List[str] = []

    def add(op: str) -> None:
        if op not in steps:
            steps.append(op)

    add("regex(token)")
    add("base64_decode")
    add("base64_encode")
    add("url_encode")
    payload = _jwt_payload(source)
    if payload is not None:
        for claim in ("sub", "id", "user_id", "email", "role", "scope") + tuple(sorted(payload)):
            if CLAIM_NAME_RE.match(str(claim)):
                add(f"jwt_claim({claim})")
    if "set-cookie" in source_field.lower():
        for name, _ in _cookies(source):
            add(f"cookie(name={name})")
    prefix, suffix = _derive_concat(source, sink)
    if prefix is not None and suffix is not None:
        add(f"concat(prefix={prefix},suffix={suffix})")

    sequences: List[Tuple[str, ...]] = []

    def emit(step_seq: Tuple[str, ...]) -> None:
        full = base + step_seq
        if full not in sequences and len(sequences) < MAX_SYNTH_SEQUENCES:
            sequences.append(full)

    emit(())
    for step in steps:
        emit((step,))
    for first in steps:
        for second in steps:
            emit((first, second))
    return sequences


def _confidence(target: str, edge: _TaintEdge) -> float:
    score = 0.45
    if _target_for(edge.source.field) == target:
        score += 0.20
    if _target_for(edge.sink.field) == target:
        score += 0.20
    if any(op != "json_path" for op in edge.ops):
        score += 0.05
    return round(min(score, 0.95), 3)


def synthesize_token_extractors(
    records: Iterable[Any], scope: Scope
) -> Tuple[List[Dict[str, Any]], Counter]:
    """Synthesize declarative token rules from a response -> request taint hypergraph.

    Only field names, routes and safe syntactic scaffolds are emitted; credential
    values stay in memory for matching and are never written to the rule set.
    """
    stats: Counter = Counter()
    fields: List[_Field] = []
    for index, raw in enumerate(records):
        if index >= MAX_SYNTH_RECORDS:
            stats["record_limit"] += 1
            break
        fields.extend(_fields_for_record(raw, index, scope, stats))
    stats["taint_nodes"] = len(fields)

    rules: Dict[str, Dict[str, Any]] = {}
    for source in fields:
        if source.side != "response":
            continue
        for sink in fields:
            if sink.side != "request" or sink.index <= source.index:
                continue
            target = _target_for(source.field) or _target_for(sink.field)
            if target is None:
                continue
            stats["candidate_pairs"] += 1
            programs: List[Tuple[int, int, Tuple[str, ...]]] = []
            for ops in _candidate_ops(source.field, source.value, sink.value):
                value: Optional[str] = source.value
                changes = 0
                valid = True
                for op in ops:
                    nxt = _apply_op(value, op)
                    if nxt is None:
                        valid = False
                        break
                    if nxt != value:
                        changes += 1
                    value = nxt
                if not valid:
                    continue
                matched = value == sink.value
                if not matched:
                    left = TOKEN_RE.search(value)
                    right = TOKEN_RE.search(sink.value)
                    matched = bool(left and right and left.group(1) == right.group(1))
                if not matched:
                    continue
                if source.value == sink.value and changes > 0:
                    continue  # the identity program already explains this flow
                programs.append((len(ops), changes, ops))
            programs.sort(key=lambda item: (item[0], item[1], item[2]))
            for _length, _changes, ops in programs[:3]:
                edge = _TaintEdge(source, sink, ops, 0.0)
                edge = _TaintEdge(source, sink, ops, _confidence(target, edge))
                stats["hyperedges"] += 1
                key = json.dumps([
                    target, source.route, source.field, sink.route, sink.field, list(ops)
                ], sort_keys=True)
                existing = rules.get(key)
                if existing is None:
                    rules[key] = {
                        "target": target,
                        "source": {"route": source.route, "side": "response", "field": source.field},
                        "sink": {"route": sink.route, "side": "request", "field": sink.field},
                        "ops": list(ops),
                        "confidence": edge.confidence,
                        "witnesses": 1,
                    }
                else:
                    existing["witnesses"] += 1
                    existing["confidence"] = max(existing["confidence"], edge.confidence)

    ordered = sorted(
        rules.values(),
        key=lambda rule: (-rule["confidence"], rule["target"], rule["source"]["route"], rule["sink"]["route"]),
    )
    stats["rules"] = len(ordered)
    return ordered, stats


def ingest_records(records: Iterable[Any], scope: Scope) -> Tuple[List[Dict[str, Any]], Counter]:
    stats: Counter = Counter()
    groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for raw in records:
        obs = normalize_record(raw)
        if obs is None:
            stats["malformed"] += 1
            continue
        if not scope.allows(obs.host):
            stats["out_of_scope"] += 1
            continue
        if is_noise(obs.method, obs.path):
            stats["noise"] += 1
            continue
        key = (obs.host, group_path(obs.path))
        group = groups.setdefault(
        key,
        {"entries": [], "statuses": set(), "headers": set(), "stack": set(), "proxy": False},
    )
        group["entries"].append((obs.method, obs.path))
        if obs.status is not None:
            group["statuses"].add(obs.status)
        group["headers"].update(obs.custom_headers)
        group["stack"].update(obs.response_stack)
        group["proxy"] = group["proxy"] or obs.proxy_header
        stats["accepted"] += 1

    routes: List[Dict[str, Any]] = []
    for (host, key), group in groups.items():
        # Deterministic representative: a real GET path first, then lexicographic.
        method, path = sorted(group["entries"], key=lambda entry: (entry[0] != "GET", entry[1]))[0]
        headers = set(group["headers"])
        routes.append({
            "host": host,
            "method": method,
            "path": path,
            "score": score_route(path, group["statuses"], headers, group["proxy"]),
            "statuses": sorted(group["statuses"]),
            "gadget_headers": sorted(headers),
            "response_stack": sorted(group["stack"]),
            "group_key": key,
        })
    routes.sort(key=lambda route: (-route["score"], route["host"], route["path"]))
    if len(routes) <= SPECTRAL_MAX_ROUTES:
        labels, boundary, eigenvalue = spectral_boundaries(routes)
        for index, route in enumerate(routes):
            route["cluster"] = labels[index]
            route["boundary"] = index in boundary
            if index in boundary:
                route["score"] = min(100, route["score"] + 25)
        stats["spectral_clusters"] = len(set(labels))
        stats["spectral_boundaries"] = len(boundary)
        stats["spectral_fiedler"] = round(eigenvalue, 6)
    else:
        for route in routes:
            route["cluster"] = -1
            route["boundary"] = False
        stats["spectral_skipped"] = len(routes)
    routes.sort(key=lambda route: (-route["score"], route["host"], route["path"]))
    stats["unique_routes"] = len(routes)
    return routes, stats


def ingest_paths(paths: Iterable[str], scope: Scope) -> Tuple[List[Dict[str, Any]], Counter]:
    return ingest_records(iter_paths(paths), scope)


# ------------------------------------------------------------- live mode (opt-in)


def load_caido_pat(env_file: str = DEFAULT_ENV_FILE) -> str:
    """CAIDO_PAT from env, else from a simple KEY=VALUE runs/.env file."""
    pat = os.environ.get("CAIDO_PAT", "").strip()
    if pat:
        return pat
    try:
        with open(env_file, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                if key.strip() == "CAIDO_PAT":
                    return value.strip().strip("\"'")
    except OSError:
        pass
    return ""


def fetch_live_records(client: Any, httpql: str = "", page_size: int = 100, max_pages: int = 50) -> Iterator[Dict[str, Any]]:
    """Paginated local GraphQL read. `client` is injectable for offline tests."""
    after: Optional[str] = None
    seen_cursors: Set[str] = set()
    used_fallback = False
    for _ in range(max(1, max_pages)):
        variables = {"httpql": httpql, "first": max(1, page_size), "after": after}
        query = LIVE_FALLBACK_QUERY if used_fallback else LIVE_QUERY
        try:
            data = client.graphql(query, variables)
        except Exception:
            if used_fallback:
                raise
            used_fallback = True
            continue
        connection = (
            data.get("requestsByHTTPQL") or data.get("search") or data.get("requests") or {}
        )
        if isinstance(connection, dict):
            nodes = connection.get("nodes") or []
            page_info = connection.get("pageInfo") or {}
        else:
            nodes = connection if isinstance(connection, list) else []
            page_info = {}
        if not nodes and not used_fallback:
            used_fallback = True
            continue
        for node in nodes:
            if isinstance(node, dict):
                yield node
        cursor = page_info.get("endCursor")
        if not page_info.get("hasNextPage") or not cursor or cursor in seen_cursors:
            break
        seen_cursors.add(str(cursor))
        after = cursor


# ------------------------------------------------------------------- output cfg


def build_daemon_config(template: str, output: str, routes: Sequence[Dict[str, Any]]) -> str:
    """Write a fresh runnable config from the safe template; never touch daemon.json."""
    target = os.path.abspath(output)
    if target == os.path.abspath(PROTECTED_DAEMON_CONFIG):
        raise IngestError("refusing to overwrite the live runs/active/daemon.json")
    try:
        with open(template, "r", encoding="utf-8") as handle:
            cfg = json.load(handle)
    except (OSError, ValueError) as exc:
        raise IngestError(f"cannot read template {template}: {exc}") from exc
    full_auto = cfg.setdefault("full_auto", {})
    full_auto["routes"] = [
        {"addr": f"{route['host']}:443", "host": route["host"], "path": route["path"]}
        for route in routes
    ]
    discovered = sorted({name for route in routes for name in route["gadget_headers"]})
    existing = list(full_auto.get("gadget_headers") or [])
    merged: List[str] = []
    lowered: Set[str] = set()
    for name in existing + discovered:
        key = name.lower()
        if key not in lowered:
            lowered.add(key)
            merged.append(name)
    full_auto["gadget_headers"] = merged
    out_dir = os.path.dirname(target) or "."
    inside_repo = os.path.commonpath([os.path.abspath(out_dir), REPO_ROOT]) == REPO_ROOT
    transport = os.path.join(REPO_ROOT, "runs", "active", "config.json")
    pool = os.path.join(REPO_ROOT, "proxies_new.txt")
    cfg["omnislash_config"] = "config.json" if inside_repo else transport
    cfg["proxies"] = os.path.relpath(pool, out_dir) if inside_repo else pool
    cfg["log_file"] = "active-ingested.jsonl"
    cfg["control_addr"] = "127.0.0.1:7780"  # no clash with the running daemon's 7778
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(cfg, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return target


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("-i", "--input", action="append", default=[], help="export .json/.har/.jsonl file or directory (repeatable)")
    parser.add_argument("--output", default=DEFAULT_OUTPUT, help="new daemon config (default: runs/active/daemon.ingested.json)")
    parser.add_argument("--scope", default=DEFAULT_SCOPE, help="transport config with scope.allow_hosts (read-only)")
    parser.add_argument("--template", default=DEFAULT_TEMPLATE, help="authorization-safe template config")
    parser.add_argument("--max-routes", type=int, default=0, help="0 = keep every unique route")
    parser.add_argument("--live", action="store_true", help="EXPLICIT opt-in: read requests from local Caido GraphQL")
    parser.add_argument("--url", default=os.environ.get("CAIDO_URL", "http://127.0.0.1:8080/graphql"))
    parser.add_argument("--httpql", default="", help="HTTPQL filter for --live")
    parser.add_argument("--page-size", type=int, default=100)
    parser.add_argument("--max-pages", type=int, default=50)
    parser.add_argument("--env-file", default=DEFAULT_ENV_FILE, help="fallback source of CAIDO_PAT")
    parser.add_argument("--expand-routes", action="store_true",
                        help="expand the map from local JS/HTML/OpenAPI/GraphQL snapshots (offline)")
    parser.add_argument("--expander-input", action="append", default=[],
                        help="snapshot for --expand-routes (repeatable; no network)")
    parser.add_argument("--max-expanded-routes", type=int, default=50,
                        help="wide config size after spectral ranking (30-50 recommended)")
    args = parser.parse_args(argv)

    expansion: Dict[str, Any] = {}
    try:
        scope = load_scope(args.scope)
        if args.live:
            pat = load_caido_pat(args.env_file)
            if not pat:
                parser.error("--live requires CAIDO_PAT in env or in --env-file (token is never printed)")
            try:
                from caido_client import CaidoClient
            except ImportError:  # imported as osint.caido_ingest from repo root
                from osint.caido_client import CaidoClient
            client = CaidoClient(url=args.url, pat=pat)
            records: Iterable[Any] = fetch_live_records(client, args.httpql, args.page_size, args.max_pages)
        else:
            if not args.input:
                parser.error("offline mode requires --input (or use --live explicitly)")
            records = iter_paths(args.input)
        # One-shot generators feed both the route map and the taint synthesizer.
        materialized = list(records)
        routes, stats = ingest_records(materialized, scope)
        extractors, synth_stats = synthesize_token_extractors(materialized, scope)
        for key, value in synth_stats.items():
            stats[f"token_synth_{key}"] = value
        if args.max_routes > 0:
            routes = routes[: args.max_routes]
        if args.expand_routes:
            if not args.expander_input:
                parser.error("--expand-routes requires at least one --expander-input")
            try:
                from route_expander import expand_routes
            except ImportError:  # imported as osint.caido_ingest from repo root
                from osint.route_expander import expand_routes
            routes, expansion = expand_routes(
                args.expander_input, scope, base_routes=routes, limit=args.max_expanded_routes
            )
        written = build_daemon_config(args.template, args.output, routes)
    except IngestError as exc:
        print(f"caido_ingest: {exc}", file=sys.stderr)
        return 2

    report = {
        "output": written,
        "routes": len(routes),
        "stats": dict(stats),
        "route_expansion": expansion,
        "token_extractors": extractors,
        "top_routes": [
            {"host": r["host"], "path": r["path"], "score": r["score"], "statuses": r["statuses"]}
            for r in routes[:10]
        ],
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
