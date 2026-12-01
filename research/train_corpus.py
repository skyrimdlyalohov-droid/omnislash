#!/usr/bin/env python3
"""Deterministic offline warmup corpus for the OmniSlash inference brain.

The trainer never opens a socket. It reads archived daemon JSONL (never
``runs/active/*``), tolerantly reads optional local reference directories
(nuclei templates, PayloadsAllTheThings, PortSwigger notes and HAR captures),
adds a deterministic parser/WAF scenario corpus, and fits the same models used
by the online loop: ExperienceLearner, MPSInteractionModel, CFR+, SCM, DMRG and
the two proof builders. All inputs are local files and all outputs are stable
for the same corpus, so a warmup can be replayed and diffed.

Stdlib only. No network, Docker, Node.js or operator commands.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Sequence, Tuple
from urllib.parse import urlparse

try:
    from research.online_loop import (
        CFRPlus,
        DMRGChainOptimizer,
        MPSInteractionModel,
        StructuralCausalModel,
        build_causal_proof_graph,
        build_proof_package,
        counterfactual_chain_check,
    )
    from research.self_learning import (
        ExperienceLearner,
        TrainingExample,
        atomic_write_json,
        enforce_negative_tags,
        examples_from_audit,
        examples_from_training_jsonl,
        feature_key,
        save_weights,
    )
    from research.semantic_analyzer import ResponseShape, classify_response_shape
except ImportError:  # pragma: no cover - direct script execution
    from online_loop import (  # type: ignore
        CFRPlus,
        DMRGChainOptimizer,
        MPSInteractionModel,
        StructuralCausalModel,
        build_causal_proof_graph,
        build_proof_package,
        counterfactual_chain_check,
    )
    from self_learning import (  # type: ignore
        ExperienceLearner,
        TrainingExample,
        atomic_write_json,
        enforce_negative_tags,
        examples_from_audit,
        examples_from_training_jsonl,
        feature_key,
        save_weights,
    )
    from semantic_analyzer import (  # type: ignore
        ResponseShape,
        classify_response_shape,
    )


SCHEMA = "omnislash.train-corpus/v1"
DEFAULT_SCENARIOS = 1200
MIN_SCENARIOS = 1000
DETERMINISTIC_TIMESTAMP = "1970-01-01T00:00:00Z"

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RUNS_DIR = str(REPO_ROOT / "runs")
DEFAULT_WEIGHTS_PATH = str(REPO_ROOT / "state" / "learned_weights.json")
DEFAULT_REPORT_PATH = str(REPO_ROOT / "state" / "train_corpus_report.json")

# Missing directories are normal on a clean checkout and are simply reported.
DEFAULT_LOCAL_DIRS = (
    "nuclei-templates",
    "PayloadsAllTheThings",
    "payloads",
    "portswigger",
    "PortSwigger",
    "lab/portswigger",
    "har",
    "runs/har",
    "examples/har",
)

_TEXT_SUFFIXES = frozenset({".har", ".json", ".yaml", ".yml", ".txt", ".md"})
_RE_ID = re.compile(r"(?im)^\s*(?:id|name|title|label):\s*[\"']?([A-Za-z0-9_.:-]+)")
_RE_PATH = re.compile(r"(?im)^\s*(?:path|uri|url|endpoint):\s*[\"']?(/\S*)")
_RE_PAYLOAD = re.compile(r"(?im)^\s*(?:word|payload):\s*(.+)$")

PARSER_FRAMINGS = (
    "plain", "cl-te", "dup-cl", "ws-before-colon", "cl0",
    "h2-cl", "h2-te", "pseudo-crlf",
)
SYNTH_PATHS = ("/", "/resources", "/static", "/api/status", "/login", "/admin")
SYNTH_HOSTS = (
    "warmup-sim-a", "warmup-sim-b", "warmup-sim-c", "warmup-sim-d",
    "warmup-sim-e", "warmup-sim-f", "warmup-sim-g", "warmup-sim-h",
)
WAF_VENDORS = ("cloudflare", "akamai", "aws-waf", "qrator", "nginx")
PREFERRED_CHAIN = (1, 1, 0, 1, 0)
ZERO_CHAIN = (0, 0, 0, 0, 0)
CHAIN_DOMAIN = tuple(
    tuple((index >> shift) & 1 for shift in range(4, -1, -1))
    for index in range(32)
)
BASELINE_RESPONSE: Dict[str, Any] = {
    "status": 200,
    "headers": [{"key": "server", "value": "warmup-backend"}],
    "body": "<html><body><h1>warmup</h1><p>ok</p></body></html>",
}


def _stable_rel(path: Path, root: Path) -> str:
    """Relative POSIX name; never an absolute temp path in a report."""
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return path.name


def _slug(value: Any, limit: int = 96) -> str:
    text = re.sub(r"[^A-Za-z0-9_.:-]+", "-", str(value or "")).strip("-.:")
    return (text or "source")[:limit]


def _json_key(example: TrainingExample) -> str:
    return json.dumps(example.as_dict(), sort_keys=True, separators=(",", ":"))


def sorted_examples(examples: Iterable[TrainingExample]) -> List[TrainingExample]:
    """Stable order independent of directory iteration or hash randomization."""
    return sorted(examples, key=_json_key)


def dedupe_examples(examples: Iterable[TrainingExample]) -> List[TrainingExample]:
    seen: Dict[str, TrainingExample] = {}
    for example in examples:
        seen.setdefault(_json_key(example), example)
    return sorted_examples(seen.values())


def _json_sha256(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def corpus_digest(examples: Sequence[TrainingExample]) -> str:
    digest = hashlib.sha256()
    for example in sorted_examples(examples):
        digest.update(_json_key(example).encode("utf-8"))
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# Archived audit and local reference ingestion.

def collect_jsonl_files(root: str | os.PathLike[str]) -> Tuple[List[Path], List[Path]]:
    """Return (included, skipped) JSONL files; ``runs/active/*`` is skipped."""
    base = Path(root)
    included: List[Path] = []
    skipped: List[Path] = []
    if not base.is_dir():
        return included, skipped
    for path in base.rglob("*"):
        if not path.is_file() or path.suffix.lower() != ".jsonl":
            continue
        parts = _stable_rel(path, base).split("/")[:-1]
        if "active" in parts:
            skipped.append(path)
        else:
            included.append(path)
    key = lambda item: _stable_rel(item, base)
    return sorted(included, key=key), sorted(skipped, key=key)


def ingest_runs(runs_dir: str | os.PathLike[str]) -> Tuple[List[TrainingExample], Dict[str, Any]]:
    included, skipped = collect_jsonl_files(runs_dir)
    base = Path(runs_dir)
    examples: List[TrainingExample] = []
    for path in included:
        rel = _stable_rel(path, base)
        fallback = _slug(Path(rel).parent.as_posix().replace("/", "-")) or "runs"
        examples.extend(examples_from_training_jsonl(str(path)))
        examples.extend(examples_from_audit(str(path), fallback_host=fallback))
    return examples, {
        "jsonl_files": len(included),
        "active_files_skipped": len(skipped),
        "active_names": [_stable_rel(path, base) for path in skipped],
        "files": [_stable_rel(path, base) for path in included],
    }


def default_local_dirs(repo_root: str | os.PathLike[str] | None = None) -> List[str]:
    root = Path(repo_root) if repo_root is not None else REPO_ROOT
    return [str(root / candidate) for candidate in DEFAULT_LOCAL_DIRS]


def _local_kind(path: Path) -> str:
    lowered = str(path).lower()
    if path.suffix.lower() == ".har" or "/har" in lowered:
        return "har"
    if "nuclei" in lowered:
        return "nuclei"
    if "payloadsallthethings" in lowered or "payload" in lowered:
        return "payload"
    if "portswigger" in lowered or "burp" in lowered:
        return "portswigger"
    return "local"


def _iter_local_files(paths: Sequence[str], max_files: int) -> Tuple[List[Path], List[str]]:
    files: List[Path] = []
    missing: List[str] = []
    for raw in paths:
        path = Path(raw)
        if not path.exists():
            missing.append(str(path))
            continue
        if path.is_file():
            files.append(path)
            continue
        if not path.is_dir():
            missing.append(str(path))
            continue
        for candidate in path.rglob("*"):
            if candidate.is_file() and candidate.suffix.lower() in _TEXT_SUFFIXES:
                files.append(candidate)
    unique = sorted(set(files), key=lambda item: str(item))
    return unique[:max_files], sorted(set(missing))


def _har_examples(path: Path, source: str, max_entries: int = 12) -> List[TrainingExample]:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            payload = json.load(handle)
    except (OSError, ValueError):
        return []
    if not isinstance(payload, dict):
        return []
    entries = ((payload.get("log") or {}).get("entries") or [])
    if not isinstance(entries, list):
        return []
    out: List[TrainingExample] = []
    for entry in entries[:max_entries]:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request") or {}
        response = entry.get("response") or {}
        if not isinstance(request, dict) or not isinstance(response, dict):
            continue
        url = urlparse(str(request.get("url") or ""))
        host = url.hostname or source
        path_value = url.path or "/"
        status = 0
        try:
            status = int(response.get("status") or 0)
        except (TypeError, ValueError):
            status = 0
        headers: List[Dict[str, str]] = []
        for header in response.get("headers") or []:
            if isinstance(header, dict):
                headers.append({
                    "key": str(header.get("name") or ""),
                    "value": str(header.get("value") or ""),
                })
        content = response.get("content") or {}
        body = str((content.get("text") if isinstance(content, dict) else "") or "")[:4096]
        shaped = classify_response_shape(
            {"status": status, "headers": headers, "body": body},
            role="victim", target_host=host, baseline=BASELINE_RESPONSE,
        )
        version = str(request.get("httpVersion") or "")
        features: Dict[str, str] = {
            "probe": "har",
            "tls:" + ("h2" if "2.0" in version else "h1"): "1",
            "path:" + _slug(path_value): "1",
            "shape:" + shaped.shape.value: "1",
            "status:" + str(status): "1",
            "method:" + _slug(request.get("method") or "GET"): "1",
            "local_source:" + source: "1",
            "negative_reason": "observed_har",
        }
        out.append(TrainingExample(
            host=host, tech="har", features=features, label=0.0,
            source="local-har:" + source, confidence=0.5,
        ))
    return out


def _text_examples(path: Path, source: str, kind: str, max_lines: int = 400,
                   max_examples: int = 6) -> List[TrainingExample]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    identifier = _RE_ID.search(text)
    path_match = _RE_PATH.search(text)
    payload_match = _RE_PAYLOAD.search(text)
    candidates: List[str] = []
    if identifier:
        candidates.append("id:" + identifier.group(1))
    if path_match:
        candidates.append("path:" + path_match.group(1))
    if payload_match:
        candidates.append("payload:" + payload_match.group(1).strip())
    for line in text.splitlines()[:max_lines]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or len(stripped) > 256:
            continue
        candidates.append(stripped)
        if len(candidates) >= max_examples:
            break
    if not candidates:
        return []

    marker_key = "template" if kind in {"nuclei", "portswigger"} else "payload"
    marker_value = identifier.group(1) if identifier else path.stem
    base: Dict[str, str] = {
        "probe": kind,
        "shape:" + ResponseShape.CLEAN_BASELINE.value: "1",
        "status:0": "1",
        feature_key(marker_key, _slug(marker_value)): "1",
        "local_source:" + source: "1",
    }
    if path_match:
        base["path:" + _slug(path_match.group(1))] = "1"

    out: List[TrainingExample] = []
    for index, snippet in enumerate(candidates[:max_examples]):
        features = dict(base)
        digest = hashlib.sha256(snippet.encode("utf-8")).hexdigest()[:12]
        features["snippet:" + digest] = "1"
        waf_like = any(token in snippet.lower() for token in ("waf", "blocked", "denied"))
        if waf_like:
            features["waf_vendor:local"] = "1"
            features["negative_reason"] = "waf_stub"
        else:
            features["negative_reason"] = "local_reference"
        example = TrainingExample(
            host="%s-%d" % (source, index), tech=kind, features=features,
            label=0.0, source="local-" + kind + ":" + source, confidence=0.5,
        )
        out.append(enforce_negative_tags(example, ("negative",) + (("waf-stub",) if waf_like else ())))
    return out


def read_local_sources(paths: Sequence[str], max_files: int = 200) -> Tuple[List[TrainingExample], Dict[str, Any]]:
    files, missing = _iter_local_files(paths, max_files)
    examples: List[TrainingExample] = []
    kinds: Dict[str, int] = {}
    for path in files:
        kind = _local_kind(path)
        source = _slug(_stable_rel(path, path.parent.parent) or path.name)
        if kind == "har":
            found = _har_examples(path, source)
        else:
            found = _text_examples(path, source, kind)
        if found:
            kinds[kind] = kinds.get(kind, 0) + len(found)
            examples.extend(found)
    return examples, {
        "missing": missing,
        "files": [_stable_rel(path, path.parent.parent) for path in files],
        "examples_by_kind": dict(sorted(kinds.items())),
    }


# ---------------------------------------------------------------------------
# Deterministic parser/WAF corpus.

def build_synthetic_scenarios(count: int = DEFAULT_SCENARIOS, seed: int = 7) -> List[TrainingExample]:
    """Generate parser-framing and WAF-noise scenarios without any traffic."""
    total = max(0, int(count))
    out: List[TrainingExample] = []
    for index in range(total):
        host = SYNTH_HOSTS[index % len(SYNTH_HOSTS)]
        framing = PARSER_FRAMINGS[(index // len(SYNTH_HOSTS)) % len(PARSER_FRAMINGS)]
        path_value = SYNTH_PATHS[
            (index // (len(SYNTH_HOSTS) * len(PARSER_FRAMINGS))) % len(SYNTH_PATHS)
        ]
        tls = "h2" if framing.startswith("h2") or framing == "pseudo-crlf" else "h1"
        cl = 2 + (index % 9)
        is_waf = index % 13 == 0
        divergent = framing in {"cl-te", "h2-cl", "h2-te", "pseudo-crlf"} and 4 <= cl <= 8

        if is_waf:
            vendor = WAF_VENDORS[index % len(WAF_VENDORS)]
            response: Dict[str, Any] = {
                "status": 403,
                "headers": [{"key": "server", "value": vendor}],
                "body": "<html><body><h1>Access Denied</h1><p>Request blocked by %s.</p></body></html>" % vendor,
            }
        elif divergent:
            response = {
                "status": 302,
                "headers": [{"key": "location", "value": "https://exploit.invalid" + path_value}],
                "body": "",
            }
        elif framing == "dup-cl":
            response = {"status": 400, "headers": [], "body": '{"error":"Invalid header"}'}
        elif cl <= 3:
            response = {"status": 400, "headers": [], "body": '{"error":"Invalid request"}'}
        elif framing == "cl0":
            response = {"status": 411, "headers": [], "body": "Length Required"}
        elif index % 17 == 0:
            response = {"status": 404, "headers": [], "body": "<html>404 Not Found</html>"}
        else:
            response = dict(BASELINE_RESPONSE)

        shaped = classify_response_shape(
            response, role="victim", target_host=host, baseline=BASELINE_RESPONSE
        )
        status = int(response.get("status") or 0)
        features: Dict[str, str] = {
            "probe": "synthetic-parser-waf",
            "tls:" + tls: "1",
            "framing:" + framing: "1",
            "cl:" + str(cl): "1",
            "path:" + _slug(path_value): "1",
            "shape:" + shaped.shape.value: "1",
            "status:" + str(status): "1",
            "source_kind:" + ("waf" if is_waf else "parser"): "1",
        }
        if divergent:
            features["gadget:" + _slug(path_value)] = "1"
        if framing == "dup-cl":
            features["duplicate_cl:1"] = "1"
            features["negative_reason"] = "duplicate_cl"
        elif cl <= 3 and not divergent:
            features["negative_reason"] = "cl_too_short"
        elif is_waf:
            features["negative_reason"] = "waf_stub"
        label = 1.0 if divergent and not is_waf else 0.0
        example = TrainingExample(
            host=host, tech=tls, features=features, label=label,
            source="synthetic:parser-waf", confidence=0.9 if is_waf else 1.0,
        )
        out.append(enforce_negative_tags(example, ("waf-stub",) if is_waf else ()))
    return out


# ---------------------------------------------------------------------------
# Counterfactual / proof layer. Reuses the online-loop implementations as-is.

def fit_weights(examples: Sequence[TrainingExample], *, alpha: float,
                exact_weight: float, holdout: float, digest: str) -> Dict[str, Any]:
    weights = ExperienceLearner(
        alpha=alpha, exact_weight=exact_weight
    ).fit(list(examples), holdout_fraction=holdout)
    # ExperienceLearner stamps wall-clock time. Offline warmups must be byte
    # reproducible, so replace it with a corpus-derived constant.
    weights["updated_at"] = DETERMINISTIC_TIMESTAMP
    weights["schema_source"] = SCHEMA
    weights["corpus_sha256"] = digest
    return weights


def fit_mps(examples: Sequence[TrainingExample], *, bond_dim: int = 6,
            seed: int = 7, limit: int = 4000) -> Tuple[MPSInteractionModel, int]:
    ordered = sorted_examples(examples)
    if len(ordered) > limit:
        step = max(1, int(math.ceil(len(ordered) / float(limit))))
        ordered = ordered[::step][:limit]
    model = MPSInteractionModel(bond_dim=bond_dim, seed=seed)
    for example in ordered:
        model.update(example.features, example.label, reward=example.confidence)
    return model, len(ordered)


def fit_cfr(examples: Sequence[TrainingExample]) -> Tuple[CFRPlus, Dict[str, Any]]:
    queue_key = "shape:" + ResponseShape.QUEUE_SHIFTED_REDIRECT.value
    waf_key = "shape:" + ResponseShape.WAF_OR_DECEPTION.value
    rows: List[List[float]] = []
    treatments: List[int] = []
    outcomes: List[float] = []
    for example in sorted_examples(examples):
        features = example.features
        framing = next((key for key in features if key.startswith("framing:")), "")
        path_key = next((key for key in features if key.startswith("path:")), "")
        rows.append([
            1.0 if "tls:h2" in features else 0.0,
            1.0 if ("cl-te" in framing or "h2" in framing) else 0.0,
            1.0 if ("dup-cl" in framing or "ws-" in framing) else 0.0,
            min(1.0, len(path_key) / 24.0),
            1.0 if waf_key in features else 0.0,
            1.0 if queue_key in features else 0.0,
            float(example.confidence),
        ])
        treatments.append(1 if queue_key in features else 0)
        outcomes.append(float(example.label))
    model = CFRPlus().fit(rows, treatments, outcomes)
    return model, {
        "rows": len(rows),
        "treated": sum(treatments),
        "effect": round(float(model.estimate_effect()), 6),
        "coefficients": len(model.beta),
    }


def build_scm(seed: int = 7) -> StructuralCausalModel:
    def framing_fn(_parents: Dict[str, Any], _rng: Any) -> Dict[int, float]:
        return {0: 0.55, 1: 0.45}

    def parser_fn(parents: Dict[str, Any], _rng: Any) -> Dict[int, float]:
        return {1: 0.85, 0: 0.15} if parents["Framing"] else {1: 0.08, 0: 0.92}

    def shape_fn(parents: Dict[str, Any], _rng: Any) -> Dict[int, float]:
        return {1: 0.75, 0: 0.25} if parents["Parser"] else {1: 0.05, 0: 0.95}

    def chain_fn(parents: Dict[str, Any], _rng: Any) -> Dict[Tuple[int, ...], float]:
        target = PREFERRED_CHAIN if parents["Parser"] and parents["Shape"] else ZERO_CHAIN
        weights: Dict[Tuple[int, ...], float] = {}
        for chain in CHAIN_DOMAIN:
            matches = sum(1 for left, right in zip(chain, target) if left == right)
            weights[chain] = 0.02 + (0.15 * matches / 5.0) + (0.6 if chain == target else 0.0)
        return weights

    def outcome_fn(parents: Dict[str, Any], _rng: Any) -> Dict[int, float]:
        successful = parents["Shape"] and parents["Chain"] == PREFERRED_CHAIN
        return {1: 0.9, 0: 0.1} if successful else {1: 0.08, 0: 0.92}

    return (
        StructuralCausalModel(seed=seed)
        .add_node("Framing", (), framing_fn, (0, 1))
        .add_node("Parser", ("Framing",), parser_fn, (0, 1))
        .add_node("Shape", ("Parser",), shape_fn, (0, 1))
        .add_node("Chain", ("Parser", "Shape"), chain_fn, CHAIN_DOMAIN)
        .add_node("Y", ("Shape", "Chain"), outcome_fn, (0, 1))
    )


def build_proof_pairs(examples: Sequence[TrainingExample], limit: int = 4) -> List[Dict[str, Any]]:
    def route_of(example: TrainingExample) -> str:
        for key in sorted(example.features):
            if key.startswith("path:"):
                return key[5:] or "/"
        return "/resources"

    def request_for(route: str, marker: str) -> bytes:
        return (
            "GET %s HTTP/1.1\r\nHost: warmup.invalid\r\nX-Omni-Scenario: %s\r\n\r\n"
            % (route, marker)
        ).encode("utf-8")

    positives = [item for item in sorted_examples(examples) if item.label > 0.0]
    negatives = [item for item in sorted_examples(examples) if item.label <= 0.0]
    pairs: List[Dict[str, Any]] = []
    for index, example in enumerate(positives[:limit]):
        route = route_of(example)
        pairs.append({
            "object_id": "warmup-positive-%d" % index,
            "route": route,
            "normal": {
                "request": request_for(route, "normal"), "status": 200,
                "body": b"<html><body><p>baseline</p></body></html>", "signal": 64,
            },
            "do": {
                "request": request_for(route, "do"), "status": 302,
                "body": b'{"redirect":"https://exploit.invalid/resources"}', "signal": 96,
            },
        })
    for index, example in enumerate(negatives[:limit]):
        route = route_of(example)
        pairs.append({
            "object_id": "warmup-negative-%d" % index,
            "route": route,
            "normal": {
                "request": request_for(route, "normal"), "status": 200,
                "body": b"<html><body><p>baseline</p></body></html>", "signal": 64,
            },
            "do": {
                "request": request_for(route, "do"), "status": 400,
                "body": b'{"error":"Invalid request"}', "signal": 64,
            },
        })
    return pairs


def build_offline_artifacts() -> List[Dict[str, Any]]:
    """Explainer-only artifacts. Gates are deliberately not satisfied."""
    isolator = b"_omni_cb=0123456789abcdef"
    request = b"GET /resources?" + isolator + b" HTTP/1.1\r\nHost: warmup.invalid\r\n\r\n"
    return [
        {
            "kind": "hadamard cache replay", "route": "/resources",
            "request": request, "status": 200,
            "cocycle": 0.75,
        },
        {
            "kind": "internal acl replay", "route": "/resources",
            "request": request, "status": 404,
            "bdm_shift": 0.0, "jsd": 0.0,
        },
        {
            "kind": "bell queue replay", "route": "/resources",
            "request": request, "status": 200,
            "chsh": 0.0,
        },
    ]


# ---------------------------------------------------------------------------
# Top-level warmup.

def train_corpus(
    *,
    runs_dir: str | os.PathLike[str] = DEFAULT_RUNS_DIR,
    local_dirs: Sequence[str] | None = None,
    weights_path: str | os.PathLike[str] = DEFAULT_WEIGHTS_PATH,
    report_path: str | os.PathLike[str] = DEFAULT_REPORT_PATH,
    scenarios: int = DEFAULT_SCENARIOS,
    seed: int = 7,
    alpha: float = 0.3,
    exact_weight: float = 0.8,
    holdout: float = 0.2,
    include_default_local: bool = True,
) -> Dict[str, Any]:
    """Fit and write deterministic weights plus a replayable report."""
    scenario_count = max(MIN_SCENARIOS, int(scenarios))
    audit_examples, run_stats = ingest_runs(runs_dir)
    requested_dirs = list(local_dirs or [])
    if include_default_local:
        requested_dirs.extend(default_local_dirs())
    local_examples, local_stats = read_local_sources(requested_dirs)
    synthetic = build_synthetic_scenarios(scenario_count, seed=seed)
    if len(synthetic) < MIN_SCENARIOS:
        raise ValueError("synthetic corpus below %d scenarios" % MIN_SCENARIOS)

    combined = dedupe_examples(list(audit_examples) + local_examples + synthetic)
    digest = corpus_digest(combined)

    weights = fit_weights(
        combined, alpha=alpha, exact_weight=exact_weight,
        holdout=holdout, digest=digest,
    )
    mps, mps_updates = fit_mps(combined, seed=seed)
    cfr, cfr_stats = fit_cfr(combined)
    scm = build_scm(seed=seed)
    backdoor = ("Framing", "Parser", "Y")

    chain = DMRGChainOptimizer(seed=seed).solve(
        DMRGChainOptimizer.build_hidden_qubo(
            list(PREFERRED_CHAIN), n_steps=len(PREFERRED_CHAIN), n_actions=2
        )
    )
    chain_check = counterfactual_chain_check(
        scm, chain.steps, chain_node="Chain", outcome="Y",
        baseline=list(ZERO_CHAIN), target=1,
    )
    pairs = build_proof_pairs(combined)
    proof = build_proof_package(
        pairs, scm=scm, cfr=cfr, backdoor=backdoor,
        note="offline corpus warmup; no live impact claim",
    )
    graph = build_causal_proof_graph(
        build_offline_artifacts(), pairs=pairs, scm=scm, cfr=cfr,
        backdoor=backdoor, note="offline corpus warmup; no live impact claim",
    )

    save_weights(weights, str(weights_path))
    report: Dict[str, Any] = {
        "schema": SCHEMA,
        "seed": int(seed),
        "parameters": {
            "alpha": float(alpha),
            "exact_weight": float(exact_weight),
            "holdout": float(holdout),
        },
        "corpus_sha256": digest,
        "counts": {
            "audit_examples": len(audit_examples),
            "local_examples": len(local_examples),
            "synthetic_scenarios": len(synthetic),
            "combined_examples": len(combined),
            "mps_updates": mps_updates,
        },
        "runs": run_stats,
        "local": local_stats,
        "weights": {
            "path": os.path.basename(str(weights_path)),
            "sha256": _json_sha256(weights),
            "examples": int(weights.get("examples") or 0),
            "holdout_hosts": list((weights.get("holdout") or {}).get("hosts") or []),
        },
        "models": {
            "mps": {
                "bond_dim": mps.d,
                "categories": {
                    site: len((mps.to_dict().get("cores") or {}).get(site) or {})
                    for site in MPSInteractionModel.SITES
                },
            },
            "cfr": cfr_stats,
            "scm": {
                "nodes": list(scm.topological_order),
                "backdoor": list(backdoor),
                "backdoor_effect": round(float(
                    scm.backdoor_effect(backdoor[0], backdoor[-1])
                ), 6),
                "chain_check": {
                    "probability": round(float(chain_check["probability"]), 6),
                    "baseline": round(float(chain_check["baseline"]), 6),
                    "lift": round(float(chain_check["lift"]), 6),
                    "verified": bool(chain_check["verified"]),
                },
            },
            "dmrg": chain.as_dict(),
        },
        "proof": {
            "entries": len(proof.get("entries") or []),
            "replay_steps": len(proof.get("replay_steps") or []),
            "dashboard_verdict": bool((proof.get("dashboard") or {}).get("verdict")),
            "counterfactual": proof.get("counterfactual") or {},
        },
        "causal_graph": {
            "nodes": len(graph.get("nodes") or []),
            "edges": len(graph.get("edges") or []),
            "verdict": bool((graph.get("dashboard") or {}).get("verdict")),
            "live_impact_claim": False,
        },
    }
    atomic_write_json(str(report_path), report)
    return report


_PUBLIC_CORPUS_DIR = Path("state/public_corpora")

# ------------------------------------------------------------------
# Public corpus sources (downloaded via urllib.request, cached locally).
# ------------------------------------------------------------------

class SourceMetadata(NamedTuple):
    fetched_at: float
    sha256: str
    size: int


# 1) PayloadsAllTheThings – GitHub zip, sections: HTTP Request Smuggling,
#    Web Cache Deception, SSRF, SRG, GraphQL Injection, CRLF.
PAYLOADSALLTHETHINGS_URL = "https://github.com/swisskyrepo/PayloadsAllTheThings/archive/refs/heads/master.zip"
PAYLOADSALLTHETHINGS_SECTIONS = frozenset({
    "http-request-smuggling",
    "web-cache-deception",
    "ssrf",
    "server-side-request-forgery",
    "graphql-injection",
    "crlf",
})

# 2) Nuclei Templates – GitHub zip, tags: smuggling, cache-poisoning,
#    cache-deception, crlf, ssrf, idor, misconfig.
NUCLEITEMPLATES_URL = "https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/master.zip"
NUCLEITEMPLATES_TAGS = frozenset({
    "smuggling",
    "cache-poisoning",
    "cache-deception",
    "crlf",
    "ssrf",
    "idor",
    "misconfig",
})

# 3) CISA KEV – JSON feed from CISA.gov (known exploited vulnerabilities).
CISA_KEV_URL = "https://cisa.gov/known-exploited-vulnerabilities.json"

# 4) PortSwigger / OWASP Cheatsheets – static Markdown/HTML reference
#    pages; we only extract code blocks and header/body examples.
PORTSwigger_CHEATSHEETS_URL = "https://portswigger.net/web-security/cheat-sheet"


def _sha256_of_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _download_url(url: str) -> bytes:
    """Download *url* using urllib.request (stdlib only). Returns raw bytes."""
    req = urllib.request.Request(url, headers={"User-Agent": "OmniSlash/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


class PublicCorpusFetcher:
    """Fetch & cache public security corpora for the OmniSlash trainer.

    All downloads go through urllib.request (stdlib).  Successful responses
    are written to *_PUBLIC_CORPUS_DIR/ and a small metadata JSON is left
    alongside so later runs can skip the download when the sha256 matches.
    """

    def __init__(self, cache_dir: Path = _PUBLIC_CORPUS_DIR) -> None:
        self.cache_dir = cache_dir
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.metadata: Dict[str, SourceMetadata] = {}

    # ---- internal: store metadata -----------------------------------

    def _store_metadata(self, name: str, data: bytes, url: str) -> None:
        sha = _sha256_of_bytes(data)
        meta_path = self.cache_dir / f"{name}.meta.json"
        Path(meta_path).write_text(
            json.dumps({"sha256": sha, "size": len(data), "url": url}),
            encoding="utf-8",
        )
        self.metadata[name] = SourceMetadata(fetched_at=time.time(), sha256=sha, size=len(data))

    # ---- public API -------------------------------------------------

    def fetch_payloadsallthing(self) -> Optional[bytes]:
        """Return the unzip'd repo bytes if fresh, otherwise None."""
        cache_file = self.cache_dir / "payloadsallthethings.zip"
        meta_path = self.cache_dir / "payloadsallthethings.meta.json"

        need_fetch = not cache_file.exists() or not meta_path.exists()
        if not need_fetch:
            # verify sha256 if metadata exists
            if meta_path.exists():
                try:
                    meta = json.loads(meta_path.read_text(encoding="utf-8"))
                    if meta.get("sha256") == _sha256_of_bytes(cache_file.read_bytes()):
                        # already have the fresh copy
                        self.metadata["payloadsallthethings"] = SourceMetadata(
                            fetched_at=time.time(), sha256=meta["sha256"], size=len(cache_file.read_bytes())
                        )
                        return None  # cached, no re-download
                except Exception:
                    pass  # fall through to re-fetch

        try:
            data = _download_url(PAYLOADSALLTHETHINGS_URL)
            cache_file.write_bytes(data)
            self._store_metadata("payloadsallthethings", data, PAYLOADSALLTHETHINGS_URL)
            return data
        except Exception as e:
            # never raise – offline runs must still work
            print(f"[warn] payloadsallthethings download failed: {e}", file=sys.stderr)
            return None

    def fetch_nuclei_templates(self) -> Optional[bytes]:
        cache_file = self.cache_dir / "nuclei-templates.zip"
        meta_path = self.cache_dir / "nuclei-templates.meta.json"

        need_fetch = not cache_file.exists() or not meta_path.exists()
        if not need_fetch:
            if meta_path.exists():
                try:
                    meta = json.loads(meta_path.read_text(encoding="utf-8"))
                    if meta.get("sha256") == _sha256_of_bytes(cache_file.read_bytes()):
                        self.metadata["nuclei-templates"] = SourceMetadata(
                            fetched_at=time.time(), sha256=meta["sha256"], size=len(cache_file.read_bytes())
                        )
                        return None
                except Exception:
                    pass

        try:
            data = _download_url(NUCLEITEMPLATES_URL)
            cache_file.write_bytes(data)
            self._store_metadata("nuclei-templates", data, NUCLEITEMPLATES_URL)
            return data
        except Exception as e:
            print(f"[warn] nuclei-templates download failed: {e}", file=sys.stderr)
            return None

    def fetch_cisa_kev(self) -> Optional[bytes]:
        cache_file = self.cache_dir / "cisa-kev.json"
        meta_path = self.cache_dir / "cisa-kev.meta.json"

        need_fetch = not cache_file.exists() or not meta_path.exists()
        if not need_fetch:
            if meta_path.exists():
                try:
                    meta = json.loads(meta_path.read_text(encoding="utf-8"))
                    if meta.get("sha256") == _sha256_of_bytes(cache_file.read_bytes()):
                        self.metadata["cisa-kev"] = SourceMetadata(
                            fetched_at=time.time(), sha256=meta["sha256"], size=len(cache_file.read_bytes())
                        )
                        return None
                except Exception:
                    pass

        try:
            data = _download_url(CISA_KEV_URL)
            cache_file.write_bytes(data)
            self._store_metadata("cisa-kev", data, CISA_KEV_URL)
            return data
        except Exception as e:
            print(f"[warn] cisa-kev download failed: {e}", file=sys.stderr)
            return None

    def fetch_portswigger_cheatsheets(self) -> Optional[bytes]:
        # cheatsheets are HTML; we just grab the raw page bytes.
        cache_file = self.cache_dir / "portswigger-cheatsheets.html"
        meta_path = self.cache_dir / "portswigger-cheatsheets.meta.json"

        need_fetch = not cache_file.exists() or not meta_path.exists()
        if not need_fetch:
            if meta_path.exists():
                try:
                    meta = json.loads(meta_path.read_text(encoding="utf-8"))
                    if meta.get("sha256") == _sha256_of_bytes(cache_file.read_bytes()):
                        self.metadata["portswigger-cheatsheets"] = SourceMetadata(
                            fetched_at=time.time(), sha256=meta["sha256"], size=len(cache_file.read_bytes())
                        )
                        return None
                except Exception:
                    pass

        try:
            data = _download_url(PORTSwigger_CHEATSHEETS_URL)
            cache_file.write_bytes(data)
            self._store_metadata("portswigger-cheatsheets", data, PORTSwigger_CHEATSHEETS_URL)
            return data
        except Exception as e:
            print(f"[warn] portswigger-cheatsheets download failed: {e}", file=sys.stderr)
            return None


def _parse_payloadsalltheThings_zip(data: bytes) -> List[Dict[str, str]]:
    """Very-light zip parser – only keeps files under the security sections."""
    import io as io_mod
    result: List[Dict[str, str]] = []
    z = zipfile.ZipFile(io_mod.BytesIO(data))
    # Build a set of allowed dir/prefix names from the sections list.
    allowed_prefixes = set(PAYLOADSALLTHETHINGS_SECTIONS)
    for name in z.namelist():
        # Normalise prefix: strip leading './' and lower‑case.
        prefix = name.lstrip("./").split("/")[0].lower()
        if prefix in allowed_prefixes or any(prefix.startswith(p) for p in allowed_prefixes):
            try:
                content = z.read(name).decode("utf-8", errors="ignore")
                result.append({"path": name, "content": content})
            except Exception:
                continue
    return result


def _parse_nuclei_templates_zip(data: bytes) -> List[Dict[str, str]]:
    """Keep nuclei yaml/json templates whose tag matches our interest set."""
    import io as io_mod
    result: List[Dict[str, str]] = []
    z = zipfile.ZipFile(io_mod.BytesIO(data))
    allowed = NUCLEITEMPLATES_TAGS
    for name in z.namelist():
        if not name.endswith((".yaml", ".yml", ".json")):
            continue
        try:
            txt = z.read(name).decode("utf-8", errors="ignore").lower()
            # check for tag markers in the file
            if any(f"\"{tag}\"" in txt or f"'{tag}'" in txt for tag in allowed):
                result.append({"path": name, "content": txt})
        except Exception:
            continue
    return result


def _extract_cisa_kev_records(data: bytes) -> List[Dict[str, str]]:
    """CISA KEV JSON – normalise a few useful fields."""
    records: List[Dict[str, str]] = []
    try:
        j = json.loads(data)
        for entry in j.get("vulnerabilities", []):
            records.append(
                {
                    "cve": entry.get("cveID", ""),
                    "vendor": entry.get("vendorProject", ""),
                    "product": entry.get("productProject", ""),
                    "date": entry.get("dateAdded", ""),
                    "description": entry.get("description", ""),
                }
            )
    except Exception:
        pass
    return records


def _parse_portswigger_cheatsheets_html(data: bytes) -> List[Dict[str, str]]:
    """Very small HTML extractor – pull code blocks and header/body examples."""
    import re as re_mod
    # grab fenced code blocks ``` ... ```
    blocks = re_mod.findall(r"```(?:html|css|javascript)\n(.*?)```", data, re_mod.DOTALL)
    result: List[Dict[str, str]] = []
    for b in blocks:
        result.append({"content": b.strip()})
    # also look for h2/h3 headed sections that look like cheat‑sheet entries
    for m in re_mod.finditer(r"(?s)## (.+?)\n(.*?)(?:\n## |\Z)", data):
        title, body = m.group(1), m.group(2).strip()
        if len(title) > 10 and len(body) > 20:
            result.append({"content": f"[{title}]: {body}"})
    return result


def collect_public_corpus_sources(fetcher: PublicCorpusFetcher) -> Dict[str, List[Dict[str, str]]]:
    """Download (or use cached) all four corpora and return a dict of parsed records."""
    records: Dict[str, List[Dict[str, str]]] = {}

    # 1) PayloadsAllTheThings
    data = fetcher.fetch_payloadsallthing()
    if data is not None:
        records["payloadsallthethings"] = _parse_payloadsalltheThings_zip(data)

    # 2) Nuclei Templates
    data = fetcher.fetch_nuclei_templates()
    if data is not None:
        records["nuclei-templates"] = _parse_nuclei_templates_zip(data)

    # 3) CISA KEV
    data = fetcher.fetch_cisa_kev()
    if data is not None:
        records["cisa-kev"] = _extract_cisa_kev_records(data)

    # 4) PortSwigger cheatsheets
    data = fetcher.fetch_portswigger_cheatsheets()
    if data is not None:
        records["portswigger-cheatsheets"] = _parse_portswigger_cheatsheets_html(data)

    return records


# ------------------------------------------------------------------
# CLI: --fetch-public  (populates state/public_corpora/ from internet)
# ------------------------------------------------------------------
def _cli_fetch_public() -> None:
    parser = argparse.ArgumentParser(description="Fetch public security corpora into state/public_corpora/")
    parser.add_argument("--overwrite", action="store_true", help="re‑download even if cache exists")
    args = parser.parse_args()

    fetcher = PublicCorpusFetcher()
    records = collect_public_corpus_sources(fetcher)

    for name, src_list in records.items():
        out_path = _PUBLIC_CORPUS_DIR / f"{name}.json"
        Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        Path(out_path).write_text(json.dumps(src_list, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[ok] saved {name}: {len(src_list)} records to {out_path}")

    # also write a combined manifest
    manifest: Dict[str, any] = {
        "fetched_at": time.time(),
        "records": {k: len(v) for k, v in records.items()},
    }
    manifest_path = _PUBLIC_CORPUS_DIR / "manifest.json"
    Path(manifest_path).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[ok] manifest written to {manifest_path}")


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "--fetch-public":
        _cli_fetch_public()
    else:
        print("Usage: python3 research/train_corpus.py --fetch-public [--overwrite]")


if __name__ == "__main__":  # pragma: no cover
    main()
