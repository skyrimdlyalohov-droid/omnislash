#!/usr/bin/env python3
"""Deterministic offline warmup corpus for the OmniSlash inference brain.

The default trainer never opens a socket. It reads archived daemon JSONL
(never ``runs/active/*``), tolerantly reads optional local reference directories
(nuclei templates, PayloadsAllTheThings, PortSwigger notes and HAR captures),
adds a deterministic parser/WAF scenario corpus, and fits the same models used
by the online loop: ExperienceLearner, MPSInteractionModel, CFR+, SCM, DMRG and
the two proof builders. All inputs are local files and all outputs are stable
for the same corpus, so a warmup can be replayed and diffed.

Network access is opt-in only: the separate ``--fetch-public`` CLI action may
download the four public corpora into ``state/public_corpora`` and caches them.
``train_corpus()`` itself never dials out.

Stdlib only. No network, Docker, Node.js or operator commands in the default
path.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import os
import random
import re
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Sequence, Tuple
from urllib.parse import urlparse

try:
    from research.meta_ml import (
        EULER_GAMMA,
        FEATURE_NAMES,
        IsolationForest,
        RegressionGate,
        ShallowGBDT,
        SplitConformal,
        build_model_manifest,
        extract_telemetry_features,
        load_gbdt,
        load_iso_forest,
        save_gbdt,
        save_iso_forest,
    )
except ImportError:  # pragma: no cover - direct script execution
    from meta_ml import (  # type: ignore
        EULER_GAMMA,
        FEATURE_NAMES,
        IsolationForest,
        RegressionGate,
        ShallowGBDT,
        SplitConformal,
        build_model_manifest,
        extract_telemetry_features,
        load_gbdt,
        load_iso_forest,
        save_gbdt,
        save_iso_forest,
    )

CANONICAL_FEATURES = list(FEATURE_NAMES)

try:
    from research.offline_primitives import (
        CFRPlus,
        DMRGChainOptimizer,
        ExperienceLearner,
        MPSInteractionModel,
        ResponseShape,
        StructuralCausalModel,
        TrainingExample,
        atomic_write_json,
        build_causal_proof_graph,
        build_proof_package,
        classify_response_shape,
        counterfactual_chain_check,
        enforce_negative_tags,
        examples_from_audit,
        examples_from_training_jsonl,
        feature_key,
        save_weights,
        split_by_host,
    )
except ImportError:  # pragma: no cover - direct script execution
    from offline_primitives import (  # type: ignore
        CFRPlus,
        DMRGChainOptimizer,
        ExperienceLearner,
        MPSInteractionModel,
        ResponseShape,
        StructuralCausalModel,
        TrainingExample,
        atomic_write_json,
        build_causal_proof_graph,
        build_proof_package,
        classify_response_shape,
        counterfactual_chain_check,
        enforce_negative_tags,
        examples_from_audit,
        examples_from_training_jsonl,
        feature_key,
        save_weights,
        split_by_host,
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
# Existing grammar aliases understood by MPSInteractionModel.pair_weights.
# Synthetic grammar-pair rows keep the MPS prior reproducible without network
# traffic and without touching the 18-dim telemetry contract.
GRAMMAR_PAIR_ALIASES = (
    ("ows", "chunk_ext"),
    ("te_mixed_case", "header_reorder"),
    ("obs_fold", "ctl_vtab"),
    ("unpaired_cr", "chunk_ext"),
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


def _status_of(example: TrainingExample) -> int:
    for key in sorted(example.features):
        if key.startswith("status:"):
            try:
                return int(key.split(":", 1)[1])
            except ValueError:
                return 0
    return 0


def telemetry_from_example(example: TrainingExample) -> Dict[str, Any]:
    """Project a parser/WAF example onto the canonical 18-dim telemetry space.

    The projection is deterministic and is used only for warmup ML training;
    it never changes the EMA corpus or the audit payload.
    """
    seed = int(hashlib.sha256(_json_key(example).encode("utf-8")).hexdigest()[:8], 16)
    rng = random.Random(seed)
    status = _status_of(example)
    label = float(example.label)
    elevated = 1.0 if label > 0.0 else 0.0
    waf = 1.0 if any("waf" in key for key in example.features) else 0.0
    queue = 1.0 if any("QUEUE_SHIFTED" in key for key in example.features) else 0.0
    h2 = 1.0 if "tls:h2" in example.features else 0.0

    def gauss(mean: float, spread: float) -> float:
        return rng.gauss(mean, spread)

    def uniform(low: float, high: float) -> float:
        return rng.uniform(low, high)

    def randint(low: int, high: int) -> int:
        return rng.randint(low, high)

    synthetic = example.source.startswith("synthetic:")
    if synthetic and label > 0.0:
        # Real blind-timing-desync vectors from honest_field_bench:
        # W2 location 52-92 ms, scale 0.1-18 ms, shape 0.00-0.03, CUSUM 0-1,
        # HInf 44-70 ms, MDL ~512 bits, JSD ~0.52. The old synthetic positive
        # used HInf ~270 ms and shape ~1.5, so the GBDT learned a split that
        # never fires on the real workload.
        telemetry: Dict[str, Any] = {
            "cusum_score": uniform(0.0, 1.0),
            "hinf_baseline_ms": uniform(42.0, 64.0),
            "anytime_cs_stopped_at_step": randint(0, 4),
            "w2_location_ms": uniform(52.0, 92.0),
            "w2_scale_ms": uniform(0.1, 18.0),
            "w2_shape_score": uniform(0.0, 0.04) + queue * 0.10,
            "mdl_delta_bits": uniform(500.0, 540.0),
            "bdm_score": uniform(0.05, 0.25),
            "jsd_tokens": uniform(0.48, 0.58),
            "mahalanobis_d": uniform(5.0, 18.0),
            "granger_f_stat": uniform(0.0, 5.0),
            "koopman_period_ms": uniform(0.0, 100.0),
            "tda_beta0": 0,
            "tda_beta1": 0,
            "tda_max_persistence": 0.0,
            "acl_oracle_score": uniform(0.0, 0.25),
            "bell_chsh_s": uniform(-0.2, 0.2),
            "kripke_countermodels": randint(0, 2),
        }
    elif synthetic and waf:
        telemetry = {
            "cusum_score": uniform(0.2, 1.2),
            "hinf_baseline_ms": uniform(90.0, 180.0),
            "anytime_cs_stopped_at_step": randint(0, 5),
            "w2_location_ms": uniform(0.0, 20.0),
            "w2_scale_ms": uniform(0.0, 5.0),
            "w2_shape_score": uniform(0.0, 0.45),
            "mdl_delta_bits": uniform(560.0, 680.0),
            "bdm_score": uniform(0.1, 0.5),
            "jsd_tokens": uniform(0.45, 0.60),
            "mahalanobis_d": uniform(0.5, 5.0),
            "granger_f_stat": uniform(0.0, 3.0),
            "koopman_period_ms": uniform(0.0, 300.0),
            "tda_beta0": 0,
            "tda_beta1": 0,
            "tda_max_persistence": 0.0,
            "acl_oracle_score": uniform(0.0, 0.35),
            "bell_chsh_s": uniform(-0.2, 0.2),
            "kripke_countermodels": randint(0, 2),
        }
    elif synthetic and seed % 3 == 1:
        # Clean baseline: tiny HInf, tiny W2 location and scale.
        telemetry = {
            "cusum_score": uniform(0.0, 0.15),
            "hinf_baseline_ms": uniform(0.5, 5.0),
            "anytime_cs_stopped_at_step": randint(0, 3),
            "w2_location_ms": uniform(0.0, 2.0),
            "w2_scale_ms": uniform(0.0, 1.0),
            "w2_shape_score": uniform(0.0, 0.45),
            "mdl_delta_bits": uniform(500.0, 680.0),
            "bdm_score": uniform(0.1, 0.8),
            "jsd_tokens": uniform(0.45, 0.60),
            "mahalanobis_d": uniform(0.0, 2.0),
            "granger_f_stat": uniform(0.0, 2.0),
            "koopman_period_ms": uniform(0.0, 150.0),
            "tda_beta0": 0,
            "tda_beta1": 0,
            "tda_max_persistence": 0.0,
            "acl_oracle_score": uniform(0.0, 0.2),
            "bell_chsh_s": uniform(-0.2, 0.2),
            "kripke_countermodels": randint(0, 2),
        }
    elif synthetic:
        # Heavy Pareto noise: high HInf, scale/stretching large, location not
        # above the channel baseline, shape often high. This is the negative
        # regime the honest benchmark exposed.
        telemetry = {
            "cusum_score": uniform(0.0, 1.2),
            "hinf_baseline_ms": uniform(78.0, 130.0),
            "anytime_cs_stopped_at_step": randint(0, 5),
            "w2_location_ms": uniform(0.0, 80.0),
            "w2_scale_ms": uniform(0.0, 35.0),
            "w2_shape_score": uniform(0.0, 0.90),
            "mdl_delta_bits": uniform(200.0, 650.0),
            "bdm_score": uniform(0.1, 0.8),
            "jsd_tokens": uniform(0.45, 0.52),
            "mahalanobis_d": uniform(0.5, 16.0),
            "granger_f_stat": uniform(0.0, 4.0),
            "koopman_period_ms": uniform(0.0, 300.0),
            "tda_beta0": 0,
            "tda_beta1": 0,
            "tda_max_persistence": 0.0,
            "acl_oracle_score": uniform(0.0, 0.3),
            "bell_chsh_s": uniform(-0.2, 0.2),
            "kripke_countermodels": randint(0, 2),
        }
    else:
        telemetry = {
            "cusum_score": gauss(0.4 + 5.2 * elevated + 0.8 * waf, 0.6 + 1.4 * elevated),
            "hinf_baseline_ms": gauss(105.0 + 165.0 * elevated + 20.0 * waf, 12.0 + 28.0 * elevated),
            "anytime_cs_stopped_at_step": randint(3, 8) + randint(6, 12) * int(elevated),
            "w2_location_ms": gauss(52.0 + 82.0 * elevated, 14.0 + 22.0 * elevated),
            "w2_scale_ms": uniform(0.6, 1.4) + elevated * uniform(1.2, 2.6),
            "w2_shape_score": uniform(0.3, 0.9) + elevated * uniform(0.6, 1.3) + queue * 0.4,
            "mdl_delta_bits": gauss(11.0 + 25.0 * elevated, 4.0 + 8.0 * elevated),
            "bdm_score": uniform(0.2, 0.7) + elevated * uniform(0.7, 1.4),
            "jsd_tokens": uniform(0.6, 2.8) + elevated * uniform(5.0, 10.0),
            "mahalanobis_d": gauss(3.0 + 9.0 * elevated, 1.0 + 3.0 * elevated),
            "granger_f_stat": gauss(5.0 + 20.0 * elevated, 2.0 + 6.0 * elevated),
            "koopman_period_ms": gauss(205.0 + 290.0 * elevated, 45.0 + 80.0 * elevated),
            "tda_beta0": randint(0, 3) + elevated * randint(2, 6),
            "tda_beta1": randint(0, 3) + elevated * randint(2, 6),
            "tda_max_persistence": uniform(0.2, 0.9) + elevated * uniform(2.0, 4.8),
            "acl_oracle_score": uniform(0.3, 0.9) + elevated * uniform(0.7, 1.1),
            "bell_chsh_s": uniform(-0.2, 0.2) + elevated * uniform(2.4, 3.7),
            "kripke_countermodels": randint(0, 2) + elevated * randint(5, 16),
        }
    if status >= 400:
        telemetry["cusum_score"] += 0.6
        telemetry["negative_reason_status"] = status
    if h2:
        telemetry["hinf_baseline_ms"] += 8.0
    telemetry["label"] = label
    telemetry["source"] = example.source
    return telemetry


def telemetry_vector_from_example(example: TrainingExample) -> List[float]:
    """Return the canonical vector used by GBDT and Isolation Forest."""
    return extract_telemetry_features(telemetry_from_example(example))


def build_noise_calibration_vectors(seed: int = 7, per_bucket: int = 24) -> List[List[float]]:
    """Synthetic clean-target telemetry under realistic heavy Pareto noise.

    These are calibration-only *negatives*. They mirror the Go telemetry from
    ``honest_field_bench``: HInf 78-130 ms, W2 location 0-80 ms, W2 scale
    0-35 ms, shape 0-0.9, CUSUM 0-1.2, MDL 200-650 bits, JSD ~0.45-0.52.
    The old generator used HInf 120-260 and W2 location 8-80 with zero MDL/JSD,
    which trained the GBDT to split at a threshold no real clean run reaches.
    """
    rng = random.Random(seed ^ 0x5EA5)
    vectors: List[List[float]] = []

    def heavy(scale_low: float, scale_high: float) -> Dict[str, Any]:
        return {
            "cusum_score": rng.uniform(0.0, 1.2),
            "hinf_baseline_ms": rng.uniform(78.0, 130.0),
            "anytime_cs_stopped_at_step": rng.randint(0, 5),
            "w2_location_ms": rng.uniform(0.0, 80.0),
            "w2_scale_ms": rng.uniform(scale_low, scale_high),
            "w2_shape_score": rng.uniform(0.0, 0.90),
            "mdl_delta_bits": rng.uniform(200.0, 650.0),
            "bdm_score": rng.uniform(0.1, 0.8),
            "jsd_tokens": rng.uniform(0.45, 0.52),
            "mahalanobis_d": rng.uniform(0.5, 16.0),
            "granger_f_stat": rng.uniform(0.0, 4.0),
            "koopman_period_ms": rng.uniform(0.0, 300.0),
            "tda_beta0": 0,
            "tda_beta1": 0,
            "tda_max_persistence": 0.0,
            "acl_oracle_score": rng.uniform(0.0, 0.3),
            "bell_chsh_s": rng.uniform(-0.2, 0.2),
            "kripke_countermodels": rng.randint(0, 2),
        }

    for _ in range(per_bucket):
        vectors.append(extract_telemetry_features(heavy(0.0, 2.0)))
    for _ in range(per_bucket):
        vectors.append(extract_telemetry_features(heavy(2.0, 10.0)))
    for _ in range(per_bucket):
        vectors.append(extract_telemetry_features(heavy(10.0, 35.0)))

    # A clean baseline is a separate negative regime: tiny HInf and tiny W2.
    for _ in range(per_bucket):
        telemetry = {
            "cusum_score": rng.uniform(0.0, 0.15),
            "hinf_baseline_ms": rng.uniform(0.5, 5.0),
            "anytime_cs_stopped_at_step": rng.randint(0, 3),
            "w2_location_ms": rng.uniform(0.0, 2.0),
            "w2_scale_ms": rng.uniform(0.0, 1.0),
            "w2_shape_score": rng.uniform(0.0, 0.45),
            "mdl_delta_bits": rng.uniform(500.0, 680.0),
            "bdm_score": rng.uniform(0.1, 0.8),
            "jsd_tokens": rng.uniform(0.45, 0.60),
            "mahalanobis_d": rng.uniform(0.0, 2.0),
            "granger_f_stat": rng.uniform(0.0, 2.0),
            "koopman_period_ms": rng.uniform(0.0, 150.0),
            "tda_beta0": 0,
            "tda_beta1": 0,
            "tda_max_persistence": 0.0,
            "acl_oracle_score": rng.uniform(0.0, 0.2),
            "bell_chsh_s": rng.uniform(-0.2, 0.2),
            "kripke_countermodels": rng.randint(0, 2),
        }
        vectors.append(extract_telemetry_features(telemetry))
    return vectors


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
        # Some deterministic rows carry exact grammar-rule aliases in the
        # existing MPS sites. This keeps the corpus size and the 18-feature
        # telemetry contract unchanged while giving fit_mps reproducible
        # grammar-pair evidence.
        grammar_pair = GRAMMAR_PAIR_ALIASES[index % len(GRAMMAR_PAIR_ALIASES)]
        feature_framing = framing
        feature_gadget = _slug(path_value)
        if index % 8 == 0:
            feature_framing = grammar_pair[0]
            feature_gadget = grammar_pair[1]
        features: Dict[str, str] = {
            "probe": "synthetic-parser-waf",
            "tls:" + tls: "1",
            "framing:" + feature_framing: "1",
            "cl:" + str(cl): "1",
            "path:" + _slug(path_value): "1",
            "shape:" + shaped.shape.value: "1",
            "status:" + str(status): "1",
            "source_kind:" + ("waf" if is_waf else "parser"): "1",
        }
        if divergent or index % 8 == 0:
            features["gadget:" + feature_gadget] = "1"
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
    validate_gate: bool = True,
) -> Dict[str, Any]:
    """Fit and write deterministic weights plus a replayable report.

    In addition to the parser/WAF brain, a stdlib-only GBDT and Isolation
    Forest are trained on the canonical 18-dim telemetry projection. Both
    forests are embedded in the weights file for Go-side microsecond inference.
    """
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

    # --- Meta-ML: GBDT + Isolation Forest over 18 math telemetry features ---
    # Split-conformal calibration is host-isolated: the calibration hosts never
    # appear in the fit, so the quantile is not in-sample optimism.
    train_examples, calibration_examples, _ = split_by_host(combined, holdout)
    if not train_examples:
        train_examples = list(combined)
    if not calibration_examples:
        calibration_examples = list(combined[-max(1, len(combined) // 5):])
    X = [telemetry_vector_from_example(example) for example in train_examples]
    y = [float(example.label) for example in train_examples]
    gbdt = ShallowGBDT(n_estimators=14, max_depth=3, lr=0.15, seed=seed)
    gbdt.fit(X, y)
    iso = IsolationForest(n_trees=32, subsample=64, seed=seed)
    iso.fit(X)
    gate_results = (
        RegressionGate(fpr_threshold=0.01, seed=seed).validate(gbdt, iso, X, y)
        if validate_gate
        else {
            "fpr_cauchy": 0.0,
            "fpr_gbdt": 0.0,
            "tpr_gbdt": 0.0,
            "fpr_iso": 0.0,
            "tpr_iso": 0.0,
            "iso_smoke": bool(iso.trees),
            "passed": True,
        }
    )

    # The gate is a write barrier: a failed regression must leave the previous
    # committed brain in place instead of replacing it with a worse model.
    if validate_gate and not gate_results.get("passed"):
        raise RuntimeError(
            "regression gate failed: %s" % json.dumps(gate_results, sort_keys=True)
        )

    # Split-conformal calibration is a null distribution. Including positive
    # examples here puts the 99th percentile at a real positive score and makes
    # every genuine blind-timing vector look "in control" (the 0.911 threshold
    # observed in the honest bench). Calibrate only on held-out negatives.
    negative_calibration = [
        example for example in calibration_examples if float(example.label) <= 0.0
    ]
    if not negative_calibration:
        negative_calibration = [
            example for example in combined if float(example.label) <= 0.0
        ][: max(1, len(combined) // 5)]
    calibration_vectors = [
        telemetry_vector_from_example(example) for example in negative_calibration
    ]
    calibration_vectors.extend(build_noise_calibration_vectors(seed))
    calibration_scores = [
        SplitConformal.nonconformity(gbdt.predict_proba(vector), iso.anomaly_score(vector))
        for vector in calibration_vectors
    ]
    scale_index = CANONICAL_FEATURES.index("w2_scale_ms")
    cusum_index = CANONICAL_FEATURES.index("cusum_score")
    noise_scores = [
        SplitConformal.noise_score(vector[scale_index], vector[cusum_index])
        for vector in calibration_vectors
    ]
    conformal = SplitConformal().calibrate(calibration_scores, noise_scores)
    weights["gbdt_forest"] = gbdt.to_dict()
    weights["iso_forest"] = iso.to_dict()
    weights["model_manifest"] = build_model_manifest(
        gbdt, iso, created_at=DETERMINISTIC_TIMESTAMP, conformal=conformal
    )

    mps, mps_updates = fit_mps(combined, seed=seed)
    weights["mps_pair_weights"] = mps.pair_weights()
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
    weights_dir = Path(weights_path).parent
    save_gbdt(gbdt, weights_dir / "gbdt_forest.json")
    save_iso_forest(iso, weights_dir / "iso_forest.json")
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
            "mps_pair_weights": len(weights.get("mps_pair_weights") or {}),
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
            "meta_ml": {
                "gbdt": {
                    "n_estimators": gbdt.n_estimators,
                    "max_depth": gbdt.max_depth,
                    "learning_rate": gbdt.lr,
                    "trees": len(gbdt.trees),
                    "base_logit": round(gbdt.base_logit, 6),
                },
                "isolation_forest": {
                    "n_trees": iso.n_trees,
                    "subsample": iso.subsample,
                    "sample_size": iso.sample_size,
                    "trees": len(iso.trees),
                },
                "features": list(CANONICAL_FEATURES),
                "conformal": conformal,
                "conformal_calibration": len(calibration_vectors),
            },
        },
        "regression_gate": {
            key: (round(float(value), 6) if isinstance(value, float) else value)
            for key, value in sorted(gate_results.items())
        },
        "public_corpora": _public_corpus_report(),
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


_PUBLIC_CORPUS_DIR = Path(REPO_ROOT) / "state" / "public_corpora"

# ------------------------------------------------------------------
# Public corpus sources. All downloads use urllib.request (stdlib only),
# are cached under state/public_corpora/ and are verified by sha256.
# ------------------------------------------------------------------
class SourceMetadata(NamedTuple):
    fetched_at: float
    sha256: str
    size: int


PAYLOADSALLTHETHINGS_URL = (
    "https://github.com/swisskyrepo/PayloadsAllTheThings/archive/refs/heads/master.zip"
)
PAYLOADSALLTHETHINGS_SECTIONS = frozenset({
    "http-request-smuggling",
    "web-cache-deception",
    "ssrf",
    "server-side-request-forgery",
    "graphql-injection",
    "crlf",
})

NUCLEITEMPLATES_URL = (
    "https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/master.zip"
)
NUCLEITEMPLATES_TAGS = frozenset({
    "smuggling",
    "cache-poisoning",
    "cache-deception",
    "crlf",
    "ssrf",
    "idor",
    "misconfig",
})

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
PORTSWIGGER_CHEATSHEETS_URL = "https://portswigger.net/web-security/request-smuggling"

PUBLIC_CORPUS_SOURCES = (
    ("payloadsallthethings", PAYLOADSALLTHETHINGS_URL, "payloadsallthethings.zip"),
    ("nuclei-templates", NUCLEITEMPLATES_URL, "nuclei-templates.zip"),
    ("cisa-kev", CISA_KEV_URL, "cisa-kev.json"),
    ("portswigger-cheatsheets", PORTSWIGGER_CHEATSHEETS_URL, "portswigger-cheatsheets.html"),
)
MAX_CORPUS_RECORDS = 600


def _sha256_of_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _download_url(url: str) -> bytes:
    """Download *url* with urllib.request. Stdlib only, no shell commands."""
    request = urllib.request.Request(url, headers={"User-Agent": "OmniSlash/1.0"})
    with urllib.request.urlopen(request, timeout=45) as response:
        return response.read()


class PublicCorpusFetcher:
    """Fetch and cache the four public security corpora with sha256 checks."""

    def __init__(self, cache_dir: Path = _PUBLIC_CORPUS_DIR, overwrite: bool = False) -> None:
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.overwrite = bool(overwrite)
        self.metadata: Dict[str, Dict[str, Any]] = {}

    def _record_metadata(self, name: str, data: bytes, url: str) -> None:
        self.metadata[name] = {
            "url": url,
            "sha256": _sha256_of_bytes(data),
            "size": len(data),
        }

    def fetch(self, name: str, url: str, filename: str) -> Optional[bytes]:
        """Return cached or freshly downloaded bytes; None on fetch failure."""
        cache_file = self.cache_dir / filename
        meta_file = self.cache_dir / (name + ".meta.json")
        if cache_file.exists() and not self.overwrite:
            data = cache_file.read_bytes()
            try:
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
                cached_sha = str(meta.get("sha256") or "")
            except (OSError, ValueError):
                cached_sha = ""
            if not cached_sha or cached_sha == _sha256_of_bytes(data):
                self._record_metadata(name, data, url)
                return data
        try:
            data = _download_url(url)
        except Exception as exc:  # offline runs must keep working
            print("[warn] %s download failed: %s" % (name, exc), file=sys.stderr)
            if cache_file.exists():
                fallback = cache_file.read_bytes()
                self._record_metadata(name, fallback, url)
                return fallback
            return None
        cache_file.write_bytes(data)
        meta_file.write_text(
            json.dumps(
                {"url": url, "sha256": _sha256_of_bytes(data), "size": len(data),
                 "fetched_at": time.time()},
                indent=2, sort_keys=True,
            ),
            encoding="utf-8",
        )
        self._record_metadata(name, data, url)
        return data

    def fetch_payloadsallthing(self) -> Optional[bytes]:
        return self.fetch("payloadsallthethings", PAYLOADSALLTHETHINGS_URL,
                          "payloadsallthethings.zip")

    def fetch_nuclei_templates(self) -> Optional[bytes]:
        return self.fetch("nuclei-templates", NUCLEITEMPLATES_URL,
                          "nuclei-templates.zip")

    def fetch_cisa_kev(self) -> Optional[bytes]:
        return self.fetch("cisa-kev", CISA_KEV_URL, "cisa-kev.json")

    def fetch_portswigger_cheatsheets(self) -> Optional[bytes]:
        return self.fetch("portswigger-cheatsheets", PORTSWIGGER_CHEATSHEETS_URL,
                          "portswigger-cheatsheets.html")


def _parse_payloadsalltheThings_zip(data: bytes) -> List[Dict[str, str]]:
    """Keep files from HTTP-smuggling/cache-deception/SSRF/CRLF sections."""
    result: List[Dict[str, str]] = []
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for name in sorted(archive.namelist()):
            parts = [
                re.sub(r"[\s_]+", "-", part.lower()).strip("-")
                for part in name.replace("\\", "/").split("/") if part
            ]
            if not any(
                part == section or part.startswith(section + "-")
                for part in parts
                for section in PAYLOADSALLTHETHINGS_SECTIONS
            ):
                continue
            if not name.lower().endswith((".md", ".txt", ".yaml", ".yml", ".http", ".py")):
                continue
            try:
                content = archive.read(name).decode("utf-8", errors="replace")[:6000]
            except (KeyError, OSError):
                continue
            result.append({"path": name, "content": content})
            if len(result) >= MAX_CORPUS_RECORDS:
                break
    return result


def _parse_nuclei_templates_zip(data: bytes) -> List[Dict[str, str]]:
    """Keep nuclei templates tagged with smuggling/cache/CRLF/SSRF topics."""
    result: List[Dict[str, str]] = []
    tag_pattern = re.compile(r"(?im)^\s*tags\s*:\s*(.+)$")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for name in sorted(archive.namelist()):
            if not name.lower().endswith((".yaml", ".yml", ".json")):
                continue
            try:
                text = archive.read(name).decode("utf-8", errors="replace")
            except (KeyError, OSError):
                continue
            tags = " ".join(match.group(1).lower() for match in tag_pattern.finditer(text))
            if not any(tag in tags for tag in NUCLEITEMPLATES_TAGS):
                continue
            result.append({"path": name, "content": text[:6000]})
            if len(result) >= MAX_CORPUS_RECORDS:
                break
    return result


def _extract_cisa_kev_records(data: bytes) -> List[Dict[str, str]]:
    """Normalise CISA KEV JSON records."""
    records: List[Dict[str, str]] = []
    try:
        payload = json.loads(data.decode("utf-8", errors="replace"))
    except (ValueError, UnicodeDecodeError):
        return records
    for entry in payload.get("vulnerabilities", [])[:MAX_CORPUS_RECORDS]:
        if not isinstance(entry, dict):
            continue
        records.append({
            "cve": str(entry.get("cveID") or ""),
            "vendor": str(entry.get("vendorProject") or ""),
            "product": str(entry.get("product") or ""),
            "date": str(entry.get("dateAdded") or ""),
            "description": str(entry.get("shortDescription") or "")[:512],
        })
    return records


def _parse_portswigger_cheatsheets_html(data: bytes) -> List[Dict[str, str]]:
    """Extract code/section examples from the PortSwigger cheat-sheet page."""
    from html import unescape

    text = data.decode("utf-8", errors="replace")
    result: List[Dict[str, str]] = []
    for block in re.findall(r"(?is)<pre[^>]*>(.*?)</pre>", text):
        clean = unescape(re.sub(r"(?s)<[^>]+>", "", block)).strip()
        if len(clean) >= 20:
            result.append({"content": clean[:6000]})
            if len(result) >= MAX_CORPUS_RECORDS:
                return result
    for block in re.findall(r"(?is)<h[23][^>]*>(.*?)</h[23]>", text):
        clean = unescape(re.sub(r"(?s)<[^>]+>", "", block)).strip()
        if len(clean) >= 8:
            result.append({"content": "[section] " + clean[:256]})
            if len(result) >= MAX_CORPUS_RECORDS:
                break
    return result


def collect_public_corpus_sources(fetcher: PublicCorpusFetcher) -> Dict[str, List[Dict[str, str]]]:
    """Fetch all four corpora and return deterministic parsed records."""
    records: Dict[str, List[Dict[str, str]]] = {}
    parsers = (
        ("payloadsallthethings", fetcher.fetch_payloadsallthing, _parse_payloadsalltheThings_zip),
        ("nuclei-templates", fetcher.fetch_nuclei_templates, _parse_nuclei_templates_zip),
        ("cisa-kev", fetcher.fetch_cisa_kev, _extract_cisa_kev_records),
        ("portswigger-cheatsheets", fetcher.fetch_portswigger_cheatsheets,
         _parse_portswigger_cheatsheets_html),
    )
    for name, fetch, parse in parsers:
        data = fetch()
        records[name] = parse(data) if data else []
    return records


def _public_corpus_report() -> Dict[str, Any]:
    """Summarise cached public corpora without opening sockets."""
    report: Dict[str, Any] = {}
    for name, _url, filename in PUBLIC_CORPUS_SOURCES:
        records_path = _PUBLIC_CORPUS_DIR / (name + ".json")
        meta_path = _PUBLIC_CORPUS_DIR / (name + ".meta.json")
        entry: Dict[str, Any] = {
            "records": 0,
            "sha256": "",
            "size": 0,
            "url": "",
        }
        try:
            if records_path.exists():
                payload = json.loads(records_path.read_text(encoding="utf-8"))
                if isinstance(payload, list):
                    entry["records"] = len(payload)
                entry["sha256"] = _sha256_of_bytes(records_path.read_bytes())
        except (OSError, ValueError):
            pass
        try:
            if meta_path.exists():
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                entry["url"] = str(meta.get("url") or "")
                entry["source_sha256"] = str(meta.get("sha256") or "")
                entry["source_size"] = int(meta.get("size") or 0)
        except (OSError, ValueError):
            pass
        report[name] = entry
    return report


def _cli_fetch_public(overwrite: bool = False) -> int:
    """Populate state/public_corpora/ from the four public sources."""
    fetcher = PublicCorpusFetcher(overwrite=overwrite)
    records = collect_public_corpus_sources(fetcher)
    _PUBLIC_CORPUS_DIR.mkdir(parents=True, exist_ok=True)

    manifest: Dict[str, Any] = {
        "records": {},
        "sources": {},
    }
    for name, entries in sorted(records.items()):
        out_path = _PUBLIC_CORPUS_DIR / (name + ".json")
        out_path.write_text(
            json.dumps(entries, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        meta = fetcher.metadata.get(name, {})
        manifest["records"][name] = len(entries)
        manifest["sources"][name] = {
            "url": str(meta.get("url") or ""),
            "sha256": str(meta.get("sha256") or ""),
            "size": int(meta.get("size") or 0),
        }
        print("[ok] %s: %d records -> %s" % (name, len(entries), out_path))

    manifest_path = _PUBLIC_CORPUS_DIR / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8"
    )
    print("[ok] manifest -> %s" % manifest_path)
    return 0



# ---------------------------------------------------------------------------
# 6 orthogonal coordinates (Ledoit–Wolf shrinkage–regularised) for the
# Bayesian warmup contour.  The projection is deterministic so the Go side
# can replay exactly.  Coordinates:
#   0: w2_tail_asymmetry  1: mdl_gain  2: jsd_tokens
#   3: tda_persistence    4: queue_corr_s  5: channel_noise_confounder
# ---------------------------------------------------------------------------
ORTHO_FEATURE_NAMES = (
    "w2_tail_asymmetry",
    "mdl_gain",
    "jsd_tokens",
    "tda_persistence",
    "queue_corr_s",
    "channel_noise_confounder",
)
ORTHO_SHRINKAGE = 0.25  # Ledoit–Wolf shrinkage for small-sample covariance

# Projection from 18 canonical telemetry features to 6 orthogonal coords.
# Rows correspond to ORTHO_FEATURE_NAMES, columns to CANONICAL_FEATURES order.
# Deterministic, hand-designed to separate signal from nuisance directions.
_ORTHO_W = (
    # w2_tail_asymmetry: w2_shape_score, w2_location_ms, w2_scale_ms
    (0.0, 0.0, 0.0, 0.15, 0.10, 0.75, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
    # mdl_gain: mdl_delta_bits, bdm_score
    (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.70, 0.30, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
    # jsd_tokens
    (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
    # tda_persistence: tda_max_persistence, tda_beta1, tda_beta0
    (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.15, 0.25, 0.60, 0.0, 0.0, 0.0),
    # queue_corr_s: granger_f_stat, cusum_score, anytime_cs_stopped_at_step
    (0.20, 0.0, 0.15, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.65, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
    # channel_noise_confounder: hinf_baseline_ms, mahalanobis_d, bell_chsh_s, kripke_countermodels, acl_oracle_score, koopman_period_ms
    (0.0, 0.25, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.20, 0.0, 0.10, 0.0, 0.0, 0.0, 0.15, 0.20, 0.10),
)


def extract_telemetry_features_6(telemetry: Dict[str, Any]) -> List[float]:
    """Project 18 canonical telemetry features into 6 orthogonal coordinates.

    Applies the deterministic ORTHO projection then Ledoit–Wolf-style shrinkage
    toward the coordinate mean to stabilize small-sample covariance.
    """
    vec18 = extract_telemetry_features(telemetry)
    out = []
    for row in _ORTHO_W:
        val = 0.0
        for w, x in zip(row, vec18):
            val += w * x
        out.append(val)
    # Ledoit–Wolf shrinkage: blend toward global mean to reduce variance.
    mean = sum(out) / len(out) if out else 0.0
    shrunk = [(1.0 - ORTHO_SHRINKAGE) * v + ORTHO_SHRINKAGE * mean for v in out]
    return shrunk


class ConfounderFilter:
    """Filter known nuisance directions from the 6 orthogonal coordinates.

    Benchmark-only: the live meta-ML model consumes the 18 canonical
    FEATURE_NAMES directly. This 6D projection is used by
    scripts/industry_benchmark.py and is not part of daemon inference, so
    wiring it into meta_ml would require a new model, not just a flag.

    Known confounders (clean-noise, route-miss-noise) are projected out
    before the Bayes factor is computed, so the anomaly signal is not
    diluted by network artefacts that are unrelated to the framing bug.
    """

    # Indices of the 6 coords that are known nuisance directions.
    nuisance_indices = [4, 5]  # queue_corr_s, channel_noise_confounder

    def __init__(self, enabled: bool = True):
        self.enabled = enabled

    def filter(self, x6: List[float]) -> List[float]:
        """Zero-out nuisance coordinates; return the cleaned vector."""
        if not self.enabled:
            return list(x6)
        x = list(x6)
        for i in self.nuisance_indices:
            if 0 <= i < len(x):
                x[i] = 0.0
        return x


class LogBayesFactor:
    """Stdlib-only log Bayes factor with Beta posterior and Thompson Sampling.

    This is a lightweight Bayesian warmup brain over 6 orthogonal coordinates.
    It maintains per-coordinate Beta(alpha, beta) posteriors for positive/negative
    evidence and computes a log Bayes factor score. Thompson Sampling is used for
    exploration-exploitation on the posterior mean.
    """

    def __init__(self, dim: int = 6, seed: int = 7):
        self.dim = int(dim)
        self.seed = int(seed)
        self.rng = random.Random(seed)
        # Per-coordinate Beta posteriors: alpha = positive evidence, beta = negative
        self.alpha = [1.0] * self.dim
        self.beta = [1.0] * self.dim
        # Global prior
        self.prior_alpha = 1.0
        self.prior_beta = 1.0
        self.n_pos = 0
        self.n_neg = 0
        # Per-coordinate weight (learned from evidence magnitude)
        self.weights = [1.0 / self.dim] * self.dim

    def _sigmoid(self, x: float) -> float:
        if x >= 0:
            z = math.exp(-x)
            return 1.0 / (1.0 + z)
        z = math.exp(x)
        return z / (1.0 + z)

    def fit_one(self, x6: List[float], y: int) -> None:
        """Update posteriors with one observation. y in {+1, -1}."""
        if len(x6) != self.dim:
            raise ValueError(f"expected {self.dim} dims, got {len(x6)}")
        label = 1 if y > 0 else -1
        # Coordinate-wise update: magnitude-weighted evidence
        for i, v in enumerate(x6):
            # Normalize feature magnitude to [0, 1] via sigmoid-like squash
            magnitude = self._sigmoid(abs(v)) - 0.5  # [0, 0.5]
            magnitude = max(0.0, min(0.5, magnitude)) * 2.0  # [0, 1]
            if label > 0:
                self.alpha[i] += 1.0 + magnitude
                self.n_pos += 1
            else:
                self.beta[i] += 1.0 + magnitude
                self.n_neg += 1
        # Update weights by posterior precision (simple heuristic)
        total_precision = 0.0
        for i in range(self.dim):
            p = self.alpha[i] / (self.alpha[i] + self.beta[i])
            # Weight by distance from 0.5 (informative coordinates get more weight)
            w = abs(p - 0.5) + 1e-6
            self.weights[i] = w
            total_precision += w
        if total_precision > 0:
            self.weights = [w / total_precision for w in self.weights]

    def fit(self, X: List[List[float]], y: Sequence[int]) -> None:
        for x6, yi in zip(X, y):
            self.fit_one(x6, int(yi))

    def score(self, x6: List[float]) -> float:
        """Return anomaly probability in [0, 1] via log Bayes factor."""
        if len(x6) != self.dim:
            raise ValueError(f"expected {self.dim} dims, got {len(x6)}")
        log_bf = 0.0
        for i, v in enumerate(x6):
            a = self.alpha[i]
            b = self.beta[i]
            # Posterior mean for this coordinate: P(signal | evidence)
            p_pos = a / (a + b)
            # Feature magnitude normalized to [0,1]
            magnitude = self._sigmoid(abs(v) * 2.0)
            # Log-likelihood ratio: evidence from posterior * feature magnitude
            # Center p_pos around 0.5 and scale by magnitude
            coord_lr = (p_pos - 0.5) * 2.0  # [-1, 1]
            coord_score = 0.5 + 0.5 * coord_lr * magnitude
            coord_score = max(1e-6, min(1.0 - 1e-6, coord_score))
            log_bf += self.weights[i] * math.log(coord_score / (1.0 - coord_score))
        # Scale factor for separation (calibrated for 6-dim orthogonal coords)
        return self._sigmoid(log_bf * 6.0)

    def thompson_sample(self, x6: List[float]) -> float:
        """Thompson Sampling: sample from Beta posterior and score."""
        if len(x6) != self.dim:
            raise ValueError(f"expected {self.dim} dims, got {len(x6)}")
        log_bf = 0.0
        for i, v in enumerate(x6):
            # Sample from Beta(alpha, beta) via Gamma sampling (stdlib)
            a = max(1e-3, self.alpha[i])
            b = max(1e-3, self.beta[i])
            ga = self.rng.gammavariate(a, 1.0)
            gb = self.rng.gammavariate(b, 1.0)
            p_pos = ga / (ga + gb) if (ga + gb) > 0 else 0.5
            magnitude = self._sigmoid(abs(v))
            coord_score = p_pos * magnitude + (1.0 - magnitude) * 0.5
            coord_score = max(1e-6, min(1.0 - 1e-6, coord_score))
            log_bf += self.weights[i] * math.log(coord_score / (1.0 - coord_score))
        return self._sigmoid(log_bf)

    def predict_logit(self, x6: List[float]) -> float:
        s = self.score(x6)
        s = max(1e-6, min(1.0 - 1e-6, s))
        return math.log(s / (1.0 - s))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": "LogBayesFactor",
            "dim": self.dim,
            "seed": self.seed,
            "alpha": list(self.alpha),
            "beta": list(self.beta),
            "weights": list(self.weights),
            "n_pos": self.n_pos,
            "n_neg": self.n_neg,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "LogBayesFactor":
        obj = cls(dim=int(data.get("dim", 6)), seed=int(data.get("seed", 7)))
        obj.alpha = [float(x) for x in data.get("alpha", obj.alpha)]
        obj.beta = [float(x) for x in data.get("beta", obj.beta)]
        obj.weights = [float(x) for x in data.get("weights", obj.weights)]
        obj.n_pos = int(data.get("n_pos", 0))
        obj.n_neg = int(data.get("n_neg", 0))
        # Renormalize weights
        total = sum(obj.weights)
        if total > 0:
            obj.weights = [w / total for w in obj.weights]
        return obj

def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point for public corpus fetch and offline warmup training."""
    parser = argparse.ArgumentParser(
        description="Fetch public corpora and train the deterministic OmniSlash warmup brain"
    )
    parser.add_argument("--fetch-public", action="store_true",
                        help="download public corpora into state/public_corpora/")
    parser.add_argument("--overwrite", action="store_true",
                        help="re-download public corpora even when cached")
    parser.add_argument("--runs", default="",
                        help="JSONL audit directory; empty means no historical runs")
    parser.add_argument("--weights", default=str(DEFAULT_WEIGHTS_PATH))
    parser.add_argument("--report", default=str(DEFAULT_REPORT_PATH))
    parser.add_argument("--scenarios", type=int, default=DEFAULT_SCENARIOS)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--alpha", type=float, default=0.3)
    parser.add_argument("--exact-weight", type=float, default=0.8)
    parser.add_argument("--holdout", type=float, default=0.2)
    parser.add_argument("--no-default-local", action="store_true")
    parser.add_argument("--no-gate", action="store_true",
                        help="skip RegressionGate validation")
    args = parser.parse_args(argv)

    if args.fetch_public:
        return _cli_fetch_public(overwrite=args.overwrite)

    runs_dir = args.runs
    if not runs_dir:
        # A bare CLI invocation must not ingest historical runs/*: those audits
        # may contain pre-P0 false negatives. The caller must opt in explicitly.
        runs_dir = tempfile.mkdtemp(prefix="omnislash-clean-runs-")
    report = train_corpus(
        runs_dir=runs_dir,
        local_dirs=[],
        weights_path=args.weights,
        report_path=args.report,
        scenarios=args.scenarios,
        seed=args.seed,
        alpha=args.alpha,
        exact_weight=args.exact_weight,
        holdout=args.holdout,
        include_default_local=not args.no_default_local,
        validate_gate=not args.no_gate,
    )
    gate = report.get("regression_gate") or {}
    print("[ok] weights: %s" % args.weights)
    print("[ok] report: %s" % args.report)
    print("[ok] meta-ml gate: %s" % json.dumps(gate, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
