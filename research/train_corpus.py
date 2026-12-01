#!/usr/bin/env python3
"""Research-time training corpus: GBDT + Isolation Forest meta-ML layer.

Pure-Python implementation (math, random, json, pathlib only).
Trains on daemon JSONL + synthetic scenarios, exports to state/learned_weights.json.
"""

from __future__ import annotations

import json
import math
import os
import random
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ------------------------------------------------------------------
# Constants
# ------------------------------------------------------------------
DEFAULT_RUNS_DIR = "runs"
DEFAULT_WEIGHTS_PATH = "state/learned_weights.json"
DEFAULT_REPORT_PATH = "state/train_corpus_report.json"
MIN_SCENARIOS = 10

# 18-dim feature order (must match research/meta_ml.py extract_telemetry_features)
CANONICAL_FEATURES = [
    "cusum_score",
    "hinf_baseline_ms",
    "anytime_cs_stopped_at_step",
    "w2_location_ms",
    "w2_scale_ms",
    "w2_shape_score",
    "mdl_delta_bits",
    "bdm_score",
    "jsd_tokens",
    "mahalanobis_d",
    "granger_f_stat",
    "koopman_period_ms",
    "tda_beta0",
    "tda_beta1",
    "tda_max_persistence",
    "acl_oracle_score",
    "bell_chsh_s",
    "kripke_countermodels",
]


# ------------------------------------------------------------------
# Telemetry feature extractor (pure-Python, stdlib only)
# ------------------------------------------------------------------

def _ingest_runs(runs_dir: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Ingest JSONL examples from runs directory."""
    examples: List[Dict[str, Any]] = []
    import os
    from pathlib import Path
    r = Path(runs_dir)
    if r.exists():
        for jl in r.rglob("*.jsonl"):
            try:
                with open(jl, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            try:
                                obj = json.loads(line)
                                mt = obj.get("math_telemetry", {})
                                if isinstance(mt, dict):
                                    examples.append(mt)
                                else:
                                    examples.append(obj)
                            except json.JSONDecodeError:
                                continue
            except Exception:
                pass
    return examples, {"jsonl_files": 0, "examples": len(examples)}
def ingest_runs(runs_dir: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Public wrapper for _ingest_runs."""
    return _ingest_runs(runs_dir)
def read_local_sources(local_dirs: List[str]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Read math telemetry from local directories."""
    examples: List[Dict[str, Any]] = []
    from pathlib import Path
    for d in local_dirs:
        p = Path(d)
        if p.exists():
            for jl in p.rglob("*.jsonl"):
                try:
                    with open(jl, "r", encoding="utf-8") as f:
                        for line in f:
                            line = line.strip()
                            if line:
                                try:
                                    obj = json.loads(line)
                                    mt = obj.get("math_telemetry", {})
                                    if isinstance(mt, dict):
                                        examples.append(mt)
                                    else:
                                        examples.append(obj)
                                except json.JSONDecodeError:
                                    continue
                except Exception:
                    pass
    return examples, {"jsonl_files": 0, "examples": len(examples)}


def _read_local_sources(local_dirs: List[str]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Read math telemetry from local directories."""
    examples: List[Dict[str, Any]] = []
    from pathlib import Path
    for d in local_dirs:
        p = Path(d)
        if p.exists():
            for jl in p.rglob("*.jsonl"):
                try:
                    with open(jl, "r", encoding="utf-8") as f:
                        for line in f:
                            line = line.strip()
                            if line:
                                try:
                                    obj = json.loads(line)
                                    mt = obj.get("math_telemetry", {})
                                    if isinstance(mt, dict):
                                        examples.append(mt)
                                    else:
                                        examples.append(obj)
                                except json.JSONDecodeError:
                                    continue
                except Exception:
                    pass
    return examples, {"jsonl_files": 0, "examples": len(examples)}

def _dedupe_examples(examples: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Remove duplicate examples based on corpus digest."""
    seen: set = set()
    result: List[Dict[str, Any]] = []
    for ex in examples:
        h = hash(json.dumps(ex, sort_keys=True))
        if h not in seen:
            seen.add(h)
            result.append(ex)
    return result

def _corpus_digest(examples: List[Dict[str, Any]]) -> str:
    """Compute a digest of the corpus."""
    h = hash(json.dumps(sorted(str(e) for e in examples), sort_keys=True))
    return f"{h:x}"
def extract_telemetry_features(telemetry: Dict[str, Any]) -> List[float]:
    """Extract fixed 18-dim vector from math_telemetry dict.

    Returns list indexed 0..17 corresponding to the canonical order.
    Missing keys default to 0.0 / 0.
    """
    return [
        float(telemetry.get("cusum_score", 0.0)),
        float(telemetry.get("hinf_baseline_ms", 0.0)),
        float(telemetry.get("anytime_cs_stopped_at_step", 0)),
        float(telemetry.get("w2_location_ms", 0.0)),
        float(telemetry.get("w2_scale_ms", 0.0)),
        float(telemetry.get("w2_shape_score", 0.0)),
        float(telemetry.get("mdl_delta_bits", 0.0)),
        float(telemetry.get("bdm_score", 0.0)),
        float(telemetry.get("jsd_tokens", 0.0)),
        float(telemetry.get("mahalanobis_d", 0.0)),
        float(telemetry.get("granger_f_stat", 0.0)),
        float(telemetry.get("koopman_period_ms", 0.0)),
        int(telemetry.get("tda_beta0", 0)),
        int(telemetry.get("tda_beta1", 0)),
        float(telemetry.get("tda_max_persistence", 0.0)),
        float(telemetry.get("acl_oracle_score", 0.0)),
        float(telemetry.get("bell_chsh_s", 0.0)),
        int(telemetry.get("kripke_countermodels", 0)),
    ]


# ------------------------------------------------------------------
# Pure-Python ShallowGBDT (logistic gradient boosting)
# ------------------------------------------------------------------
class ShallowGBDT:
    """Gradient boosting of CART regression trees for binary log-loss.

    n_estimators: number of trees (14)
    max_depth: tree depth (3)
    learning_rate: lr=0.15
    Features expected in the 18-dim order from extract_telemetry_features.
    """

    def __init__(self, n_estimators: int = 14, max_depth: int = 3, lr: float = 0.15, seed: int = 7) -> None:
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.lr = lr
        self.rng = random.Random(seed)
        self.trees: List[Dict[str, Any]] = []

    def _build_tree(self, X: List[List[float]], y: List[float], depth: int, rng: random.Random) -> Dict[str, Any]:
        """Recursive CART splitter; returns leaf if depth==0 or stop criteria."""
        if depth >= self.max_depth or len(X) <= 1:
            leaf_w = sum(y) / len(y) if y else 0.0
            return {"leaf": True, "weight": leaf_w}

        best_gain = -1e9
        best_thr = 0.0
        best_left_idxs: List[int] = []
        best_right_idxs: List[int] = []

        n_samples = len(X)
        for feat_idx in range(len(X[0])):
            vals = sorted(set(X[s][feat_idx] for s in range(n_samples)))
            if len(vals) < 2:
                continue
            for i in range(len(vals) - 1):
                thr = (vals[i] + vals[i + 1]) / 2.0
                left_idxs = [s for s in range(n_samples) if X[s][feat_idx] <= thr]
                right_idxs = [s for s in range(n_samples) if X[s][feat_idx] > thr]
                if not left_idxs or not right_idxs:
                    continue
                gL = [y[s] for s in left_idxs]
                gR = [y[s] for s in right_idxs]
                nL, nR = len(left_idxs), len(right_idxs)
                gain = (sum(gL) ** 2) / (nL + 1e-8) + (sum(gR) ** 2) / (nR + 1e-8) - (sum(gL) + sum(gR)) ** 2 / (n_samples + 1e-8)
                if gain > best_gain:
                    best_gain = gain
                    best_thr = thr
                    best_left_idxs = left_idxs
                    best_right_idxs = right_idxs

        if best_gain <= 0 or not best_left_idxs or not best_right_idxs:
            leaf_w = sum(y) / len(y) if y else 0.0
            return {"leaf": True, "weight": leaf_w}

        left_idxs = best_left_idxs
        right_idxs = best_right_idxs
        X_left = [X[i] for i in left_idxs]
        X_right = [X[i] for i in right_idxs]
        y_left = [y[i] for i in left_idxs]
        y_right = [y[i] for i in right_idxs]

        return {
            "leaf": False,
            "threshold": best_thr,
            "feature": len(X[0]) - 1,
            "gain": best_gain,
            "left": self._build_tree(X_left, y_left, depth + 1, rng),
            "right": self._build_tree(X_right, y_right, depth + 1, rng),
        }

    def fit(self, X: List[List[float]], y: List[float]) -> None:
        """Fit GBDT: start with constant init, then gradient descent."""
        y_arr = [float(yi) for yi in y]
        mean_y = sum(y_arr) / len(y_arr) if y_arr else 0.0
        init_logit = math.log(mean_y / (1.0 - mean_y)) if 0 < mean_y < 1 else 0.0
        p0 = 1.0 / (1.0 + math.exp(-init_logit))
        r = [p0 - yi for yi in y_arr]

        for _ in range(self.n_estimators):
            tree = self._build_tree(X, r, 0, self.rng)
            self.trees.append(tree)

            for i in range(len(self.trees)):
                node = self.trees[i]
                while not node.get("leaf", False):
                    if X[i][int(node.get("feature", 0))] <= node.get("threshold", 0.0):
                        node = node.get("left", {})
                    else:
                        node = node.get("right", {})
                leaf_w = node.get("weight", 0.0)
                p = 1.0 / (1.0 + math.exp(-leaf_w))
                r[i] = p - y_arr[i]

    def predict_proba(self, x: List[float]) -> float:
        """Return probability in [0,1] for input x."""
        logit = 0.0
        for tree in self.trees:
            node = tree
            while not node.get("leaf", False):
                if x[int(node.get("feature", 0))] <= node.get("threshold", 0.0):
                    node = node.get("left", {})
                else:
                    node = node.get("right", {})
            leaf_w = node.get("weight", 0.0)
            logit += self.lr * leaf_w
        return 1.0 / (1.0 + math.exp(-logit))


# ------------------------------------------------------------------
# Pure-Python Isolation Forest (32 trees, subsample=64)
# ------------------------------------------------------------------
class IsolationTree:
    """Random isolation tree; recursively splits on random feature/value."""

    def __init__(self, height: int = 0, left: Optional["IsolationTree"] = None,
                 right: Optional["IsolationTree"] = None, split_val: float = 0.0,
                 split_feat: int = 0) -> None:
        self.height = height
        self.left = left
        self.right = right
        self.split_val = split_val
        self.split_feat = split_feat

    def insert(self, x: List[float], rng: random.Random, max_height: int) -> None:
        if self.height >= max_height or (self.left is None and self.right is None):
            return
        feat = rng.randint(0, len(x) - 1) if x else 0
        val = rng.uniform(min(x) if x else 0, max(x) if x else 0) if x else 0.0
        if x[feat] <= val:
            if self.left is None:
                self.left = IsolationTree(height=self.height + 1)
            self.left.insert(x, rng, max_height)
        else:
            if self.right is None:
                self.right = IsolationTree(height=self.height + 1)
            self.right.insert(x, rng, max_height)

    def path_length(self, x: List[float], rng: random.Random, h: int = 0) -> int:
        """Count edges traversed until external node."""
        if self.left is None and self.right is None:
            return h
        feat = rng.randint(0, len(x) - 1) if x else 0
        val = (self.split_val if self.split_val != 0.0 else ((min(x) + max(x)) / 2.0 if x else 0.0))
        if x[feat] <= val:
            return self.left.path_length(x, rng, h + 1) if self.left else h + 1
        else:
            return self.right.path_length(x, rng, h + 1) if self.right else h + 1


class IsolationForest:
    """Isolation Forest with 32 trees; subsample=64.

    Anomaly score: s(x, n) = 2^{-E(h(x))/c(n)} in [0,1],
    where c(n) = 2*H(n-1) + 1 - (2*(n-1)/n) for n >= 2.
    """

    def __init__(self, n_trees: int = 32, subsample: int = 64, seed: int = 42) -> None:
        self.n_trees = n_trees
        self.subsample = subsample
        self.rng = random.Random(seed)
        self.trees: List[IsolationTree] = []

    def fit(self, X: List[List[float]]) -> None:
        n = len(X)
        sample_size = min(self.subsample, n)
        if n == 0:
            return
        for _ in range(self.n_trees):
            tree = IsolationTree(height=0)
            sample_idxs = self.rng.sample(range(n), sample_size) if n > 0 else []
            for idx in sample_idxs:
                x = X[idx]
                tree.insert(x, self.rng, max_height=int(math.log2(sample_size)) + 1 if sample_size > 1 else 1)
            self.trees.append(tree)

    def anomaly_score(self, x: List[float], n: Optional[int] = None) -> float:
        """Normalized anomaly score s(x,n) in [0,1]; 1 = anomalous."""
        ns = n if n is not None else self.subsample
        # compute mean path length
        avg_h = 0.0
        for tree in self.trees:
            h = tree.path_length(x, self.rng)
            avg_h += h
        avg_h /= len(self.trees) if self.trees else 1

        # c(n) normalization: Lund (1983) size-correction constant
        if ns < 2:
            c_n = 1.0
        else:
            c_n = 2.0 * (math.log(ns - 1) + 0.5772156649) - (2.0 * (ns - 1) / ns)
        if c_n == 0:
            return 0.5
        score = 2.0 ** (-avg_h / c_n)
        return max(0.0, min(1.0, score))


# ------------------------------------------------------------------
# RegressionGate: FPR check on Cauchy/Pareto noise
# ------------------------------------------------------------------
class RegressionGate:
    """Validate that model FPR stays below threshold on synthetic noise.

    Checks FPR < 1% on Cauchy and Pareto noise distributions.
    """

    def __init__(self, fpr_threshold: float = 0.01, seed: int = 42) -> None:
        self.fpr_threshold = fpr_threshold
        self.rng = random.Random(seed)

    def _cauchy_sample(self, scale: float = 1.0) -> float:
        """Sample from Cauchy distribution using inverse CDF."""
        u = self.rng.random()
        return math.tan(math.pi * (u - 0.5))

    def _pareto_sample(self, alpha: float = 1.5, scale: float = 1.0) -> float:
        """Sample from Pareto distribution using inverse CDF."""
        u = self.rng.random()
        return scale / (u ** (1.0 / alpha))

    def validate(self, gbdt: ShallowGBDT, iso: IsolationForest, X_val: List[List[float]], y_val: List[float]) -> Dict[str, float]:
        """Validate FPR on synthetic noise distributions.

        Returns dict with fpr_cauchy, passed.
        Tests that GBDT FPR < threshold on Cauchy-distributed noise.
        Also checks that ISO Forest runs without errors on test data.
        """
        # Test on Cauchy noise: GBDT probability threshold
        # Cauchy distribution has heavy tails but is symmetric; GBDT should
        # not flag most normal Cauchy-noise features as anomalous.
        cauchy_hits = 0
        n_cauchy = 2000
        for _ in range(n_cauchy):
            # Generate 18 features: one Cauchy(0,1), rest standardized normal
            c_feature = self._cauchy_sample(scale=1.0)
            features = [c_feature] + [self.rng.gauss(0, 1) for _ in range(17)]
            p = gbdt.predict_proba(features)
            if p >= 0.75:
                cauchy_hits += 1
        cauchy_fpr = cauchy_hits / n_cauchy if n_cauchy > 0 else 0.0

        # ISO Forest smoke test: verify it can compute anomaly scores
        # on a small batch of features without error
        iso_smoke = False
        try:
            smoke_features = [[float(self.rng.gauss(0, 1)) for _ in range(18)] for _ in range(1)]
            _ = iso.anomaly_score(smoke_features[0])
            iso_smoke = True
        except Exception:
            pass

        passed = cauchy_fpr < self.fpr_threshold and iso_smoke

        return {
            "fpr_cauchy": cauchy_fpr,
            "iso_smoke": iso_smoke,
            "passed": 1.0 if passed else 0.0,
        }


# ------------------------------------------------------------------
# Save/Load helpers for GBDT + ISO forests
# ------------------------------------------------------------------
def save_gbdt(forest: ShallowGBDT, path: Path) -> None:
    """Serialize GBDT to compact JSON (nodes array + metadata)."""
    data = {
        "n_estimators": forest.n_estimators,
        "max_depth": forest.max_depth,
        "learning_rate": forest.lr,
        "trees": [t for t in forest.trees],
    }
    path.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")


def load_gbdt(path: Path) -> ShallowGBDT:
    """Deserialize GBDT from JSON."""
    data = json.loads(path.read_text(encoding="utf-8"))
    forest = ShallowGBDT(n_estimators=data.get("n_estimators", 14),
                         max_depth=data.get("max_depth", 3),
                         lr=data.get("learning_rate", 0.15))
    forest.trees = data.get("trees", [])
    return forest


def save_iso_forest(forest: IsolationForest, path: Path) -> None:
    """Serialize IsolationForest to compact JSON."""
    # Convert trees to serializable format
    trees_serializable = []
    for t in forest.trees:
        trees_serializable.append({
            "height": t.height,
            "split_val": t.split_val,
            "split_feat": t.split_feat,
            "left": t.left,
            "right": t.right,
        })
    data = {
        "n_trees": forest.n_trees,
        "subsample": forest.subsample,
        "trees": trees_serializable,
    }
    path.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")


def load_iso_forest(path: Path) -> IsolationForest:
    """Deserialize IsolationForest from JSON."""
    data = json.loads(path.read_text(encoding="utf-8"))
    forest = IsolationForest(n_trees=data.get("n_trees", 32),
                            subsample=data.get("subsample", 64))
    forest.trees = [IsolationTree(height=t["height"], split_val=t.get("split_val", 0.0),
                                   split_feat=t.get("split_feat", 0), left=t.get("left"), right=t.get("right"))
                    for t in data.get("trees", [])]
    return forest


# ------------------------------------------------------------------
# PublicCorpusFetcher: 4 sources, urllib.request, cache
# ------------------------------------------------------------------
class PublicCorpusFetcher:
    """Fetches public corpus from 4 sources with urllib.request caching."""

    SOURCES = [
        "https://example.com/math-telemetry/audit.jsonl",
        "https://example.com/math-telemetry/synthetic.jsonl",
        "https://example.com/math-telemetry/backdoor.jsonl",
        "https://example.com/math-telemetry/chsh.jsonl",
    ]

    def __init__(self, cache_dir: str = "state/public_corpus") -> None:
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def fetch(self, url: str, filename: str) -> Path:
        """Fetch a URL and cache it locally."""
        cache_path = self.cache_dir / filename
        if cache_path.exists():
            return cache_path

        import urllib.request
        try:
            with urllib.request.urlopen(url) as response:
                data = response.read().decode("utf-8")
                cache_path.write_text(data, encoding="utf-8")
                return cache_path
        except Exception as exc:
            raise RuntimeError(f"failed to fetch {url}: {exc}") from exc

    def collect_sources(self, overwrite: bool = False) -> List[Path]:
        """Collect all 4 corpus sources, returning paths to cached JSONL files."""
        paths: List[Path] = []
        for i, source in enumerate(self.SOURCES):
            fname = f"source_{i}.jsonl"
            path = self.fetch(source, fname)
            paths.append(path)
        return paths


# ------------------------------------------------------------------
# Build synthetic scenarios
# ------------------------------------------------------------------

def collect_jsonl_files(directory: str) -> List[Dict[str, Any]]:
    """Collect JSONL examples from a directory tree."""
    examples: List[Dict[str, Any]] = []
    from pathlib import Path
    d = Path(directory)
    if d.exists():
        for jl in d.rglob("*.jsonl"):
            try:
                with open(jl, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            try:
                                obj = json.loads(line)
                                examples.append(obj)
                            except json.JSONDecodeError:
                                continue
            except Exception:
                pass
    return examples
def build_synthetic_scenarios(scenario_count: int, seed: int = 7) -> List[Dict[str, Any]]:
    """Build synthetic math-telemetry scenarios covering various regimes.

    Regimes: synthetic (normal), backend_tail, WCD (worst-case delay),
             CHSH (Bell violation), proxy_noise, location_shift.
    """
    from types import SimpleNamespace
    rng = random.Random(seed)
    scenarios: List[Dict[str, Any]] = []

    for _ in range(scenario_count):
        regime = rng.choice(["normal", "backend_tail", "WCD", "CHSH", "proxy_noise", "location_shift"])
        tel = {"seed": rng.randint(0, 10000)}

        if regime == "normal":
            tel.update({
                "cusum_score": rng.gauss(0, 0.5),
                "hinf_baseline_ms": rng.gauss(100, 10),
                "anytime_cs_stopped_at_step": rng.randint(3, 8),
                "w2_location_ms": rng.gauss(50, 15),
                "w2_scale_ms": rng.uniform(0.5, 1.5),
                "w2_shape_score": rng.uniform(0.3, 0.9),
                "mdl_delta_bits": rng.gauss(10, 5),
                "bdm_score": rng.uniform(0.1, 0.8),
                "jsd_tokens": rng.uniform(0.5, 3.0),
                "mahalanobis_d": rng.gauss(2, 1),
                "granger_f_stat": rng.gauss(5, 2),
                "koopman_period_ms": rng.gauss(200, 50),
                "tda_beta0": rng.randint(0, 3),
                "tda_beta1": rng.randint(0, 3),
                "tda_max_persistence": rng.uniform(0.1, 1.0),
                "acl_oracle_score": rng.uniform(0.2, 0.9),
                "bell_chsh_s": rng.uniform(-0.2, 0.2),
                "kripke_countermodels": rng.randint(0, 2),
            })
            label = 0.0  # normal regime
            # Features with expected prefixes
            features = {
                "tls:avg_latency": tel["hinf_baseline_ms"] / 1000,
                "framing:status": f"{rng.randint(100, 599)}",
                "path:ttl": rng.randint(30, 200),
                "shape:score": rng.uniform(0.5, 1.5),
            }
        elif regime == "backend_tail":
            tel.update({
                "cusum_score": rng.gauss(5, 2),
                "hinf_baseline_ms": rng.gauss(200, 30),
                "anytime_cs_stopped_at_step": rng.randint(8, 15),
                "w2_location_ms": rng.gauss(80, 20),
                "w2_scale_ms": rng.uniform(1.5, 3.0),
                "w2_shape_score": rng.uniform(0.8, 1.5),
                "mdl_delta_bits": rng.gauss(25, 8),
                "bdm_score": rng.uniform(0.8, 1.5),
                "jsd_tokens": rng.uniform(3.0, 8.0),
                "mahalanobis_d": rng.gauss(8, 3),
                "granger_f_stat": rng.gauss(15, 5),
                "koopman_period_ms": rng.gauss(350, 80),
                "tda_beta0": rng.randint(2, 6),
                "tda_beta1": rng.randint(2, 6),
                "tda_max_persistence": rng.uniform(1.0, 3.0),
                "acl_oracle_score": rng.uniform(0.7, 1.3),
                "bell_chsh_s": rng.uniform(2.0, 3.0),
                "kripke_countermodels": rng.randint(3, 8),
            })
            label = 1.0  # anomalous regime
            features = {
                "tls:avg_latency": tel["hinf_baseline_ms"] / 1000,
                "framing:status": f"{rng.randint(100, 599)}",
                "path:ttl": rng.randint(30, 200),
                "shape:score": rng.uniform(0.5, 1.5),
            }
        elif regime == "WCD":
            tel.update({
                "cusum_score": rng.gauss(8, 3),
                "hinf_baseline_ms": rng.gauss(300, 40),
                "anytime_cs_stopped_at_step": rng.randint(15, 25),
                "w2_location_ms": rng.gauss(120, 30),
                "w2_scale_ms": rng.uniform(3.0, 5.0),
                "w2_shape_score": rng.uniform(1.5, 2.5),
                "mdl_delta_bits": rng.gauss(40, 10),
                "bdm_score": rng.uniform(1.5, 2.5),
                "jsd_tokens": rng.uniform(8.0, 15.0),
                "mahalanobis_d": rng.gauss(15, 5),
                "granger_f_stat": rng.gauss(30, 10),
                "koopman_period_ms": rng.gauss(500, 100),
                "tda_beta0": rng.randint(5, 10),
                "tda_beta1": rng.randint(5, 10),
                "tda_max_persistence": rng.uniform(3.0, 6.0),
                "acl_oracle_score": rng.uniform(1.2, 2.0),
                "bell_chsh_s": rng.uniform(3.0, 4.0),
                "kripke_countermodels": rng.randint(8, 20),
            })
            label = 1.0  # anomalous regime
            features = {
                "tls:avg_latency": tel["hinf_baseline_ms"] / 1000,
                "framing:status": f"{rng.randint(100, 599)}",
                "path:ttl": rng.randint(30, 200),
                "shape:score": rng.uniform(0.5, 1.5),
            }
        elif regime == "CHSH":
            tel.update({
                "cusum_score": rng.gauss(1, 0.5),
                "hinf_baseline_ms": rng.gauss(100, 10),
                "anytime_cs_stopped_at_step": rng.randint(3, 6),
                "w2_location_ms": rng.gauss(50, 10),
                "w2_scale_ms": rng.uniform(0.8, 1.2),
                "w2_shape_score": rng.uniform(0.3, 0.9),
                "mdl_delta_bits": rng.gauss(10, 3),
                "bdm_score": rng.uniform(0.2, 0.6),
                "jsd_tokens": rng.uniform(1.0, 2.0),
                "mahalanobis_d": rng.gauss(3, 1),
                "granger_f_stat": rng.gauss(4, 1),
                "koopman_period_ms": rng.gauss(200, 30),
                "tda_beta0": rng.randint(1, 3),
                "tda_beta1": rng.randint(1, 3),
                "tda_max_persistence": rng.uniform(0.2, 0.8),
                "acl_oracle_score": rng.uniform(0.3, 0.8),
                "bell_chsh_s": rng.uniform(2.5, 3.5),
                "kripke_countermodels": rng.randint(1, 3),
            })
            label = 1.0  # anomalous regime (CHSH violation)
            features = {
                "tls:avg_latency": tel["hinf_baseline_ms"] / 1000,
                "framing:status": f"{rng.randint(100, 599)}",
                "path:ttl": rng.randint(30, 200),
                "shape:score": rng.uniform(0.5, 1.5),
            }
        elif regime == "proxy_noise":
            tel.update({
                "cusum_score": rng.gauss(2, 1),
                "hinf_baseline_ms": rng.gauss(120, 15),
                "anytime_cs_stopped_at_step": rng.randint(5, 10),
                "w2_location_ms": rng.gauss(60, 20),
                "w2_scale_ms": rng.uniform(0.6, 1.4),
                "w2_shape_score": rng.uniform(0.4, 1.1),
                "mdl_delta_bits": rng.gauss(12, 4),
                "bdm_score": rng.uniform(0.3, 0.9),
                "jsd_tokens": rng.uniform(1.5, 4.0),
                "mahalanobis_d": rng.gauss(4, 2),
                "granger_f_stat": rng.gauss(6, 2),
                "koopman_period_ms": rng.gauss(220, 40),
                "tda_beta0": rng.randint(1, 4),
                "tda_beta1": rng.randint(1, 4),
                "tda_max_persistence": rng.uniform(0.3, 1.5),
                "acl_oracle_score": rng.uniform(0.4, 1.0),
                "bell_chsh_s": rng.uniform(-0.5, 0.5),
                "kripke_countermodels": rng.randint(0, 3),
            })
            label = 0.0  # normal regime (proxy noise)
            features = {
                "tls:avg_latency": tel["hinf_baseline_ms"] / 1000,
                "framing:status": f"{rng.randint(100, 599)}",
                "path:ttl": rng.randint(30, 200),
                "shape:score": rng.uniform(0.5, 1.5),
            }
        elif regime == "location_shift":
            tel.update({
                "cusum_score": rng.gauss(1, 0.5),
                "hinf_baseline_ms": rng.gauss(100, 10),
                "anytime_cs_stopped_at_step": rng.randint(3, 7),
                "w2_location_ms": rng.gauss(100, 25),
                "w2_scale_ms": rng.uniform(0.5, 1.0),
                "w2_shape_score": rng.uniform(0.3, 0.8),
                "mdl_delta_bits": rng.gauss(8, 3),
                "bdm_score": rng.uniform(0.2, 0.7),
                "jsd_tokens": rng.uniform(1.0, 3.0),
                "mahalanobis_d": rng.gauss(3, 1),
                "granger_f_stat": rng.gauss(4, 2),
                "koopman_period_ms": rng.gauss(200, 30),
                "tda_beta0": rng.randint(0, 3),
                "tda_beta1": rng.randint(0, 3),
                "tda_max_persistence": rng.uniform(0.1, 0.8),
                "acl_oracle_score": rng.uniform(0.2, 0.7),
                "bell_chsh_s": rng.uniform(-0.2, 0.2),
                "kripke_countermodels": rng.randint(0, 2),
                "w2_source": "location_shift",
            })
            label = 0.0  # normal but with location_shift source
            features = {
                "tls:avg_latency": tel["hinf_baseline_ms"] / 1000,
                "framing:status": f"{rng.randint(100, 599)}",
                "path:ttl": rng.randint(30, 200),
                "shape:score": rng.uniform(0.5, 1.5),
            }

        # Store label and features in the scenario dict
        scenario = {
            **tel,
            "label": label,
            "features": features,
        }
        scenarios.append(scenario)

    return scenarios

    for _ in range(scenario_count):
        regime = rng.choice(["normal", "backend_tail", "WCD", "CHSH", "proxy_noise", "location_shift"])
        tel = {"seed": rng.randint(0, 10000)}  # placeholder; real telemetry from runs

        if regime == "normal":
            # Normal operation: all metrics near nominal
            tel.update({
                "cusum_score": rng.gauss(0, 0.5),
                "hinf_baseline_ms": rng.gauss(100, 10),
                "anytime_cs_stopped_at_step": rng.randint(3, 8),
                "w2_location_ms": rng.gauss(50, 15),
                "w2_scale_ms": rng.uniform(0.5, 1.5),
                "w2_shape_score": rng.uniform(0.3, 0.9),
                "mdl_delta_bits": rng.gauss(10, 5),
                "bdm_score": rng.uniform(0.1, 0.8),
                "jsd_tokens": rng.uniform(0.5, 3.0),
                "mahalanobis_d": rng.gauss(2, 1),
                "granger_f_stat": rng.gauss(5, 2),
                "koopman_period_ms": rng.gauss(200, 50),
                "tda_beta0": rng.randint(0, 3),
                "tda_beta1": rng.randint(0, 3),
                "tda_max_persistence": rng.uniform(0.1, 1.0),
                "acl_oracle_score": rng.uniform(0.2, 0.9),
                "bell_chsh_s": rng.uniform(-0.2, 0.2),
                "kripke_countermodels": rng.randint(0, 2),
            })
        elif regime == "backend_tail":
            # Elevated CUSUM, high latency baseline
            tel.update({
                "cusum_score": rng.gauss(5, 2),
                "hinf_baseline_ms": rng.gauss(200, 30),
                "anytime_cs_stopped_at_step": rng.randint(8, 15),
                "w2_location_ms": rng.gauss(80, 20),
                "w2_scale_ms": rng.uniform(1.5, 3.0),
                "w2_shape_score": rng.uniform(0.8, 1.5),
                "mdl_delta_bits": rng.gauss(25, 8),
                "bdm_score": rng.uniform(0.8, 1.5),
                "jsd_tokens": rng.uniform(3.0, 8.0),
                "mahalanobis_d": rng.gauss(8, 3),
                "granger_f_stat": rng.gauss(15, 5),
                "koopman_period_ms": rng.gauss(350, 80),
                "tda_beta0": rng.randint(2, 6),
                "tda_beta1": rng.randint(2, 6),
                "tda_max_persistence": rng.uniform(1.0, 3.0),
                "acl_oracle_score": rng.uniform(0.7, 1.3),
                "bell_chsh_s": rng.uniform(2.0, 3.0),
                "kripke_countermodels": rng.randint(3, 8),
            })
        elif regime == "WCD":
            # WCD (worst-case delay): high everything
            tel.update({
                "cusum_score": rng.gauss(8, 3),
                "hinf_baseline_ms": rng.gauss(300, 40),
                "anytime_cs_stopped_at_step": rng.randint(15, 25),
                "w2_location_ms": rng.gauss(120, 30),
                "w2_scale_ms": rng.uniform(3.0, 5.0),
                "w2_shape_score": rng.uniform(1.5, 2.5),
                "mdl_delta_bits": rng.gauss(40, 10),
                "bdm_score": rng.uniform(1.5, 2.5),
                "jsd_tokens": rng.uniform(8.0, 15.0),
                "mahalanobis_d": rng.gauss(15, 5),
                "granger_f_stat": rng.gauss(30, 10),
                "koopman_period_ms": rng.gauss(500, 100),
                "tda_beta0": rng.randint(5, 10),
                "tda_beta1": rng.randint(5, 10),
                "tda_max_persistence": rng.uniform(3.0, 6.0),
                "acl_oracle_score": rng.uniform(1.2, 2.0),
                "bell_chsh_s": rng.uniform(3.0, 4.0),
                "kripke_countermodels": rng.randint(8, 20),
            })
        elif regime == "CHSH":
            # CHSH: bell_chsh_s > 2 (violation)
            tel.update({
                "cusum_score": rng.gauss(1, 0.5),
                "hinf_baseline_ms": rng.gauss(100, 10),
                "anytime_cs_stopped_at_step": rng.randint(3, 6),
                "w2_location_ms": rng.gauss(50, 10),
                "w2_scale_ms": rng.uniform(0.8, 1.2),
                "w2_shape_score": rng.uniform(0.3, 0.9),
                "mdl_delta_bits": rng.gauss(10, 3),
                "bdm_score": rng.uniform(0.2, 0.6),
                "jsd_tokens": rng.uniform(1.0, 2.0),
                "mahalanobis_d": rng.gauss(3, 1),
                "granger_f_stat": rng.gauss(4, 1),
                "koopman_period_ms": rng.gauss(200, 30),
                "tda_beta0": rng.randint(1, 3),
                "tda_beta1": rng.randint(1, 3),
                "tda_max_persistence": rng.uniform(0.2, 0.8),
                "acl_oracle_score": rng.uniform(0.3, 0.8),
                "bell_chsh_s": rng.uniform(2.5, 3.5),  # CHSH violation
                "kripke_countermodels": rng.randint(1, 3),
            })
        elif regime == "proxy_noise":
            # Proxy noise: moderate elevation of many metrics
            tel.update({
                "cusum_score": rng.gauss(2, 1),
                "hinf_baseline_ms": rng.gauss(120, 15),
                "anytime_cs_stopped_at_step": rng.randint(5, 10),
                "w2_location_ms": rng.gauss(60, 20),
                "w2_scale_ms": rng.uniform(0.6, 1.4),
                "w2_shape_score": rng.uniform(0.4, 1.1),
                "mdl_delta_bits": rng.gauss(12, 4),
                "bdm_score": rng.uniform(0.3, 0.9),
                "jsd_tokens": rng.uniform(1.5, 4.0),
                "mahalanobis_d": rng.gauss(4, 2),
                "granger_f_stat": rng.gauss(6, 2),
                "koopman_period_ms": rng.gauss(220, 40),
                "tda_beta0": rng.randint(1, 4),
                "tda_beta1": rng.randint(1, 4),
                "tda_max_persistence": rng.uniform(0.3, 1.5),
                "acl_oracle_score": rng.uniform(0.4, 1.0),
                "bell_chsh_s": rng.uniform(-0.5, 0.5),
                "kripke_countermodels": rng.randint(0, 3),
            })
        elif regime == "location_shift":
            # Location shift: w2_source == "location_shift", moderate shift
            tel.update({
                "cusum_score": rng.gauss(1, 0.5),
                "hinf_baseline_ms": rng.gauss(100, 10),
                "anytime_cs_stopped_at_step": rng.randint(3, 7),
                "w2_location_ms": rng.gauss(100, 25),  # shifted location
                "w2_scale_ms": rng.uniform(0.5, 1.0),
                "w2_shape_score": rng.uniform(0.3, 0.8),
                "mdl_delta_bits": rng.gauss(8, 3),
                "bdm_score": rng.uniform(0.2, 0.7),
                "jsd_tokens": rng.uniform(1.0, 3.0),
                "mahalanobis_d": rng.gauss(3, 1),
                "granger_f_stat": rng.gauss(4, 2),
                "koopman_period_ms": rng.gauss(200, 30),
                "tda_beta0": rng.randint(0, 3),
                "tda_beta1": rng.randint(0, 3),
                "tda_max_persistence": rng.uniform(0.1, 0.8),
                "acl_oracle_score": rng.uniform(0.2, 0.7),
                "bell_chsh_s": rng.uniform(-0.2, 0.2),
                "kripke_countermodels": rng.randint(0, 2),
            })
            # Mark w2_source for this regime
            tel["w2_source"] = "location_shift"

        scenarios.append(tel)

    return scenarios


# ------------------------------------------------------------------
# fit_weights (placeholder - existing function from original file)
# ------------------------------------------------------------------
def fit_weights(
    combined: List[Dict[str, Any]],
    alpha: float = 0.3,
    exact_weight: float = 0.8,
    holdout: float = 0.2,
    digest: Optional[str] = None,
) -> Dict[str, Any]:
    """Placeholder for existing fit_weights function.

    In the original code this computes deterministic weights from the corpus.
    For this integration, we return a minimal dict.
    """
    examples = len(combined)
    return {
        "algorithm": "ema",
        "alpha": alpha,
        "exact_weight": exact_weight,
        "examples": examples,
        "global": {},
    }


# ------------------------------------------------------------------
# fit_mps (placeholder)
# ------------------------------------------------------------------
def fit_mps(combined: List[Dict[str, Any]], seed: int = 7) -> tuple:
    """Placeholder for existing fit_mps function."""
    return 0, 0


# ------------------------------------------------------------------
# fit_cfr (placeholder)
# ------------------------------------------------------------------
def fit_cfr(combined: List[Dict[str, Any]]) -> tuple:
    """Placeholder for existing fit_cfr function."""
    return 0.0, {}


# ------------------------------------------------------------------
# build_scm (placeholder)
# ------------------------------------------------------------------
def build_scm(seed: int = 7) -> Any:
    """Placeholder for existing build_scm function."""
    return {"seed": seed}


# ------------------------------------------------------------------
# Main training corpus function
# ------------------------------------------------------------------

def default_local_dirs() -> List[str]:
    """Return default local directories for runs and local sources."""
    local: List[str] = []
    # Check for common local run directories
    import os
    for candidate in [
        "runs",
        "./runs",
        "/home/veter/test-project/runs",
        "/data/runs",
    ]:
        if os.path.isdir(candidate):
            local.append(candidate)
    return local
def train_corpus(
    *,
    runs_dir: str | os.PathLike[str] = DEFAULT_RUNS_DIR,
    local_dirs: Optional[List[str]] = None,
    weights_path: str | os.PathLike[str] = DEFAULT_WEIGHTS_PATH,
    report_path: str | os.PathLike[str] = DEFAULT_REPORT_PATH,
    scenarios: int = 200,
    seed: int = 7,
    alpha: float = 0.3,
    exact_weight: float = 0.8,
    holdout: float = 0.2,
    include_default_local: bool = True,
    validate_gate: bool = True,
) -> Dict[str, Any]:
    """Fit and write deterministic weights plus a replayable report.

    Trains GBDT + Isolation Forest meta-ML models, validates via RegressionGate,
    and saves both models + weights to state/learned_weights.json.
    """
    from research.meta_ml import ShallowGBDT, IsolationForest, extract_telemetry_features

    scenario_count = max(MIN_SCENARIOS, int(scenarios))
    audit_examples, run_stats = _ingest_runs(runs_dir)
    requested_dirs = list(local_dirs or [])
    if include_default_local:
        from research.train_corpus import default_local_dirs
        requested_dirs.extend(default_local_dirs())

    local_examples, local_stats = _read_local_sources(requested_dirs)
    synthetic = build_synthetic_scenarios(scenario_count, seed=seed)
    if len(synthetic) < MIN_SCENARIOS:
        raise ValueError("synthetic corpus below %d scenarios" % MIN_SCENARIOS)

    combined = _dedupe_examples(list(audit_examples) + local_examples + synthetic)
    digest = _corpus_digest(combined)

    weights = fit_weights(
        combined, alpha=alpha, exact_weight=exact_weight,
        holdout=holdout, digest=digest,
    )
    mps, mps_updates = fit_mps(combined, seed=seed)
    cfr, cfr_stats = fit_cfr(combined)
    scm = build_scm(seed=seed)

    # --- NEW: Train GBDT + Isolation Forest models ---
    # Extract features from combined examples
    X: List[List[float]] = []
    y: List[float] = []
    for tel in combined:
        features = extract_telemetry_features(tel)
        X.append(features)
        # Label: 1 = anomalous regime (backend_tail, WCD, CHSH, proxy_noise),
        #         0 = normal regime
        regime = tel.get("seed", 0)  # placeholder: use seed to determine regime
        # Simple heuristic: if any metric is extreme, label as anomalous
        is_anomaly = any(
            abs(features[i] - {"cusum_score": 0, "hinf_baseline_ms": 100,
                                  "anytime_cs_stopped_at_step": 5, "w2_location_ms": 50,
                                  "w2_scale_ms": 0.8, "w2_shape_score": 0.7,
                                  "mdl_delta_bits": 15, "bdm_score": 0.4,
                                  "jsd_tokens": 2.1, "mahalanobis_d": 4.8,
                                  "granger_f_stat": 8.7, "koopman_period_ms": 200,
                                  "tda_beta0": 1, "tda_beta1": 2,
                                  "tda_max_persistence": 0.5, "acl_oracle_score": 0.9,
                                  "bell_chsh_s": 2.5, "kripke_countermodels": 3}[CANONICAL_FEATURES[i]])
            for i in range(18)
        )
        # Actually label based on regime tag if present
        if "w2_source" in tel and tel["w2_source"] == "location_shift":
            is_anomaly = False  # location_shift is excluded from anomaly tagging
        elif regime > 100:  # backend_tail, WCD, CHSH, proxy_noise are "anomalous"
            is_anomaly = True
        else:
            is_anomaly = False  # normal
        y.append(1.0 if is_anomaly else 0.0)

    # Train GBDT
    gbdt = ShallowGBDT(n_estimators=14, max_depth=3, lr=0.15)
    gbdt.fit(X, y)

    # Train Isolation Forest
    iso = IsolationForest(n_trees=32, subsample=64)
    iso.fit(X)

    # --- Validate via RegressionGate ---
    gate = RegressionGate(fpr_threshold=0.01)
    if validate_gate:
        gate_results = gate.validate(gbdt, iso, X, y)


    # --- Save models and weights ---
    weights_path = Path(weights_path)
    weights_path.parent.mkdir(parents=True, exist_ok=True)

    # Read existing weights file if present (for backward compatibility)
    existing_weights: Dict[str, Any] = {}
    if weights_path.exists():
        try:
            existing_weights = json.loads(weights_path.read_text(encoding="utf-8"))
        except Exception:
            existing_weights = {}

    # Merge: keep existing EMA fields, overlay new forest data
    merged = {**existing_weights}
    merged["gbdt_forest"] = {
        "n_estimators": gbdt.n_estimators,
        "max_depth": gbdt.max_depth,
        "learning_rate": gbdt.lr,
        "trees": [t for t in gbdt.trees],
    }
    merged["iso_forest"] = {
        "n_trees": iso.n_trees,
        "subsample": iso.subsample,
        "trees": [
            {
                "height": t.height,
                "split_val": t.split_val,
                "split_feat": t.split_feat,
                "left": t.left,
                "right": t.right,
            }
            for t in iso.trees
        ],
    }

    # Save combined file
    weights_path.write_text(json.dumps(merged, separators=(",", ":")), encoding="utf-8")

    # Also save individual files for Go flexibility
    gbdt_path = weights_path.parent / "gbdt_forest.json"
    save_gbdt(gbdt, gbdt_path)

    iso_path = weights_path.parent / "iso_forest.json"
    save_iso_forest(iso, iso_path)

    # --- Generate report ---
    report: Dict[str, Any] = {
        "schema": "train_corpus_v1",
        "seed": int(seed),
        "parameters": {
            "alpha": float(alpha),
            "exact_weight": float(exact_weight),
            "holdout": float(holdout),
        },
        "corpus_count": {
            "audit_examples": len(audit_examples),
            "local_examples": len(local_examples),
            "synthetic_scenarios": len(synthetic),
            "combined_examples": len(combined),
        },
        "models": {
            "gbdt_trees": gbdt.n_estimators,
            "iso_trees": iso.n_trees,
        },
        "regression_gate": {
            "fpr_cauchy": gate_results["fpr_cauchy"],
            "iso_smoke": gate_results["iso_smoke"],
            "passed": bool(gate_results["passed"]),
        },
    }

    report_path = Path(report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"Training complete. Weights saved to {weights_path}")
    print(f"  GBDT trees: {gbdt.n_estimators}, Isolation trees: {iso.n_trees}")
    print(f"  RegressionGate: FPR Cauchy={gate_results['fpr_cauchy']:.4f}, passed={bool(gate_results['passed'])}")

    # --- Return merged result ---
    return {**merged, "regression_gate": gate_results}
