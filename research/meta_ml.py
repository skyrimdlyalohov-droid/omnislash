# Pure-Python GBDT + Isolation Forest for OmniSlash meta-learning.
# Stdlib only: math, random, json, pathlib - NO scikit-learn, NO numpy.

"""Deterministic, serialisable GBDT and Isolation Forest for math telemetry.

The JSON emitted by this module is the single source of truth for Go-side
inference.  Every split, leaf weight and normalisation constant is stored
explicitly so Python and Go can agree to 1e-6 without retraining.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

# Canonical 18-dim order. Keep in sync with probe/meta_ml.go and
# research/train_corpus.py (CANONICAL_FEATURES).
FEATURE_NAMES = (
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
)
EULER_GAMMA = 0.5772156649


def _as_float(value: Any, default: float = 0.0) -> float:
    """Best-effort float conversion for JSON telemetry values."""
    if value is None:
        return default
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def extract_telemetry_features(telemetry: Dict[str, Any]) -> List[float]:
    """Extract the canonical 18-dim vector from a telemetry-like dict."""
    return [_as_float(telemetry.get(name, 0.0)) for name in FEATURE_NAMES]


def _sigmoid(value: float) -> float:
    if value >= 0.0:
        return 1.0 / (1.0 + math.exp(-value))
    exp_value = math.exp(value)
    return exp_value / (1.0 + exp_value)


def _c_scale(n: int) -> float:
    """Lund size-correction constant used by the isolation forest."""
    if n < 2:
        return 1.0
    value = 2.0 * (math.log(n - 1) + EULER_GAMMA) - (2.0 * (n - 1) / n)
    return value if value > 0.0 else 1.0


class SplitConformal:
    """Stdlib split-conformal calibration over the meta-ML anomaly score.

    Nonconformity is ``max(gbdt_prob, iso_anomaly_score)``: a higher score is
    more anomalous. The manifest stores only the upper quantile per alpha, so
    inference can answer the flag question without shipping calibration rows.
    """

    def __init__(self, alphas: Sequence[float] = (0.01, 0.05)) -> None:
        self.alphas = tuple(sorted({float(a) for a in alphas if 0.0 < float(a) < 1.0}))

    @staticmethod
    def nonconformity(gbdt_prob: float, iso_score: float) -> float:
        return max(float(gbdt_prob), float(iso_score))

    @staticmethod
    def noise_score(w2_scale_ms: float, cusum_score: float) -> float:
        """One scalar for Mondrian stratification, shared with the Go reader."""
        return max(float(w2_scale_ms or 0.0), max(0.0, float(cusum_score or 0.0)) * 5.0)

    @staticmethod
    def noise_bucket(value: float, low_max: float = 0.5, mid_max: float = 2.0) -> str:
        if value <= low_max:
            return "low"
        if value <= mid_max:
            return "mid"
        return "high"

    def _thresholds(self, scores: Sequence[float]) -> Dict[str, Any]:
        ordered = sorted(float(score) for score in scores)
        size = len(ordered)
        thresholds: Dict[str, Any] = {}
        for alpha in self.alphas:
            if size == 0:
                quantile = None
            else:
                index = int(math.ceil((size + 1) * (1.0 - alpha))) - 1
                index = max(0, min(size - 1, index))
                quantile = ordered[index]
            thresholds[str(alpha)] = {
                "alpha": float(alpha),
                "threshold": quantile,
                "calibration": size,
            }
        return thresholds

    def calibrate(self, scores: Sequence[float],
                  noise_scores: Optional[Sequence[float]] = None,
                  low_max: float = 0.5, mid_max: float = 2.0) -> Dict[str, Any]:
        ordered = [float(score) for score in scores]
        result: Dict[str, Any] = {
            "score": "max(gbdt,iso)",
            "alphas": self._thresholds(ordered),
            "noise_buckets": {"low_max": float(low_max), "mid_max": float(mid_max)},
        }
        if noise_scores is not None and len(noise_scores) == len(ordered):
            strata: Dict[str, Dict[str, Any]] = {}
            for bucket in ("low", "mid", "high"):
                subset = [
                    score for score, noise in zip(ordered, noise_scores)
                    if self.noise_bucket(float(noise), low_max, mid_max) == bucket
                ]
                if subset:
                    strata[bucket] = self._thresholds(subset)
            if strata:
                result["strata"] = strata
        return result

    @staticmethod
    def p_value(score: float, calibration_scores: Sequence[float]) -> float:
        values = list(calibration_scores)
        if not values:
            return 1.0
        at_least = sum(1 for value in values if value >= score)
        return (1.0 + at_least) / (len(values) + 1.0)


class ShallowGBDT:
    """Gradient boosting of shallow CART regression trees for binary log-loss."""

    def __init__(
        self,
        n_estimators: int = 14,
        max_depth: int = 3,
        lr: float = 0.15,
        seed: int = 7,
    ) -> None:
        self.n_estimators = int(n_estimators)
        self.max_depth = int(max_depth)
        self.lr = float(lr)
        self.seed = int(seed)
        self.rng = random.Random(seed)
        self.base_logit = 0.0
        self.trees: List[Dict[str, Any]] = []

    @staticmethod
    def _leaf(values: Sequence[float], hessians: Optional[Sequence[float]] = None) -> Dict[str, Any]:
        gradient = sum(values)
        if hessians:
            denominator = sum(hessians) + 1.0
            weight = gradient / denominator if denominator else 0.0
        else:
            weight = gradient / len(values) if values else 0.0
        return {"leaf": True, "weight": weight}

    def _build_tree(
        self,
        X: List[List[float]],
        y: Sequence[float],
        depth: int,
        hessians: Optional[Sequence[float]] = None,
    ) -> Dict[str, Any]:
        if depth >= self.max_depth or len(X) <= 1:
            return self._leaf(y, hessians)

        n_samples = len(X)
        n_features = len(X[0]) if X else 0
        best_gain = -1.0e18
        best: Optional[tuple[int, float, List[int], List[int]]] = None
        total_g = sum(y)
        total_h = sum(hessians) if hessians is not None else float(n_samples)

        for feat in range(n_features):
            values = sorted({row[feat] for row in X})
            if len(values) < 2:
                continue
            for index in range(len(values) - 1):
                threshold = (values[index] + values[index + 1]) / 2.0
                left = [pos for pos, row in enumerate(X) if row[feat] <= threshold]
                right = [pos for pos, row in enumerate(X) if row[feat] > threshold]
                if not left or not right:
                    continue
                left_g = sum(y[pos] for pos in left)
                right_g = total_g - left_g
                if hessians is not None:
                    left_h = sum(hessians[pos] for pos in left)
                    right_h = total_h - left_h
                else:
                    left_h, right_h = float(len(left)), float(len(right))
                gain = (
                    (left_g * left_g) / (left_h + 1.0)
                    + (right_g * right_g) / (right_h + 1.0)
                    - (total_g * total_g) / (total_h + 1.0)
                )
                if gain > best_gain:
                    best_gain = gain
                    best = (feat, threshold, left, right)

        if best is None or best_gain <= 0.0:
            return self._leaf(y, hessians)

        feat, threshold, left_idx, right_idx = best
        left_h = [hessians[i] for i in left_idx] if hessians is not None else None
        right_h = [hessians[i] for i in right_idx] if hessians is not None else None
        return {
            "leaf": False,
            "feature": feat,
            "threshold": threshold,
            "gain": best_gain,
            "left": self._build_tree(
                [X[i] for i in left_idx], [y[i] for i in left_idx], depth + 1, left_h
            ),
            "right": self._build_tree(
                [X[i] for i in right_idx], [y[i] for i in right_idx], depth + 1, right_h
            ),
        }

    @staticmethod
    def _leaf_for(node: Dict[str, Any], x: Sequence[float]) -> Dict[str, Any]:
        while not node.get("leaf", False):
            feat = int(node.get("feature", 0))
            threshold = float(node.get("threshold", 0.0))
            value = float(x[feat]) if 0 <= feat < len(x) else 0.0
            branch = node.get("left") if value <= threshold else node.get("right")
            if not isinstance(branch, dict):
                break
            node = branch
        return node if node.get("leaf", False) else {"leaf": True, "weight": 0.0}

    def fit(self, X: List[List[float]], y: Sequence[float]) -> None:
        """Fit the forest deterministically."""
        targets = [_as_float(value) for value in y]
        self.trees = []
        if not X or not targets:
            self.base_logit = 0.0
            return

        mean = sum(targets) / len(targets)
        mean = min(max(mean, 1.0e-6), 1.0 - 1.0e-6)
        self.base_logit = math.log(mean / (1.0 - mean))
        raw = [self.base_logit] * len(targets)
        probabilities = [_sigmoid(value) for value in raw]
        # The negative log-loss gradient with respect to the logit is y - p.
        residual = [target - prob for target, prob in zip(targets, probabilities)]
        hessians = [prob * (1.0 - prob) for prob in probabilities]

        for _ in range(self.n_estimators):
            tree = self._build_tree(X, residual, 0, hessians)
            self.trees.append(tree)
            for index, row in enumerate(X):
                leaf = self._leaf_for(tree, row)
                raw[index] += self.lr * float(leaf.get("weight", 0.0))
                probabilities[index] = _sigmoid(raw[index])
                residual[index] = targets[index] - probabilities[index]
                hessians[index] = probabilities[index] * (1.0 - probabilities[index])

    def predict_proba(self, x: Sequence[float]) -> float:
        """Return sigmoid(base_logit + lr * sum of leaf weights)."""
        logit = self.base_logit
        for tree in self.trees:
            logit += self.lr * float(self._leaf_for(tree, x).get("weight", 0.0))
        return _sigmoid(logit)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "n_estimators": self.n_estimators,
            "max_depth": self.max_depth,
            "learning_rate": self.lr,
            "base_logit": self.base_logit,
            "trees": self.trees,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ShallowGBDT":
        forest = cls(
            n_estimators=int(data.get("n_estimators", 14)),
            max_depth=int(data.get("max_depth", 3)),
            lr=_as_float(data.get("learning_rate"), 0.15),
            seed=int(data.get("seed", 7)),
        )
        forest.base_logit = _as_float(data.get("base_logit"), 0.0)
        forest.trees = list(data.get("trees") or [])
        return forest


class IsolationTree:
    """One isolation tree with explicit, deterministic split rules."""

    def __init__(
        self,
        height: int = 0,
        size: int = 0,
        split_feat: int = 0,
        split_val: float = 0.0,
        left: Optional["IsolationTree"] = None,
        right: Optional["IsolationTree"] = None,
        leaf: bool = False,
    ) -> None:
        self.height = int(height)
        self.size = int(size)
        self.split_feat = int(split_feat)
        self.split_val = float(split_val)
        self.left = left
        self.right = right
        self.leaf = bool(leaf or (left is None and right is None))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "leaf": self.leaf,
            "height": self.height,
            "size": self.size,
            "split_feat": self.split_feat,
            "split_val": self.split_val,
            "left": self.left.to_dict() if self.left else None,
            "right": self.right.to_dict() if self.right else None,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "IsolationTree":
        left_data = data.get("left")
        right_data = data.get("right")
        return cls(
            height=int(data.get("height", 0)),
            size=int(data.get("size", 0)),
            split_feat=int(data.get("split_feat", 0)),
            split_val=_as_float(data.get("split_val"), 0.0),
            left=cls.from_dict(left_data) if isinstance(left_data, dict) else None,
            right=cls.from_dict(right_data) if isinstance(right_data, dict) else None,
            leaf=bool(data.get("leaf", False)),
        )


class IsolationForest:
    """Isolation forest with 32 trees and a 64-point subsample by default."""

    def __init__(self, n_trees: int = 32, subsample: int = 64, seed: int = 42) -> None:
        self.n_trees = int(n_trees)
        self.subsample = int(subsample)
        self.seed = int(seed)
        self.rng = random.Random(seed)
        self.sample_size = 0
        self.trees: List[IsolationTree] = []

    def _build_tree(
        self,
        rows: List[List[float]],
        height: int,
        max_height: int,
        n_features: int,
    ) -> IsolationTree:
        if len(rows) <= 1 or height >= max_height or n_features <= 0:
            return IsolationTree(height=height, size=len(rows), leaf=True)

        candidates = [
            feat for feat in range(n_features)
            if len({row[feat] for row in rows}) > 1
        ]
        if not candidates:
            return IsolationTree(height=height, size=len(rows), leaf=True)

        feat = candidates[self.rng.randrange(len(candidates))]
        column = [row[feat] for row in rows]
        split_val = self.rng.uniform(min(column), max(column))
        left_rows = [row for row in rows if row[feat] <= split_val]
        right_rows = [row for row in rows if row[feat] > split_val]
        if not left_rows or not right_rows:
            return IsolationTree(height=height, size=len(rows), leaf=True)

        return IsolationTree(
            height=height,
            split_feat=feat,
            split_val=split_val,
            left=self._build_tree(left_rows, height + 1, max_height, n_features),
            right=self._build_tree(right_rows, height + 1, max_height, n_features),
        )

    def fit(self, X: List[List[float]]) -> None:
        """Fit on a deterministic subsample; cache the effective sample size."""
        self.trees = []
        self.sample_size = min(self.subsample, len(X))
        if not X:
            return
        n_features = len(X[0])
        max_height = max(1, int(math.ceil(math.log2(self.sample_size))) if self.sample_size > 1 else 1)
        for _ in range(self.n_trees):
            chosen = self.rng.sample(range(len(X)), self.sample_size)
            rows = [X[index] for index in chosen]
            self.trees.append(self._build_tree(rows, 0, max_height, n_features))

    def path_length(self, tree: IsolationTree, x: Sequence[float]) -> float:
        """External-node depth plus the size correction for its subtree."""
        node = tree
        depth = 0
        while not node.leaf and node.left is not None and node.right is not None:
            value = x[node.split_feat] if 0 <= node.split_feat < len(x) else 0.0
            node = node.left if value <= node.split_val else node.right
            depth += 1
        return depth + (_c_scale(node.size) if node.size > 1 else 0.0)

    def anomaly_score(self, x: Sequence[float], n: Optional[int] = None) -> float:
        """Normalised anomaly score: 1 is strongly anomalous."""
        if not self.trees:
            return 0.5
        avg_h = sum(self.path_length(tree, x) for tree in self.trees) / len(self.trees)
        sample = n if n is not None else (self.sample_size or self.subsample)
        c_n = _c_scale(sample)
        score = 2.0 ** (-avg_h / c_n)
        return max(0.0, min(1.0, score))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "n_trees": self.n_trees,
            "subsample": self.subsample,
            "sample_size": self.sample_size,
            "trees": [tree.to_dict() for tree in self.trees],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "IsolationForest":
        forest = cls(
            n_trees=int(data.get("n_trees", 32)),
            subsample=int(data.get("subsample", 64)),
            seed=int(data.get("seed", 42)),
        )
        forest.sample_size = int(data.get("sample_size", data.get("subsample", 64)))
        forest.trees = [IsolationTree.from_dict(item) for item in (data.get("trees") or [])]
        return forest


class RegressionGate:
    """FPR/TPR smoke gate for the meta-ML models (stdlib only)."""

    def __init__(self, fpr_threshold: float = 0.01, seed: int = 42) -> None:
        self.fpr_threshold = float(fpr_threshold)
        self.rng = random.Random(seed)

    def _cauchy_sample(self, scale: float = 1.0) -> float:
        return scale * math.tan(math.pi * (self.rng.random() - 0.5))

    def _anomalous_vector(self) -> List[float]:
        return [
            abs(self._cauchy_sample(2.0)) + 4.0,
            self.rng.gauss(320.0, 40.0),
            self.rng.randint(15, 28),
            self.rng.gauss(140.0, 30.0),
            self.rng.uniform(3.0, 5.5),
            self.rng.uniform(1.6, 2.6),
            self.rng.gauss(42.0, 10.0),
            self.rng.uniform(1.5, 2.6),
            self.rng.uniform(8.0, 16.0),
            self.rng.gauss(15.0, 5.0),
            self.rng.gauss(30.0, 10.0),
            self.rng.gauss(520.0, 100.0),
            self.rng.randint(5, 11),
            self.rng.randint(5, 11),
            self.rng.uniform(3.0, 6.5),
            self.rng.uniform(1.2, 2.1),
            self.rng.uniform(3.0, 4.2),
            self.rng.randint(8, 22),
        ]

    def validate(
        self,
        gbdt: ShallowGBDT,
        iso: IsolationForest,
        X_val: List[List[float]],
        y_val: Sequence[float],
    ) -> Dict[str, Any]:
        """Measure FPR/TPR on the corpus plus deterministic Cauchy noise."""
        positives = [row for row, label in zip(X_val, y_val) if label > 0.0][:512]
        negatives = [row for row, label in zip(X_val, y_val) if label <= 0.0][:2000]
        cauchy = [
            [self._cauchy_sample(1.0)] + [self.rng.gauss(0.0, 1.0) for _ in range(17)]
            for _ in range(2000)
        ]

        gbdt_fp = sum(1 for row in negatives if gbdt.predict_proba(row) >= 0.75)
        gbdt_tp = sum(1 for row in positives if gbdt.predict_proba(row) >= 0.75)
        cauchy_fp = sum(1 for row in cauchy if gbdt.predict_proba(row) >= 0.75)
        iso_fp = sum(1 for row in negatives if iso.anomaly_score(row) >= 0.70)
        iso_tp = sum(1 for row in positives if iso.anomaly_score(row) >= 0.70)

        def rate(hits: int, total: int) -> float:
            return hits / total if total else 0.0

        result: Dict[str, Any] = {
            "fpr_cauchy": rate(cauchy_fp, len(cauchy)),
            "fpr_gbdt": rate(gbdt_fp, len(negatives)),
            "tpr_gbdt": rate(gbdt_tp, len(positives)),
            "fpr_iso": rate(iso_fp, len(negatives)),
            "tpr_iso": rate(iso_tp, len(positives)),
            "iso_smoke": bool(iso.trees),
            "passed": False,
        }
        result["passed"] = bool(
            result["fpr_cauchy"] < self.fpr_threshold
            and result["fpr_gbdt"] < self.fpr_threshold
            and result["fpr_iso"] < self.fpr_threshold
            and result["tpr_gbdt"] > 0.5
            and result["iso_smoke"]
        )
        return result


def save_gbdt(forest: ShallowGBDT, path: Path) -> None:
    """Serialise a GBDT forest to compact JSON."""
    Path(path).write_text(
        json.dumps(forest.to_dict(), separators=(",", ":")), encoding="utf-8"
    )


def load_gbdt(path: Path) -> ShallowGBDT:
    """Deserialise a GBDT forest."""
    return ShallowGBDT.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def save_iso_forest(forest: IsolationForest, path: Path) -> None:
    """Serialise an isolation forest to compact JSON."""
    Path(path).write_text(
        json.dumps(forest.to_dict(), separators=(",", ":")), encoding="utf-8"
    )


def load_iso_forest(path: Path) -> IsolationForest:
    """Deserialise an isolation forest."""
    return IsolationForest.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


MODEL_MANIFEST_SCHEMA = "omnislash.model-manifest/v1"


def _canonical_model_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def build_model_manifest(
    gbdt: ShallowGBDT, iso: IsolationForest, created_at: Optional[str] = None,
    conformal: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build the integrity manifest shared with the Go loader.

    The manifest is descriptive and integrity-checking, not a new model format:
    it records the exact tree payload hashes, counts and feature contract so a
    partially written or mismatched document is rejected instead of scored.
    ``created_at`` is injectable so deterministic trainers emit byte-identical
    documents across runs.
    """
    gbdt_payload = gbdt.to_dict()
    iso_payload = iso.to_dict()
    gbdt_sha = hashlib.sha256(_canonical_model_bytes(gbdt_payload)).hexdigest()
    iso_sha = hashlib.sha256(_canonical_model_bytes(iso_payload)).hexdigest()
    model_id = hashlib.sha256(
        _canonical_model_bytes({"gbdt_sha256": gbdt_sha, "iso_sha256": iso_sha})
    ).hexdigest()
    return {
        "schema": MODEL_MANIFEST_SCHEMA,
        "model_id": model_id,
        "gbdt_sha256": gbdt_sha,
        "iso_sha256": iso_sha,
        "gbdt_trees": len(gbdt.trees),
        "iso_trees": len(iso.trees),
        "feature_count": len(FEATURE_NAMES),
        "feature_names": list(FEATURE_NAMES),
        "created_at": created_at
        or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        **({"conformal": conformal} if conformal else {}),
    }
