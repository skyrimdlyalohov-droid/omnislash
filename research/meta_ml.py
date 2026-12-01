# Pure-Python GBDT + Isolation Forest for OmniSlash meta-learning
# Stdlib only: math, random, json, pathlib - NO scikit-learn, NO numpy

from __future__ import annotations
import math
import json
import random
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ------------------------------------------------------------------
# 18-dimension telemetry feature extractor
# ------------------------------------------------------------------

def extract_telemetry_features(telemetry: Dict[str, Any]) -> List[float]:
    """Extract fixed 18-dim vector from math_telemetry dict.

    Returns list indexed 0..17 corresponding to the canonical order:
      0: cusum_score
      1: hinf_baseline_ms
      2: anytime_cs_stopped_at_step
      3: w2_location_ms
      4: w2_scale_ms
      5: w2_shape_score
      6: mdl_delta_bits
      7: bdm_score
      8: jsd_tokens
      9: mahalanobis_d
      10: granger_f_stat
      11: koopman_period_ms
      12: tda_beta0
      13: tda_beta1
      14: tda_max_persistence
      15: acl_oracle_score
      16: bell_chsh_s
      17: kripke_countermodels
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
# 2. Pure-Python ShallowGBDT (logistic gradient boosting)
# ------------------------------------------------------------------

class ShallowGBDT:
    """Gradient boosting of CART regression trees for binary log-loss.

    n_estimators: number of trees (12-16)
    max_depth: tree depth (3)
    learning_rate: lr=0.15
    Features are expected in the 18-dim order from extract_telemetry_features.
    """

    def __init__(self, n_estimators: int = 14, max_depth: int = 3, lr: float = 0.15, seed: int = 7) -> None:
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.lr = lr
        self.rng = random.Random(seed)
        self.trees: List[Dict[str, Any]] = []

    def _criterion(self, y: List[float]) -> float:
        n = len(y)
        if n == 0:
            return 0.0
        g = [(1.0 / (1.0 + math.exp(-0.5))) - yi for yi in y]
        return sum(g) / n

    def _build_tree(self, X: List[List[float]], y: List[float], depth: int, rng: random.Random) -> Dict[str, Any]:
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
# 3. Pure-Python Isolation Forest (32 trees, subsample=64)
# ------------------------------------------------------------------

class IsolationTree:
    def __init__(self, height: int = 0, left: Optional["IsolationTree"] = None,
                 right: Optional["IsolationTree"] = None, split_val: float = 0.0,
                 split_feat: int = 0) -> None:
        self.height = height
        self.left = left
        self.right = right
        self.split_val = split_val
        self.split_feat = split_feat

    def insert(self, x: List[float], rng: random.Random, max_height: int) -> None:
        if self.height >= max_height or len([c for c in [self.left, self.right] if c is not None]) == 0:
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
        if self.left is None and self.right is None:
            return h
        feat = self.split_feat if self.split_feat != 0 else (rng.randint(0, len(x) - 1) if x else 0)
        val = self.split_val if self.split_val != 0.0 else ((min(x) + max(x)) / 2.0 if x else 0.0)
        if x[feat] <= val:
            return self.left.path_length(x, rng, h + 1) if self.left else h + 1
        else:
            return self.right.path_length(x, rng, h + 1) if self.right else h + 1


class IsolationForest:
    def __init__(self, n_trees: int = 32, subsample: int = 64, seed: int = 42) -> None:
        self.n_trees = n_trees
        self.subsample = subsample
        self.rng = random.Random(seed)
        self.trees: List[IsolationTree] = []

    def fit(self, X: List[List[float]]) -> None:
        n = len(X)
        sample_size = min(self.subsample, n)
        for _ in range(self.n_trees):
            tree = IsolationTree(height=0)
            sample_idxs = self.rng.sample(range(n), sample_size) if n > 0 else []
            for idx in sample_idxs:
                x = X[idx]
                tree.insert(x, self.rng, max_height=int(math.log2(sample_size)) + 1 if sample_size > 1 else 1)
            self.trees.append(tree)

    def anomaly_score(self, x: List[float], n: Optional[int] = None) -> float:
        # subsample size used during fit
        n_val = self.subsample
        # compute mean path length
        avg_h = 0.0
        for tree in self.trees:
            h = tree.path_length(x, self.rng)
            avg_h += h
        avg_h /= len(self.trees) if self.trees else 1

        # c(n) normalization: Lund (1983) size-correction constant
        if n_val < 2:
            c_n = 1.0
        else:
            c_n = 2.0 * (math.log(n_val - 1) + 0.5772156649) - (2.0 * (n_val - 1) / n_val)
        if c_n == 0:
            return 0.5
        score = 2.0 ** (-avg_h / c_n)
        return max(0.0, min(1.0, score))


# ------------------------------------------------------------------
# 4. Export helpers (JSON-serialisable)
# ------------------------------------------------------------------

def save_gbdt(forest: ShallowGBDT, path: Path) -> None:
    data = {
        "n_estimators": forest.n_estimators,
        "max_depth": forest.max_depth,
        "learning_rate": forest.lr,
        "trees": [t for t in forest.trees],
    }
    path.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")


def load_gbdt(path: Path) -> ShallowGBDT:
    data = json.loads(path.read_text(encoding="utf-8"))
    forest = ShallowGBDT(n_estimators=data.get("n_estimators", 14),
                         max_depth=data.get("max_depth", 3),
                         lr=data.get("learning_rate", 0.15))
    forest.trees = data.get("trees", [])
    return forest


def save_iso_forest(forest: IsolationForest, path: Path) -> None:
    data = {
        "n_trees": forest.n_trees,
        "subsample": forest.subsample,
        "trees": [{"height": t.height, "split_val": t.split_val, "split_feat": t.split_feat,
                   "left": t.left, "right": t.right} for t in forest.trees],
    }
    path.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")


def load_iso_forest(path: Path) -> IsolationForest:
    data = json.loads(path.read_text(encoding="utf-8"))
    forest = IsolationForest(n_trees=data.get("n_trees", 32),
                            subsample=data.get("subsample", 64))
    forest.trees = [IsolationTree(height=t["height"], split_val=t.get("split_val", 0.0),
                                   split_feat=t.get("split_feat", 0), left=t.get("left"), right=t.get("right"))
                    for t in data.get("trees", [])]
    return forest
