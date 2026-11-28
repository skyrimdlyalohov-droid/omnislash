#!/usr/bin/env python3
"""Streaming closed-loop feedback worker for omnislashd.

The worker tails the daemon's JSONL audit from a persisted byte offset,
classifies every completed attempt with the semantic analyzer, folds the
observation into ``state/learned_weights.json`` atomically and publishes
verified strike jobs in ``state/jobs_online.json``. Unverified signals adjust
weights as a weak signal but are only ever written to the ``candidates`` array:
the daemon refuses to execute them until the same path/framing was confirmed
from two independently attributed proxy exits.

Attempts are labelled ``Proxy Failed`` / ``WAF Blocked`` / ``Target Rejected`` /
``Target Response``. Only real target responses train; proxy failures are counted
but never used as evidence. WAF pages and application rejections are weak
negative signals.

Stdlib only; no network, Docker or Node.js is used.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import re
import signal
import sys
import threading
import time
import zlib
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

try:
    from research.self_learning import (
        DEFAULT_WEIGHTS_PATH,
        ExperienceLearner,
        ParameterInferencer,
        TrainingExample,
        _audit_identity,
        _now,
        apply_beta_reward,
        apply_online_example,
        atomic_write_json,
        enforce_negative_tags,
        extract_cl,
        extract_path,
        feature_key,
        load_weights,
        normalize_tech,
        outcome_label,
        OUTCOME_PROXY_FAILED,
        OUTCOME_SLUGS,
        OUTCOME_TARGET_REJECTED,
        OUTCOME_TARGET_RESPONSE,
        OUTCOME_WAF_BLOCKED,
        trainable_outcome,
    )
    from research.semantic_analyzer import (
        ResponseShape,
        TransitionTracker,
        classify_response_shape,
    )
except ImportError:  # pragma: no cover - direct script execution
    from self_learning import (  # type: ignore
        DEFAULT_WEIGHTS_PATH,
        ExperienceLearner,
        ParameterInferencer,
        TrainingExample,
        _audit_identity,
        _now,
        apply_beta_reward,
        apply_online_example,
        atomic_write_json,
        enforce_negative_tags,
        extract_cl,
        extract_path,
        feature_key,
        load_weights,
        normalize_tech,
        outcome_label,
        OUTCOME_PROXY_FAILED,
        OUTCOME_SLUGS,
        OUTCOME_TARGET_REJECTED,
        OUTCOME_TARGET_RESPONSE,
        OUTCOME_WAF_BLOCKED,
        trainable_outcome,
    )
    from semantic_analyzer import (  # type: ignore
        ResponseShape,
        TransitionTracker,
        classify_response_shape,
    )


JOBS_SCHEMA = "omnislash.jobs-online/v1"
OFFSET_SCHEMA = "omnislash.online-offset/v1"
STATUS_SCHEMA = "omnislash.online-status/v1"
MIN_CROSS_PROXY_IDENTITIES = 2
# Unverified events, WAF pages and application rejections are weak signals:
# they can nudge a cell but can never become a verified strike job.
WEAK_SIGNAL_STRENGTH = 0.25

CONFIRMED_FINDINGS = frozenset({
    "h2_cl_confirmed",
    "smuggle_confirmed",
    "universal_key_confirmed",
    "queue_shift_confirmed",
})

_CL_MUTATION_RE = re.compile(r"cl[:=](\d+)", re.I)
_PATH_MUTATION_RE = re.compile(r"path[:=](/\S*)", re.I)
_SEEN_LIMIT = 2048


def parse_fsm_reward(rec: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Extract the single Go FSM reward event from an audit JSONL line.

    Only the feedback transition carries a non-zero ``reward``/``alpha_delta``/
    ``beta_delta``. Plain phase transitions and ordinary probe records have no
    reward and are deliberately ignored, so one attempt cannot be counted
    twice in the cross-session posterior.
    """
    if not isinstance(rec, dict):
        return None

    def numeric(value: Any) -> float:
        try:
            result = float(value)
        except (TypeError, ValueError):
            return 0.0
        return result if math.isfinite(result) else 0.0

    alpha_delta = numeric(rec.get("alpha_delta"))
    beta_delta = numeric(rec.get("beta_delta"))
    reward = numeric(rec.get("reward"))
    if alpha_delta == 0.0 and beta_delta == 0.0 and reward == 0.0:
        return None
    learning = rec.get("learning") or {}
    if not isinstance(learning, dict):
        learning = {}
    key = str(rec.get("posterior_key") or "").strip()
    phase = str(rec.get("fsm_phase") or rec.get("orchestrator_state") or "").strip()
    tech = str(learning.get("tech_stack") or "").strip()
    family = str(rec.get("chosen_mutation") or learning.get("mutation") or "").strip()
    if not key:
        if not phase and not family:
            return None
        key = "tech:%s|state:%s|family:%s" % (
            tech or "*", phase or "MUTATE_FRAMING", family or "*"
        )
    return {
        "key": key,
        "alpha_delta": alpha_delta,
        "beta_delta": beta_delta,
        "reward": reward,
        "source": "orchestrator-fsm",
        "host": str(learning.get("host") or "*"),
        "tech": tech,
    }


def _read_json(path: str, default: Any) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as f:
            obj = json.load(f)
        return obj if isinstance(obj, type(default)) else default
    except (OSError, ValueError):
        return default


def _identity(rec: Dict[str, Any]) -> List[str]:
    """One verified egress identity per audit record.

    A single proxy has both a label and an exit IP; counting them separately
    would fake cross-proxy confirmation. Prefer the validated exit IP.
    """
    attribution = rec.get("attribution") or {}
    if not isinstance(attribution, dict) or not attribution.get("verified"):
        return []
    value = str(attribution.get("exit_ip") or "") or str(attribution.get("proxy") or "")
    return [value] if value else []


def _host_port(target: str, fallback: str) -> Tuple[str, str]:
    target = str(target or "").strip()
    if not target and fallback:
        # No observed dial address: do not invent a port. Candidates stay
        # unexecutable until the daemon supplies a real target.
        return fallback, ""
    if ":" in target:
        host, port = target.rsplit(":", 1)
        if port.isdigit():
            return host or fallback, target
    return target or fallback, ""


def _ranking_features(example: TrainingExample) -> List[str]:
    prefixes = ("path:", "cl:", "variant:", "mutation:", "probe:", "tls:", "shape:")
    return [key for key in sorted(example.features) if key.startswith(prefixes)]


# ---------------------------------------------------------------------------
# Tensor learning, information reward and stealth budget (Phase 4). All of it
# is stdlib-only and stays inside this existing worker; no planner/daemon is
# introduced. The MPS is an open-boundary matrix product state whose virtual
# bonds carry the non-linear entanglement between ALPN, framing, path and
# header-gadget features. A bond dimension of 1 collapses to an additive model
# and cannot represent a hidden three-factor combination; D=4..8 can.


def _stable_bucket(value: str, size: int) -> int:
    return zlib.crc32(str(value).encode("utf-8", "replace")) % max(1, size)


def _sigmoid(value: float) -> float:
    if value >= 0:
        return 1.0 / (1.0 + math.exp(-min(value, 60.0)))
    exp = math.exp(max(value, -60.0))
    return exp / (1.0 + exp)


class MPSInteractionModel:
    """Compact tensor-train classifier over four categorical probe factors."""

    SITES = ("alpn", "framing", "path", "gadget")

    def __init__(self, bond_dim: int = 6, learning_rate: float = 0.05, seed: int = 7) -> None:
        self.d = max(1, min(8, int(bond_dim)))
        self.lr = max(0.001, float(learning_rate))
        self.rng = random.Random(seed)
        self.cores: List[Dict[str, List[List[float]]]] = []
        self.bonds = [1] + [self.d] * 3 + [1]
        for site in range(4):
            left, right = self.bonds[site], self.bonds[site + 1]
            self.cores.append({})
            for _ in range(8):
                self.cores[site][self._init_key(site)] = [
                    [self.rng.uniform(-0.5, 0.5) for _ in range(right)] for _ in range(left)
                ]

    def _init_key(self, site: int) -> str:
        return "%s:*%d" % (self.SITES[site], len(self.cores[site]))

    def _matrix(self, site: int, category: str) -> List[List[float]]:
        key = str(category or "*")
        matrix = self.cores[site].get(key)
        if matrix is None:
            # A deterministic small random init breaks the symmetry between
            # newly seen categories. Zero init would freeze a whole site once
            # the neighbouring bond vectors also start at zero.
            seed = zlib.crc32(("%d:%s" % (site, key)).encode("utf-8", "replace"))
            rng = random.Random(seed)
            matrix = [
                [rng.uniform(-0.5, 0.5) for _ in range(self.bonds[site + 1])]
                for _ in range(self.bonds[site])
            ]
            self.cores[site][key] = matrix
        return matrix

    @staticmethod
    def categories(features: Dict[str, Any]) -> Tuple[str, str, str, str]:
        keys = [str(key) for key in (features or {}).keys()]

        def pick(prefixes: Tuple[str, ...]) -> str:
            for prefix in prefixes:
                for key in keys:
                    if key.startswith(prefix):
                        return key
            return "*"

        return (
            pick(("alpn:", "tls:")),
            pick(("framing:", "mutation:", "variant:")),
            pick(("path:", "cl:")),
            pick(("gadget:", "header:", "shape:")),
        )

    def _left_vector(self, cats: Tuple[str, ...], site: int) -> List[float]:
        vector = [1.0]
        for index in range(site):
            matrix = self._matrix(index, cats[index])
            nxt = [0.0] * self.bonds[index + 1]
            for a, value in enumerate(vector):
                if value == 0.0:
                    continue
                for b in range(self.bonds[index + 1]):
                    nxt[b] += value * matrix[a][b]
            vector = nxt
        return vector

    def _right_vector(self, cats: Tuple[str, ...], site: int) -> List[float]:
        vector = [1.0]
        for index in range(3, site, -1):
            matrix = self._matrix(index, cats[index])
            nxt = [0.0] * self.bonds[index]
            for b, value in enumerate(vector):
                if value == 0.0:
                    continue
                for a in range(self.bonds[index]):
                    nxt[a] += value * matrix[a][b]
            vector = nxt
        return vector

    def probability(self, features: Dict[str, Any]) -> float:
        cats = self.categories(features)
        vector = [1.0]
        for index, category in enumerate(cats):
            matrix = self._matrix(index, category)
            nxt = [0.0] * self.bonds[index + 1]
            for a, value in enumerate(vector):
                if value == 0.0:
                    continue
                for b in range(self.bonds[index + 1]):
                    nxt[b] += value * matrix[a][b]
            vector = nxt
        return _sigmoid(vector[0])

    def update(self, features: Dict[str, Any], target: float, reward: float = 1.0) -> float:
        cats = self.categories(features)
        probability = self.probability(features)
        error = reward * (max(0.0, min(1.0, target)) - probability)
        for index, category in enumerate(cats):
            left = self._left_vector(cats, index)
            right = self._right_vector(cats, index)
            matrix = self._matrix(index, category)
            for a, left_value in enumerate(left):
                if left_value == 0.0:
                    continue
                for b, right_value in enumerate(right):
                    matrix[a][b] = max(-4.0, min(4.0, matrix[a][b] + self.lr * error * left_value * right_value))
        return probability

    def to_dict(self) -> Dict[str, Any]:
        return {
            "bond_dim": self.d,
            "learning_rate": self.lr,
            "cores": {self.SITES[i]: self.cores[i] for i in range(4)},
        }

    @classmethod
    def from_dict(cls, payload: Optional[Dict[str, Any]]) -> "MPSInteractionModel":
        model = cls(bond_dim=(payload or {}).get("bond_dim", 6), learning_rate=(payload or {}).get("learning_rate", 0.05))
        cores = (payload or {}).get("cores") or {}
        for index, site in enumerate(cls.SITES):
            saved = cores.get(site) or {}
            if isinstance(saved, dict) and saved:
                model.cores[index] = {
                    str(key): [[float(x) for x in row] for row in matrix] for key, matrix in saved.items()
                }
        return model

    def truncate_pair(self, matrix: List[List[float]]):
        """Two-site DMRG truncation through the density matrix of this MPS."""
        return _mps_truncate(matrix, self.d)

    def chain_energy(self, chain: List[int], linear: Dict[Any, float],
                     quadratic: Dict[Tuple[Any, Any], float]) -> float:
        """Energy of a categorical chain under a QUBO Hamiltonian."""
        selections = {(step, action) for step, action in enumerate(chain)}
        value = sum(weight for key, weight in linear.items() if key in selections)
        for (left, right), weight in quadratic.items():
            if left in selections and right in selections:
                value += weight
        return value


class BALDTracker:
    """Bayesian active learning by disagreement for the backend hypothesis."""

    @staticmethod
    def entropy(counts: Dict[str, Any]) -> float:
        values = [max(0.0, float(value)) for value in (counts or {}).values()]
        total = sum(values)
        if total <= 0:
            return 0.0
        result = 0.0
        for value in values:
            if value <= 0:
                continue
            p = value / total
            result -= p * math.log2(p)
        return result

    @classmethod
    def snapshot(cls, counts: Dict[str, Any]) -> Dict[str, float]:
        return {str(key): max(0.0, float(value)) for key, value in (counts or {}).items()}

    @classmethod
    def reward(cls, before: Dict[str, Any], after: Dict[str, Any]) -> float:
        """I(S; O | b, a) = H(b) - E[H(b')] (posterior is observed, so the
        expectation is the single realised posterior entropy)."""
        gain = cls.entropy(before) - cls.entropy(after)
        return gain if math.isfinite(gain) and gain > 0 else 0.0


class RenyiBudget:
    """Rényi-α divergence budget over interval and header-anomaly histograms."""

    def __init__(self, alpha: float = 2.0, threshold: float = 0.5, bins: int = 8) -> None:
        self.alpha = 1.5 if alpha <= 1 else min(4.0, float(alpha))
        self.threshold = max(0.05, float(threshold))
        self.bins = max(2, min(32, int(bins)))

    @staticmethod
    def histogram(values: List[float], bins: int) -> List[float]:
        hist = [0.0] * bins
        finite = [max(0.0, float(v)) for v in values if math.isfinite(float(v))]
        if not finite:
            return [1.0 / bins] * bins
        peak = max(finite) or 1.0
        for value in finite:
            index = min(bins - 1, int(value / peak * bins))
            hist[index] += 1.0
        total = sum(hist)
        return [value / total for value in hist]

    def divergence(self, probe: List[float], browser: List[float]) -> float:
        size = max(len(probe), len(browser))
        p = list(probe) + [0.0] * (size - len(probe))
        q = list(browser) + [0.0] * (size - len(browser))
        total = 0.0
        for pi, qi in zip(p, q):
            if pi <= 0:
                continue
            if qi <= 0:
                return 4.0  # clamped infinity: an unseen browser bucket is visible
            total += (pi / qi) ** (self.alpha - 1) * pi
        value = math.log2(max(total, 1e-12)) / (self.alpha - 1)
        return max(0.0, min(4.0, value))

    def aggressiveness(self, divergence: float) -> float:
        ratio = max(0.0, divergence) / self.threshold
        if ratio <= 0.5:
            return 1.0
        if ratio >= 1.0:
            return 0.25
        return max(0.25, 1.0 - 0.75 * (ratio - 0.5) / 0.5)

    def rotate_node(self, divergence: float) -> bool:
        return divergence >= 0.8 * self.threshold


class OnlineLoop:
    """Tail an audit JSONL and keep weights/jobs/status files current."""

    def __init__(
        self,
        *,
        audit_path: str,
        weights_path: str = DEFAULT_WEIGHTS_PATH,
        jobs_path: str = "state/jobs_online.json",
        offset_path: str = "state/online_loop_offset.json",
        status_path: str = "state/online_status.json",
        control_path: str = "state/online_loop_control.json",
        interval: float = 0.25,
        alpha: Optional[float] = None,
        max_hypotheses: int = 1,
    ) -> None:
        self.audit_path = os.path.abspath(audit_path)
        self.weights_path = os.path.abspath(weights_path)
        self.jobs_path = os.path.abspath(jobs_path)
        self.offset_path = os.path.abspath(offset_path)
        self.status_path = os.path.abspath(status_path)
        self.control_path = os.path.abspath(control_path)
        self.interval = max(0.01, float(interval))
        self.alpha = alpha
        self.max_hypotheses = max(0, int(max_hypotheses))
        self.stop_event = threading.Event()
        self._seen: Dict[str, float] = {}
        self._last_jobs_hash = ""
        self._control_seq: Any = None
        self._paused = False
        self._last_error = ""

    # ------------------------------------------------------------------ control

    @property
    def paused(self) -> bool:
        return self._paused

    def _read_control(self) -> None:
        control = _read_json(self.control_path, {})
        seq = control.get("seq")
        if not isinstance(control, dict) or not control:
            enabled = True
        else:
            enabled = bool(control.get("enabled", True))
        if seq != self._control_seq:
            self._control_seq = seq
            self._paused = not enabled
        else:
            self._paused = not enabled

    # -------------------------------------------------------------------- state

    def _offset_state(self) -> Dict[str, Any]:
        state = _read_json(self.offset_path, {})
        state.setdefault("schema", OFFSET_SCHEMA)
        state.setdefault("offset", 0)
        state.setdefault("inode", 0)
        state.setdefault("device", 0)
        return state

    def _save_offset(self, offset: int, stat: os.stat_result) -> None:
        atomic_write_json(self.offset_path, {
            "schema": OFFSET_SCHEMA,
            "offset": offset,
            "inode": stat.st_ino,
            "device": stat.st_dev,
            "size": stat.st_size,
            "updated_at": _now(),
        })

    def read_new_lines(self) -> Tuple[List[str], int, Optional[os.stat_result]]:
        """Return complete JSONL lines appended since the last committed offset."""
        try:
            stat = os.stat(self.audit_path)
        except OSError:
            return [], 0, None
        state = self._offset_state()
        offset = int(state.get("offset") or 0)
        if (
            int(state.get("inode") or 0) != stat.st_ino
            or int(state.get("device") or 0) != stat.st_dev
            or offset < 0
            or offset > stat.st_size
        ):
            # Rotation or truncation: replay from the beginning of the new file.
            offset = 0
        with open(self.audit_path, "rb") as f:
            f.seek(offset)
            chunk = f.read()
        end = chunk.rfind(b"\n")
        if end < 0:
            return [], offset, stat
        lines = [
            line.decode("utf-8", "replace")
            for line in chunk[:end].split(b"\n")
            if line.strip()
        ]
        return lines, offset + end + 1, stat

    # ------------------------------------------------------------------ records

    def _analyse(self, rec: Dict[str, Any]) -> Dict[str, Any]:
        learning = rec.get("learning") or {}
        host, tech = _audit_identity(rec, fallback_host="*")
        target = str(rec.get("target") or "")
        dial_host, dial_addr = _host_port(target, host)
        if host == "*" and dial_host and dial_host != "*":
            host = dial_host
        tech = normalize_tech([tech]) if tech else ""

        result = rec.get("result") or {}
        responses = [r for r in (result.get("responses") or []) if isinstance(r, dict)]
        statuses = rec.get("statuses") or []
        if not responses and statuses:
            responses = [{"status": int(s), "body": ""} for s in statuses if isinstance(s, (int, float))]
        baseline = responses[0] if responses else None

        raw_request = ""
        for exchange in result.get("exchanges") or []:
            if isinstance(exchange, dict) and "HTTP/" in str(exchange.get("raw") or ""):
                raw_request += str(exchange.get("raw") or "") + "\n"
        mutation = str(learning.get("mutation") or "")
        cl = extract_cl(raw_request)
        if not cl:
            match = _CL_MUTATION_RE.search(mutation)
            cl = int(match.group(1)) if match else 0
        if not cl:
            cl = int(rec.get("declared_length") or result.get("declared_length") or 0)
        path = extract_path(raw_request) or str(learning.get("path") or rec.get("path") or "")
        if not path:
            match = _PATH_MUTATION_RE.search(mutation)
            path = match.group(1) if match else ""
        if not path:
            # A confirmed victim redirect names the smuggled gadget path even
            # when the daemon log has no raw exchange (e.g. a manual audit).
            for response in reversed(responses):
                for header in response.get("headers") or []:
                    if isinstance(header, dict) and str(header.get("key", "")).lower() == "location":
                        candidate = urlparse(str(header.get("value") or "")).path
                        if candidate:
                            path = candidate
                            break
                if path:
                    break
        path = path.split("?")[0] if path else ""

        findings = [
            str(f.get("kind") or "")
            for f in (rec.get("findings") or result.get("findings") or [])
            if isinstance(f, dict)
        ]
        findings = [kind for kind in findings if kind]
        independently_confirmed = any(kind in CONFIRMED_FINDINGS for kind in findings)

        session = "%s:%s:%s" % (rec.get("job", "audit"), rec.get("attempt", 0), target)
        tracker = TransitionTracker()
        if cl:
            tracker.add(session, "poison_sent", detail="framing observed in raw exchange")
        if len(responses) > 1 or rec.get("response_queued"):
            tracker.add(session, "response_queued", detail="cascade responses recorded")
        analysed: List[Any] = []
        for index, response in enumerate(responses):
            role = "poison" if index == 0 else "victim"
            shape = classify_response_shape(
                response, role=role, target_host=host, baseline=baseline
            )
            analysed.append(shape)
            tracker.add(
                session,
                "victim_response",
                response=response,
                role=role,
                target_host=host,
                baseline=baseline,
                detail="response[%d] %s" % (index, shape.shape.value),
            )
        confirmed = bool(independently_confirmed or tracker.has_confirmed())
        shapes = [item.shape for item in analysed]
        if confirmed:
            dominant = ResponseShape.QUEUE_SHIFTED_REDIRECT
        elif shapes:
            dominant = shapes[-1]
        else:
            dominant = ResponseShape.CLEAN_BASELINE

        outcome = outcome_label(rec)
        trainable = trainable_outcome(outcome)
        attribution = rec.get("attribution")
        attribution = attribution if isinstance(attribution, dict) else {}
        verified = bool(attribution.get("verified"))
        # A hypothesis is publishable only when a verified proxy exit observed
        # a real target response. WAF pages, parser rejections and unverified
        # events remain weak ranking signals, never strike evidence.
        confirmed = bool(confirmed and verified and outcome == OUTCOME_TARGET_RESPONSE)
        features: Dict[str, str] = {
            "probe": str(rec.get("probe") or ""),
            "tls": str(rec.get("tls") or ""),
            "shape": dominant.value,
            "outcome:" + OUTCOME_SLUGS[outcome]: "1",
        }
        if cl:
            features[feature_key("cl", cl)] = "1"
        if path:
            features[feature_key("path", path)] = "1"
        for kind in findings:
            features[feature_key("finding", kind)] = "1"
        variant = str(learning.get("variant") or "")
        if variant:
            features[feature_key("variant", variant)] = "1"
        if mutation:
            features[feature_key("mutation", mutation)] = "1"
        # Structured Go FSM fields become first-class ranking features. The
        # posterior key itself is intentionally not expanded into features: it
        # is stored in the compact "beta" table instead.
        family = str(rec.get("chosen_mutation") or "")
        if family:
            features[feature_key("mutation_family", family)] = "1"
        fsm_phase = str(rec.get("fsm_phase") or rec.get("orchestrator_state") or "")
        if fsm_phase:
            features[feature_key("fsm", fsm_phase)] = "1"
        if not confirmed:
            reasons: List[str] = []
            if cl in {1, 2, 3}:
                reasons.append("cl_too_short")
            if ResponseShape.PARSER_REJECT_STRICT in shapes:
                reasons.append("parser_reject")
            if ResponseShape.WAF_OR_DECEPTION in shapes:
                reasons.append("waf_or_deception")
            if ResponseShape.APP_ROUTE_MISS in shapes:
                reasons.append("route_miss")
            if reasons:
                features["negative_reason"] = "+".join(reasons)

        labels = [str(tag).lower().replace("_", "-") for tag in (rec.get("tags") or [])]
        if outcome in {OUTCOME_WAF_BLOCKED, OUTCOME_TARGET_REJECTED}:
            labels.append(OUTCOME_SLUGS[outcome])
        example: Optional[TrainingExample] = None
        if trainable:
            example = TrainingExample(
                host=host,
                tech=tech,
                features=features,
                label=1.0 if confirmed else 0.0,
                source="online-audit",
            )
            enforce_negative_tags(example, labels)
        return {
            "host": host,
            "tech": tech,
            "cl": cl,
            "path": path,
            "dial_addr": dial_addr,
            "finding": next((k for k in findings if k in CONFIRMED_FINDINGS), ""),
            "confirmed": bool(example is not None and confirmed and example.label > 0.0),
            "outcome": outcome,
            "trainable": trainable,
            "verified": verified,
            "shapes": [shape.value for shape in shapes],
            "features": features,
            "example": example,
            "identities": sorted(set(_identity(rec))),
            "response": responses[-1] if responses else {},
        }

    def _phase4_control(
        self,
        weights: Dict[str, Any],
        analysis: Dict[str, Any],
        rec: Dict[str, Any],
        strength: float,
    ) -> float:
        """Tensor reward, BALD information gain and Rényi stealth budget.

        All state lives in the existing weights file. Verified target responses
        keep their full evidence strength; tensor/budget feedback only tunes the
        weak-signal band so unverified events can never become strike evidence.
        """
        meta = weights.setdefault("online", {})
        features = analysis.get("features") or {}
        tensor = meta.setdefault("tensor", {})
        model = MPSInteractionModel.from_dict(tensor.get("mps"))
        target = 1.0 if analysis.get("confirmed") else 0.0
        reward = 1.0 if target else max(0.25, float(strength))
        probability = model.update(features, target, reward=reward)
        tensor["mps"] = model.to_dict()
        tensor["mps_probability"] = probability

        hypotheses = meta.setdefault("backend_hypotheses", {})
        before = BALDTracker.snapshot(hypotheses)
        posterior_key = "%s|%s" % (
            analysis.get("tech") or "*",
            ",".join(str(shape) for shape in (analysis.get("shapes") or [])) or "*",
        )
        hypotheses[posterior_key] = float(hypotheses.get(posterior_key, 0.0)) + 1.0
        bald_gain = BALDTracker.reward(before, hypotheses)
        tensor["bald_reward"] = bald_gain

        budget = RenyiBudget(
            alpha=float(weights.get("renyi_alpha", 2.0)),
            threshold=float(weights.get("renyi_threshold", 0.5)),
            bins=8,
        )
        renyi = meta.setdefault("renyi", {})
        samples = renyi.setdefault("probe_intervals", [])
        try:
            interval = float(
                rec.get("duration_ms")
                or float(rec.get("duration_ns") or 0.0) / 1_000_000.0
            )
        except (TypeError, ValueError):
            interval = 0.0
        interval = max(0.0, min(interval, 10_000.0))
        samples.append(interval)
        del samples[:-64]
        interval_p = RenyiBudget.histogram(samples, 8)
        anomaly_count = len(analysis.get("shapes") or [])
        anomaly_p = RenyiBudget.histogram([float(anomaly_count)], 8)
        probe = [0.7 * p + 0.3 * a for p, a in zip(interval_p, anomaly_p)]
        browser = [0.7 / 8.0 + 0.3 * b for b in (0.55, 0.25, 0.12, 0.05, 0.03, 0.0, 0.0, 0.0)]
        divergence = budget.divergence(probe, browser)
        aggressiveness = budget.aggressiveness(divergence)
        rotate = budget.rotate_node(divergence)
        renyi["divergence"] = divergence
        renyi["aggressiveness"] = aggressiveness
        renyi["rotate_node"] = rotate
        renyi["last_interval_ms"] = interval

        gain = 1.0 + 0.25 * (probability - 0.5) + 0.25 * bald_gain
        adjusted = WEAK_SIGNAL_STRENGTH * max(0.5, min(1.5, gain)) * aggressiveness
        adjusted = max(0.15, min(0.35, adjusted))
        tensor["control_strength"] = adjusted
        renyi["tuned_strength"] = adjusted
        tensor["adaptive"] = bool(weights.get("phase4_adaptive", False))
        if float(strength) >= 1.0:
            return 1.0
        # Evidence strength stays exactly 0.25 unless the operator opts in to
        # adaptive weak-signal tuning; a tuned weak event is still capped well
        # below full evidence and can never promote a strike on its own.
        if tensor["adaptive"]:
            return adjusted
        return strength

    def process_record(self, rec: Dict[str, Any]) -> Dict[str, Any]:
        analysis = self._analyse(rec)
        weights = load_weights(self.weights_path)
        meta = weights.setdefault("online", {})
        fsm_reward = parse_fsm_reward(rec)
        fsm_result = apply_beta_reward(weights, **fsm_reward) if fsm_reward else None
        outcome = analysis["outcome"]
        outcomes = meta.setdefault("outcomes", {})
        slug = OUTCOME_SLUGS[outcome]
        outcomes[slug] = int(outcomes.get(slug, 0)) + 1

        example: Optional[TrainingExample] = analysis["example"]
        if example is None:
            # Proxy failure: log the class, never train on it and never publish
            # a candidate from it. Transport health is not attack evidence.
            atomic_write_json(self.weights_path, weights)
            self.write_status(weights)
            return {
                "key": "%s:%s:%s" % (rec.get("job", ""), rec.get("attempt", 0), rec.get("time", "")),
                "applied": False,
                "outcome": outcome,
                "confirmed": False,
                "reason": "proxy-failed-no-target-response",
                "fsm_reward": fsm_result,
            }

        learner = ExperienceLearner(
            alpha=self.alpha if self.alpha is not None else float(weights.get("alpha", 0.3)),
            exact_weight=float(weights.get("exact_weight", 0.8)),
            min_exact_attempts=int(weights.get("min_exact_attempts", 2)),
        )
        rank_features = _ranking_features(example)
        before = learner.score(weights, rank_features, example.host, example.tech)
        # A real, cross-proxy-verified target response is full evidence. Every
        # other class (unverified attribution, WAF page, parser rejection)
        # only weakly nudges weights and can never become a strike job.
        strength = 1.0
        if (
            not analysis["verified"]
            or outcome in {OUTCOME_WAF_BLOCKED, OUTCOME_TARGET_REJECTED}
            or not analysis["confirmed"]
        ):
            strength = WEAK_SIGNAL_STRENGTH
        strength = self._phase4_control(weights, analysis, rec, strength)
        result = apply_online_example(
            weights, example, alpha=self.alpha, weight=1.0, strength=strength
        )

        if result.get("applied"):
            key = "%s|%s|%s" % (
                example.host, analysis["path"] or "*", analysis["cl"] or 0
            )
            if analysis["confirmed"] and analysis["identities"]:
                confirmation = meta.setdefault("confirmations", {}).setdefault(key, {})
                identities = sorted(set(confirmation.get("identities") or []) | set(analysis["identities"]))
                confirmation["identities"] = identities[-50:]
                confirmation["confirmed"] = True
                confirmation["last_seen"] = _now()
            if analysis["confirmed"]:
                self._add_hypothesis(weights, analysis, key, learner)
                # Re-evaluate verification even if the hypothesis already
                # existed: a second proxy identity can promote it to a strike.
                self._emit_jobs(weights)
        if (
            result.get("applied")
            or result.get("reason") == "holdout-isolation"
            or (fsm_result or {}).get("applied")
        ):
            # A held-out event is counted but never folded into training cells;
            # an FSM reward, however, must reach learned_weights.json even when
            # the ordinary probe example was not trainable.
            atomic_write_json(self.weights_path, weights)
        self.write_status(weights)
        return {
            "key": "%s:%s:%s" % (rec.get("job", ""), rec.get("attempt", 0), rec.get("time", "")),
            "applied": bool(result.get("applied")),
            "confirmed": analysis["confirmed"],
            "outcome": outcome,
            "strength": strength,
            "shapes": analysis["shapes"],
            "score_before": before,
            "score_after": result.get("score_after", before),
            "reason": result.get("reason", ""),
            "fsm_reward": fsm_result,
        }

    def _add_hypothesis(
        self,
        weights: Dict[str, Any],
        analysis: Dict[str, Any],
        key: str,
        learner: ExperienceLearner,
    ) -> None:
        host = analysis["host"]
        tech = analysis["tech"]
        path = analysis["path"]
        cl = int(analysis["cl"] or 0)
        observation = dict(analysis["response"] or {})
        observation["path"] = path or "/"
        observation["role"] = "victim"
        inferencer = ParameterInferencer(
            weights,
            target_host=host,
            tech_stack=[tech] if tech else [],
            exact_weight=float(weights.get("exact_weight", 0.8)),
        )
        inferred = inferencer.infer([observation], max_hypotheses=self.max_hypotheses)
        provenance = "confirmed-queue-shift"
        if inferred:
            path = inferred[0].get("smuggled_path") or path
            cl = int(inferred[0].get("smuggled_cl") or cl)
            provenance = "autonomous-inferred"
        if not path and not cl:
            return
        tls = str(analysis["features"].get("tls") or "h2")
        probe = "h2-cl" if tls == "h2" else "smuggle-chain"
        hypothesis = {
            "id": hashlib.sha256(("%s|%s|%s" % (host, path, cl)).encode("utf-8")).hexdigest()[:12],
            "key": key,
            "host": host,
            "path": path or "/",
            "cl": cl,
            "tls": tls,
            "probe": probe,
            "finding": analysis["finding"] or "h2_cl_confirmed",
            "dial_addr": analysis["dial_addr"],
            "provenance": provenance,
            "confirmed": True,
            "created_at": _now(),
        }
        meta = weights.setdefault("online", {})
        hypotheses = list(meta.setdefault("hypotheses", []))
        if any(item.get("id") == hypothesis["id"] for item in hypotheses):
            return
        hypotheses.insert(0, hypothesis)
        meta["hypotheses"] = hypotheses[:20]

    # --------------------------------------------------------------------- jobs

    def _emit_jobs(self, weights: Dict[str, Any]) -> Dict[str, Any]:
        meta = weights.get("online") or {}
        confirmations = meta.get("confirmations") or {}
        jobs: List[Dict[str, Any]] = []
        candidates: List[Dict[str, Any]] = []
        for hypothesis in meta.get("hypotheses") or []:
            confirmation = confirmations.get(hypothesis.get("key") or "") or {}
            identities = sorted(set(confirmation.get("identities") or []))
            cross_proxy = len(identities) >= MIN_CROSS_PROXY_IDENTITIES
            verified = bool(hypothesis.get("confirmed") and cross_proxy and hypothesis.get("dial_addr"))
            entry = {
                "schema": "omnislash.job-online/v1",
                "name": "online-" + str(hypothesis.get("id") or "unknown"),
                "provenance": hypothesis.get("provenance") or "unknown",
                "verified": verified,
                "strike": verified,
                "cross_proxy": {
                    "verified": cross_proxy,
                    "identities": identities,
                    "minimum": MIN_CROSS_PROXY_IDENTITIES,
                },
                "evidence": {
                    "host": hypothesis.get("host") or "*",
                    "path": hypothesis.get("path") or "/",
                    "cl": hypothesis.get("cl") or 0,
                    "provenance": hypothesis.get("provenance") or "unknown",
                },
                "patch": {
                    "name": "online-" + str(hypothesis.get("id") or "unknown"),
                    "enabled": True,
                    "target": {
                        "addr": hypothesis.get("dial_addr") or "",
                        "host": hypothesis.get("host") or "*",
                        "path": hypothesis.get("path") or "/",
                    },
                    "tls": hypothesis.get("tls") or "h2",
                    "probe": hypothesis.get("probe") or "h2-cl",
                    "declared_length": int(hypothesis.get("cl") or 0),
                    "smuggled_path": hypothesis.get("path") or "/",
                    "victim_path": hypothesis.get("path") or "/",
                    "success_finding": hypothesis.get("finding") or "h2_cl_confirmed",
                    "attempts": 1,
                    "interval": "30s",
                    "timeout": "5s",
                    "until_success": False,
                },
            }
            (jobs if verified else candidates).append(entry)
        previous = _read_json(self.jobs_path, {})
        seq = int(previous.get("seq") or 0) + 1 if isinstance(previous, dict) else 1
        payload = {
            "schema": JOBS_SCHEMA,
            "updated_at": _now(),
            "seq": seq,
            "jobs": jobs,
            "candidates": candidates,
        }
        digest = hashlib.sha256(
            json.dumps({"jobs": jobs, "candidates": candidates}, sort_keys=True).encode("utf-8")
        ).hexdigest()
        if digest != self._last_jobs_hash:
            atomic_write_json(self.jobs_path, payload)
            self._last_jobs_hash = digest
        return payload

    def write_status(self, weights: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        weights = weights if weights is not None else load_weights(self.weights_path)
        meta = weights.get("online") or {}
        jobs = _read_json(self.jobs_path, {}) if isinstance(_read_json(self.jobs_path, {}), dict) else {}
        status = {
            "schema": STATUS_SCHEMA,
            "state": "PAUSED" if self._paused else "ACTIVE",
            "active": not self._paused and not self.stop_event.is_set(),
            "available": True,
            "processed": int(meta.get("processed") or 0),
            "holdout_skipped": int(meta.get("holdout_skipped") or 0),
            "accuracy": float(meta.get("accuracy") or 0.5),
            "accuracy_delta": float(meta.get("accuracy_delta") or 0.0),
            "accuracy_history": list(meta.get("accuracy_history") or [])[-30:],
            "examples": int(weights.get("examples") or 0),
            "jobs": {
                "strike": len(jobs.get("jobs") or []),
                "candidates": len(jobs.get("candidates") or []),
            },
            "outcomes": dict(meta.get("outcomes") or {}),
            "fsm_rewards": int(meta.get("fsm_rewards") or 0),
            "tensor": {
                "bond_dim": int((meta.get("tensor") or {}).get("mps", {}).get("bond_dim", 6)),
                "bald_reward": float((meta.get("tensor") or {}).get("bald_reward", 0.0)),
                "mps_probability": float((meta.get("tensor") or {}).get("mps_probability", 0.5)),
            },
            "renyi": {
                "divergence": float((meta.get("renyi") or {}).get("divergence", 0.0)),
                "aggressiveness": float((meta.get("renyi") or {}).get("aggressiveness", 1.0)),
                "rotate_node": bool((meta.get("renyi") or {}).get("rotate_node", False)),
            },
            "last_error": self._last_error,
            "updated_at": _now(),
        }
        atomic_write_json(self.status_path, status)
        return status

    # ---------------------------------------------------------------------- run

    def process_pending(self) -> int:
        lines, offset, stat = self.read_new_lines()
        processed = 0
        for line in lines:
            try:
                rec = json.loads(line)
                if not isinstance(rec, dict):
                    continue
                # Only completed attempts carry time + attempt. A partially
                # written record (or an operator note) is not a training event.
                if "time" not in rec or "attempt" not in rec:
                    continue
                key = "%s|%s|%s" % (rec.get("time"), rec.get("job", ""), rec.get("attempt"))
                if key in self._seen:
                    continue
                self._seen[key] = time.time()
                if len(self._seen) > _SEEN_LIMIT:
                    self._seen = dict(list(self._seen.items())[-_SEEN_LIMIT:])
                self.process_record(rec)
                processed += 1
                self._last_error = ""
            except Exception as exc:  # keep tailing; a bad line must not kill the loop
                self._last_error = "%s: %s" % (type(exc).__name__, exc)
        if stat is not None and offset:
            self._save_offset(offset, stat)
        return processed

    def run(self, *, once: bool = False) -> None:
        try:
            signal.signal(signal.SIGTERM, lambda *_: self.stop_event.set())
            signal.signal(signal.SIGINT, lambda *_: self.stop_event.set())
        except ValueError:  # only allowed from the main thread
            pass
        self._read_control()
        self.write_status()
        if once:
            self._read_control()
            if not self._paused:
                self.process_pending()
            self.write_status()
            return
        while not self.stop_event.is_set():
            was_paused = self._paused
            self._read_control()
            if was_paused != self._paused:
                # Publish state changes immediately; without a new attempt the
                # dashboard would otherwise see a stale ACTIVE/PAUSED status.
                self.write_status()
            if not self._paused:
                self.process_pending()
            deadline = time.monotonic() + self.interval
            while not self.stop_event.is_set() and time.monotonic() < deadline:
                time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
        self.write_status()


# ---------------------------------------------------------------------------
# QUBO ground state via two-site DMRG sweeps over the existing MPS engine.

def _symmetric_eigensystem(matrix: List[List[float]], max_iter: int = 80):
    """Jacobi rotation eigendecomposition for a small symmetric matrix."""
    size = len(matrix)
    a = [list(row) for row in matrix]
    vectors = [[1.0 if i == j else 0.0 for j in range(size)] for i in range(size)]
    for _ in range(max_iter):
        p, q, largest = 0, 1, 0.0
        for i in range(size):
            for j in range(i + 1, size):
                if abs(a[i][j]) > largest:
                    p, q, largest = i, j, abs(a[i][j])
        if largest < 1e-12:
            break
        tau = (a[q][q] - a[p][p]) / (2.0 * a[p][q])
        sign = 1.0 if tau >= 0 else -1.0
        tangent = sign / (abs(tau) + math.sqrt(1.0 + tau * tau))
        cosine = 1.0 / math.sqrt(1.0 + tangent * tangent)
        sine = tangent * cosine
        app, aqq, apq = a[p][p], a[q][q], a[p][q]
        a[p][p] = cosine * cosine * app - 2 * sine * cosine * apq + sine * sine * aqq
        a[q][q] = sine * sine * app + 2 * sine * cosine * apq + cosine * cosine * aqq
        a[p][q] = a[q][p] = 0.0
        for i in range(size):
            if i in (p, q):
                continue
            aip, aiq = a[i][p], a[i][q]
            a[i][p] = a[p][i] = cosine * aip - sine * aiq
            a[i][q] = a[q][i] = sine * aip + cosine * aiq
        for i in range(size):
            vip, viq = vectors[i][p], vectors[i][q]
            vectors[i][p] = cosine * vip - sine * viq
            vectors[i][q] = sine * vip + cosine * viq
    eigenvalues = [a[i][i] for i in range(size)]
    eigenvectors = [[vectors[row][col] for row in range(size)] for col in range(size)]
    return eigenvalues, eigenvectors


def _mps_truncate(matrix: List[List[float]], bond_dim: int):
    """Rank-truncate a two-site matrix via the density matrix (SVD)."""
    rows, cols = len(matrix), len(matrix[0]) if matrix else 0
    if rows == 0 or cols == 0:
        return [], [], []
    gram = [[sum(matrix[k][i] * matrix[k][j] for k in range(rows)) for j in range(cols)]
            for i in range(cols)]
    eigenvalues, eigenvectors = _symmetric_eigensystem(gram)
    order = sorted(range(cols), key=lambda index: -eigenvalues[index])
    rank = 0
    for index in order:
        if eigenvalues[index] <= 1e-12 or rank >= max(1, min(bond_dim, cols)):
            break
        rank += 1
    if rank == 0:
        rank = 1
    left = []
    singular = []
    for position in range(rank):
        index = order[position]
        vector = [eigenvectors[row][index] for row in range(cols)]
        norm = math.sqrt(max(1e-12, eigenvalues[index]))
        left.append([sum(matrix[k][j] * vector[j] for j in range(cols)) / norm
                     for k in range(rows)])
        singular.append(norm)
    right = []
    for position in range(rank):
        index = order[position]
        right.append([eigenvectors[row][index] for row in range(cols)])
    return left, singular, right


class QUBOProblem:
    """H = sum_i h_i z_i + sum_{i<j} J_ij z_i z_j over one-hot chain steps."""

    def __init__(self, steps: int, dim: int, linear: Dict[Any, float],
                 quadratic: Dict[Tuple[Any, Any], float]) -> None:
        self.steps = int(steps)
        self.dim = int(dim)
        self.linear = linear
        self.quadratic = quadratic

    def energy(self, chain: List[int]) -> float:
        if len(chain) != self.steps:
            return float("inf")
        selections = {(step, action) for step, action in enumerate(chain)}
        value = sum(weight for key, weight in self.linear.items() if key in selections)
        for (left, right), weight in self.quadratic.items():
            if left in selections and right in selections:
                value += weight
        return value


class ChainResult:
    def __init__(self, steps: List[int], energy: float, optimal_energy: float,
                 bond_dim: int, sweeps: int, history: List[float]) -> None:
        self.steps = steps
        self.energy = energy
        self.optimal_energy = optimal_energy
        self.bond_dim = bond_dim
        self.sweeps = sweeps
        self.history = history
        self.verified = abs(energy - optimal_energy) < 1e-9

    def as_dict(self) -> Dict[str, Any]:
        return {
            "chain": list(self.steps), "energy": self.energy,
            "optimal_energy": self.optimal_energy, "bond_dim": self.bond_dim,
            "sweeps": self.sweeps, "verified": self.verified,
        }


class DMRGChainOptimizer:
    """Two-site DMRG search for a 5-7 step invariant-violation chain."""

    def __init__(self, *, bond_dim: int = 6, sweeps: int = 2,
                 beta: float = 1.0, seed: int = 7) -> None:
        self.bond_dim = max(4, min(8, int(bond_dim)))
        self.sweeps = max(1, min(8, int(sweeps)))
        self.beta = float(beta)
        self.seed = int(seed)

    @staticmethod
    def build_hidden_qubo(hidden: List[int], *, n_steps: Optional[int] = None,
                          n_actions: Optional[int] = None, reward: float = 3.0,
                          exclusion: float = 4.0, adjacency: float = 2.0,
                          notice: float = 0.2) -> QUBOProblem:
        steps = n_steps if n_steps is not None else len(hidden)
        dim = n_actions if n_actions is not None else max(hidden) + 1
        linear: Dict[Any, float] = {}
        quadratic: Dict[Tuple[Any, Any], float] = {}
        for step in range(steps):
            target = hidden[step % len(hidden)]
            for action in range(dim):
                linear[(step, action)] = -reward if action == target else notice
            for left in range(dim):
                for right in range(left + 1, dim):
                    quadratic[((step, left), (step, right))] = exclusion
        for step in range(steps - 1):
            left = hidden[step % len(hidden)]
            right = hidden[(step + 1) % len(hidden)]
            quadratic[((step, left), (step + 1, right))] = -adjacency
        return QUBOProblem(steps, dim, linear, quadratic)

    def _pair_matrix(self, problem: QUBOProblem, forward, backward) -> List[List[List[float]]]:
        dim = problem.dim
        pairs: Dict[Tuple[Any, Any], float] = problem.quadratic
        matrices = []
        for step in range(problem.steps - 1):
            matrix = [[0.0] * dim for _ in range(dim)]
            for a in range(dim):
                for b in range(dim):
                    interaction = pairs.get(((step, a), (step + 1, b)), 0.0)
                    future = backward[step + 2][b] if step + 2 < problem.steps else 0.0
                    matrix[a][b] = forward[step][a] + interaction + \
                        problem.linear[(step + 1, b)] + future
            matrices.append(matrix)
        return matrices

    def solve(self, problem: QUBOProblem) -> ChainResult:
        if problem.steps == 0 or problem.dim == 0:
            return ChainResult([], 0.0, 0.0, 0, 0, [])
        dim = problem.dim
        forward = [[0.0] * dim for _ in range(problem.steps)]
        backward = [[0.0] * dim for _ in range(problem.steps + 2)]
        for step in range(problem.steps):
            for action in range(dim):
                if step == 0:
                    forward[step][action] = problem.linear[(step, action)]
                    continue
                best = min(
                    forward[step - 1][previous] +
                    problem.quadratic.get(((step - 1, previous), (step, action)), 0.0)
                    for previous in range(dim)
                )
                forward[step][action] = best + problem.linear[(step, action)]
        for step in range(problem.steps - 1, -1, -1):
            for action in range(dim):
                if step == problem.steps - 1:
                    backward[step][action] = 0.0
                    continue
                backward[step][action] = min(
                    problem.quadratic.get(((step, action), (step + 1, nxt)), 0.0) +
                    problem.linear[(step + 1, nxt)] + backward[step + 1][nxt]
                    for nxt in range(dim)
                )
        optimal = min(forward[-1])
        mps = MPSInteractionModel(bond_dim=self.bond_dim, seed=self.seed)
        history: List[float] = []
        reconstructed = []
        rank = 1
        for _sweep in range(self.sweeps):
            matrices = self._pair_matrix(problem, forward, backward)
            reconstructed = []
            rank = 1
            for matrix in matrices:
                minimum = min(value for row in matrix for value in row)
                amplitudes = [[math.exp(-self.beta * (value - minimum)) for value in row]
                              for row in matrix]
                left, singular, right = mps.truncate_pair(amplitudes)
                rank = max(rank, len(singular))
                restored = [[sum(left[k][a] * singular[k] * right[k][b]
                                 for k in range(len(singular)))
                             for b in range(dim)] for a in range(dim)]
                reconstructed.append(restored)
            last = min(range(dim), key=lambda action: forward[-1][action])
            chain = [0] * problem.steps
            chain[-1] = last
            for step in range(problem.steps - 2, -1, -1):
                matrix = reconstructed[step]
                # Amplitudes are exp(-beta * energy): the lowest-energy
                # predecessor is the largest amplitude in the truncated bond.
                chain[step] = max(range(dim), key=lambda action: matrix[action][chain[step + 1]])
            history.append(mps.chain_energy(chain, problem.linear, problem.quadratic))
            if abs(history[-1] - optimal) < 1e-9:
                break
        return ChainResult(chain, problem.energy(chain), optimal, rank,
                           len(history), history)


def counterfactual_chain_check(scm: StructuralCausalModel, chain: List[int], *,
                               outcome: str = "Y", chain_node: str = "Chain",
                               baseline: Optional[List[int]] = None,
                               target: Any = 1) -> Dict[str, Any]:
    """Feed a DMRG chain into the digital twin: P(Y=target | do(Chain))."""
    value = tuple(chain)
    intervention = scm.probability({outcome: target}, do={chain_node: value})
    base_value = tuple(baseline) if baseline is not None else None
    base_probability = (scm.probability({outcome: target}, do={chain_node: base_value})
                        if base_value is not None else
                        scm.probability({outcome: target}))
    return {
        "chain": list(chain),
        "probability": intervention,
        "baseline": base_probability,
        "lift": intervention - base_probability,
        "verified": intervention > base_probability,
    }


# ---------------------------------------------------------------------------
# Counterfactual decision layer (business-logic Phase 4).
#
# Everything below is stdlib-only and purely computational: the SCM is a small
# discrete structural causal model, the Fokker-Planck estimator reads already
# captured trust/timing series, CFR+ estimates a hidden business rule from
# already captured observations, and the proof builder only re-packages already
# captured normal-vs-do exchanges. Nothing here dials or publishes by itself.

MAX_SCM_ENUM = 50000
MAX_SCM_DOMAIN = 12


def _weighted_choice(distribution: Dict[Any, float], rng: random.Random) -> Any:
    positive = [(value, float(prob)) for value, prob in distribution.items() if prob > 0]
    total = sum(prob for _, prob in positive)
    if total <= 0:
        raise ValueError("empty structural-function distribution")
    draw = rng.random() * total
    for value, prob in positive:
        draw -= prob
        if draw <= 0:
            return value
    return positive[-1][0]


def _cartesian(sets: List[Tuple[Any, ...]]) -> List[Tuple[Any, ...]]:
    result: List[Tuple[Any, ...]] = [()]
    for values in sets:
        result = [prefix + (value,) for prefix in result for value in values]
    return result


class StructuralCausalModel:
    """Discrete SCM with graph surgery for do-calculus.

    ``fn(parents, rng)`` returns either a scalar (deterministic structural
    function) or a mapping ``outcome -> positive weight``. A domain may be
    supplied explicitly; otherwise it is inferred by evaluating the function
    over the inferred parent domains.
    """

    def __init__(self, seed: int = 7) -> None:
        self.rng = random.Random(seed)
        self.parents: Dict[str, Tuple[str, ...]] = {}
        self.functions: Dict[str, Any] = {}
        self.domains: Dict[str, Tuple[Any, ...]] = {}

    def add_node(self, name: str, parents: Tuple[str, ...], fn: Any,
                 domain: Optional[Tuple[Any, ...]] = None) -> "StructuralCausalModel":
        for parent in parents:
            if parent not in self.parents:
                raise ValueError("parent %r must be added before %r" % (parent, name))
        self.parents[name] = tuple(parents)
        self.functions[name] = fn
        if domain is not None:
            self.domains[name] = tuple(domain)
        return self

    @property
    def topological_order(self) -> List[str]:
        return list(self.parents)

    def _structural(self, node: str, parent_values: Dict[str, Any],
                    fixed: Optional[Dict[str, Any]]) -> Dict[Any, float]:
        if fixed and node in fixed:
            return {fixed[node]: 1.0}
        raw = self.functions[node](dict(parent_values), self.rng)
        if isinstance(raw, dict):
            return {value: float(prob) for value, prob in raw.items()}
        return {raw: 1.0}

    def _domain(self, node: str,
                fixed: Optional[Dict[str, Any]]) -> Tuple[Any, ...]:
        if fixed and node in fixed:
            return (fixed[node],)
        if node in self.domains:
            return self.domains[node]
        parent_assignments = _cartesian([self._domain(p, fixed) for p in self.parents[node]])
        values = set()
        for assignment in parent_assignments:
            parent_values = dict(zip(self.parents[node], assignment))
            values.update(self._structural(node, parent_values, fixed))
        if len(values) > MAX_SCM_DOMAIN:
            raise ValueError("domain of %r is too large for exact enumeration" % node)
        ordered = sorted(values, key=str)
        self.domains[node] = tuple(ordered)
        return tuple(ordered)

    def sample(self, count: int = 1, *, do: Optional[Dict[str, Any]] = None,
               observe: Optional[Dict[str, Any]] = None,
               seed: Optional[int] = None) -> List[Dict[str, Any]]:
        """Forward sample the truncated factorization under intervention."""
        rng = random.Random(seed) if seed is not None else self.rng
        out: List[Dict[str, Any]] = []
        for _ in range(max(0, int(count))):
            for _attempt in range(20000):
                assignment: Dict[str, Any] = {}
                for node in self.topological_order:
                    parent_values = {p: assignment[p] for p in self.parents[node]}
                    assignment[node] = _weighted_choice(
                        self._structural(node, parent_values, do), rng)
                if not observe or all(assignment[k] == v for k, v in observe.items()):
                    out.append(assignment)
                    break
            else:
                raise ValueError("observation has zero probability under the intervention")
        return out

    def probability(self, event: Dict[str, Any], *,
                    do: Optional[Dict[str, Any]] = None,
                    given: Optional[Dict[str, Any]] = None) -> float:
        """Exact P(event | given, do(...)) by enumeration of the joint."""
        fixed = {k: v for k, v in (do or {}).items() if k in self.parents}
        conditions = dict(given or {})
        conditions.update(fixed)
        sets = [self._domain(node, fixed) for node in self.topological_order]
        combinations = 1
        for values in sets:
            combinations *= len(values)
        if combinations > MAX_SCM_ENUM:
            raise ValueError("SCM too large for exact enumeration")
        joint = 0.0
        matching = 0.0
        for assignment in _cartesian(sets):
            values = dict(zip(self.topological_order, assignment))
            if any(values[node] != value for node, value in conditions.items()):
                continue
            weight = 1.0
            for node in self.topological_order:
                parent_values = {p: values[p] for p in self.parents[node]}
                weight *= self._structural(node, parent_values, fixed).get(values[node], 0.0)
            if weight <= 0:
                continue
            joint += weight
            if all(values[node] == value for node, value in event.items()):
                matching += weight
        if joint <= 0:
            return 0.0
        return min(1.0, max(0.0, matching / joint))

    def ancestors(self, node: str) -> set:
        seen = set()
        stack = list(self.parents.get(node, ()))
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            stack.extend(self.parents.get(current, ()))
        return seen

    def descendants(self, node: str) -> set:
        seen = set()
        changed = True
        while changed:
            changed = False
            for candidate, parents in self.parents.items():
                if candidate in seen or node not in parents:
                    continue
                seen.add(candidate)
                changed = True
        return seen

    def backdoor_set(self, treatment: str, outcome: str) -> Tuple[str, ...]:
        """Non-descendant common ancestors of treatment and outcome."""
        common = self.ancestors(treatment) & self.ancestors(outcome)
        common -= {treatment, outcome}
        common -= self.descendants(treatment)
        return tuple(sorted(common, key=str))

    def backdoor_effect(self, treatment: str, outcome: str,
                        value1: Any = 1, value0: Any = 0) -> float:
        """P(Y*|do(X=1)) - P(Y*|do(X=0)) after backdoor adjustment."""
        outcome_values = self._domain(outcome, None)
        if not outcome_values:
            return 0.0
        target = outcome_values[-1]
        adjust = self.backdoor_set(treatment, outcome)
        total = 0.0
        for combination in _cartesian([self._domain(node, None) for node in adjust]):
            given = dict(zip(adjust, combination))
            mass = self.probability(given)  # P(Z=z) under the observational model
            if mass <= 0:
                continue
            p1 = self.probability({outcome: target},
                                  do={treatment: value1}, given=given)
            p0 = self.probability({outcome: target},
                                  do={treatment: value0}, given=given)
            total += mass * (p1 - p0)
        return total


class FokkerPlanckEstimator:
    """Drift/diffusion estimator and Kramers escape rate for a trust series."""

    def __init__(self, bins: int = 5) -> None:
        self.bins = max(2, min(16, int(bins)))

    def estimate(self, series: List[Any], dt: float = 1.0) -> Dict[str, Any]:
        if dt <= 0:
            dt = 1.0
        values: List[float] = []
        for item in series:
            if isinstance(item, (tuple, list)) and len(item) >= 2:
                values.append(float(item[1]))
            else:
                values.append(float(item))
        if len(values) < 3:
            return {"bins": [], "drift": [], "diffusion": [], "potential": [],
                    "stationary": [], "barrier": 0.0}
        low, high = min(values), max(values)
        width = (high - low) / self.bins or 1.0
        buckets: Dict[int, List[float]] = {}
        for index in range(len(values) - 1):
            center = values[index]
            slot = min(self.bins - 1, max(0, int((center - low) / width)))
            buckets.setdefault(slot, []).append((values[index + 1] - center) / dt)
        centers = [low + width * (slot + 0.5) for slot in range(self.bins)]
        drift: List[float] = []
        diffusion: List[float] = []
        for slot in range(self.bins):
            steps = buckets.get(slot, [])
            if not steps:
                drift.append(0.0)
                diffusion.append(0.0)
                continue
            mean = sum(steps) / len(steps)
            variance = sum((step - mean) ** 2 for step in steps) / len(steps)
            drift.append(mean)
            diffusion.append(variance * dt / 2.0)  # D = Var(dx)/(2 dt)
        potential: List[float] = []
        cumulative = 0.0
        for slot, center in enumerate(centers):
            if slot > 0:
                cumulative -= 0.5 * (drift[slot - 1] + drift[slot]) * (center - centers[slot - 1])
            potential.append(cumulative)
        mean_diffusion = max(1e-9, sum(diffusion) / self.bins)
        weights = [math.exp(-min(60.0, max(-60.0, p / mean_diffusion))) for p in potential]
        total_weight = sum(weights) or 1.0
        stationary = [weight / total_weight for weight in weights]
        baseline = min(potential)
        shifted = [p - baseline for p in potential]
        return {
            "bins": centers, "drift": drift, "diffusion": diffusion,
            "potential": shifted, "stationary": stationary,
            "barrier": max(shifted) - min(shifted),
        }

    @staticmethod
    def kramers_rate(estimate: Dict[str, Any], *,
                     well_curvature: float = 1.0,
                     barrier_curvature: float = 1.0) -> float:
        barrier = float(estimate.get("barrier", 0.0))
        diffusions = estimate.get("diffusion") or [1.0]
        diffusion = max(1e-9, sum(float(d) for d in diffusions) / len(diffusions))
        curvature = math.sqrt(max(1e-9, well_curvature) * max(1e-9, abs(barrier_curvature)))
        return (curvature / (2.0 * math.pi)) * math.exp(-min(60.0, barrier / diffusion))


class CFRPlus:
    """Counterfactual regression with IPTW and representation balancing.

    The outcome head is a weighted ridge fit; the representation is nudged
    towards equal group moments (the CFR+ balanced penalty) without letting it
    collapse to zero. All updates are deterministic.
    """

    def __init__(self, *, lr: float = 0.05, epochs: int = 220,
                 balance_weight: float = 0.6, ridge: float = 1e-3,
                 clip: float = 0.05, seed: int = 7) -> None:
        self.lr = float(lr)
        self.epochs = max(1, int(epochs))
        self.balance_weight = float(balance_weight)
        self.ridge = float(ridge)
        self.clip = float(clip)
        self.seed = int(seed)
        self.mean: List[float] = []
        self.scale: List[float] = []
        self.propensity_weights: List[float] = []
        self.representation: List[float] = []
        self.beta: List[float] = []
        self.training_rows: List[List[float]] = []
        self.average_effect = 0.0

    @staticmethod
    def _sigmoid(value: float) -> float:
        if value >= 0:
            return 1.0 / (1.0 + math.exp(-min(value, 60.0)))
        exp = math.exp(max(value, -60.0))
        return exp / (1.0 + exp)

    def _transform(self, features: List[List[float]]) -> List[List[float]]:
        return [[(float(value) - self.mean[j]) / self.scale[j] for j, value in enumerate(row)]
                for row in features]

    def fit(self, features: List[List[float]], treatments: List[int],
            outcomes: List[float]) -> "CFRPlus":
        rows = [[float(value) for value in row] for row in features]
        if not rows or len(rows) != len(treatments) or len(rows) != len(outcomes):
            raise ValueError("features, treatments and outcomes must align")
        width = len(rows[0])
        self.mean = [sum(row[j] for row in rows) / len(rows) for j in range(width)]
        self.scale = [max(1e-9, math.sqrt(sum((row[j] - self.mean[j]) ** 2 for row in rows) / len(rows)))
                      for j in range(width)]
        x = self._transform(rows)
        t = [1 if value else 0 for value in treatments]
        y = [float(value) for value in outcomes]

        # Propensity head: logistic regression with bias.
        w = [0.0] * (width + 1)
        for _ in range(self.epochs):
            for xi, ti in zip(x, t):
                logit = w[0] + sum(w[j + 1] * xi[j] for j in range(width))
                error = self._sigmoid(logit) - ti
                w[0] -= self.lr * error
                for j in range(width):
                    w[j + 1] -= self.lr * error * xi[j]
        propensities = []
        for xi in x:
            logit = w[0] + sum(w[j + 1] * xi[j] for j in range(width))
            propensities.append(min(1.0 - self.clip, max(self.clip, self._sigmoid(logit))))
        self.propensity_weights = [
            min(5.0, max(0.2, (ti / p) + ((1 - ti) / (1 - p))))
            for ti, p in zip(t, propensities)
        ]

        # CFR+ representation: equalize treated/control moments, keep scale.
        v = [1.0] * width
        treated = [xi for xi, ti in zip(x, t) if ti == 1]
        control = [xi for xi, ti in zip(x, t) if ti == 0]
        if treated and control:
            mt = [sum(row[j] for row in treated) / len(treated) for j in range(width)]
            mc = [sum(row[j] for row in control) / len(control) for j in range(width)]
            diff = [a - b for a, b in zip(mt, mc)]
            for _ in range(self.epochs):
                grad = [0.0] * width
                for j in range(width):
                    moment = sum(v[k] * (mt[k] - mc[k]) for k in range(width))
                    grad[j] = 2.0 * self.balance_weight * moment * diff[j] + 0.02 * (v[j] - 1.0)
                v = [max(0.05, value - self.lr * grad[j]) for j, value in enumerate(v)]
        self.representation = v
        phi = [[xi[j] * v[j] for j in range(width)] for xi in x]

        # Weighted ridge outcome head with treatment as its own coefficient.
        dimension = width + 2
        matrix = [[0.0] * dimension for _ in range(dimension)]
        target = [0.0] * dimension
        for row, ti, yi, weight in zip(phi, t, y, self.propensity_weights):
            design = [1.0, float(ti)] + row
            for a in range(dimension):
                target[a] += weight * design[a] * yi
                for b in range(dimension):
                    matrix[a][b] += weight * design[a] * design[b]
        for index in range(2, dimension):
            matrix[index][index] += self.ridge
        self.beta = _solve_spd(matrix, target)
        self.training_rows = rows
        self.average_effect = sum(self.predict(row, 1) - self.predict(row, 0)
                                  for row in rows) / len(rows)
        return self

    def predict(self, features: List[float], treatment: int) -> float:
        if not self.beta:
            return 0.0
        x = [(float(value) - self.mean[j]) / self.scale[j] for j, value in enumerate(features)]
        design = [1.0, float(1 if treatment else 0)] + [x[j] * self.representation[j]
                                                        for j in range(len(x))]
        return sum(coef * value for coef, value in zip(self.beta, design))

    def estimate_effect(self) -> float:
        """Average treatment effect over the fitted population."""
        if not self.training_rows:
            return 0.0
        return sum(self.predict(row, 1) - self.predict(row, 0)
                   for row in self.training_rows) / len(self.training_rows)


def _solve_spd(matrix: List[List[float]], target: List[float]) -> List[float]:
    """Gaussian elimination with partial pivoting for small dense systems."""
    size = len(target)
    augmented = [list(row) + [target[i]] for i, row in enumerate(matrix)]
    for column in range(size):
        pivot = max(range(column, size), key=lambda row: abs(augmented[row][column]))
        if abs(augmented[pivot][column]) < 1e-12:
            continue
        augmented[column], augmented[pivot] = augmented[pivot], augmented[column]
        factor = augmented[column][column]
        for j in range(column, size + 1):
            augmented[column][j] /= factor
        for row in range(size):
            if row == column:
                continue
            factor = augmented[row][column]
            if factor == 0:
                continue
            for j in range(column, size + 1):
                augmented[row][j] -= factor * augmented[column][j]
    return [augmented[row][size] for row in range(size)]


def build_proof_package(pairs: List[Dict[str, Any]], *,
                        scm: Optional[StructuralCausalModel] = None,
                        cfr: Optional[CFRPlus] = None,
                        backdoor: Tuple[str, ...] = (),
                        dashboard_url: str = "http://127.0.0.1:9090/stats",
                        note: str = "") -> Dict[str, Any]:
    """Package paired normal/do exchanges for Caido Replay and the dashboard.

    Each pair has ``object_id``, ``route``, ``normal`` and ``do`` entries; each
    side carries ``request`` (bytes/str), ``body`` and ``status``. No payload is
    sent and no request is generated here.
    """
    def as_bytes(value: Any) -> bytes:
        if isinstance(value, bytes):
            return value
        if isinstance(value, str):
            return value.encode("utf-8", "replace")
        return json.dumps(value, sort_keys=True, default=str).encode("utf-8")

    def skeleton(body: bytes) -> bytes:
        text = body.decode("utf-8", "replace")
        text = re.sub(r"\b\d+\b", "#", text)
        text = re.sub(r"\s+", " ", text)
        return text.encode("utf-8")

    def conditional_bits(sample: bytes, base: bytes) -> float:
        self_bits = len(zlib.compress(sample, 9)) * 8
        if self_bits == 0:
            return 0.0
        combined = len(zlib.compress(base + b"\n" + sample, 9)) * 8
        base_bits = len(zlib.compress(base, 9)) * 8
        return min(1.0, max(0.0, (combined - base_bits - self_bits) / self_bits))

    def bdm(data: bytes) -> float:
        width = 4
        blocks = [data[i:i + width] for i in range(0, len(data), width)]
        if not blocks:
            return 0.0
        counts: Dict[bytes, int] = {}
        for block in blocks:
            counts[block] = counts.get(block, 0) + 1
        entropy = 0.0
        for count in counts.values():
            p = count / len(blocks)
            entropy -= p * math.log2(p)
        return min(1.0, entropy / (8.0 * width))

    def h1(signals: List[float]) -> float:
        if len(signals) < 2:
            return 0.0
        return sum(abs(signals[i] - signals[i - 1]) for i in range(1, len(signals)))

    entries: List[Dict[str, Any]] = []
    replay: List[Dict[str, Any]] = []
    for pair in pairs:
        normal = pair.get("normal") or {}
        intervention = pair.get("do") or {}
        normal_body = as_bytes(normal.get("body", ""))
        do_body = as_bytes(intervention.get("body", ""))
        signal = [float(normal.get("signal", len(normal_body))),
                  float(intervention.get("signal", len(do_body)))]
        entry = {
            "object_id": pair.get("object_id", ""),
            "route": pair.get("route", ""),
            "mdl_shift": conditional_bits(skeleton(do_body), skeleton(normal_body)),
            "bdm_diff": bdm(do_body) - bdm(normal_body),
            "h1": h1(signal),
            "status": [normal.get("status", 0), intervention.get("status", 0)],
        }
        entries.append(entry)
        for phase, side in (("normal", normal), ("do", intervention)):
            replay.append({
                "phase": phase,
                "route": pair.get("route", ""),
                "object_id": pair.get("object_id", ""),
                "request_hex": as_bytes(side.get("request", "")).hex(),
                "status": side.get("status", 0),
            })

    counterfactual: Dict[str, Any] = {}
    if scm is not None and backdoor:
        counterfactual = {
            "backdoor": list(backdoor),
            "effect": scm.backdoor_effect(backdoor[0], backdoor[-1]),
        }
    if cfr is not None:
        counterfactual["cfr_effect"] = cfr.average_effect
    mean_mdl = sum(e["mdl_shift"] for e in entries) / len(entries) if entries else 0.0
    mean_h1 = sum(e["h1"] for e in entries) / len(entries) if entries else 0.0
    verdict = bool(entries) and (mean_mdl > 0.01 or mean_h1 > 0.0)
    return {
        "schema": "omnislash.counterfactual-proof/v1",
        "note": note,
        "entries": entries,
        "replay_steps": replay,
        "counterfactual": counterfactual,
        "dashboard": {
            "url": dashboard_url,
            "schema": "omnislash.counterfactual-proof/v1",
            "exchanges": len(replay),
            "mean_mdl_shift": mean_mdl,
            "mean_h1": mean_h1,
            "verdict": verdict,
        },
    }


def _causal_as_bytes(value: Any) -> bytes:
    """Convert artifact/request fields to bytes without interpreting them."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8", "replace")
    return json.dumps(value, sort_keys=True, default=str).encode("utf-8")


def _jsonable(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    return str(value)


def _flatten_evidence(item: Dict[str, Any]) -> Dict[str, Any]:
    """Keep both top-level metrics and Go's nested ``evidence`` object."""
    evidence = {k: v for k, v in item.items()
                if k not in {"request", "kind", "stage", "evidence"}}
    nested = item.get("evidence")
    if isinstance(nested, dict):
        evidence.update(nested)
    return {str(key): _jsonable(value) for key, value in evidence.items()}


def _ddmin_request(payload: bytes, isolator: bytes) -> bytes:
    """Structural ddmin over a rendered request, preserving its framing AST.

    Header lines are removed first (a structural edit), then contiguous byte
    chunks; every candidate must still have a request line, a header terminator
    and the sandbox isolator when the original payload carried one.
    """
    def valid(candidate: bytes) -> bool:
        if b"\r\n\r\n" not in candidate:
            return False
        if isolator and isolator not in candidate:
            return False
        head = candidate.split(b"\r\n\r\n", 1)[0]
        lines = head.split(b"\r\n")
        if not lines:
            return False
        parts = lines[0].split()
        if len(parts) < 3 or parts[0].decode("ascii", "replace") not in {
            "GET", "POST", "PUT", "HEAD", "PATCH", "DELETE", "OPTIONS",
        }:
            return False
        return parts[1].startswith(b"/") and parts[2].startswith(b"HTTP/")

    current = payload
    if not valid(current):
        return current

    # Structural pass: drop whole header lines, never the request line.
    changed = True
    while changed:
        changed = False
        head, _, body = current.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        for i in range(1, len(lines)):
            candidate = b"\r\n".join(lines[:i] + lines[i + 1:]) + b"\r\n\r\n" + body
            if valid(candidate) and len(candidate) < len(current):
                current = candidate
                changed = True
                break

    # Byte-level ddmin on the surviving syntax skeleton.
    granularity = 2
    while len(current) > 1:
        chunk = max(1, (len(current) + granularity - 1) // granularity)
        reduced = False
        for index in range(granularity):
            start, end = index * chunk, min((index + 1) * chunk, len(current))
            if start >= end:
                continue
            candidate = current[:start] + current[end:]
            if valid(candidate) and len(candidate) < len(current):
                current = candidate
                granularity = max(2, granularity - 1)
                reduced = True
                break
        if reduced:
            continue
        if granularity >= len(current):
            break
        granularity = min(len(current), granularity * 2)
    return current


def _causal_tag_valid(tag: Any, role: str) -> bool:
    return bool(re.fullmatch(role + r"_[0-9a-fA-F]{16}", str(tag or "")))


def build_causal_proof_graph(artifacts: List[Dict[str, Any]], *,
                             pairs: Optional[List[Dict[str, Any]]] = None,
                             scm: Optional[StructuralCausalModel] = None,
                             cfr: Optional[CFRPlus] = None,
                             backdoor: Tuple[str, ...] = (),
                             dashboard_url: str = "http://127.0.0.1:9090/stats",
                             note: str = "") -> Dict[str, Any]:
    """Combine confirmed escalation artifacts into one causal proof graph.

    Artifacts carry a ``kind`` (Hadamard/Čech, internal ACL, Bell queue) and
    the rendered request plus measured evidence. Nothing is sent: the result is
    a compact graph with an AST-ddmin payload, Caido Replay steps and a
    ``/stats`` dashboard payload. A missing or unsafe gate keeps the overall
    verdict false, so isolated tests cannot be reported as a live impact chain.
    """
    def clamped(value: Any, default: float = 0.0) -> float:
        try:
            number = float(value)
        except (TypeError, ValueError):
            return default
        return number if math.isfinite(number) else default

    normalised: List[Dict[str, Any]] = []
    for item in artifacts or []:
        kind = str(item.get("kind") or item.get("stage") or "").lower()
        if "hadamard" in kind or "cech" in kind or "cache" in kind:
            stage = "hadamard_cech"
        elif "acl" in kind or "route" in kind or "bdm" in kind:
            stage = "internal_acl"
        elif "bell" in kind or "chsh" in kind or "queue" in kind:
            stage = "bell_queue"
        else:
            stage = kind or "unknown"
        normalised.append({
            "stage": stage,
            "request_hex": _causal_as_bytes(item.get("request", "")).hex(),
            "route": str(item.get("route", "")),
            "object_id": str(item.get("object_id", stage)),
            "status": item.get("status", 0),
            "evidence": _flatten_evidence(item),
        })

    def find(stage: str) -> Dict[str, Any]:
        for item in normalised:
            if item["stage"] == stage:
                return item
        return {}

    cache, acl, bell = find("hadamard_cech"), find("internal_acl"), find("bell_queue")
    isolator = b""
    cache_request = bytes.fromhex(cache.get("request_hex", ""))
    match = re.search(rb"_omni_cb=[0-9a-fA-F]{16}", cache_request)
    if match:
        isolator = match.group(0)
    cocycle = clamped(cache.get("evidence", {}).get("cocycle"), math.inf)
    cache_ok = bool(cache) and bool(isolator) and cocycle <= 0.15

    acl_evidence = acl.get("evidence", {})
    bdm_shift = clamped(acl_evidence.get("bdm_shift"))
    jsd = clamped(acl_evidence.get("jsd"))
    acl_ok = bool(acl) and bdm_shift > 0.01 and jsd > 0.02

    bell_evidence = bell.get("evidence", {})
    chsh = clamped(bell_evidence.get("chsh"))
    bell_ok = (bool(bell) and chsh > 2.0
               and _causal_tag_valid(bell_evidence.get("tag_a"), "A")
               and _causal_tag_valid(bell_evidence.get("tag_b"), "B"))
    verdict = cache_ok and acl_ok and bell_ok
    cocycle_out = cocycle if math.isfinite(cocycle) else None

    nodes = [
        {"id": "parser_divergence", "label": "confirmed parser divergence", "verified": True},
        {"id": "hadamard_cech", "label": "Hadamard cache key + Cech H0 glueing", "verified": cache_ok,
         "evidence": {"isolator": isolator.decode("ascii", "replace"), "cocycle": cocycle_out}},
        {"id": "internal_acl", "label": "URI deformation / BDM-JSD ACL bypass", "verified": acl_ok,
         "evidence": {"bdm_shift": bdm_shift, "jsd": jsd, "status": acl.get("status", 0)}},
        {"id": "bell_queue", "label": "isolated A/B response queue coupling", "verified": bell_ok,
         "evidence": {"chsh": chsh}},
        {"id": "impact", "label": "reproducible high-impact chain", "verified": verdict},
    ]
    edges = [
        {"source": "parser_divergence", "target": "hadamard_cech", "gate": "unique _omni_cb isolator and cocycle <= 0.15"},
        {"source": "hadamard_cech", "target": "internal_acl", "gate": "deformed URI reaches the closed route"},
        {"source": "internal_acl", "target": "bell_queue", "gate": "A_/B_ capsule tags only"},
        {"source": "bell_queue", "target": "impact", "gate": "CHSH > 2.0 with noise margin"},
    ]

    payload = (cache_request or bytes.fromhex(acl.get("request_hex", ""))
               or bytes.fromhex(bell.get("request_hex", "")))
    minimal = _ddmin_request(payload, isolator)
    package = build_proof_package(pairs or [], scm=scm, cfr=cfr, backdoor=backdoor,
                                  dashboard_url=dashboard_url, note=note)
    replay_steps = list(package.get("replay_steps", []))
    for item in normalised:
        replay_steps.append({
            "phase": item["stage"],
            "route": item["route"],
            "object_id": item["object_id"],
            "request_hex": item["request_hex"],
            "status": item["status"],
        })
    dashboard = dict(package.get("dashboard", {}))
    dashboard.update({
        "schema": "omnislash.causal-proof/v1",
        "nodes": len(nodes),
        "edges": len(edges),
        "chsh": chsh,
        "cache_cocycle": cocycle_out,
        "minimal_payload_bytes": len(minimal),
        "verdict": verdict,
    })
    return {
        "schema": "omnislash.causal-proof/v1",
        "note": note,
        "artifacts": normalised,
        "nodes": nodes,
        "edges": edges,
        "ast_ddmin": {
            "original_bytes": len(payload),
            "minimal_bytes": len(minimal),
            "payload_hex": minimal.hex(),
            "preserved_isolator": isolator.decode("ascii", "replace"),
        },
        "caido_replay": replay_steps,
        "counterfactual": package.get("counterfactual", {}),
        "dashboard": dashboard,
    }


def main() -> None:  # pragma: no cover - CLI glue
    ap = argparse.ArgumentParser(description="Streaming online feedback loop for OmniSlash")
    ap.add_argument("--audit", required=True, help="daemon JSONL audit log to tail")
    ap.add_argument("--weights", default=DEFAULT_WEIGHTS_PATH)
    ap.add_argument("--jobs", default="state/jobs_online.json")
    ap.add_argument("--offset", default="state/online_loop_offset.json")
    ap.add_argument("--status", default="state/online_status.json")
    ap.add_argument("--control", default="state/online_loop_control.json")
    ap.add_argument("--interval", type=float, default=0.25)
    ap.add_argument("--alpha", type=float, default=None)
    ap.add_argument("--max-hypotheses", type=int, default=1)
    ap.add_argument("--once", action="store_true", help="process pending records and exit")
    args = ap.parse_args()

    loop = OnlineLoop(
        audit_path=args.audit,
        weights_path=args.weights,
        jobs_path=args.jobs,
        offset_path=args.offset,
        status_path=args.status,
        control_path=args.control,
        interval=args.interval,
        alpha=args.alpha,
        max_hypotheses=args.max_hypotheses,
    )
    loop.run(once=args.once)


if __name__ == "__main__":  # pragma: no cover
    main()
