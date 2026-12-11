#!/usr/bin/env python3
"""Offline-only analysis primitives shared by the corpus trainers.

These definitions were extracted from the former online_loop.py,
self_learning.py and semantic_analyzer.py modules. They are pure stdlib
math/parsing code used by train_corpus.py, native_pair_corpus.py,
waf_negative_templates.py, semantic_service.py and the offline tests. Nothing
here starts a runtime loop, calls a network or makes a probe decision: the Go
engine is the single source of truth for runtime behaviour.
"""

from __future__ import annotations

import hashlib
import html
import json
import math
import os
import random
import re
import tempfile
import time
import zlib
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from html.parser import HTMLParser
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

# --- extracted from research/online_loop.py ---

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

    def _probability_cats(self, cats: Tuple[str, ...]) -> float:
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

    def probability(self, features: Dict[str, Any]) -> float:
        return self._probability_cats(self.categories(features))

    def pair_weights(self) -> Dict[str, float]:
        """Export grammar-rule pair couplings learned by this MPS.

        The MPS sites are probe factors, not grammar rules, so a category is
        mapped only when its suffix is an exact grammar-rule alias (for example
        ``mutation:chunk_ext``). Categories without an exact alias are ignored;
        Go keeps its built-in fallback rather than inventing a mapping.
        """
        aliases = {
            "ows", "obs_fold", "chunk_ext", "te_mixed_case",
            "header_reorder", "unpaired_cr", "ctl_vtab",
        }

        def rule_for(category: str) -> str:
            token = str(category).split(":", 1)[-1].lower().replace("-", "_")
            if token in aliases:
                return token
            return ""

        keys: List[Tuple[int, str]] = []
        for site in range(4):
            for category in self.cores[site]:
                if rule_for(category):
                    keys.append((site, category))
        out: Dict[str, float] = {}
        for left in range(len(keys)):
            site_a, cat_a = keys[left]
            rule_a = rule_for(cat_a)
            for right in range(left + 1, len(keys)):
                site_b, cat_b = keys[right]
                if site_a == site_b:
                    continue
                rule_b = rule_for(cat_b)
                if not rule_a or not rule_b or rule_a == rule_b:
                    continue
                cats_a = ["*"] * 4
                cats_b = ["*"] * 4
                cats_a[site_a], cats_b[site_b] = cat_a, cat_b
                both = ["*"] * 4
                both[site_a], both[site_b] = cat_a, cat_b
                p_both = self._probability_cats(tuple(both))
                p_a = self._probability_cats(tuple(cats_a))
                p_b = self._probability_cats(tuple(cats_b))
                coupling = abs(p_both - p_a * p_b)
                pair = "|".join(sorted((rule_a, rule_b)))
                if coupling > out.get(pair, 0.0):
                    out[pair] = round(min(1.0, coupling), 6)
        return dict(sorted(out.items()))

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

# --- extracted from research/self_learning.py ---

WEIGHTS_SCHEMA = "omnislash.learned-weights/v1"

PRESERVED_MODEL_KEYS = ("gbdt_forest", "iso_forest", "model_manifest",
                        "mps_pair_weights")

SOLUTION_DERIVED_MARKERS = ("solution-derived", "playbook:")

FORCED_NEGATIVE_TAGS = frozenset({
    "waf-stub", "waf_stub", "false-positive", "false_positive",
    "negative-template", "negative_template", "not-finding", "not_finding",
    "waf-blocked", "waf_blocked", "target-rejected", "target_rejected",
})

OUTCOME_PROXY_FAILED = "Proxy Failed"

OUTCOME_WAF_BLOCKED = "WAF Blocked"

OUTCOME_TARGET_REJECTED = "Target Rejected"

OUTCOME_TARGET_RESPONSE = "Target Response"

OUTCOME_ENGINE_FAULT = "Engine Fault"

OUTCOME_SLUGS = {
    OUTCOME_PROXY_FAILED: "proxy-failed",
    OUTCOME_WAF_BLOCKED: "waf-blocked",
    OUTCOME_TARGET_REJECTED: "target-rejected",
    OUTCOME_TARGET_RESPONSE: "target-response",
    OUTCOME_ENGINE_FAULT: "engine-fault",
}

_OUTCOME_ALIASES = {
    "proxy failed": OUTCOME_PROXY_FAILED,
    "proxy-failed": OUTCOME_PROXY_FAILED,
    "proxy_failed": OUTCOME_PROXY_FAILED,
    "waf blocked": OUTCOME_WAF_BLOCKED,
    "waf-blocked": OUTCOME_WAF_BLOCKED,
    "waf_blocked": OUTCOME_WAF_BLOCKED,
    "target rejected": OUTCOME_TARGET_REJECTED,
    "target-rejected": OUTCOME_TARGET_REJECTED,
    "target_rejected": OUTCOME_TARGET_REJECTED,
    "target response": OUTCOME_TARGET_RESPONSE,
    "target-response": OUTCOME_TARGET_RESPONSE,
    "target_response": OUTCOME_TARGET_RESPONSE,
    "engine fault": OUTCOME_ENGINE_FAULT,
    "engine-fault": OUTCOME_ENGINE_FAULT,
    "engine_fault": OUTCOME_ENGINE_FAULT,
}

_WAF_BODY_MARKERS = ("captcha", "access denied", "request blocked", "blocked by", "waf")

_CL_RE = re.compile(r"content-length\s*:\s*(\d+)", re.I)

_PATH_RE = re.compile(r"\b(?:GET|POST|PUT|HEAD|PATCH|DELETE)\s+(\S+)\s+HTTP/", re.I)

_LOG_PATH_RE = re.compile(r"\"(?:GET|POST|HEAD)\s+(\S+)\s+HTTP/[\d.]+\"")

@dataclass
class TrainingExample:
    host: str
    tech: str
    features: Dict[str, str]
    label: float
    source: str
    confidence: float = 1.0

    def as_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "tech": self.tech,
            "features": dict(self.features),
            "label": self.label,
            "source": self.source,
            "confidence": self.confidence,
        }

    @classmethod
    def from_dict(cls, obj: Dict[str, Any]) -> "TrainingExample":
        return cls(
            host=str(obj.get("host") or "*"),
            tech=str(obj.get("tech") or ""),
            features={str(k): str(v) for k, v in (obj.get("features") or {}).items()},
            label=float(obj.get("label", 0.0)),
            source=str(obj.get("source") or "manual"),
            confidence=float(obj.get("confidence", 1.0)),
        )

def normalize_tech(values: Iterable[str]) -> str:
    seen: List[str] = []
    for value in values or []:
        token = str(value).strip().lower()
        aliases = {"http2": "h2", "http/2": "h2", "node.js": "node", "nodejs": "node"}
        token = aliases.get(token, token)
        if token and token not in seen:
            seen.append(token)
    return "+".join(seen)

def feature_key(name: str, value: Any) -> str:
    return "%s:%s" % (name, str(value))

def extract_cl(text: str) -> int:
    match = _CL_RE.search(text or "")
    return int(match.group(1)) if match else 0

def extract_path(text: str) -> str:
    match = _PATH_RE.search(text or "")
    return match.group(1) if match else ""

def _read_jsonish(path: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read().strip()
    if not text:
        return out
    if text.startswith("["):
        try:
            obj = json.loads(text)
            return [x for x in obj if isinstance(x, dict)]
        except ValueError:
            pass
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out

def _audit_identity(rec: Dict[str, Any], fallback_host: str = "*") -> Tuple[str, str]:
    learning = rec.get("learning") or {}
    host = str(learning.get("host") or fallback_host or "*")
    tech = str(learning.get("tech_stack") or "")
    if not tech:
        result = rec.get("result") or {}
        tech = str(result.get("tech_stack") or "")
    return host, tech

def outcome_label(rec: Dict[str, Any]) -> str:
    """Return the canonical outcome of one daemon audit record.

    New records carry the Go-side label. Older records are classified from
    their responses so historical audits remain usable, but a record with no
    response at all is always a proxy failure and never training evidence.
    """
    explicit = str(rec.get("outcome") or rec.get("outcome_label") or "").strip()
    if explicit:
        label = _OUTCOME_ALIASES.get(explicit.lower())
        if label:
            return label
    result = rec.get("result") or {}
    responses = [
        r for r in (result.get("responses") or [])
        if isinstance(r, dict) and int(r.get("status") or 0) > 0
    ]
    if not responses:
        for status in rec.get("statuses") or []:
            responses.append({"status": int(status), "body": ""})
    if not responses:
        return OUTCOME_PROXY_FAILED
    for response in responses:
        status = int(response.get("status") or 0)
        body = str(response.get("body") or "").lower()
        if status in {403, 406, 429, 503} and any(m in body for m in _WAF_BODY_MARKERS):
            return OUTCOME_WAF_BLOCKED
    last = responses[-1]
    if int(last.get("status") or 0) in {400, 404, 405, 411, 413, 414, 431, 501}:
        return OUTCOME_TARGET_REJECTED
    return OUTCOME_TARGET_RESPONSE

def trainable_outcome(label: str) -> bool:
    """Only real target responses may train.

    Proxy failures mean the target was never reached; engine faults mean the
    local probe or semantic analyzer failed. Neither is evidence about the
    technique, and an unknown label must not silently become training data.
    """
    return label in {
        OUTCOME_WAF_BLOCKED,
        OUTCOME_TARGET_REJECTED,
        OUTCOME_TARGET_RESPONSE,
    }

def _raw_request_text(rec: Dict[str, Any]) -> str:
    result = rec.get("result") or {}
    chunks: List[str] = []
    for exchange in result.get("exchanges") or []:
        raw = str(exchange.get("raw") or "")
        if "HTTP/" in raw:
            chunks.append(raw)
    return "\n".join(chunks)

def examples_from_audit(path: str, fallback_host: str = "*") -> List[TrainingExample]:
    """Turn daemon JSONL records into (features -> real outcome) examples.

    A record only becomes positive when the semantic tracker sees the complete
    poison -> queued -> victim chain, or when the daemon recorded an independent
    high-confidence finding. Sending bytes is never enough.
    """
    out: List[TrainingExample] = []
    for rec in _read_jsonish(path):
        outcome = outcome_label(rec)
        if not trainable_outcome(outcome):
            continue
        result = rec.get("result") or {}
        responses = result.get("responses") or []
        host, tech = _audit_identity(rec, fallback_host)
        findings = [str(f.get("kind") or "") for f in (rec.get("findings") or result.get("findings") or [])]
        independently_confirmed = any(
            k in {"h2_cl_confirmed", "smuggle_confirmed", "universal_key_confirmed"}
            for k in findings
        )
        raw = _raw_request_text(rec)
        cl = extract_cl(raw)
        path_value = extract_path(raw) or str((rec.get("learning") or {}).get("mutation") or "")
        baseline = responses[0] if responses else {}
        session = "%s:%s" % (rec.get("job", "audit"), rec.get("attempt", 0))
        tracker = TransitionTracker()
        if cl:
            tracker.add(session, "poison_sent", detail="smuggled framing observed")
        if len(responses) > 1:
            tracker.add(session, "response_queued", detail="multiple cascade responses recorded")
        for index, response in enumerate(responses):
            role = "poison" if index == 0 else "victim"
            shape = classify_response_shape(
                response, role=role, target_host=host, baseline=baseline
            )
            tracker.add(
                session,
                "victim_response",
                response=response,
                role=role,
                target_host=host,
                baseline=baseline,
                detail="response[%d] %s" % (index, shape.shape.value),
            )
        for index, response in enumerate(responses):
            role = "poison" if index == 0 else "victim"
            shape = classify_response_shape(
                response, role=role, target_host=host, baseline=baseline
            )
            features: Dict[str, str] = {
                "probe": str(rec.get("probe") or ""),
                "tls": str(rec.get("tls") or ""),
                "shape": shape.shape.value,
                "outcome:" + OUTCOME_SLUGS[outcome]: "1",
            }
            if cl:
                features[feature_key("cl", cl)] = "1"
            if path_value:
                features[feature_key("path", path_value)] = "1"
            for kind in findings:
                features[feature_key("finding", kind)] = "1"
            label = 1.0 if (independently_confirmed or tracker.has_confirmed()) else 0.0
            if label <= 0.0 and cl in {1, 2, 3}:
                features["negative_reason"] = "cl_too_short"
            example = TrainingExample(
                host=host,
                tech=tech,
                features=features,
                label=label,
                source="audit:" + os.path.basename(path),
            )
            if outcome in {OUTCOME_WAF_BLOCKED, OUTCOME_TARGET_REJECTED}:
                enforce_negative_tags(example, [OUTCOME_SLUGS[outcome]])
            out.append(example)
    return out

def examples_from_exploit_log(path: str, default_host: str = "*") -> List[TrainingExample]:
    out: List[TrainingExample] = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            match = _LOG_PATH_RE.search(line)
            if not match:
                continue
            path_value = match.group(1).split("?")[0] or "/"
            out.append(TrainingExample(
                host=default_host,
                tech="h2",
                features={
                    "shape": ResponseShape.QUEUE_SHIFTED_REDIRECT.value,
                    feature_key("path", path_value): "1",
                    "source_of_truth": "victim_browser",
                },
                label=1.0,
                source="exploit-log:" + os.path.basename(path),
            ))
    return out

def examples_from_feedback(path: str, confirmed: bool) -> List[TrainingExample]:
    out: List[TrainingExample] = []
    for rec in _read_jsonish(path):
        features = {str(k): str(v) for k, v in (rec.get("features") or {}).items()}
        if rec.get("cl"):
            features[feature_key("cl", rec["cl"])] = "1"
        if rec.get("path"):
            features[feature_key("path", rec["path"])] = "1"
        if not features:
            continue
        out.append(TrainingExample.from_dict({
            "host": rec.get("host") or "*",
            "tech": rec.get("tech") or "",
            "features": features,
            "label": 1.0 if confirmed else 0.0,
            "source": "caido-confirmed" if confirmed else "caido-false-positive",
        }))
    return out

def _normalise_tag(value: Any) -> str:
    return str(value).strip().lower().replace("_", "-")

def enforce_negative_tags(example: TrainingExample, tags: Sequence[Any] = ()) -> TrainingExample:
    """Force a tagged example to remain a negative, non-finding sample.

    WAF stubs, clean-noise templates and human false positives are tagged at
    generation time. This function is the ingestion-side guarantee: even a
    positive label in the JSONL cannot survive these tags.
    """
    normalized = {_normalise_tag(tag) for tag in tags}
    normalized.update(
        _normalise_tag(key[4:]) for key in example.features if key.startswith("tag:")
    )
    waf_vendor = any(key.startswith("waf_vendor:") for key in example.features)
    waf_stub = "waf-stub" in normalized or waf_vendor
    forced = bool(normalized & FORCED_NEGATIVE_TAGS) or waf_stub
    if not forced:
        return example

    example.label = 0.0
    example.features["confirmed_finding"] = "0"
    example.features["not_finding"] = "1"
    example.features["enforced_negative"] = "1"
    reasons = [r for r in str(example.features.get("negative_reason", "")).split("+") if r]
    if waf_stub and "waf_stub" not in reasons:
        reasons.append("waf_stub")
    if not reasons:
        reasons.append("forced_negative")
    example.features["negative_reason"] = "+".join(reasons)
    return example

def examples_from_training_jsonl(path: str) -> List[TrainingExample]:
    """Read TrainingExample-compatible JSONL emitted by native pair helpers."""
    out: List[TrainingExample] = []
    for obj in _read_jsonish(path):
        if not isinstance(obj.get("features"), dict):
            continue
        example = TrainingExample.from_dict(obj)
        out.append(enforce_negative_tags(example, obj.get("tags") or ()))
    return out

def local_simulations(hosts: Optional[Sequence[str]] = None) -> List[TrainingExample]:
    """Deterministic native cascade simulator: no sockets, no containers.

    Several synthetic hosts are generated by default so calibration has a real
    holdout split. The framing boundary (CL 4-8 works, CL 1-3 is rejected) is a
    property of the simulated parser, not a copy of any curated playbook.
    """
    sim_hosts = list(hosts or ["sim-h2-a", "sim-h2-b", "sim-h2-c"])
    baseline = {
        "status": 200,
        "headers": [{"key": "content-type", "value": "text/html"}],
        "body": "<html><body><h1>Lab</h1><p>ok</p></body></html>",
    }
    out: List[TrainingExample] = []
    for host in sim_hosts:
        for cl in range(1, 17):
            if cl <= 3:
                response = {
                    "status": 400,
                    "headers": [{"key": "content-type", "value": "application/json"}],
                    "body": '{"error":"Invalid request"}',
                }
                label = 0.0
            elif cl <= 8:
                response = {
                    "status": 302,
                    "headers": [{"key": "location", "value": "https://exploit.example.test/resources/"}],
                    "body": "",
                }
                label = 1.0
            else:
                response = dict(baseline)
                label = 0.0
            shape = classify_response_shape(
                response, role="victim", target_host="lab.example.test", baseline=baseline
            )
            features = {
                "probe": "h2-cl",
                "tls": "h2",
                "shape": shape.shape.value,
                feature_key("cl", cl): "1",
            }
            if 4 <= cl <= 8:
                # The gadget path is only evidence when the framing boundary
                # produced a real queue shift, not on parser-reject/no-shift.
                features[feature_key("path", "/resources")] = "1"
            if cl <= 3:
                features["negative_reason"] = "cl_too_short"
            out.append(TrainingExample(
                host=host,
                tech="h2",
                features=features,
                label=label,
                source="local-simulator:h2-cl",
            ))

        out.append(TrainingExample(
            host=host,
            tech="h2",
            features={
                "probe": "h2-cl",
                "tls": "h2",
                "shape": ResponseShape.QUEUE_SHIFTED_REDIRECT.value,
                feature_key("cl", 5): "1",
                feature_key("path", "/resources"): "1",
                "timing.hold_after_poison:2s": "1",
                "timing.victim_delay:0s": "1",
                "connection_mode:fresh": "1",
            },
            label=1.0,
            source="local-simulator:timing-window",
        ))
        out.append(TrainingExample(
            host=host,
            tech="h2",
            features={
                "probe": "h2-cl",
                "tls": "h2",
                "shape": ResponseShape.PARSER_REJECT_STRICT.value,
                "duplicate_cl:1": "1",
                "negative_reason": "duplicate_cl",
            },
            label=0.0,
            source="local-simulator:duplicate-cl",
        ))
        out.append(TrainingExample(
            host=host,
            tech="h2",
            features={
                "probe": "h2-cl",
                "tls": "h2",
                "shape": ResponseShape.CLEAN_BASELINE.value,
                "timing.hold_after_poison:0s": "1",
                "timing.victim_delay:5s": "1",
                "connection_mode:same": "1",
                "negative_reason": "timing_window",
            },
            label=0.0,
            source="local-simulator:bad-timing",
        ))
        out.append(TrainingExample(
            host=host,
            tech="nginx+h1.1",
            features={
                "probe": "smuggle-chain",
                "tls": "h1",
                "shape": ResponseShape.PARSER_REJECT_STRICT.value,
                feature_key("finding", "smuggle_confirmed"): "1",
            },
            label=1.0,
            source="local-simulator:cl.te",
        ))
        out.append(TrainingExample(
            host=host,
            tech="waf",
            features={
                "probe": "raw-replay",
                "tls": "h1",
                "shape": ResponseShape.WAF_OR_DECEPTION.value,
                feature_key("path", "/login"): "1",
            },
            label=0.0,
            source="local-simulator:waf",
        ))
    return out

def split_by_host(examples: Sequence[TrainingExample], holdout_fraction: float = 0.2) -> Tuple[List[TrainingExample], List[TrainingExample], List[str]]:
    """Strict host/lab-ID holdout. A host never appears in train and validation."""
    hosts = sorted({e.host for e in examples if e.host and e.host != "*"})
    if len(hosts) < 2 or holdout_fraction <= 0:
        return list(examples), [], []
    count = max(1, int(math.ceil(len(hosts) * holdout_fraction)))
    ranked = sorted(hosts, key=lambda h: hashlib.sha256(h.encode("utf-8")).hexdigest())
    holdout = ranked[:count]
    train = [e for e in examples if e.host in {"*", ""} or e.host not in holdout]
    validation = [e for e in examples if e.host in holdout]
    train_hosts = {e.host for e in train if e.host and e.host != "*"}
    validation_hosts = {e.host for e in validation if e.host and e.host != "*"}
    overlap = train_hosts & validation_hosts
    leaked_holdout = set(holdout) & train_hosts
    uncovered = set(hosts) - (train_hosts | validation_hosts)
    if overlap or leaked_holdout or uncovered:  # pragma: no cover - defensive invariant
        raise RuntimeError(
            "holdout leaked hosts: %s; leaked validation stands: %s; unassigned hosts: %s"
            % (sorted(overlap), sorted(leaked_holdout), sorted(uncovered))
        )
    return train, validation, holdout

def _blank_cell() -> Dict[str, Any]:
    return {"attempts": 0, "successes": 0.0, "ema": 0.0, "sources": []}

def _aggregate(examples: Sequence[TrainingExample], alpha: float) -> Dict[str, Dict[str, Any]]:
    cells: Dict[str, Dict[str, Any]] = defaultdict(_blank_cell)
    for ex in examples:
        for feature in ex.features:
            cell = cells[feature]
            cell["attempts"] += 1
            cell["successes"] += float(ex.label)
            cell["ema"] = alpha * float(ex.label) + (1.0 - alpha) * float(cell["ema"])
            source = ex.source.split(":")[0]
            if source not in cell["sources"]:
                cell["sources"].append(source)
    return dict(cells)

def _cell_score(cell: Optional[Dict[str, Any]]) -> float:
    if not cell or not cell.get("attempts"):
        return 0.5
    ema = float(cell.get("ema", 0.0))
    rate = float(cell.get("successes", 0.0)) / float(cell["attempts"])
    return round(0.5 * ema + 0.5 * rate, 4)

class ExperienceLearner:
    """EMA learner with strict host/tech isolation and a global prior."""

    def __init__(self, alpha: float = 0.3, exact_weight: float = 0.8, min_exact_attempts: int = 2) -> None:
        self.alpha = float(alpha)
        self.exact_weight = float(exact_weight)
        self.min_exact_attempts = int(min_exact_attempts)

    def fit(self, examples: Sequence[TrainingExample], holdout_fraction: float = 0.2) -> Dict[str, Any]:
        train, validation, holdout_hosts = split_by_host(examples, holdout_fraction)
        global_cells = _aggregate(train, self.alpha)
        by_host: Dict[str, List[TrainingExample]] = {}
        by_tech: Dict[str, List[TrainingExample]] = {}
        for ex in train:
            if ex.host and ex.host != "*":
                by_host.setdefault(ex.host, []).append(ex)
            if ex.tech:
                by_tech.setdefault(ex.tech, []).append(ex)
        host_cells = {host: _aggregate(items, self.alpha) for host, items in sorted(by_host.items())}
        tech_cells = {tech: _aggregate(items, self.alpha) for tech, items in sorted(by_tech.items())}

        negative_cl: List[int] = []
        negative_timing: List[str] = []
        negative_features: List[Dict[str, str]] = []
        for ex in train:
            if ex.label > 0.0:
                continue
            reasons = [r for r in str(ex.features.get("negative_reason", "")).split("+") if r]
            for key in ex.features:
                match = re.fullmatch(r"cl:(\d+)", key)
                if match and (
                    "cl_too_short" in reasons
                    or (not reasons and ex.source.startswith("local-simulator:h2-cl"))
                ):
                    value = int(match.group(1))
                    if value not in negative_cl:
                        negative_cl.append(value)
                if key.startswith(("timing.", "timing_hold_", "connection_mode:")) or key == "duplicate_cl:1":
                    if key not in negative_timing:
                        negative_timing.append(key)
            if reasons and len(negative_features) < 200:
                negative_features.append(dict(ex.features))

        weights: Dict[str, Any] = {
            "schema": WEIGHTS_SCHEMA,
            "version": 1,
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "examples": len(train),
            "algorithm": "ema",
            "alpha": self.alpha,
            "exact_weight": self.exact_weight,
            "min_exact_attempts": self.min_exact_attempts,
            "global": global_cells,
            "hosts": host_cells,
            "tech": tech_cells,
            "negative": {
                "cl": sorted(negative_cl),
                "features": negative_features,
                "timing": sorted(negative_timing),
            },
            "holdout": {
                "hosts": holdout_hosts,
                "validation_examples": len(validation),
                "metrics": self.validate(
                    {"global": global_cells, "hosts": host_cells, "tech": tech_cells},
                    validation,
                ) if validation else None,
            },
        }
        leaked = set(host_cells) & set(holdout_hosts)
        if leaked:  # pragma: no cover - defensive invariant
            raise RuntimeError("holdout leaked hosts into weights: %s" % sorted(leaked))
        return weights

    def score(self, weights: Dict[str, Any], features: Sequence[str], host: str = "*", tech: str = "") -> float:
        if not features:
            return 0.5
        scores = [self._score_feature(weights, feature, host, tech) for feature in features]
        return round(sum(scores) / len(scores), 4)

    def _score_feature(self, weights: Dict[str, Any], feature: str, host: str, tech: str) -> float:
        base_cell = (weights.get("global") or {}).get(feature)
        if self._solution_derived(base_cell):
            base = 0.5
        else:
            base = _cell_score(base_cell)
        tech_cell = ((weights.get("tech") or {}).get(tech) or {}).get(feature)
        if tech_cell and not self._solution_derived(tech_cell) and tech_cell.get("attempts", 0) >= self.min_exact_attempts:
            base = self.exact_weight * _cell_score(tech_cell) + (1.0 - self.exact_weight) * base
        host_cell = ((weights.get("hosts") or {}).get(host) or {}).get(feature)
        if host_cell and not self._solution_derived(host_cell) and host_cell.get("attempts", 0) >= self.min_exact_attempts:
            base = self.exact_weight * _cell_score(host_cell) + (1.0 - self.exact_weight) * base
        return round(base, 4)

    @staticmethod
    def _solution_derived(cell: Optional[Dict[str, Any]]) -> bool:
        if not cell:
            return False
        for source in cell.get("sources") or []:
            text = str(source).lower()
            if any(marker in text for marker in SOLUTION_DERIVED_MARKERS):
                return True
        return False

    def validate(self, weights: Dict[str, Any], examples: Sequence[TrainingExample]) -> Dict[str, Any]:
        if not examples:
            return {}
        correct = 0
        for ex in examples:
            predicted = self.score(weights, list(ex.features), ex.host, ex.tech)
            if (predicted >= 0.5) == (ex.label >= 0.5):
                correct += 1
        return {
            "accuracy": round(correct / float(len(examples)), 4),
            "examples": len(examples),
            "hosts": sorted({e.host for e in examples}),
        }

def build_calibration_examples(
    audit_paths: Sequence[str],
    exploit_logs: Sequence[str] = (),
    feedback_confirmed: Sequence[str] = (),
    feedback_false_positive: Sequence[str] = (),
    simulate: bool = False,
    training_jsonl: Sequence[str] = (),
) -> List[TrainingExample]:
    examples: List[TrainingExample] = []
    for path in audit_paths:
        lab_id = ""
        match = re.search(r"psa-([0-9a-f]+)", path)
        if match:
            lab_id = "lab-" + match.group(1)[:12]
        examples.extend(examples_from_audit(path, fallback_host=lab_id or "*"))
    for path in exploit_logs:
        lab_id = "*"
        match = re.search(r"psa-([0-9a-f]+)", path)
        if match:
            lab_id = "lab-" + match.group(1)[:12]
        examples.extend(examples_from_exploit_log(path, default_host=lab_id))
    for path in feedback_confirmed:
        examples.extend(examples_from_feedback(path, True))
    for path in feedback_false_positive:
        examples.extend(examples_from_feedback(path, False))
    for path in training_jsonl:
        examples.extend(examples_from_training_jsonl(path))
    if simulate:
        examples.extend(local_simulations())
    return examples

def atomic_write_json(path: str, value: Any) -> None:
    """Write JSON through a same-directory temp file + os.replace.

    Readers (daemon, dashboard, tailer) never observe a half-written weight or
    status file. The temp file is fsynced before the rename so a crash cannot
    leave a truncated state file behind.
    """
    target = os.path.abspath(path)
    parent = os.path.dirname(target) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-omnislash-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(value, f, indent=2, ensure_ascii=False, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

def save_weights(weights: Dict[str, Any], path: str) -> None:
    atomic_write_json(path, weights)

def preserve_auxiliary_models(
    previous: Dict[str, Any], weights: Dict[str, Any]
) -> Dict[str, Any]:
    """Carry trainer-owned models across a self-learning rewrite.

    ``ExperienceLearner.fit`` returns only ranking cells. The GBDT and
    isolation forests are produced by ``train_corpus`` and consumed by the Go
    daemon, so they must survive recalibration under identical serialisation.
    """
    for key in PRESERVED_MODEL_KEYS:
        if key in previous and key not in weights:
            weights[key] = previous[key]
    return weights

def load_weights(path: str) -> Dict[str, Any]:
    if not os.path.exists(path):
        return {"schema": WEIGHTS_SCHEMA, "version": 1, "global": {}, "hosts": {}, "tech": {}}
    with open(path, "r", encoding="utf-8") as f:
        obj = json.load(f)
    if not isinstance(obj, dict):
        return {"schema": WEIGHTS_SCHEMA, "version": 1, "global": {}, "hosts": {}, "tech": {}}
    obj.setdefault("schema", WEIGHTS_SCHEMA)
    obj.setdefault("global", {})
    obj.setdefault("hosts", {})
    obj.setdefault("tech", {})
    return obj

# --- extracted from research/semantic_analyzer.py ---

class ResponseShape(str, Enum):
    QUEUE_SHIFTED_REDIRECT = "QUEUE_SHIFTED_REDIRECT"
    PARSER_REJECT_STRICT = "PARSER_REJECT_STRICT"
    APP_ROUTE_MISS = "APP_ROUTE_MISS"
    WAF_OR_DECEPTION = "WAF_OR_DECEPTION"
    CLEAN_BASELINE = "CLEAN_BASELINE"

@dataclass
class ShapeResult:
    shape: ResponseShape
    confidence: float
    signals: List[str] = field(default_factory=list)
    skeleton: Dict[str, Any] = field(default_factory=dict)
    location_host: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "shape": self.shape.value,
            "confidence": round(float(self.confidence), 4),
            "signals": list(self.signals),
            "skeleton": self.skeleton,
            "location_host": self.location_host,
        }

@dataclass
class DesyncTransition:
    session: str
    confirmed: bool
    chain: List[str]
    shape: str = ""
    detail: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "session": self.session,
            "confirmed": self.confirmed,
            "chain": list(self.chain),
            "shape": self.shape,
            "detail": self.detail,
        }

_PARSER_REJECT_RE = re.compile(
    r"invalid request|bad request|unrecognized method|protocol error|"
    r"malformed|illegal request|invalid framing|invalid header",
    re.I,
)

_WAF_RE = re.compile(
    r"blocked|blocking|captcha|challenge|access denied|forbidden|"
    r"tarpit|robot|bot detected|rate limit|too many requests",
    re.I,
)

_DYNAMIC_ATTRS = {
    "nonce", "csrf", "csrf-token", "xsrf", "token", "session", "sessionid",
    "sid", "requestid", "request-id", "build", "version", "cache-bust",
}

_DYNAMIC_JSON_KEYS = {
    "access_token", "accesstoken", "ad", "ad_id", "adid", "ads", "advert_id",
    "auth_token", "authtoken", "bust", "cache_key", "cachekey", "cb",
    "correlation_id", "csrf", "csrf_token", "csrftoken", "etag", "expires",
    "expiry", "guid", "idempotency_key", "jsessionid", "nonce", "phpsessid",
    "random", "random_id", "randomid", "refresh_token", "refreshtoken",
    "request_id", "requestid", "session", "session_id", "sessionid", "sig",
    "signature", "sid", "state", "time", "timestamp", "token", "trace_id",
    "traceid", "ts", "uuid", "xsrf",
}

_TEXT_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_TEXT_HEX_RE = re.compile(r"\b[0-9a-f]{16,}\b", re.IGNORECASE)
_TEXT_NUM_RE = re.compile(r"\b\d+\b")


def _mask_text_dynamic(text: str) -> str:
    text = _TEXT_UUID_RE.sub("{uuid}", text)
    text = _TEXT_HEX_RE.sub("{hex}", text)
    return _TEXT_NUM_RE.sub("{num}", text)

class _TagCollector(HTMLParser):
    """Collects tag names only; attributes with dynamic values are ignored."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: Set[str] = set()
        self.counts: Dict[str, int] = {}
        self.dynamic_attrs_ignored = 0

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        name = tag.lower()
        self.tags.add(name)
        self.counts[name] = self.counts.get(name, 0) + 1
        for key, value in attrs:
            k = (key or "").lower()
            if k in _DYNAMIC_ATTRS or (value and re.search(r"\b(?:nonce|csrf|token|session)\b", value, re.I)):
                self.dynamic_attrs_ignored += 1

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self.handle_starttag(tag, attrs)

def _as_dict(response: Any) -> Dict[str, Any]:
    if isinstance(response, dict):
        return response
    out: Dict[str, Any] = {}
    for key in ("status", "reason", "body", "raw", "framing", "headers", "seq"):
        if hasattr(response, key):
            out[key] = getattr(response, key)
    return out

def _headers(response: Dict[str, Any]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    raw = response.get("headers") or {}
    if isinstance(raw, dict):
        items = raw.items()
    elif isinstance(raw, (list, tuple)):
        pairs = []
        for item in raw:
            if isinstance(item, dict):
                key = item.get("key", item.get("name", ""))
                value = item.get("value", "")
            else:
                key, value = (list(item) + ["", ""])[:2]
            pairs.append((str(key), str(value)))
        items = pairs
    else:
        items = []
    for key, value in items:
        k = str(key).lower()
        out.setdefault(k, []).append(str(value))
    return out

def _header(headers: Dict[str, List[str]], key: str) -> str:
    values = headers.get(key.lower()) or []
    return values[0] if values else ""

def _body(response: Dict[str, Any]) -> str:
    return str(response.get("body") or response.get("raw") or "")

def _status(response: Dict[str, Any]) -> int:
    try:
        return int(response.get("status") or 0)
    except (TypeError, ValueError):
        return 0

def location_host(location: str) -> str:
    """Return the authority of an absolute Location value, else empty string."""
    if not location:
        return ""
    parsed = urlparse(location)
    return (parsed.netloc or parsed.hostname or "").lower().split("@")[-1]

def _is_external_location(host: str, target_host: str, external_hosts: Iterable[str]) -> bool:
    if not host:
        return False
    norm_target = target_host.lower().split(":")[0]
    norm_host = host.lower().split(":")[0]
    if norm_target and (norm_host == norm_target or norm_host.endswith("." + norm_target)):
        return False
    for known in external_hosts:
        norm_known = str(known).lower().split(":")[0]
        if norm_known and (norm_host == norm_known or norm_host.endswith("." + norm_known)):
            return True
    return bool(norm_target)  # any authority other than the target is external

def _json_skeleton(value: Any, depth: int = 0) -> Any:
    if depth >= 6:
        return "deep"
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for key in sorted(str(k) for k in value.keys()):
            if key.lower() in _DYNAMIC_JSON_KEYS:
                out[key] = "dynamic"
            else:
                out[key] = _json_skeleton(value[key], depth + 1)
        return {"type": "object", "keys": out}
    if isinstance(value, list):
        return {"type": "array", "items": [_json_skeleton(v, depth + 1) for v in value[:3]]}
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "num"
    if value is None:
        return "null"
    return "str"

def structural_skeleton(body: str, content_type: str = "") -> Dict[str, Any]:
    """Build a dynamic-value-free skeleton of JSON or HTML/text bodies."""
    text = html.unescape(body or "")
    stripped = text.strip()
    lowered_type = (content_type or "").lower()
    if stripped.startswith(("{", "[")):
        try:
            return _json_skeleton(json.loads(stripped))
        except (ValueError, TypeError):
            pass
    if "<" in stripped and ">" in stripped or "html" in lowered_type:
        collector = _TagCollector()
        try:
            collector.feed(text[:200_000])
            collector.close()
        except Exception:  # pragma: no cover - HTMLParser is forgiving, but stay total
            pass
        return {
            "kind": "html",
            "tags": sorted(collector.tags),
            "tag_counts": {k: collector.counts[k] for k in sorted(collector.counts)},
            "dynamic_attrs_ignored": collector.dynamic_attrs_ignored,
        }
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_.-]{2,}", _mask_text_dynamic(text).lower())
    shapes = sorted({re.sub(r"\d+", "N", token) for token in tokens if token not in _DYNAMIC_JSON_KEYS})
    return {"kind": "text", "token_shape": shapes[:128]}

def _skeleton_sets(skeleton: Dict[str, Any]) -> Tuple[Set[str], Set[str]]:
    keys: Set[str] = set()
    tags: Set[str] = set()
    if skeleton.get("type") == "object":
        def walk(node: Any, prefix: str = "") -> None:
            if isinstance(node, dict) and "keys" in node:
                for key, child in sorted(node["keys"].items()):
                    path = prefix + "." + key if prefix else key
                    keys.add(path)
                    walk(child, path)
            elif isinstance(node, list):
                for child in node[:3]:
                    walk(child, prefix)
        walk(skeleton)
    if skeleton.get("kind") == "html":
        tags = set(skeleton.get("tags") or [])
    if skeleton.get("kind") == "text":
        keys = set(skeleton.get("token_shape") or [])
    return keys, tags

def skeleton_shift(left: Dict[str, Any], right: Dict[str, Any]) -> float:
    """Jaccard-style semantic distance between two value-free skeletons."""
    lk, lt = _skeleton_sets(left)
    rk, rt = _skeleton_sets(right)
    if not (lk or lt or rk or rt):
        return 0.0
    union = (lk | rk) | (lt | rt)
    intersection = (lk & rk) | (lt & rt)
    return round(1.0 - (len(intersection) / float(len(union))), 4)

def normalized_compression_distance(left: str, right: str) -> float:
    a, b = (left or "").encode("utf-8", "replace"), (right or "").encode("utf-8", "replace")
    if not a and not b:
        return 0.0
    ca, cb, cab = len(zlib.compress(a, 6)), len(zlib.compress(b, 6)), len(zlib.compress(a + b, 6))
    denom = max(ca, cb)
    return 0.0 if denom == 0 else max(0.0, min(1.0, (cab - min(ca, cb)) / float(denom)))

def _token_entropy(text: str) -> float:
    tokens = re.findall(r"[A-Za-z0-9_.-]{3,}", text.lower())
    if not tokens:
        return 0.0
    counts: Dict[str, int] = {}
    for token in tokens[:2000]:
        counts[token] = counts.get(token, 0) + 1
    total = float(sum(counts.values()))
    return -sum((n / total) * math.log2(n / total) for n in counts.values())

def classify_response_shape(
    response: Any,
    *,
    role: str = "",
    target_host: str = "",
    external_hosts: Optional[Iterable[str]] = None,
    baseline: Any = None,
) -> ShapeResult:
    """Classify one response into a semantic cascade class.

    ``role`` is the request role in the experiment: ``poison``, ``victim`` or
    ``baseline``. A redirect only becomes QUEUE_SHIFTED_REDIRECT when it is
    observed on a non-poison request and points to an authority other than the
    target, which is the signature of another client's smuggled response.
    """
    resp = _as_dict(response)
    status = _status(resp)
    body = _body(resp)
    headers = _headers(resp)
    base = _as_dict(baseline) if baseline is not None else {}
    base_headers = _headers(base)
    base_body = _body(base)
    ctype = _header(headers, "content-type")
    skeleton = structural_skeleton(body, ctype)
    signals: List[str] = []
    ext = set(external_hosts or [])

    loc = _header(headers, "location")
    host = location_host(loc)
    if host and _is_external_location(host, target_host, ext):
        if role.lower() not in {"poison", "baseline"}:
            signals.append("external_location_on_victim")
            signals.append("h2_cl_queue_shifted")
            return ShapeResult(
                ResponseShape.QUEUE_SHIFTED_REDIRECT, 0.95, signals, skeleton, host
            )
        signals.append("external_location_on_poison_stream")

    if status in {400, 411, 413, 431} or _PARSER_REJECT_RE.search(body):
        signals.append("parser_rejected_framing")
        return ShapeResult(ResponseShape.PARSER_REJECT_STRICT, 0.9, signals, skeleton)

    if status in {403, 406, 418, 429, 503} or _WAF_RE.search(body):
        signals.append("waf_or_limit_signature")
        return ShapeResult(ResponseShape.WAF_OR_DECEPTION, 0.8, signals, skeleton)

    if base:
        server = _header(headers, "server")
        base_server = _header(base_headers, "server")
        ray = _header(headers, "cf-ray")
        base_ray = _header(base_headers, "cf-ray")
        if (server and base_server and server.lower() != base_server.lower()) or (
            ray and base_ray and ray.lower() != base_ray.lower()
        ):
            signals.append("infrastructure_signature_changed")
            return ShapeResult(ResponseShape.WAF_OR_DECEPTION, 0.65, signals, skeleton)
        ncd = normalized_compression_distance(body, base_body)
        entropy = _token_entropy(body)
        if entropy > 4.0 and ncd < 0.35 and len(body) > max(64, len(base_body) * 2):
            signals.append("high_entropy_low_ncd_tarpit")
            return ShapeResult(ResponseShape.WAF_OR_DECEPTION, 0.7, signals, skeleton)

    if status in {404, 405}:
        signals.append("route_miss")
        return ShapeResult(ResponseShape.APP_ROUTE_MISS, 0.85, signals, skeleton)

    signals.append("no_shift_signature")
    return ShapeResult(ResponseShape.CLEAN_BASELINE, 0.6, signals, skeleton)

class TransitionTracker:
    """Tracks poison -> queued -> victim sequences per logical session.

    Only a victim-side shift confirms learning. A poison send by itself is a
    low-value event and never produces a confirmed transition.
    """

    def __init__(self) -> None:
        self._sessions: Dict[str, List[str]] = {}
        self._transitions: List[DesyncTransition] = []

    def add(
        self,
        session: str,
        kind: str,
        *,
        response: Any = None,
        role: str = "",
        target_host: str = "",
        external_hosts: Optional[Iterable[str]] = None,
        baseline: Any = None,
        detail: str = "",
    ) -> Optional[DesyncTransition]:
        chain = self._sessions.setdefault(session, [])
        kind = kind.lower()
        if kind in {"poison_sent", "poison"}:
            chain.append("poison_sent")
            return None
        if kind in {"response_queued", "queued"}:
            chain.append("response_queued")
            return None

        shape = ""
        confirmed = False
        if kind in {"victim_response", "victim_shifted", "victim"}:
            chain.append("victim_shifted" if kind == "victim_shifted" else "victim_response")
            result = classify_response_shape(
                response or {},
                role=role or "victim",
                target_host=target_host,
                external_hosts=external_hosts,
                baseline=baseline,
            )
            shape = result.shape.value
            confirmed = result.shape is ResponseShape.QUEUE_SHIFTED_REDIRECT
            if confirmed:
                chain[-1] = "victim_shifted"
        else:
            chain.append(kind)
            return None

        required = ["poison_sent", "response_queued", "victim_shifted"]
        positions = [chain.index(item) if item in chain else -1 for item in required]
        has_full_chain = all(p >= 0 for p in positions) and positions == sorted(positions)
        confirmed = bool(confirmed and has_full_chain)
        if confirmed:
            detail = detail or "confirmed victim-side queue shift"
        elif not has_full_chain:
            detail = detail or "victim response observed without the full poison -> queued -> victim chain"
        else:
            detail = detail or "no victim-side shift"
        transition = DesyncTransition(
            session=session,
            confirmed=confirmed,
            chain=list(chain),
            shape=shape,
            detail=detail,
        )
        self._transitions.append(transition)
        return transition

    def transitions(self) -> List[DesyncTransition]:
        return list(self._transitions)

    def confirmed(self) -> List[DesyncTransition]:
        return [t for t in self._transitions if t.confirmed]

    def has_confirmed(self) -> bool:
        return any(t.confirmed for t in self._transitions)

    def reset(self, session: Optional[str] = None) -> None:
        if session is None:
            self._sessions.clear()
        else:
            self._sessions.pop(session, None)

# --- extracted from research/online_loop.py (active-learning budgets) ---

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

