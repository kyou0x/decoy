# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Isolation Forest (Liu, Ting, Zhou 2008) in pure Python, deterministic for a seed.

Each tree isolates a random subsample by recursive random splits; anomalies are isolated
in fewer splits. `score` is `2 ** (-E[h(x)] / c(psi))` in (0, 1]: near 1 is anomalous,
about 0.5 or below is normal. The only randomness is `random.Random(seed)`, so the same
data, parameters and seed give the same forest and scores on every run.
"""

import math
import random
from collections.abc import Sequence
from dataclasses import dataclass

EULER_GAMMA = 0.5772156649015329

type Vector = Sequence[float]


def average_path_length(n: int) -> float:
    """c(n): average path length of an unsuccessful BST search among n points."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + EULER_GAMMA) - 2.0 * (n - 1) / n


@dataclass(frozen=True, slots=True)
class _Leaf:
    size: int


@dataclass(frozen=True, slots=True)
class _Split:
    feature: int
    threshold: float
    left: "_Node"
    right: "_Node"


type _Node = _Leaf | _Split


class IsolationForest:
    def __init__(self, n_trees: int = 100, sample_size: int = 256, seed: int = 0) -> None:
        if n_trees < 1 or sample_size < 2:
            raise ValueError("n_trees >= 1 and sample_size >= 2 are required")
        self.n_trees = n_trees
        self.sample_size = sample_size
        self.seed = seed
        self._trees: list[_Node] = []
        self._psi = 0
        self._n_features = 0

    def fit(self, data: Sequence[Vector]) -> "IsolationForest":
        if not data:
            raise ValueError("cannot fit an Isolation Forest on no data")
        self._n_features = len(data[0])
        if any(len(row) != self._n_features for row in data):
            raise ValueError("all vectors must have the same length")
        rng = random.Random(self.seed)  # noqa: S311 (seeded for determinism, not crypto)
        psi = min(self.sample_size, len(data))
        limit = math.ceil(math.log2(psi)) if psi > 1 else 1
        self._psi = psi
        self._trees = []
        for _ in range(self.n_trees):
            idx = rng.sample(range(len(data)), psi)
            self._trees.append(self._grow([data[i] for i in idx], 0, limit, rng))
        return self

    def _grow(self, rows: list[Vector], depth: int, limit: int, rng: random.Random) -> _Node:
        if depth >= limit or len(rows) <= 1:
            return _Leaf(len(rows))
        spans = []
        for f in range(self._n_features):
            lo = min(r[f] for r in rows)
            hi = max(r[f] for r in rows)
            if hi > lo:
                spans.append((f, lo, hi))
        if not spans:
            return _Leaf(len(rows))
        f, lo, hi = spans[rng.randrange(len(spans))]
        threshold = rng.uniform(lo, hi)
        left = [r for r in rows if r[f] < threshold]
        right = [r for r in rows if r[f] >= threshold]
        return _Split(
            f,
            threshold,
            self._grow(left, depth + 1, limit, rng),
            self._grow(right, depth + 1, limit, rng),
        )

    def _path(self, x: Vector, node: _Node) -> float:
        depth = 0
        while isinstance(node, _Split):
            node = node.left if x[node.feature] < node.threshold else node.right
            depth += 1
        return depth + average_path_length(node.size)

    def _check(self, x: Vector) -> None:
        if not self._trees:
            raise RuntimeError("fit the forest first")
        if len(x) != self._n_features:
            raise ValueError(f"expected {self._n_features} features, got {len(x)}")

    def score(self, x: Vector) -> float:
        """Anomaly score in (0, 1]."""
        self._check(x)
        mean = sum(self._path(x, t) for t in self._trees) / len(self._trees)
        c = average_path_length(self._psi)
        return 2.0 ** (-mean / c) if c > 0 else 0.5
