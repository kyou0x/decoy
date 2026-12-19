# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Supervised detector: L2-regularized logistic regression, trained offline in pure Python.

Deterministic: weights start at zero and full-batch gradient descent runs a fixed number of
steps, so the same dataset and parameters always give the same model file. Explainable:
every prediction comes with per-feature contributions `w_i * z_i` on standardized inputs.

Model file (`decoy-detect train`): JSON with `format = decoy-detect-model`, the schema
`version`, a content-derived `model_id`, the feature list, standardization, weights, bias,
decision threshold and training metrics.
"""

import hashlib
import math
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from decoy import json_codec
from decoy.schemas import Schema

MODEL_FORMAT = "decoy-detect-model"
MODEL_VERSION = 1

type Subject = Literal["host_window", "session"]


class TrainingMetrics(Schema):
    rows: int
    positives: int
    accuracy: float
    precision: float
    recall: float
    log_loss: float


class LogisticModel(Schema):
    format: Literal["decoy-detect-model"] = MODEL_FORMAT
    version: int = MODEL_VERSION
    model_id: str = ""
    """`lr-` and 12 hex digits of the sha256 of the model content (set by `seal`)."""
    subject: Subject
    """`host_window`: telemetry host metrics (the worker applies it); `session`: decoy
    session features of a `decoy-dataset` export (offline evaluation only)."""
    features: list[str]
    means: list[float]
    stds: list[float]
    weights: list[float]
    bias: float
    threshold: float = Field(default=0.5, gt=0, lt=1)
    l2: float
    iterations: int
    learning_rate: float
    label: str
    dataset: str = ""
    """File name and sha256 of the training data."""
    metrics: TrainingMetrics | None = None

    def seal(self) -> "LogisticModel":
        body = self.model_dump(mode="json", exclude={"model_id"})
        digest = hashlib.sha256(json_codec.dumps(body, sort_keys=True)).hexdigest()
        return self.model_copy(update={"model_id": f"lr-{digest[:12]}"})

    def standardize(self, x: Sequence[float]) -> list[float]:
        return [(v - m) / s for v, m, s in zip(x, self.means, self.stds, strict=True)]

    def contributions(self, x: Sequence[float]) -> list[float]:
        return [w * z for w, z in zip(self.weights, self.standardize(x), strict=True)]

    def probability(self, x: Sequence[float]) -> float:
        return _sigmoid(self.bias + sum(self.contributions(x)))

    def vector(self, values: dict[str, float]) -> list[float] | None:
        """Feature vector in model order, or `None` when a feature is missing."""
        if any(f not in values for f in self.features):
            return None
        return [float(values[f]) for f in self.features]


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


@dataclass(frozen=True, slots=True)
class TrainParams:
    l2: float = 0.01
    iterations: int = 2000
    learning_rate: float = 0.1
    threshold: float = 0.5


def _standardization(rows: Sequence[Sequence[float]]) -> tuple[list[float], list[float]]:
    n = len(rows)
    k = len(rows[0])
    means = [sum(r[j] for r in rows) / n for j in range(k)]
    stds = []
    for j in range(k):
        var = sum((r[j] - means[j]) ** 2 for r in rows) / n
        stds.append(math.sqrt(var) if var > 0 else 1.0)
    return means, stds


def train(
    rows: Sequence[Sequence[float]],
    labels: Sequence[int],
    features: list[str],
    *,
    subject: Subject,
    label: str,
    params: TrainParams = TrainParams(),
    dataset: str = "",
) -> LogisticModel:
    """Fit by full-batch gradient descent on the mean log loss plus `l2 * |w|^2 / 2`."""
    if not rows:
        raise ValueError("no training rows")
    if len(rows) != len(labels):
        raise ValueError("rows and labels differ in length")
    if len({int(y) for y in labels}) < 2:
        raise ValueError("training needs both positive and negative examples")
    means, stds = _standardization(rows)
    z = [[(v - m) / s for v, m, s in zip(r, means, stds, strict=True)] for r in rows]
    n, k = len(z), len(features)
    w = [0.0] * k
    b = 0.0
    for _ in range(params.iterations):
        gw = [0.0] * k
        gb = 0.0
        for xi, yi in zip(z, labels, strict=True):
            err = _sigmoid(b + sum(wj * xj for wj, xj in zip(w, xi, strict=True))) - yi
            gb += err
            for j in range(k):
                gw[j] += err * xi[j]
        b -= params.learning_rate * gb / n
        w = [
            wj - params.learning_rate * (g / n + params.l2 * wj)
            for wj, g in zip(w, gw, strict=True)
        ]
    model = LogisticModel(
        subject=subject,
        features=features,
        means=means,
        stds=stds,
        weights=[round(v, 8) for v in w],
        bias=round(b, 8),
        threshold=params.threshold,
        l2=params.l2,
        iterations=params.iterations,
        learning_rate=params.learning_rate,
        label=label,
        dataset=dataset,
    )
    return model.model_copy(update={"metrics": evaluate(model, rows, labels)}).seal()


def evaluate(
    model: LogisticModel, rows: Sequence[Sequence[float]], labels: Sequence[int]
) -> TrainingMetrics:
    tp = fp = fn = correct = 0
    loss = 0.0
    for x, y in zip(rows, labels, strict=True):
        p = model.probability(x)
        pred = int(p >= model.threshold)
        correct += pred == y
        tp += pred == 1 and y == 1
        fp += pred == 1 and y == 0
        fn += pred == 0 and y == 1
        p = min(max(p, 1e-12), 1 - 1e-12)
        loss -= y * math.log(p) + (1 - y) * math.log(1 - p)
    n = len(rows)
    return TrainingMetrics(
        rows=n,
        positives=sum(1 for y in labels if y),
        accuracy=round(correct / n, 4),
        precision=round(tp / (tp + fp), 4) if tp + fp else 0.0,
        recall=round(tp / (tp + fn), 4) if tp + fn else 0.0,
        log_loss=round(loss / n, 6),
    )


def load_model(path: str | Path) -> LogisticModel:
    """Load and verify a model file (format, version, and `model_id` against the content)."""
    raw: Any = json_codec.loads(Path(path).read_bytes())
    model = LogisticModel.model_validate(raw)
    if model.version != MODEL_VERSION:
        raise ValueError(f"unsupported model version {model.version}")
    if model.seal().model_id != model.model_id:
        raise ValueError("model_id does not match the model content (edited or corrupted)")
    k = len(model.features)
    if not (len(model.means) == len(model.stds) == len(model.weights) == k):
        raise ValueError("feature, standardization and weight lengths differ")
    return model


def save_model(model: LogisticModel, path: str | Path) -> None:
    Path(path).write_bytes(json_codec.dumps(model.model_dump(mode="json"), indent=2) + b"\n")
