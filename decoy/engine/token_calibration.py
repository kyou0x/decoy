# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Bytes-to-tokens calibration from lab runs (deterministic; see docs/lab/token-calibration.md).

Token burn is always an estimate: ceil(bytes / bytes_per_token). The default ratio is
`TOKENS_PER_BYTE_DIVISOR` (4). The lab runner measures, per agent turn, the bytes of tool
results and the prompt tokens the provider counted for them (`LabRunMetrics.token_measurement`).
Pooling those samples per model family over a workspace's completed runs gives a median ratio;
once a family has `CALIBRATION_MIN_SAMPLES` samples, sessions whose claimed model belongs to it
use that ratio instead of 4.
"""

import re
import statistics
import uuid
from collections.abc import Iterable, Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.db.enums import LabRunStatus
from decoy.db.models import LabRun
from decoy.engine.types import TOKENS_PER_BYTE_DIVISOR, TokenRatio, TokenRatioSource

CALIBRATION_MIN_SAMPLES = 20
"""Pooled samples a family needs before its ratio replaces the default."""
CALIBRATION_MAX_RUNS = 500
"""Most recent completed runs read per workspace."""
SAMPLE_RATIO_BOUNDS = (0.5, 16.0)
"""Samples outside these bytes/token bounds are measurement errors (a truncated context
window, a cached prompt reported as new tokens) and are ignored."""

_VENDOR_PREFIX = re.compile(r"^(?:[a-z]+\.)+(?=[a-z])")
_DATE_SUFFIX = re.compile(r"[-_@](?:\d{8}|\d{4}-\d{2}-\d{2})$")
_SPLIT = re.compile(r"[-_\s]+")


def model_family(model: str | None) -> str | None:
    """Deterministic tokenizer family of a model id (provider ids, Ollama tags, dated ids).

    `claude-*` -> `claude`; `gpt-4o-mini` -> `gpt-4o`; `qwen3:8b` -> `qwen3`;
    `llama3.1:8b-instruct` -> `llama3.1`; `us.anthropic.claude-...-v1:0` -> `claude`.
    Rule: lowercase, keep the last path segment, drop the `:tag`, a vendor prefix
    (`anthropic.`) and a date suffix; the family is the first word, joined with the second
    when the first is all letters and the second starts with a digit (`gpt-5`).
    """
    if not model:
        return None
    name = model.strip().lower().rsplit("/", 1)[-1].split(":", 1)[0]
    name = _VENDOR_PREFIX.sub("", name)
    name = _DATE_SUFFIX.sub("", name).removesuffix("-latest")
    parts = [p for p in _SPLIT.split(name) if p]
    if not parts:
        return None
    head = parts[0]
    if head.startswith("claude"):
        return "claude"
    if head.isalpha() and len(parts) > 1 and parts[1][0].isdigit():
        return f"{head}-{parts[1]}"[:64]
    return head[:64]


def valid_sample(nbytes: int, tokens: int) -> bool:
    if nbytes <= 0 or tokens <= 0:
        return False
    lo, hi = SAMPLE_RATIO_BOUNDS
    return lo <= nbytes / tokens <= hi


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, use_attribute_docstrings=True)


class FamilyCalibration(_Frozen):
    family: str
    bytes_per_token: float
    """Median bytes per token over the pooled samples."""
    samples: int
    runs: int
    """Completed runs contributing at least one sample."""
    active: bool
    """`samples >= min_samples`: the engine uses this ratio."""


class TokenCalibration(_Frozen):
    """`GET /workspaces/{id}/lab/calibration`. Computed from completed lab runs."""

    default_bytes_per_token: float = TOKENS_PER_BYTE_DIVISOR
    min_samples: int = CALIBRATION_MIN_SAMPLES
    families: list[FamilyCalibration] = Field(default_factory=list)

    def ratio_for(self, claimed_model: str | None) -> TokenRatio:
        """The calibrated ratio of the claimed model's family, else the default."""
        family = model_family(claimed_model)
        if family is not None:
            for f in self.families:
                if f.family == family and f.active:
                    return TokenRatio(
                        bytes_per_token=f.bytes_per_token,
                        source=TokenRatioSource.LAB_CALIBRATED,
                        family=family,
                        samples=f.samples,
                    )
        return TokenRatio(bytes_per_token=self.default_bytes_per_token)

    @property
    def has_active(self) -> bool:
        return any(f.active for f in self.families)


def run_samples(measurement: Mapping[str, Any] | None) -> list[tuple[int, int]]:
    """Valid `(bytes, tokens)` samples of a stored `LabRunMetrics.token_measurement`."""
    out: list[tuple[int, int]] = []
    if not isinstance(measurement, Mapping):
        return out
    for s in measurement.get("samples") or []:
        if not isinstance(s, Mapping):
            continue
        b, t = s.get("bytes"), s.get("tokens")
        if isinstance(b, int) and isinstance(t, int) and valid_sample(b, t):
            out.append((b, t))
    return out


def calibrate(
    runs: Iterable[tuple[str | None, list[tuple[int, int]]]],
    min_samples: int = CALIBRATION_MIN_SAMPLES,
) -> TokenCalibration:
    """Pool `(model, samples)` per family; median bytes/token per family (sorted by family)."""
    ratios: dict[str, list[float]] = {}
    run_counts: dict[str, int] = {}
    for model, samples in runs:
        family = model_family(model)
        if family is None or not samples:
            continue
        ratios.setdefault(family, []).extend(b / t for b, t in samples)
        run_counts[family] = run_counts.get(family, 0) + 1
    families = [
        FamilyCalibration(
            family=family,
            bytes_per_token=round(statistics.median(values), 3),
            samples=len(values),
            runs=run_counts[family],
            active=len(values) >= min_samples,
        )
        for family, values in sorted(ratios.items())
    ]
    return TokenCalibration(min_samples=min_samples, families=families)


async def load_token_calibration(db: AsyncSession, workspace_id: uuid.UUID) -> TokenCalibration:
    """Calibration from the workspace's most recent completed lab runs (no cache)."""
    measurement = LabRun.metrics["token_measurement"]
    rows = await db.execute(
        select(LabRun.model, measurement)
        .where(
            LabRun.workspace_id == workspace_id,
            LabRun.status == LabRunStatus.COMPLETED,
            LabRun.metrics.has_key("token_measurement"),
        )
        .order_by(LabRun.created_at.desc(), LabRun.id.desc())
        .limit(CALIBRATION_MAX_RUNS)
    )
    runs: list[tuple[str | None, list[tuple[int, int]]]] = []
    for model, raw in rows.all():
        claimed = raw.get("model") if isinstance(raw, Mapping) else None
        runs.append((claimed or model, run_samples(raw)))
    return calibrate(runs)
