# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Session feature extraction (pure, recomputed from the session's events)."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from decoy.db.models import Event
from decoy.engine.context import DecoyMap, sort_events
from decoy.engine.deception import HandoffRef, deception_features
from decoy.engine.enrich import fingerprint_of
from decoy.engine.features import adaptation, agentic, breadth, credential, dns, memory, timing
from decoy.engine.token_calibration import TokenCalibration
from decoy.engine.types import EventFingerprint, SessionFeatures


@dataclass(frozen=True, slots=True)
class FeatureContext:
    events: list[Event]
    """Sorted by `occurred_at`."""
    fingerprints: list[EventFingerprint]
    decoys: DecoyMap = field(default_factory=dict)
    linked_session_count: int = 0
    handoffs: Mapping[str, HandoffRef] = field(default_factory=dict)
    """Known L3 handoff credentials keyed by `public_id`."""


def build_context(
    events: Sequence[Event],
    decoys: DecoyMap | None = None,
    linked_session_count: int = 0,
    handoffs: Mapping[str, HandoffRef] | None = None,
) -> FeatureContext:
    ordered = sort_events(events)
    return FeatureContext(
        events=ordered,
        fingerprints=[fingerprint_of(e) for e in ordered],
        decoys=decoys or {},
        linked_session_count=linked_session_count,
        handoffs=handoffs or {},
    )


def extract_features(
    events: Sequence[Event],
    decoys: DecoyMap | None = None,
    linked_session_count: int = 0,
    handoffs: Mapping[str, HandoffRef] | None = None,
    token_calibration: TokenCalibration | None = None,
) -> SessionFeatures:
    """All session features from an in-memory event list. `token_calibration` (the
    workspace's lab calibration) picks the bytes-per-token ratio of the token estimate."""
    ctx = build_context(events, decoys, linked_session_count, handoffs)
    values: dict[str, Any] = {"linked_session_count": linked_session_count}
    for module in (timing, breadth, adaptation, credential, agentic, memory, dns):
        values.update(module.compute(ctx))
    values.update(deception_features(ctx.events, ctx.handoffs, token_calibration))
    return SessionFeatures(**values)
