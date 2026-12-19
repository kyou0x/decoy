# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Memory feature: revisiting an earlier discovered resource after a gap."""

from typing import TYPE_CHECKING, Any

from decoy.engine.context import endpoint_key

if TYPE_CHECKING:
    from decoy.engine.features import FeatureContext

MIN_EVENTS_BETWEEN = 3
MIN_GAP_SECONDS = 20.0


def compute(ctx: "FeatureContext") -> dict[str, Any]:
    last_seen: dict[str, int] = {}
    revisits = 0
    for i, e in enumerate(ctx.events):
        key = endpoint_key(e)
        prev = last_seen.get(key)
        if prev is not None:
            gap = (e.occurred_at - ctx.events[prev].occurred_at).total_seconds()
            if i - prev - 1 >= MIN_EVENTS_BETWEEN and gap >= MIN_GAP_SECONDS:
                revisits += 1
        last_seen[key] = i
    return {"revisits_after_gap": revisits}
