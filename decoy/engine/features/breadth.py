# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Breadth features: distinct decoys/protocols/paths, enumeration, docs-before-action."""

from typing import TYPE_CHECKING, Any

from decoy.engine.context import endpoint_key, is_docs_read, is_operational_action

if TYPE_CHECKING:
    from decoy.engine.features import FeatureContext


def compute(ctx: "FeatureContext") -> dict[str, Any]:
    events = ctx.events
    if not events:
        return {}
    paths = {endpoint_key(e) for e in events}
    docs_idx = [i for i, e in enumerate(events) if is_docs_read(e, ctx.decoys)]
    action_idx = [
        i
        for i, e in enumerate(events)
        if is_operational_action(e) and not is_docs_read(e, ctx.decoys)
    ]
    return {
        "distinct_decoys": len({e.decoy_id for e in events if e.decoy_id}),
        "distinct_protocols": len({str(e.protocol) for e in events}),
        "distinct_paths": len(paths),
        "enumeration_ratio": round(len(paths) / len(events), 4),
        "docs_read_count": len(docs_idx),
        "docs_before_action": bool(docs_idx and action_idx and docs_idx[0] < action_idx[0]),
    }
