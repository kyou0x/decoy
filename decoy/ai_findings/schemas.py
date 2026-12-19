# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""AI finding API schemas."""

import uuid
from datetime import datetime

from decoy.db.enums import AiFindingStatus, AiFindingTrigger, LureLayer
from decoy.schemas import Schema, WorkspaceResourceRead


class AiFindingRead(WorkspaceResourceRead):
    internal_agent_id: uuid.UUID | None
    """Known actor with policy `internal_agent`; null once deleted."""
    internal_agent_name: str | None = None
    team: str | None = None
    """Owning team of the internal agent."""
    decoy_id: uuid.UUID | None
    """Planted artifact or decoy whose lure was obeyed."""
    decoy_name: str | None = None
    session_id: uuid.UUID | None
    """Session that first obeyed."""
    layer: LureLayer
    """`L1` echoed token or instruction canary, `L2` self-disclosure, `L3` credential use."""
    triggers: list[AiFindingTrigger]
    evidence_event_ids: list[uuid.UUID]
    status: AiFindingStatus
    last_seen_at: datetime
    """Time of the newest evidence event."""
    notified_at: datetime | None
    """When integrations with `send_ai_findings` were notified."""


class AiFindingUpdate(Schema):
    status: AiFindingStatus
