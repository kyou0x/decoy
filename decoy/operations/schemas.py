# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Operation API schemas."""

from datetime import datetime

from pydantic import computed_field

from decoy.engine.operations import OperationLink
from decoy.schemas import WorkspaceResourceRead


class OperationRead(WorkspaceResourceRead):
    first_seen_at: datetime
    last_seen_at: datetime
    session_count: int
    src_ips: list[str]
    """Distinct source addresses of the member sessions (first 100)."""
    techniques: list[str]
    max_malicious: int
    """Highest malicious score among the member sessions."""

    @computed_field
    @property
    def label(self) -> str:
        """Short stable name (`OP-` and the last six hex digits of the id)."""
        return f"OP-{self.id.hex[-6:].upper()}"


class OperationDetail(OperationRead):
    evidence: list[OperationLink]
    """Strongest links between member sessions and the signals behind each."""
