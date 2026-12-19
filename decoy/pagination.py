# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Cursor pagination shared by every list endpoint.

Cursor = urlsafe base64 of `<timestamp isoformat>|<id>`. The timestamp is
`created_at` and order is `(created_at DESC, id DESC)` unless an endpoint
documents another sort column (events: `occurred_at`, sessions: `last_seen_at`).
"""

import base64
import uuid
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Annotated

from fastapi import Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

DEFAULT_LIMIT = 50
MAX_LIMIT = 200


class CursorPage[T](BaseModel):
    items: list[T]
    next_cursor: str | None = Field(
        default=None, description="Pass as `cursor` to get the next page; null at the end."
    )


@dataclass(frozen=True, slots=True)
class Cursor:
    ts: datetime
    """Value of the sort column of the last item."""
    id: uuid.UUID


def encode_cursor(ts: datetime, id: uuid.UUID) -> str:
    raw = f"{ts.isoformat()}|{id}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def decode_cursor(cursor: str) -> Cursor:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        created_raw, id_raw = base64.urlsafe_b64decode(padded).decode().split("|", 1)
        return Cursor(ts=datetime.fromisoformat(created_raw), id=uuid.UUID(id_raw))
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid cursor"
        ) from exc


@dataclass(frozen=True, slots=True)
class CursorParams:
    cursor: Cursor | None
    limit: int


def get_cursor_params(
    cursor: Annotated[str | None, Query(description="Opaque cursor from `next_cursor`.")] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_LIMIT)] = DEFAULT_LIMIT,
) -> CursorParams:
    return CursorParams(cursor=decode_cursor(cursor) if cursor else None, limit=limit)


Pagination = Annotated[CursorParams, Depends(get_cursor_params)]


class SortOrder(StrEnum):
    ASC = "asc"
    DESC = "desc"
