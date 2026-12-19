# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""SQL keyset pagination helper shared by list services."""

from collections.abc import Sequence
from typing import Any

from sqlalchemy import Select, and_, or_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from decoy.pagination import CursorParams, SortOrder, encode_cursor


async def paginate(
    session: AsyncSession,
    stmt: Select[Any],
    *,
    ts_col: InstrumentedAttribute[Any],
    id_col: InstrumentedAttribute[Any],
    params: CursorParams,
    order: SortOrder = SortOrder.DESC,
) -> tuple[Sequence[Any], str | None]:
    """Apply keyset filter + ordering + limit. Returns (rows, next_cursor)."""
    if params.cursor is not None:
        c = params.cursor
        if order is SortOrder.DESC:
            cond = or_(ts_col < c.ts, and_(ts_col == c.ts, id_col < c.id))
        else:
            cond = or_(ts_col > c.ts, and_(ts_col == c.ts, id_col > c.id))
        stmt = stmt.where(cond)
    if order is SortOrder.DESC:
        stmt = stmt.order_by(ts_col.desc(), id_col.desc())
    else:
        stmt = stmt.order_by(ts_col.asc(), id_col.asc())
    rows = list((await session.scalars(stmt.limit(params.limit + 1))).all())
    next_cursor = None
    if len(rows) > params.limit:
        rows = rows[: params.limit]
        last = rows[-1]
        next_cursor = encode_cursor(getattr(last, ts_col.key), getattr(last, id_col.key))
    return rows, next_cursor
