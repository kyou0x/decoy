# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Variant statistics sweep: recompute `lure_variant_stats` from recent events.

Run periodically by the engine worker. Each run recomputes every row from the events of the
window (idempotent; nothing is written per event) and deletes rows that no longer have data.

Exposure per (layer, channel, variant) and session:
- surfaces served: events whose `lure` has no token (L0, L2 and L4 surfaces);
- texts placed: `lures_served` lure ids of an event (L1 and L2 text channels);
- echoes: L1 events with a token (also count the session as exposed);
- L3: handoff credentials issued with the variant's lure id.

A session converts when, per layer: L0 its engine features show a deeper lure layer, L1 it
echoed that variant's token, L2 it disclosed itself, L3 the credential was used, L4 it read
more than one tarpit response. Lure-exempt events are ignored.
"""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import RowMapping, delete, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.db.enums import LureChannel, LureLayer
from decoy.db.models import LureVariantStat, new_uuid7

VARIANT_STATS_WINDOW_DAYS = 30
_UPSERT_CHUNK = 1000

_EVENT_STATS = text(
    """
    WITH ev AS (
      SELECT e.workspace_id, e.session_id, e.request
      FROM events e
      WHERE e.occurred_at >= :since
        AND e.session_id IS NOT NULL
        AND (e.request ? 'lure' OR e.request ? 'lures_served')
        AND coalesce(e.request ->> 'exempt', 'false') <> 'true'
    ),
    hits AS (
      SELECT workspace_id, session_id,
             request -> 'lure' ->> 'layer' AS layer,
             request -> 'lure' ->> 'channel' AS channel,
             coalesce(request -> 'lure' ->> 'variant', '0') AS variant,
             CASE WHEN request -> 'lure' ->> 'token' IS NULL THEN 1 ELSE 0 END AS imp,
             request -> 'lure' ->> 'token' IS NOT NULL AS echo,
             coalesce((request -> 'tarpit' ->> 'bytes')::bigint, 0) AS bytes,
             coalesce((request -> 'tarpit' ->> 'elapsed_ms')::bigint, 0) AS elapsed
      FROM ev
      WHERE jsonb_typeof(request -> 'lure') = 'object'
      UNION ALL
      SELECT ev.workspace_id, ev.session_id,
             split_part(t.id, ':', 2), split_part(t.id, ':', 3), split_part(t.id, ':', 4),
             1, false, 0, 0
      FROM ev
      CROSS JOIN LATERAL jsonb_array_elements_text(
        CASE WHEN jsonb_typeof(ev.request -> 'lures_served') = 'array'
             THEN ev.request -> 'lures_served' ELSE '[]'::jsonb END
      ) AS t(id)
    ),
    per_session AS (
      SELECT workspace_id, session_id, layer, channel, variant::int AS variant,
             sum(imp) AS imp, bool_or(echo) AS echoed, sum(bytes) AS bytes,
             max(elapsed) AS dwell
      FROM hits
      WHERE variant ~ '^[0-9]{1,6}$' AND layer IN ('L0', 'L1', 'L2', 'L4')
      GROUP BY 1, 2, 3, 4, 5
    )
    SELECT ps.workspace_id, ps.layer, ps.channel, ps.variant,
           sum(ps.imp)::int AS impressions,
           count(*)::int AS sessions,
           (count(*) FILTER (WHERE CASE ps.layer
              WHEN 'L0' THEN s.features -> 'susceptibility' ->> 'max_layer'
                             IN ('L1', 'L2', 'L3', 'L4')
              WHEN 'L1' THEN ps.echoed
              WHEN 'L2' THEN coalesce((s.features ->> 'disclosure_count')::int, 0) > 0
              WHEN 'L4' THEN ps.imp > 1
              ELSE false END))::int AS conversions,
           sum(ps.dwell)::bigint AS dwell_ms,
           sum(ps.bytes)::bigint AS bytes
    FROM per_session ps
    JOIN sessions s ON s.id = ps.session_id
    GROUP BY 1, 2, 3, 4
    """
)

_HANDOFF_STATS = text(
    """
    SELECT workspace_id,
           split_part(lure_id, ':', 2) AS layer,
           split_part(lure_id, ':', 3) AS channel,
           split_part(lure_id, ':', 4)::int AS variant,
           count(*)::int AS impressions,
           count(DISTINCT coalesce(issued_session_id, id))::int AS sessions,
           (count(DISTINCT coalesce(issued_session_id, id)) FILTER (WHERE use_count > 0))::int
             AS conversions
    FROM handoff_credentials
    WHERE created_at >= :since
      AND split_part(lure_id, ':', 2) = 'L3'
      AND split_part(lure_id, ':', 4) ~ '^[0-9]{1,6}$'
    GROUP BY 1, 2, 3, 4
    """
)


@dataclass(frozen=True, slots=True)
class _Row:
    workspace_id: uuid.UUID
    layer: LureLayer
    channel: LureChannel
    variant: int
    impressions: int
    sessions: int
    conversions: int
    dwell_ms: int = 0
    bytes: int = 0


def _parse(m: RowMapping) -> _Row | None:
    try:
        layer, channel = LureLayer(m["layer"]), LureChannel(m["channel"])
    except ValueError:
        return None
    return _Row(
        workspace_id=m["workspace_id"],
        layer=layer,
        channel=channel,
        variant=m["variant"],
        impressions=m["impressions"],
        sessions=m["sessions"],
        conversions=m["conversions"],
        dwell_ms=m.get("dwell_ms") or 0,
        bytes=m.get("bytes") or 0,
    )


async def refresh_variant_stats(db: AsyncSession, now: datetime | None = None) -> int:
    """Recompute every workspace's variant statistics; returns the number of rows kept."""
    now = now or datetime.now(UTC)
    since = now - timedelta(days=VARIANT_STATS_WINDOW_DAYS)
    rows = [
        p
        for res in (
            await db.execute(_EVENT_STATS, {"since": since}),
            await db.execute(_HANDOFF_STATS, {"since": since}),
        )
        for m in res.mappings()
        if (p := _parse(m)) is not None
    ]
    for i in range(0, len(rows), _UPSERT_CHUNK):
        stmt = insert(LureVariantStat).values(
            [
                {
                    "id": new_uuid7(),
                    "workspace_id": r.workspace_id,
                    "layer": r.layer.value,
                    "channel": r.channel.value,
                    "variant": r.variant,
                    "impressions": r.impressions,
                    "sessions": r.sessions,
                    "conversions": r.conversions,
                    "dwell_ms": r.dwell_ms,
                    "bytes": r.bytes,
                    "window_start": since,
                    "updated_at": now,
                }
                for r in rows[i : i + _UPSERT_CHUNK]
            ]
        )
        ex = stmt.excluded
        await db.execute(
            stmt.on_conflict_do_update(
                constraint="uq_lure_variant_stats_key",
                set_={
                    "impressions": ex.impressions,
                    "sessions": ex.sessions,
                    "conversions": ex.conversions,
                    "dwell_ms": ex.dwell_ms,
                    "bytes": ex.bytes,
                    "window_start": ex.window_start,
                    "updated_at": ex.updated_at,
                },
            )
        )
    # Rows not refreshed by this run have no exposure left in the window.
    await db.execute(delete(LureVariantStat).where(LureVariantStat.updated_at < now))
    await db.commit()
    return len(rows)
