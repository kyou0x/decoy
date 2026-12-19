# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Monthly range partitions of `events` (by `occurred_at`) and retention.

Layout: `events` is partitioned by `RANGE (occurred_at)` into `events_pYYYYMM` tables
plus `events_default`, which catches timestamps outside every monthly partition (sensor
clock skew, events buffered for a long time). Retention drops whole monthly partitions,
so deleting old data costs no vacuum.

`maintain_event_partitions` is idempotent and serialized with an advisory lock, so every
worker replica may run it.
"""

import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

EVENTS_TABLE = "events"
DEFAULT_PARTITION = "events_default"
MAINTENANCE_LOCK_KEY = 0x6465636F79_01
"""`pg_advisory_xact_lock` key ("decoy" + 1) serializing partition DDL across replicas."""

_PARTITION_RE = re.compile(r"^events_p(\d{4})(\d{2})$")


def month_start(day: date) -> date:
    return day.replace(day=1)


def next_month(month: date) -> date:
    return date(month.year + month.month // 12, month.month % 12 + 1, 1)


def partition_name(month: date) -> str:
    return f"events_p{month.year:04d}{month.month:02d}"


def month_start_utc(month: date) -> datetime:
    return datetime.combine(month, datetime.min.time(), UTC)


def _bound(month: date) -> str:
    """SQL literal of a month boundary (DDL partition bounds cannot be bind parameters)."""
    return f"{month.isoformat()} 00:00:00+00"


@dataclass(frozen=True, slots=True)
class MaintenanceResult:
    created: list[str]
    dropped: list[str]
    deleted_default_rows: int
    held: list[str] = field(default_factory=list)
    """Expired partitions kept because a workspace under legal hold has rows in them; the
    other workspaces' rows were deleted from them instead."""


async def monthly_partitions(db: AsyncSession) -> dict[date, str]:
    rows = await db.execute(
        text(
            "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
            "WHERE i.inhparent = CAST(:parent AS regclass)"
        ),
        {"parent": EVENTS_TABLE},
    )
    out: dict[date, str] = {}
    for (name,) in rows:
        if m := _PARTITION_RE.match(name):
            out[date(int(m[1]), int(m[2]), 1)] = name
    return out


async def create_month_partition(db: AsyncSession, month: date) -> None:
    """Create the partition for `month`, moving matching rows out of the default partition.

    Postgres refuses to attach a range the default partition already holds rows for, so the
    rows move into the new table before it is attached.
    """
    # Identifiers and bounds are generated from `month`, never from input.
    name, nxt = partition_name(month), next_month(month)
    await db.execute(
        text(f"CREATE TABLE {name} (LIKE {EVENTS_TABLE} INCLUDING DEFAULTS INCLUDING CONSTRAINTS)")
    )
    await db.execute(
        text(
            f"WITH moved AS (DELETE FROM {DEFAULT_PARTITION} "  # noqa: S608
            "WHERE occurred_at >= :lo AND occurred_at < :hi "
            f"RETURNING *) INSERT INTO {name} SELECT * FROM moved"
        ),
        {"lo": month_start_utc(month), "hi": month_start_utc(nxt)},
    )
    await db.execute(
        text(
            f"ALTER TABLE {EVENTS_TABLE} ATTACH PARTITION {name} "
            f"FOR VALUES FROM ('{_bound(month)}') TO ('{_bound(nxt)}')"
        )
    )


async def maintain_event_partitions(
    db: AsyncSession,
    *,
    now: datetime | None = None,
    months_ahead: int = 2,
    retention_days: int = 0,
    held_workspace_ids: Sequence[uuid.UUID] = (),
) -> MaintenanceResult:
    """Create partitions through `months_ahead` future months; with `retention_days > 0`,
    drop partitions that end before the cutoff and delete older default-partition rows.
    Rows of `held_workspace_ids` (legal hold) are never deleted.

    Commits. Partition names are generated from dates, never from input.
    """
    now = now or datetime.now(UTC)
    await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": MAINTENANCE_LOCK_KEY})
    existing = await monthly_partitions(db)

    created: list[str] = []
    month = month_start(now.date())
    for _ in range(months_ahead + 1):
        if month not in existing:
            await create_month_partition(db, month)
            created.append(partition_name(month))
        month = next_month(month)

    dropped: list[str] = []
    held: list[str] = []
    deleted = 0
    hold = {"held": list(held_workspace_ids)}
    if retention_days > 0:
        cutoff = now - timedelta(days=retention_days)
        for start, name in sorted(existing.items()):
            if month_start_utc(next_month(start)) > cutoff:
                continue
            if held_workspace_ids and await db.scalar(
                text(f"SELECT EXISTS (SELECT 1 FROM {name} WHERE workspace_id = ANY(:held))"),  # noqa: S608
                hold,
            ):
                await db.execute(
                    text(f"DELETE FROM {name} WHERE workspace_id <> ALL(:held)"),  # noqa: S608
                    hold,
                )
                held.append(name)
                continue
            await db.execute(text(f"DROP TABLE {name}"))
            dropped.append(name)
        result = await db.execute(
            text(
                f"DELETE FROM {DEFAULT_PARTITION} WHERE occurred_at < :cutoff "  # noqa: S608
                "AND workspace_id <> ALL(:held)"
            ),
            {"cutoff": cutoff, **hold},
        )
        deleted = result.rowcount or 0  # pyright: ignore[reportAttributeAccessIssue]
    await db.commit()
    return MaintenanceResult(created, dropped, deleted, held)
