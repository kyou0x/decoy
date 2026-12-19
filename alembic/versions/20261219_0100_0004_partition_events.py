# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""partition events by month

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-19 01:00:00+00:00

Rebuilds `events` as a table range-partitioned by month on `occurred_at`, with a default
partition for out-of-range timestamps. The primary key becomes `(id, occurred_at)` because
Postgres requires the partition key in every unique constraint.

Existing rows are copied; the migration holds an exclusive lock on `events` while it runs,
so ingest waits (sensors buffer and retry). Monthly partitions are created for existing
data (at most `MAX_MONTHS_BACK` months back; older rows land in the default partition) and
for the next two months. The engine worker creates later months
(`decoy.db.partitions.maintain_event_partitions`).
"""

from collections.abc import Sequence
from datetime import UTC, date, datetime

import sqlalchemy as sa

from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

MAX_MONTHS_BACK = 36
MONTHS_AHEAD = 2

INDEXES = (
    "events_pkey",
    "ix_events_canary_id",
    "ix_events_session",
    "ix_events_unprocessed",
    "ix_events_workspace_decoy_occurred",
    "ix_events_workspace_occurred",
)

FOREIGN_KEYS = (
    "events_workspace_id_fkey FOREIGN KEY (workspace_id) "
    "REFERENCES workspaces(id) ON DELETE CASCADE",
    "events_decoy_id_fkey FOREIGN KEY (decoy_id) REFERENCES decoys(id) ON DELETE SET NULL",
    "events_sensor_id_fkey FOREIGN KEY (sensor_id) REFERENCES sensors(id) ON DELETE CASCADE",
    "events_session_id_fkey FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE SET NULL",
)

SECONDARY_INDEXES = (
    "CREATE INDEX ix_events_canary_id ON events (canary_id)",
    "CREATE INDEX ix_events_session ON events (session_id)",
    "CREATE INDEX ix_events_unprocessed ON events (received_at) WHERE session_id IS NULL",
    "CREATE INDEX ix_events_workspace_decoy_occurred "
    "ON events (workspace_id, decoy_id, occurred_at DESC)",
    "CREATE INDEX ix_events_workspace_occurred ON events (workspace_id, occurred_at DESC)",
)


def _add_months(month: date, n: int) -> date:
    total = month.year * 12 + month.month - 1 + n
    return date(total // 12, total % 12 + 1, 1)


def _months_to_create(oldest: datetime | None, now: datetime) -> list[date]:
    current = now.date().replace(day=1)
    first = current
    if oldest is not None:
        oldest_month = oldest.astimezone(UTC).date().replace(day=1)
        first = min(current, max(oldest_month, _add_months(current, -MAX_MONTHS_BACK)))
    months = []
    month = first
    while month <= _add_months(current, MONTHS_AHEAD):
        months.append(month)
        month = _add_months(month, 1)
    return months


def _rebuild(old: str, *, partitioned: bool) -> None:
    """Move `events` aside as `old`, then create a new `events` with the same columns."""
    op.execute(f"ALTER TABLE events RENAME TO {old}")
    for idx in INDEXES:
        op.execute(f"ALTER INDEX IF EXISTS {idx} RENAME TO {idx}_{old}")
    suffix = " PARTITION BY RANGE (occurred_at)" if partitioned else ""
    op.execute(
        f"CREATE TABLE events (LIKE {old} INCLUDING DEFAULTS INCLUDING CONSTRAINTS "
        f"INCLUDING STORAGE INCLUDING COMMENTS){suffix}"
    )
    pk = "id, occurred_at" if partitioned else "id"
    op.execute(f"ALTER TABLE events ADD CONSTRAINT events_pkey PRIMARY KEY ({pk})")
    for fk in FOREIGN_KEYS:
        op.execute(f"ALTER TABLE events ADD CONSTRAINT {fk}")
    for stmt in SECONDARY_INDEXES:
        op.execute(stmt)


def upgrade() -> None:
    bind = op.get_bind()
    oldest = bind.execute(sa.text("SELECT min(occurred_at) FROM events")).scalar()
    op.execute("LOCK TABLE events IN ACCESS EXCLUSIVE MODE")
    _rebuild("events_unpartitioned", partitioned=True)
    op.execute("CREATE TABLE events_default PARTITION OF events DEFAULT")
    for month in _months_to_create(oldest, datetime.now(UTC)):
        nxt = _add_months(month, 1)
        op.execute(
            f"CREATE TABLE events_p{month.year:04d}{month.month:02d} PARTITION OF events "
            f"FOR VALUES FROM ('{month.isoformat()} 00:00:00+00') "
            f"TO ('{nxt.isoformat()} 00:00:00+00')"
        )
    op.execute("INSERT INTO events SELECT * FROM events_unpartitioned")
    op.execute("DROP TABLE events_unpartitioned")


def downgrade() -> None:
    op.execute("LOCK TABLE events IN ACCESS EXCLUSIVE MODE")
    _rebuild("events_partitioned", partitioned=False)
    # `id` was unique only together with `occurred_at`; keep the first copy of an id.
    op.execute(
        "INSERT INTO events SELECT * FROM events_partitioned "
        "ORDER BY received_at ON CONFLICT (id) DO NOTHING"
    )
    op.execute("DROP TABLE events_partitioned")
