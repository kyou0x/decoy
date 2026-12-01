# Migration notes

- Wave 0 creates one initial revision from `decoy/db/models.py`
  (autogenerate, then read and fix enum and index details).
- During the MVP, until the first real deployment, schema changes may be
  folded into new revisions freely; there is no production data yet. Never
  edit a revision that has already been committed; add a new one.
- After the first deployment, follow expand/contract: additive changes
  first, destructive cleanup in a later release.
- Do not assume superuser. Use `alembic-postgresql-enum` for enum changes.
- Run: `uv run alembic upgrade head` (Compose runs it on API start).
