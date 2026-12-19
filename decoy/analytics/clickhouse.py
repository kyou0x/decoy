# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""ClickHouse HTTP client for the analytics plane (no driver dependency: httpx only).

Every value reaches ClickHouse as a query parameter (`{name:Type}` placeholders bound from
`param_<name>` URL arguments), never by string formatting, so telemetry indicators taken
from attacker traffic cannot change a query. Queries run with a server-side time limit and
row cap. Read-only access is the ClickHouse user's job (`decoy_reader`: `SELECT` grants and a
readonly=2 profile); the client does not send `readonly`, which such a profile rejects.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Protocol

import httpx

from decoy import config, json_codec

type QueryParam = str | int | float | datetime | Sequence[str]


class TelemetryError(RuntimeError):
    """ClickHouse is unreachable or rejected a query."""


class TelemetryClient(Protocol):
    """What hunts and detectors need from the telemetry store (faked in tests)."""

    async def query(
        self, sql: str, params: Mapping[str, QueryParam], *, max_rows: int
    ) -> list[dict[str, Any]]:
        """Run a read-only query; at most `max_rows` rows come back."""
        ...

    async def server_version(self) -> str: ...

    async def table_stats(self) -> list[dict[str, Any]]:
        """`table`, `rows`, `bytes`, `latest` (last part write) of the telemetry tables."""
        ...


def _tsv_escape(value: str) -> str:
    """Escape a parameter value for ClickHouse's escaped (TSV) text format."""
    return (
        value.replace("\\", "\\\\")
        .replace("\t", "\\t")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\0", "\\0")
    )


def _quoted(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def format_param(value: QueryParam) -> str:
    """Text form of a query parameter value (`param_<name>=<this>`)."""
    if isinstance(value, datetime):
        dt = value.astimezone(UTC) if value.tzinfo else value
        return dt.strftime("%Y-%m-%d %H:%M:%S.") + f"{dt.microsecond // 1000:03d}"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int | float):
        return repr(value)
    if isinstance(value, str):
        return _tsv_escape(value)
    return _tsv_escape("[" + ",".join(_quoted(str(v)) for v in value) + "]")


def parse_datetime(value: Any) -> datetime:
    """ClickHouse `DateTime64` in ISO output format (`date_time_output_format=iso`)."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    text = str(value).replace("Z", "+00:00")
    if "T" not in text:
        text = text.replace(" ", "T", 1)
    dt = datetime.fromisoformat(text)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


@dataclass(frozen=True, slots=True)
class ClickHouseSettings:
    url: str
    user: str
    password: str
    database: str
    timeout_s: int

    @classmethod
    def from_env(cls) -> "ClickHouseSettings | None":
        if not config.DECOY__CLICKHOUSE_URL:
            return None
        return cls(
            url=config.DECOY__CLICKHOUSE_URL,
            user=config.DECOY__CLICKHOUSE_USER,
            password=config.clickhouse_password(),
            database=config.DECOY__CLICKHOUSE_DATABASE,
            timeout_s=config.DECOY__CLICKHOUSE_QUERY_TIMEOUT_SECONDS,
        )


class ClickHouseHttpClient:
    """`TelemetryClient` over the ClickHouse HTTP interface (`JSONEachRow` output)."""

    def __init__(
        self, settings: ClickHouseSettings, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        self.settings = settings
        self._transport = transport

    async def query(
        self, sql: str, params: Mapping[str, QueryParam], *, max_rows: int
    ) -> list[dict[str, Any]]:
        s = self.settings
        args: dict[str, str] = {
            "database": s.database,
            "default_format": "JSONEachRow",
            "max_execution_time": str(s.timeout_s),
            "max_result_rows": str(max_rows),
            "result_overflow_mode": "break",
            "date_time_output_format": "iso",
            "output_format_json_quote_64bit_integers": "0",
        }
        args.update({f"param_{k}": format_param(v) for k, v in params.items()})
        headers = {"X-ClickHouse-User": s.user}
        if s.password:
            headers["X-ClickHouse-Key"] = s.password
        try:
            async with httpx.AsyncClient(
                transport=self._transport, timeout=s.timeout_s + 5
            ) as client:
                resp = await client.post(
                    f"{s.url}/", params=args, content=sql.encode(), headers=headers
                )
        except httpx.HTTPError as exc:
            raise TelemetryError(f"ClickHouse unreachable: {type(exc).__name__}") from exc
        if resp.status_code != 200:
            raise TelemetryError(f"ClickHouse error {resp.status_code}: {resp.text[:500]}")
        rows = [json_codec.loads(line) for line in resp.content.splitlines() if line.strip()]
        return rows[:max_rows]

    async def server_version(self) -> str:
        rows = await self.query("SELECT version() AS version", {}, max_rows=1)
        return str(rows[0]["version"]) if rows else ""

    async def table_stats(self) -> list[dict[str, Any]]:
        return await self.query(
            """
            SELECT table, sum(rows) AS rows, sum(bytes_on_disk) AS bytes,
                   max(modification_time) AS latest
            FROM system.parts
            WHERE database = {db:String} AND active
            GROUP BY table
            ORDER BY table
            """,
            {"db": self.settings.database},
            max_rows=100,
        )


IP_COLUMNS: dict[str, tuple[str, ...]] = {
    "dns_queries": ("client_ip", "resolver_ip"),
    "network_flows": ("src_ip", "dst_ip"),
    "http_requests": ("src_ip", "dst_ip"),
    "ids_alerts": ("src_ip", "dst_ip"),
    "generic_events": ("src_ip", "dst_ip"),
}
"""Telemetry tables and their address columns (erasure by address)."""
TABLES = tuple(IP_COLUMNS)


class TelemetryMaintenance:
    """Erasure and retention on the telemetry tables (privacy requests, retention policy).

    Uses a separate ClickHouse user (`DECOY__CLICKHOUSE_MAINTENANCE_USER`, see
    `decoy_maintainer` in deployments/analytics/clickhouse/users.d/) with `ALTER DELETE`
    and `ALTER MODIFY TTL` only: the reader used by hunts and detectors stays read-only.
    Deletes are lightweight `DELETE FROM ... WHERE` with the value as a query parameter.
    """

    def __init__(self, client: ClickHouseHttpClient) -> None:
        self.client = client

    async def _run(self, sql: str, params: Mapping[str, QueryParam]) -> None:
        await self.client.query(sql, params, max_rows=1)

    async def delete_by_ip(self, ip: str) -> None:
        """Delete every telemetry row where `ip` is on either side, in every table."""
        for table, cols in IP_COLUMNS.items():
            where = " OR ".join(f"{c} = {{ip:String}}" for c in cols)
            await self._run(f"DELETE FROM {table} WHERE {where}", {"ip": ip})  # noqa: S608

    async def delete_by_username(self, username: str) -> None:
        """Delete rows that carry the user name: `generic_events.fields['user']` (the
        other tables hold no user names)."""
        await self._run(
            "DELETE FROM generic_events WHERE fields['user'] = {u:String}", {"u": username}
        )

    async def set_retention(self, table: str, days: int) -> None:
        """Set the TTL of one table to `days` (ClickHouse drops older parts on merges)."""
        if table not in IP_COLUMNS or not 1 <= days <= 3650:
            raise ValueError("unknown table or retention outside 1..3650 days")
        await self._run(
            f"ALTER TABLE {table} MODIFY TTL toDateTime(ts) + INTERVAL {int(days)} DAY DELETE",
            {},
        )


def get_telemetry_maintenance() -> TelemetryMaintenance | None:
    """Maintenance helper, or `None` without ClickHouse or a maintenance user."""
    settings = ClickHouseSettings.from_env()
    if settings is None or not config.DECOY__CLICKHOUSE_MAINTENANCE_USER:
        return None
    return TelemetryMaintenance(
        ClickHouseHttpClient(
            replace(
                settings,
                user=config.DECOY__CLICKHOUSE_MAINTENANCE_USER,
                password=config.clickhouse_maintenance_password(),
            )
        )
    )


_override: TelemetryClient | None = None


def set_telemetry_client(client: TelemetryClient | None) -> None:
    """Install a client (tests, or a custom store); `None` restores the env-configured one."""
    global _override
    _override = client


def get_telemetry_client() -> TelemetryClient | None:
    """The configured telemetry client, or `None` when the analytics plane is disabled."""
    if _override is not None:
        return _override
    settings = ClickHouseSettings.from_env()
    return ClickHouseHttpClient(settings) if settings else None


def tenants(workspace_id: Any) -> list[str]:
    """`tenant` values of telemetry rows a workspace may read."""
    out = [str(workspace_id)]
    if config.DECOY__ANALYTICS_SHARED_TELEMETRY:
        out.append("")
    return out
