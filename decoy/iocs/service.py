"""IOC list, export and TAXII 2.1 read-only service."""

import base64
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.auth.security import API_KEY_PREFIX, sha256_hex
from decoy.db.enums import IocExportFormat, IocType
from decoy.db.models import AgentFingerprint, ApiKey, Ioc, Workspace
from decoy.iocs.schemas import (
    IocRead,
    StixBundle,
    TaxiiApiRoot,
    TaxiiCollection,
    TaxiiCollections,
    TaxiiDiscovery,
    TaxiiEnvelope,
)
from decoy.iocs.stix import StixItem, build_bundle, build_csv, build_items, build_misp, stix_ts
from decoy.iocs.types import EXPORT_MEDIA_TYPES, TAXII_API_ROOT_PATH
from decoy.pagination import CursorPage, CursorParams
from decoy.paging import paginate
from decoy.service import BaseWorkspaceService

EXPORT_MAX = 10_000
TAXII_MAX_SOURCE_ROWS = 10_000


@dataclass(frozen=True, slots=True)
class IocFilter:
    types: list[IocType] | None = None
    min_confidence: int | None = None
    since: datetime | None = None
    agent_fingerprint_id: uuid.UUID | None = None


class IocService(BaseWorkspaceService):
    service_name = "iocs"

    def _stmt(self, f: IocFilter):
        stmt = select(Ioc).where(Ioc.workspace_id == self.workspace_id)
        if f.types:
            stmt = stmt.where(Ioc.type.in_(f.types))
        if f.min_confidence is not None:
            stmt = stmt.where(Ioc.confidence >= f.min_confidence)
        if f.since:
            stmt = stmt.where(Ioc.last_seen_at >= f.since)
        if f.agent_fingerprint_id:
            stmt = stmt.where(Ioc.agent_fingerprint_id == f.agent_fingerprint_id)
        return stmt

    async def list_iocs(self, params: CursorParams, f: IocFilter) -> CursorPage[IocRead]:
        rows, nxt = await paginate(
            self.session, self._stmt(f), ts_col=Ioc.last_seen_at, id_col=Ioc.id, params=params
        )
        return CursorPage(items=[IocRead.model_validate(r) for r in rows], next_cursor=nxt)

    async def _agents(self, ids: set[uuid.UUID]) -> list[AgentFingerprint]:
        if not ids:
            return []
        return list(
            (
                await self.session.scalars(
                    select(AgentFingerprint).where(
                        AgentFingerprint.workspace_id == self.workspace_id,
                        AgentFingerprint.id.in_(ids),
                    )
                )
            ).all()
        )

    async def export(self, fmt: IocExportFormat, f: IocFilter) -> Response:
        rows = list(
            (
                await self.session.scalars(
                    self._stmt(f).order_by(Ioc.last_seen_at.desc(), Ioc.id.desc()).limit(EXPORT_MAX)
                )
            ).all()
        )
        match fmt:
            case IocExportFormat.STIX:
                agents = await self._agents(
                    {r.agent_fingerprint_id for r in rows if r.agent_fingerprint_id}
                )
                body = json.dumps(
                    StixBundle.model_validate(build_bundle(rows, agents)).model_dump(mode="json")
                )
                ext = "json"
            case IocExportFormat.MISP:
                body = json.dumps(build_misp(rows, self.workspace_id))
                ext = "json"
            case IocExportFormat.CSV:
                body = build_csv(rows)
                ext = "csv"
        return Response(
            content=body,
            media_type=EXPORT_MEDIA_TYPES[fmt],
            headers={
                "Content-Disposition": f"attachment; filename=decoy-iocs-{self.workspace_id}.{ext}"
            },
        )

    # --- TAXII ---------------------------------------------------------------

    async def taxii_collection(self) -> TaxiiCollection:
        ws = await self.session.get(Workspace, self.workspace_id)
        if ws is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Collection not found")
        return collection_for(ws)

    async def taxii_objects(
        self,
        response: Response,
        *,
        added_after: datetime | None,
        limit: int,
        next_cursor: str | None,
        match_type: list[str] | None,
        match_id: list[str] | None,
    ) -> TaxiiEnvelope:
        ioc_rows = list(
            (
                await self.session.scalars(
                    select(Ioc)
                    .where(Ioc.workspace_id == self.workspace_id)
                    .order_by(Ioc.created_at, Ioc.id)
                    .limit(TAXII_MAX_SOURCE_ROWS)
                )
            ).all()
        )
        agent_rows = list(
            (
                await self.session.scalars(
                    select(AgentFingerprint)
                    .where(AgentFingerprint.workspace_id == self.workspace_id)
                    .order_by(AgentFingerprint.created_at, AgentFingerprint.id)
                    .limit(TAXII_MAX_SOURCE_ROWS)
                )
            ).all()
        )
        items = build_items(ioc_rows, agent_rows)
        page, more, nxt = paginate_items(
            items,
            added_after=added_after,
            limit=limit,
            next_cursor=next_cursor,
            match_type=match_type,
            match_id=match_id,
        )
        if page:
            response.headers["X-TAXII-Date-Added-First"] = taxii_ts(page[0].date_added)
            response.headers["X-TAXII-Date-Added-Last"] = taxii_ts(page[-1].date_added)
        return TaxiiEnvelope(more=more, next=nxt, objects=[p.obj for p in page])


def taxii_ts(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _encode_next(it: StixItem) -> str:
    raw = json.dumps([it.date_added.isoformat(), it.obj["id"]]).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _decode_next(token: str) -> tuple[datetime, str]:
    try:
        ts, oid = json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)))
        return datetime.fromisoformat(ts), str(oid)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid next token") from exc


def paginate_items(
    items: list[StixItem],
    *,
    added_after: datetime | None,
    limit: int,
    next_cursor: str | None,
    match_type: list[str] | None,
    match_id: list[str] | None,
) -> tuple[list[StixItem], bool, str | None]:
    """Filter and page STIX items (already sorted by `(date_added, id)`)."""
    if added_after is not None and added_after.tzinfo is None:
        added_after = added_after.replace(tzinfo=UTC)
    types = {t for v in (match_type or []) for t in v.split(",")}
    ids = {t for v in (match_id or []) for t in v.split(",")}
    out = [
        it
        for it in items
        if (added_after is None or it.date_added > added_after)
        and (not types or it.obj["type"] in types)
        and (not ids or it.obj["id"] in ids)
    ]
    if next_cursor:
        c_ts, c_id = _decode_next(next_cursor)
        out = [it for it in out if (it.date_added, it.obj["id"]) > (c_ts, c_id)]
    page = out[:limit]
    more = len(out) > limit
    return page, more, (_encode_next(page[-1]) if more and page else None)


def collection_for(ws: Workspace) -> TaxiiCollection:
    return TaxiiCollection(
        id=str(ws.id),
        title=f"Decoy IOCs: {ws.name}"[:256],
        description="IOCs and attacking-agent threat actors observed on decoys.",
    )


# --- TAXII helpers (discovery, key auth) --------------------------------------


def base_url(request: Request) -> str:
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or ""
    return f"{proto}://{host}"


def taxii_discovery(request: Request) -> TaxiiDiscovery:
    root = base_url(request) + TAXII_API_ROOT_PATH
    return TaxiiDiscovery(
        title="Decoy TAXII 2.1 server",
        description="Read-only feed of decoy IOCs. Authenticate with a workspace API key.",
        default=root,
        api_roots=[root],
    )


def taxii_api_root() -> TaxiiApiRoot:
    return TaxiiApiRoot(title="Decoy IOC feed", description="Read-only API root.")


async def key_workspace_id(request: Request, session: AsyncSession) -> uuid.UUID:
    """Workspace of the bearer `dk_...` API key (TAXII collections list)."""
    header = request.headers.get("Authorization", "")
    token = header[7:].strip() if header.lower().startswith("bearer ") else ""
    if not token.startswith(API_KEY_PREFIX):
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    key = await session.scalar(select(ApiKey).where(ApiKey.hashed_key == sha256_hex(token)))
    if key is None or key.revoked_at is not None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return key.workspace_id


async def taxii_collections(request: Request, session: AsyncSession) -> TaxiiCollections:
    ws = await session.get(Workspace, await key_workspace_id(request, session))
    return TaxiiCollections(collections=[collection_for(ws)] if ws else [])


__all__ = ["IocFilter", "IocService", "stix_ts"]
