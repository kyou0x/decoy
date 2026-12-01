"""IOC routes: list, export, and the read-only TAXII 2.1 server.

`router` mounts under `/api/v1`; `taxii_router` mounts at the app root (`/taxii2`).
TAXII auth: `Authorization: Bearer dk_...` (workspace API key). Discovery and API root
carry no tenant data; collections list only the key's workspace; objects require the key's
workspace to equal `collection_id`.
"""

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse

from decoy.auth.dependencies import WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.db.enums import IocExportFormat, IocType
from decoy.iocs import service as svc
from decoy.iocs.schemas import (
    IocRead,
    TaxiiApiRoot,
    TaxiiCollection,
    TaxiiCollections,
    TaxiiDiscovery,
    TaxiiEnvelope,
)
from decoy.iocs.service import IocFilter, IocService
from decoy.iocs.types import EXPORT_MEDIA_TYPES, TAXII_MEDIA_TYPE, TAXII_PREFIX
from decoy.pagination import CursorPage, Pagination

router = APIRouter(prefix="/workspaces/{workspace_id}/iocs", tags=["iocs"])

_TypeFilter = Annotated[list[IocType] | None, Query(alias="type")]
_MinConfidence = Annotated[int | None, Query(ge=0, le=100)]
_Since = Annotated[datetime | None, Query(description="Only IOCs with `last_seen_at >= since`.")]


@router.get("")
async def iocs_list(
    role: WorkspaceRole,
    db: AsyncDBSession,
    page: Pagination,
    type: _TypeFilter = None,
    min_confidence: _MinConfidence = None,
    since: _Since = None,
    agent_fingerprint_id: Annotated[uuid.UUID | None, Query()] = None,
) -> CursorPage[IocRead]:
    """IOCs, `last_seen_at` desc (cursor on `last_seen_at`)."""
    return await IocService(db, role).list_iocs(
        page, IocFilter(type, min_confidence, since, agent_fingerprint_id)
    )


@router.get(
    "/export",
    response_class=Response,
    responses={
        200: {
            "description": "STIX 2.1 bundle, MISP event JSON, or CSV (attachment).",
            "content": {mt: {} for mt in dict.fromkeys(EXPORT_MEDIA_TYPES.values())},
        }
    },
)
async def iocs_export(
    role: WorkspaceRole,
    db: AsyncDBSession,
    format: Annotated[IocExportFormat, Query()] = IocExportFormat.STIX,
    type: _TypeFilter = None,
    min_confidence: _MinConfidence = None,
    since: _Since = None,
) -> Response:
    """Export matching IOCs (no pagination; capped at 10 000) with
    `Content-Disposition: attachment; filename=decoy-iocs-<workspace>.<json|csv>`."""
    return await IocService(db, role).export(format, IocFilter(type, min_confidence, since))


# --- TAXII 2.1 ---------------------------------------------------------------


class TaxiiResponse(JSONResponse):
    media_type = TAXII_MEDIA_TYPE


taxii_router = APIRouter(prefix=TAXII_PREFIX, tags=["taxii"], default_response_class=TaxiiResponse)

_TAXII_RESPONSES = {200: {"content": {TAXII_MEDIA_TYPE: {}}}}


@taxii_router.get("/", responses=_TAXII_RESPONSES)
async def taxii_discovery(request: Request) -> TaxiiDiscovery:
    return svc.taxii_discovery(request)


@taxii_router.get("/api/", responses=_TAXII_RESPONSES)
async def taxii_api_root() -> TaxiiApiRoot:
    return svc.taxii_api_root()


@taxii_router.get("/api/collections/", responses=_TAXII_RESPONSES)
async def taxii_collections_list(request: Request, db: AsyncDBSession) -> TaxiiCollections:
    """Collections readable by the bearer API key (its workspace)."""
    return await svc.taxii_collections(request, db)


@taxii_router.get("/api/collections/{workspace_id}/", responses=_TAXII_RESPONSES)
async def taxii_collection_get(role: WorkspaceRole, db: AsyncDBSession) -> TaxiiCollection:
    return await IocService(db, role).taxii_collection()


@taxii_router.get("/api/collections/{workspace_id}/objects/", responses=_TAXII_RESPONSES)
async def taxii_objects_list(
    role: WorkspaceRole,
    db: AsyncDBSession,
    response: Response,
    added_after: Annotated[datetime | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    next: Annotated[str | None, Query()] = None,
    match_type: Annotated[list[str] | None, Query(alias="match[type]")] = None,
    match_id: Annotated[list[str] | None, Query(alias="match[id]")] = None,
) -> TaxiiEnvelope:
    """STIX objects of the workspace's IOCs/agents. Headers `X-TAXII-Date-Added-First/Last`."""
    return await IocService(db, role).taxii_objects(
        response,
        added_after=added_after,
        limit=limit,
        next_cursor=next,
        match_type=match_type,
        match_id=match_id,
    )
