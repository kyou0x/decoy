# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Privacy settings, read-time pseudonymization and data subject erasure (docs/privacy.md)."""

import logging
import uuid
from typing import Any

from fastapi import HTTPException, status
from pydantic import BaseModel
from sqlalchemy import ARRAY, String, cast, delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config
from decoy.analytics.clickhouse import get_telemetry_maintenance
from decoy.audit.service import record
from decoy.auth.types import Role
from decoy.db.enums import IocType
from decoy.db.models import Alert, Event, HandoffCredential, Ioc, Operation, Session, Workspace
from decoy.privacy.pseudonym import Pseudonymizer, canonical_ip, networks, pseudonym
from decoy.privacy.schemas import ErasureRequest, ErasureResult
from decoy.privacy.types import (
    ErasureSubjectKind,
    PrivacySettings,
    PseudonymizeMode,
    TelemetryErasure,
)
from decoy.service import BaseWorkspaceService

ERASED = "erased"
"""Replaces a source address in rows that must survive an erasure (handoff credentials)."""

log = logging.getLogger(__name__)


async def load_settings(db: AsyncSession, workspace_id: uuid.UUID) -> PrivacySettings:
    raw = await db.scalar(select(Workspace.privacy_settings).where(Workspace.id == workspace_id))
    return PrivacySettings.model_validate(raw or {})


def pseudonymizer(workspace_id: uuid.UUID, settings: PrivacySettings) -> Pseudonymizer:
    return Pseudonymizer(config.pseudonym_key(), workspace_id, networks(settings.internal_cidrs))


async def ingest_view(db: AsyncSession, workspace_id: uuid.UUID) -> Pseudonymizer | None:
    """Pseudonymizer applied before storage (`ingest` mode), or None."""
    settings = await load_settings(db, workspace_id)
    if settings.pseudonymize is not PseudonymizeMode.INGEST or not settings.internal_cidrs:
        return None
    return pseudonymizer(workspace_id, settings)


async def export_view(db: AsyncSession, workspace_id: uuid.UUID) -> Pseudonymizer | None:
    """Pseudonymizer for operator exports (`decoy-dataset`), or None when the workspace
    does not pseudonymize. Exports leave Decoy, so they follow the non-admin view."""
    settings = await load_settings(db, workspace_id)
    if settings.pseudonymize is PseudonymizeMode.OFF or not settings.internal_cidrs:
        return None
    return pseudonymizer(workspace_id, settings)


async def read_view(db: AsyncSession, role: Role) -> Pseudonymizer | None:
    """Pseudonymizer for what this caller reads, or None: admins (and owners) see real
    values; everyone else (viewers, analysts, API keys) sees pseudonyms when the workspace
    pseudonymizes (`read` or `ingest` mode, which covers rows stored before the switch)."""
    if role.is_admin or role.workspace_id is None:
        return None
    settings = await load_settings(db, role.workspace_id)
    if settings.pseudonymize is PseudonymizeMode.OFF or not settings.internal_cidrs:
        return None
    return pseudonymizer(role.workspace_id, settings)


async def redact[M: BaseModel](db: AsyncSession, role: Role, model: M) -> M:
    """`model` as this caller may see it (unchanged unless pseudonymization applies)."""
    view = await read_view(db, role)
    if view is None:
        return model
    return type(model).model_validate(view.scrub(model.model_dump(mode="json", by_alias=True)))


async def redact_json(db: AsyncSession, role: Role, data: Any) -> Any:
    view = await read_view(db, role)
    return data if view is None else view.scrub(data)


async def redact_text(db: AsyncSession, role: Role, text: str) -> str:
    view = await read_view(db, role)
    return text if view is None else view.text(text)


class PrivacyService(BaseWorkspaceService):
    service_name = "privacy"

    async def _ws(self) -> Workspace:
        ws = await self.session.get(Workspace, self.workspace_id)
        if ws is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Workspace not found")
        return ws

    async def get_settings(self) -> PrivacySettings:
        return PrivacySettings.model_validate((await self._ws()).privacy_settings or {})

    async def put_settings(self, params: PrivacySettings) -> PrivacySettings:
        ws = await self._ws()
        before = PrivacySettings.model_validate(ws.privacy_settings or {})
        ws.privacy_settings = params.model_dump(mode="json")
        await record(
            self.session, self.role, "privacy_settings.update", "workspace", ws.id,
            meta={
                "pseudonymize": params.pseudonymize.value,
                "internal_cidrs": len(params.internal_cidrs),
                "standard": params.standard.model_dump(),
                "employee": params.employee.model_dump(),
                "legal_hold": params.legal_hold,
                "legal_hold_changed": params.legal_hold != before.legal_hold,
                "legal_hold_reason": params.legal_hold_reason,
            },
        )  # fmt: skip
        await self.session.commit()
        return params

    # --- Data subject erasure ------------------------------------------------

    def _subject(self, params: ErasureRequest) -> tuple[list[str], str]:
        """(values to match: as received and pseudonymized, the pseudonym)."""
        key = config.pseudonym_key()
        if params.kind is ErasureSubjectKind.IP:
            ip = canonical_ip(params.value)
            if ip is None:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Not an IP address")
            ref = pseudonym(key, self.workspace_id, "ip", ip)
            return [ip, ref], ref
        value = params.value.strip()
        ref = pseudonym(key, self.workspace_id, "user", value)
        return [value, ref], ref

    def _username_clause(self, values: list[str]) -> Any:
        return or_(
            Event.request["ssh"]["username"].astext.in_(values),
            Event.request["db"]["username"].astext.in_(values),
            Event.credential_used.in_(values),
            func.split_part(Event.credential_used, ":", 1).in_(values),
        )

    async def erase(self, params: ErasureRequest, *, dry_run: bool) -> ErasureResult:
        """Find (dry run) or delete everything about one internal identifier. Refused under
        a legal hold. Audited with the identifier's pseudonym, never its value."""
        ws = await self._ws()
        settings = PrivacySettings.model_validate(ws.privacy_settings or {})
        if settings.legal_hold and not dry_run:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "The workspace is under a legal hold; erasure is suspended",
            )
        values, ref = self._subject(params)
        out = ErasureResult(kind=params.kind, subject=ref, dry_run=dry_run)
        wid = self.workspace_id
        if params.kind is ErasureSubjectKind.IP:
            arr = cast(values, ARRAY(String(64)))
            session_ids = list(
                await self.session.scalars(
                    select(Session.id).where(
                        Session.workspace_id == wid, Session.src_ips.op("&&")(arr)
                    )
                )
            )
            event_where = (
                Event.workspace_id == wid,
                or_(Event.src_ip.in_(values), Event.session_id.in_(session_ids)),
            )
            alert_where = (Alert.workspace_id == wid, Alert.session_id.in_(session_ids))
            ioc_where = (
                Ioc.workspace_id == wid,
                Ioc.type.in_([IocType.IPV4, IocType.IPV6]),
                Ioc.value.in_(values),
            )
            handoff_where = (
                HandoffCredential.workspace_id == wid,
                HandoffCredential.src_ip.in_(values),
            )
            op_where = (Operation.workspace_id == wid, Operation.src_ips.op("&&")(arr))
            out.events_deleted = await self._count(Event.id, *event_where)
            out.sessions_deleted = len(session_ids)
            out.alerts_deleted = await self._count(Alert.id, *alert_where)
            out.iocs_deleted = await self._count(Ioc.id, *ioc_where)
            out.handoff_credentials_redacted = await self._count(
                HandoffCredential.id, *handoff_where
            )
            out.operations_redacted = await self._count(Operation.id, *op_where)
            if not dry_run:
                await self.session.execute(delete(Event).where(*event_where))
                await self.session.execute(delete(Alert).where(*alert_where))
                await self.session.execute(delete(Ioc).where(*ioc_where))
                await self.session.execute(
                    update(HandoffCredential).where(*handoff_where).values(src_ip=ERASED)
                )
                src_ips: Any = Operation.src_ips
                for v in values:
                    src_ips = func.array_remove(src_ips, v)
                await self.session.execute(
                    update(Operation).where(*op_where).values(src_ips=src_ips)
                )
                await self.session.execute(delete(Session).where(Session.id.in_(session_ids)))
        else:
            event_where = (Event.workspace_id == wid, self._username_clause(values))
            touched = list(
                await self.session.scalars(
                    select(Event.session_id)
                    .where(*event_where, Event.session_id.is_not(None))
                    .distinct()
                )
            )
            out.events_deleted = await self._count(Event.id, *event_where)
            out.sessions_redacted = len(touched)
            if not dry_run:
                await self.session.execute(delete(Event).where(*event_where))
                await self.session.execute(
                    update(Session)
                    .where(Session.workspace_id == wid, Session.id.in_(touched))
                    .values(
                        narrative=None,
                        narrative_model=None,
                        narrative_details=None,
                        narrative_generated_at=None,
                    )
                )
        out.telemetry = await self._erase_telemetry(params, values[0], dry_run=dry_run)
        if not dry_run:
            await record(
                self.session, self.role, "privacy.erase", "workspace", wid,
                meta=out.model_dump(mode="json", exclude={"dry_run"}),
            )  # fmt: skip
            await self.session.commit()
        return out

    async def _erase_telemetry(
        self, params: ErasureRequest, value: str, *, dry_run: bool
    ) -> TelemetryErasure:
        """Delete the identifier from the analytics plane when it is configured. The
        telemetry holds raw values only (Vector never sees pseudonyms)."""
        maintenance = get_telemetry_maintenance()
        if maintenance is None:
            return TelemetryErasure.NOT_CONFIGURED
        if dry_run:
            return TelemetryErasure.PENDING
        try:
            if params.kind is ErasureSubjectKind.IP:
                await maintenance.delete_by_ip(value)
            else:
                await maintenance.delete_by_username(value)
        except Exception:  # the Postgres erasure stands; the result reports the failure
            log.exception("telemetry erasure failed in workspace %s", self.workspace_id)
            return TelemetryErasure.FAILED
        return TelemetryErasure.DELETED

    async def _count(self, col: Any, *where: Any) -> int:
        return int(await self.session.scalar(select(func.count(col)).where(*where)) or 0)
