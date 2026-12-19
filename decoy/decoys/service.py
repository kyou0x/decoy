# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Decoy service: CRUD, material generation, rotation, artifacts."""

import uuid

from fastapi import HTTPException, status
from pydantic import ValidationError
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError

from decoy import crypto
from decoy.audit.service import record
from decoy.db.enums import DECOY_TYPE_CATEGORY, DecoyCategory, DecoyStatus, DecoyType
from decoy.db.models import Decoy, Sensor
from decoy.decoys.generators import GENERATORS, DecoyDraft, GeneratedMaterial, GeneratorContext
from decoy.decoys.generators.base import new_canary_id
from decoy.decoys.schemas import DecoyCreate, DecoyRead, DecoyUpdate, DecoyWithSecret
from decoy.decoys.types import DecoyArtifact, DecoySecretMaterial
from decoy.dns.service import workspace_zone
from decoy.pagination import CursorPage, CursorParams
from decoy.paging import paginate
from decoy.service import BaseWorkspaceService


def _validate_config(decoy_type: DecoyType, raw: dict) -> object:
    model = GENERATORS[decoy_type].config_model
    try:
        return model.model_validate(raw)
    except ValidationError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=exc.errors(include_url=False, include_context=False),
        ) from exc


def _apply_material(decoy: Decoy, mat: GeneratedMaterial) -> None:
    decoy.token_public = mat.public.model_dump(mode="json")
    decoy.token_secret_hash = mat.token_secret_hash
    decoy.token_secret_encrypted = crypto.encrypt(mat.secret.model_dump_json(exclude_none=True))


def load_secret(decoy: Decoy) -> DecoySecretMaterial:
    if not decoy.token_secret_encrypted:
        return DecoySecretMaterial()
    return DecoySecretMaterial.model_validate_json(crypto.decrypt(decoy.token_secret_encrypted))


class DecoyService(BaseWorkspaceService):
    service_name = "decoys"

    def __init__(self, session, role) -> None:
        super().__init__(session, role)
        self._ctx: GeneratorContext | None = None

    async def ctx(self) -> GeneratorContext:
        """Public endpoints plus the workspace's DNS zone (loaded once per service)."""
        if self._ctx is None:
            self._ctx = GeneratorContext(
                dns_zone=await workspace_zone(self.session, self.workspace_id)
            )
        return self._ctx

    async def _get_row(self, decoy_id: uuid.UUID) -> Decoy:
        row = await self.session.scalar(
            select(Decoy).where(Decoy.id == decoy_id, Decoy.workspace_id == self.workspace_id)
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Decoy not found")
        return row

    async def _check_sensor(self, sensor_id: uuid.UUID | None) -> None:
        if sensor_id is None:
            return
        found = await self.session.scalar(
            select(Sensor.id).where(
                Sensor.id == sensor_id, Sensor.workspace_id == self.workspace_id
            )
        )
        if found is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Sensor not found")

    async def list(
        self,
        params: CursorParams,
        type: DecoyType | None,
        category: DecoyCategory | None,
        st: DecoyStatus | None,
        q: str | None,
    ) -> CursorPage[DecoyRead]:
        stmt = select(Decoy).where(Decoy.workspace_id == self.workspace_id)
        if type:
            stmt = stmt.where(Decoy.type == type)
        if category:
            stmt = stmt.where(Decoy.category == category)
        if st:
            stmt = stmt.where(Decoy.status == st)
        if q:
            like = f"%{q}%"
            stmt = stmt.where(or_(Decoy.name.ilike(like), Decoy.placement.ilike(like)))
        rows, nxt = await paginate(
            self.session, stmt, ts_col=Decoy.created_at, id_col=Decoy.id, params=params
        )
        return CursorPage(items=[DecoyRead.model_validate(r) for r in rows], next_cursor=nxt)

    async def get(self, decoy_id: uuid.UUID) -> DecoyRead:
        return DecoyRead.model_validate(await self._get_row(decoy_id))

    async def create(self, params: DecoyCreate) -> DecoyWithSecret:
        if params.status not in (DecoyStatus.DRAFT, DecoyStatus.ACTIVE):
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY, "status must be draft or active"
            )
        await self._check_sensor(params.sensor_id)
        cfg = _validate_config(params.type, params.config)
        gen = GENERATORS[params.type]
        ctx = await self.ctx()
        for _ in range(5):
            canary = new_canary_id()
            mat = gen.generate(
                DecoyDraft(
                    name=params.name,
                    type=params.type,
                    config=cfg,  # type: ignore[arg-type]
                    canary_id=canary,
                    placement=params.placement,
                ),
                ctx,
            )
            row = Decoy(
                workspace_id=self.workspace_id,
                sensor_id=params.sensor_id,
                name=params.name,
                type=params.type,
                category=DECOY_TYPE_CATEGORY[params.type],
                status=params.status,
                placement=params.placement,
                tags=params.tags,
                config=cfg.model_dump(mode="json"),  # type: ignore[attr-defined]
                canary_id=canary,
            )
            _apply_material(row, mat)
            self.session.add(row)
            try:
                await self.session.flush()
                break
            except IntegrityError:
                await self.session.rollback()
        else:
            raise HTTPException(
                status.HTTP_500_INTERNAL_SERVER_ERROR, "Could not allocate canary id"
            )
        await record(
            self.session, self.role, "decoy.create", "decoy", row.id, meta={"type": row.type.value}
        )
        await self.session.commit()
        await self.session.refresh(row)
        return self._with_secret(row, mat.secret, ctx)

    def _with_secret(
        self, row: Decoy, secret: DecoySecretMaterial, ctx: GeneratorContext
    ) -> DecoyWithSecret:
        return DecoyWithSecret(
            decoy=DecoyRead.model_validate(row),
            secret=secret,
            artifact=GENERATORS[row.type].artifact(row, ctx, secret),
        )

    async def update(self, decoy_id: uuid.UUID, params: DecoyUpdate) -> DecoyRead:
        row = await self._get_row(decoy_id)
        fields = params.model_fields_set
        if "name" in fields and params.name is not None:
            row.name = params.name
        if "status" in fields and params.status is not None:
            row.status = params.status
        if "placement" in fields:
            row.placement = params.placement
        if "tags" in fields and params.tags is not None:
            row.tags = params.tags
        if "sensor_id" in fields:
            await self._check_sensor(params.sensor_id)
            row.sensor_id = params.sensor_id
        if "config" in fields and params.config is not None:
            row.config = _validate_config(row.type, params.config).model_dump(mode="json")  # type: ignore[attr-defined]
        await record(self.session, self.role, "decoy.update", "decoy", row.id)
        await self.session.commit()
        await self.session.refresh(row)
        return DecoyRead.model_validate(row)

    async def rotate(self, decoy_id: uuid.UUID) -> DecoyWithSecret:
        row = await self._get_row(decoy_id)
        cfg = _validate_config(row.type, row.config)
        ctx = await self.ctx()
        mat = GENERATORS[row.type].generate(
            DecoyDraft(
                name=row.name,
                type=row.type,
                config=cfg,  # type: ignore[arg-type]
                canary_id=row.canary_id,
                placement=row.placement,
            ),
            ctx,
        )
        _apply_material(row, mat)
        await record(self.session, self.role, "decoy.rotate", "decoy", row.id)
        await self.session.commit()
        await self.session.refresh(row)
        return self._with_secret(row, mat.secret, ctx)

    async def artifact(self, decoy_id: uuid.UUID) -> DecoyArtifact:
        row = await self._get_row(decoy_id)
        return GENERATORS[row.type].artifact(row, await self.ctx(), load_secret(row))
