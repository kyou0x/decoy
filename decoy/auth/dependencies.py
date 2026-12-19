# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Typed auth dependencies. Routes use these types, never ad hoc checks.

- `CurrentUser`: logged-in user (JWT cookie `decoy_session` or `Authorization: Bearer <jwt>`).
- `WorkspaceRole`: caller may read the path `workspace_id` (user membership or API key).
- `WorkspaceEditor`: same, with write permission (owner/admin/analyst, API keys).
- `WorkspaceAdmin`: same, with admin permission (owner/admin users only).
- `SensorIdentity`: sensor authenticated by `Bearer ds_...`; POST bodies must carry a valid
  `X-Decoy-Signature: sha256=<hmac(token, body)>`.
"""

import base64
import binascii
import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select, update

from decoy import config
from decoy.auth.security import (
    API_KEY_PREFIX,
    SENSOR_TOKEN_PREFIX,
    SIGNATURE_HEADER,
    decode_access_token,
    sha256_hex,
    verify_signature,
)
from decoy.auth.types import API_KEY_MEMBER_ROLE, Role
from decoy.contexts import ctx_role
from decoy.db.engine import AsyncDBSession
from decoy.db.enums import ActorType, MemberRole
from decoy.db.models import ApiKey, Membership, Sensor, User, Workspace

_UNAUTHORIZED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Not authenticated",
    headers={"WWW-Authenticate": "Bearer"},
)
_FORBIDDEN = HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")
_NOT_FOUND = HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Workspace not found")


def _bearer(request: Request) -> str | None:
    header = request.headers.get("Authorization")
    if header and header.lower().startswith("bearer "):
        return header[7:].strip() or None
    return None


def api_key_token(request: Request) -> str | None:
    """A `dk_` key from `Authorization: Bearer`, or the password of `Basic` auth (firewalls
    and TAXII clients that only speak Basic; the username is ignored)."""
    token = _bearer(request)
    if token and token.startswith(API_KEY_PREFIX):
        return token
    header = request.headers.get("Authorization") or ""
    if header.lower().startswith("basic "):
        try:
            # Only the password slot is read, and only a random `dk_` API key is accepted
            # there (hashed with SHA-256 like any API key); user passwords never come here.
            _, _, key = base64.b64decode(header[6:].strip()).decode().partition(":")
        except (binascii.Error, UnicodeDecodeError):
            return None
        if key.startswith(API_KEY_PREFIX):
            return key
    return None


def _user_token(request: Request) -> str | None:
    token = _bearer(request)
    if token and not token.startswith((API_KEY_PREFIX, SENSOR_TOKEN_PREFIX)):
        return token
    return request.cookies.get(config.DECOY__SESSION_COOKIE_NAME)


async def _load_user(request: Request, session: AsyncDBSession) -> User | None:
    token = _user_token(request)
    if not token:
        return None
    claims = decode_access_token(token)
    if claims is None:
        return None
    return await session.get(User, claims.user_id)


async def get_current_user(request: Request, session: AsyncDBSession) -> User:
    user = await _load_user(request, session)
    if user is None:
        raise _UNAUTHORIZED
    return user


async def get_optional_user(request: Request, session: AsyncDBSession) -> User | None:
    return await _load_user(request, session)


async def _api_key_role(token: str, workspace_id: uuid.UUID, session: AsyncDBSession) -> Role:
    api_key = await session.scalar(select(ApiKey).where(ApiKey.hashed_key == sha256_hex(token)))
    if api_key is None or api_key.revoked_at is not None:
        raise _UNAUTHORIZED
    if api_key.workspace_id != workspace_id:
        raise _FORBIDDEN
    workspace = await session.get(Workspace, workspace_id)
    if workspace is None:
        raise _NOT_FOUND
    await session.execute(
        update(ApiKey).where(ApiKey.id == api_key.id).values(last_used_at=datetime.now(UTC))
    )
    await session.commit()
    return Role(
        type=ActorType.API_KEY,
        api_key_id=api_key.id,
        organization_id=workspace.organization_id,
        workspace_id=workspace_id,
        member_role=API_KEY_MEMBER_ROLE,
    )


async def get_workspace_role(
    workspace_id: uuid.UUID, request: Request, session: AsyncDBSession
) -> Role:
    """Resolve the caller's role on the path workspace (`workspace_id` path param)."""
    if token := api_key_token(request):
        role = await _api_key_role(token, workspace_id, session)
    else:
        user = await _load_user(request, session)
        if user is None:
            raise _UNAUTHORIZED
        workspace = await session.get(Workspace, workspace_id)
        if workspace is None:
            raise _NOT_FOUND
        member_role: MemberRole | None = await session.scalar(
            select(Membership.role).where(
                Membership.user_id == user.id,
                Membership.organization_id == workspace.organization_id,
            )
        )
        if member_role is None and not user.is_superuser:
            raise _NOT_FOUND
        role = Role(
            type=ActorType.USER,
            user_id=user.id,
            organization_id=workspace.organization_id,
            workspace_id=workspace_id,
            member_role=member_role or MemberRole.OWNER,
            is_superuser=user.is_superuser,
        )
    ctx_role.set(role)
    return role


async def get_workspace_editor(role: Annotated[Role, Depends(get_workspace_role)]) -> Role:
    if not role.can_write:
        raise _FORBIDDEN
    return role


async def get_workspace_admin(role: Annotated[Role, Depends(get_workspace_role)]) -> Role:
    if role.type is not ActorType.USER or not role.is_admin:
        raise _FORBIDDEN
    return role


async def get_sensor_identity(request: Request, session: AsyncDBSession) -> Sensor:
    token = _bearer(request)
    if not token or not token.startswith(SENSOR_TOKEN_PREFIX):
        raise _UNAUTHORIZED
    sensor = await session.scalar(select(Sensor).where(Sensor.hashed_token == sha256_hex(token)))
    if sensor is None:
        raise _UNAUTHORIZED
    if request.method in {"POST", "PUT", "PATCH"}:
        body = await request.body()
        if not verify_signature(token, body, request.headers.get(SIGNATURE_HEADER)):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid signature"
            )
    ctx_role.set(Role(type=ActorType.SENSOR, sensor_id=sensor.id, workspace_id=sensor.workspace_id))
    return sensor


CurrentUser = Annotated[User, Depends(get_current_user)]
OptionalUser = Annotated[User | None, Depends(get_optional_user)]
WorkspaceRole = Annotated[Role, Depends(get_workspace_role)]
WorkspaceEditor = Annotated[Role, Depends(get_workspace_editor)]
WorkspaceAdmin = Annotated[Role, Depends(get_workspace_admin)]
SensorIdentity = Annotated[Sensor, Depends(get_sensor_identity)]
