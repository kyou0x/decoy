# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Shared single sign-on logic for OpenID Connect and SAML 2.0.

Both protocols end in `sign_in`: users are matched by IdP identity (`sso_issuer`,
`sso_subject`), linked by a verified email on their first SSO sign-in, or provisioned into
`DECOY__SSO_DEFAULT_ORG`. Roles in that organization come from IdP groups
(`DECOY__SSO_ROLE_MAP`); `owner` is never granted or removed by SSO.
"""

import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from fastapi import Response
from loguru import logger
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config
from decoy.audit.service import record
from decoy.auth.security import hash_password
from decoy.auth.types import Role
from decoy.db.enums import ActorType, MemberRole
from decoy.db.models import Membership, Organization, User

FLOW_TTL = timedelta(minutes=10)
SSO_ROLES = (MemberRole.VIEWER, MemberRole.ANALYST, MemberRole.ADMIN)
"""Roles SSO may grant, lowest first. `owner` is never granted by SSO."""


class SsoError(Exception):
    """Sign-in refused. The message is logged, never shown to the browser."""


@dataclass(frozen=True, slots=True)
class SsoIdentity:
    """What an IdP asserted about the user, after protocol verification."""

    method: str
    """`oidc` or `saml` (audit only)."""
    issuer: str
    subject: str
    email: str
    email_verified: bool
    name: str = ""
    groups: list[str] = field(default_factory=list)


def safe_next(path: str | None) -> str:
    """Only same-origin absolute paths; anything else returns to the app root."""
    if not path or not path.startswith("/") or path.startswith("//") or "\\" in path:
        return "/"
    return path


def encode_flow(audience: str, claims: dict[str, Any]) -> str:
    """Signed, short-lived flow state for a browser round trip through the IdP."""
    return jwt.encode(
        {"aud": audience, "exp": datetime.now(UTC) + FLOW_TTL, **claims},
        config.jwt_secret(),
        algorithm="HS256",
    )


def decode_flow(audience: str, token: str | None) -> dict[str, Any]:
    if not token:
        raise SsoError("missing flow cookie")
    try:
        return jwt.decode(token, config.jwt_secret(), algorithms=["HS256"], audience=audience)
    except jwt.PyJWTError as exc:
        raise SsoError(f"invalid flow cookie: {exc}") from exc


def set_flow_cookie(response: Response, name: str, value: str, *, cross_site_post: bool) -> None:
    """`httpOnly` flow cookie. SAML posts back cross-site, which needs `SameSite=None`
    (only valid with `Secure`); without TLS it stays `Lax` (same-site IdPs only)."""
    same_site = "none" if cross_site_post and config.DECOY__COOKIE_SECURE else "lax"
    response.set_cookie(
        name,
        value,
        max_age=int(FLOW_TTL.total_seconds()),
        httponly=True,
        secure=config.DECOY__COOKIE_SECURE,
        samesite=same_site,
        path="/",
    )


def mapped_role(groups: list[str]) -> MemberRole:
    """Highest role from `DECOY__SSO_ROLE_MAP` for the user's groups, else the default role."""
    try:
        default = MemberRole(config.DECOY__SSO_DEFAULT_ROLE)
    except ValueError:
        default = MemberRole.VIEWER
    if default not in SSO_ROLES:
        default = MemberRole.VIEWER
    names = set(groups)
    best = default
    for pair in config.DECOY__SSO_ROLE_MAP:
        group, _, role = pair.partition("=")
        try:
            candidate = MemberRole(role.strip())
        except ValueError:
            continue
        if (
            group.strip() in names
            and candidate in SSO_ROLES
            and SSO_ROLES.index(candidate) > SSO_ROLES.index(best)
        ):
            best = candidate
    return best


async def sign_in(db: AsyncSession, ident: SsoIdentity) -> User:
    """Find, link or provision the user for a verified IdP assertion."""
    email = ident.email.strip().lower()
    if not email or not ident.email_verified:
        raise SsoError("IdP did not assert a verified email")
    domain = email.rpartition("@")[2]
    if config.DECOY__SSO_ALLOWED_DOMAINS and domain not in config.DECOY__SSO_ALLOWED_DOMAINS:
        raise SsoError(f"email domain {domain!r} is not allowed")

    user = await db.scalar(
        select(User).where(User.sso_issuer == ident.issuer, User.sso_subject == ident.subject)
    )
    action = f"user.{ident.method}_login"
    if user is None:
        user = await db.scalar(select(User).where(User.email == email))
        if user is not None:
            if user.sso_subject is not None:
                raise SsoError("email is linked to a different IdP identity")
            user.sso_issuer, user.sso_subject = ident.issuer, ident.subject
            action = f"user.{ident.method}_link"
    org = (
        await db.scalar(
            select(Organization).where(Organization.slug == config.DECOY__SSO_DEFAULT_ORG)
        )
        if config.DECOY__SSO_DEFAULT_ORG
        else None
    )
    if user is None:
        if org is None:
            raise SsoError("no account for this identity and no DECOY__SSO_DEFAULT_ORG")
        user = User(
            email=email,
            # SSO-only account: a random password nobody knows.
            hashed_password=hash_password(secrets.token_urlsafe(32)),
            name=(ident.name or email.partition("@")[0])[:255],
            sso_issuer=ident.issuer,
            sso_subject=ident.subject,
        )
        db.add(user)
        await db.flush()
        action = f"user.{ident.method}_provision"
    if org is not None:
        role = mapped_role(ident.groups)
        membership = await db.scalar(
            select(Membership).where(
                Membership.user_id == user.id, Membership.organization_id == org.id
            )
        )
        if membership is None:
            db.add(Membership(user_id=user.id, organization_id=org.id, role=role))
        elif config.DECOY__SSO_ROLE_MAP and membership.role != MemberRole.OWNER:
            membership.role = role  # the IdP groups are the source of truth
    user.last_login_at = func.now()  # type: ignore[assignment]
    await record(
        db,
        Role(type=ActorType.USER, user_id=user.id, organization_id=org.id if org else None),
        action,
        "user",
        user.id,
        organization_id=org.id if org else None,
        meta={"issuer": ident.issuer},
    )
    await db.commit()
    await db.refresh(user)
    logger.info("SSO sign-in for user {} ({})", user.id, action)
    return user
