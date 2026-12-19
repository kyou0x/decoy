"""OpenID Connect single sign-on: authorization code flow with PKCE, state and nonce.

The browser goes `/auth/oidc/login` → IdP → `/auth/oidc/callback`. The flow state (state,
nonce, PKCE verifier, return path) lives in a short-lived signed cookie, so the API stays
stateless. The ID token is verified against the IdP's JWKS (asymmetric algorithms only),
issuer, audience, expiry and nonce. Users are matched by the IdP identity (`iss`, `sub`),
linked by verified email on their first SSO sign-in, or provisioned into
`DECOY__OIDC_DEFAULT_ORG` when that is set.
"""

import base64
import hashlib
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote, urlencode

import httpx
import jwt
from loguru import logger
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config
from decoy.audit.service import record
from decoy.auth.security import hash_password
from decoy.auth.types import Role
from decoy.db.enums import ActorType, MemberRole
from decoy.db.models import Membership, Organization, User

FLOW_COOKIE = "decoy_oidc"
FLOW_TTL = timedelta(minutes=10)
FLOW_AUDIENCE = "decoy-oidc-flow"
DISCOVERY_TTL_S = 3600.0
ALLOWED_ALGS = frozenset(
    {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
)
"""Asymmetric only: `none` and HMAC (`HS*`, keyed with the public client id) are rejected."""
SSO_ROLES = (MemberRole.VIEWER, MemberRole.ANALYST, MemberRole.ADMIN)
"""Roles SSO may grant, lowest first. `owner` is never granted by SSO."""


class OidcError(Exception):
    """Sign-in refused. The message is logged, never shown to the browser."""


def enabled() -> bool:
    return bool(config.DECOY__OIDC_ISSUER and config.DECOY__OIDC_CLIENT_ID)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def pkce_challenge(verifier: str) -> str:
    """S256 code challenge of a PKCE verifier."""
    return _b64url(hashlib.sha256(verifier.encode()).digest())


def safe_next(path: str | None) -> str:
    """Only same-origin absolute paths; anything else returns to the app root."""
    if not path or not path.startswith("/") or path.startswith("//") or "\\" in path:
        return "/"
    return path


@dataclass(frozen=True, slots=True)
class FlowState:
    state: str
    nonce: str
    verifier: str
    next: str


def encode_flow(flow: FlowState) -> str:
    return jwt.encode(
        {
            "aud": FLOW_AUDIENCE,
            "exp": datetime.now(UTC) + FLOW_TTL,
            "state": flow.state,
            "nonce": flow.nonce,
            "verifier": flow.verifier,
            "next": flow.next,
        },
        config.jwt_secret(),
        algorithm="HS256",
    )


def decode_flow(token: str | None) -> FlowState:
    if not token:
        raise OidcError("missing flow cookie")
    try:
        c = jwt.decode(token, config.jwt_secret(), algorithms=["HS256"], audience=FLOW_AUDIENCE)
        return FlowState(c["state"], c["nonce"], c["verifier"], safe_next(c.get("next")))
    except (jwt.PyJWTError, KeyError) as exc:
        raise OidcError(f"invalid flow cookie: {exc}") from exc


@dataclass(frozen=True, slots=True)
class Provider:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    userinfo_endpoint: str | None
    token_auth_methods: tuple[str, ...]


class OidcClient:
    """Discovery, JWKS and token calls against the configured IdP (cached for an hour)."""

    def __init__(self, http: httpx.AsyncClient | None = None) -> None:
        self.http = http or httpx.AsyncClient(timeout=10.0, follow_redirects=False)
        self._provider: tuple[float, Provider] | None = None
        self._jwks: tuple[float, jwt.PyJWKSet] | None = None

    async def _get_json(self, url: str, **kw: Any) -> dict[str, Any]:
        r = await self.http.get(url, **kw)
        if r.status_code != 200:
            raise OidcError(f"GET {url} returned {r.status_code}")
        body = r.json()
        if not isinstance(body, dict):
            raise OidcError(f"GET {url} did not return an object")
        return body

    async def provider(self) -> Provider:
        if self._provider and time.monotonic() - self._provider[0] < DISCOVERY_TTL_S:
            return self._provider[1]
        d = await self._get_json(f"{config.DECOY__OIDC_ISSUER}/.well-known/openid-configuration")
        if d.get("issuer", "").rstrip("/") != config.DECOY__OIDC_ISSUER:
            raise OidcError("discovery issuer does not match DECOY__OIDC_ISSUER")
        try:
            p = Provider(
                issuer=d["issuer"],
                authorization_endpoint=d["authorization_endpoint"],
                token_endpoint=d["token_endpoint"],
                jwks_uri=d["jwks_uri"],
                userinfo_endpoint=d.get("userinfo_endpoint"),
                token_auth_methods=tuple(
                    d.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
                ),
            )
        except KeyError as exc:
            raise OidcError(f"discovery document lacks {exc}") from exc
        self._provider = (time.monotonic(), p)
        return p

    async def _jwk_set(self, refresh: bool = False) -> jwt.PyJWKSet:
        if not refresh and self._jwks and time.monotonic() - self._jwks[0] < DISCOVERY_TTL_S:
            return self._jwks[1]
        p = await self.provider()
        try:
            keys = jwt.PyJWKSet.from_dict(await self._get_json(p.jwks_uri))
        except jwt.PyJWTError as exc:
            raise OidcError(f"invalid JWKS: {exc}") from exc
        self._jwks = (time.monotonic(), keys)
        return keys

    async def _key(self, kid: str | None) -> jwt.PyJWK:
        for refresh in (False, True):  # unknown kid: the IdP may have rotated keys
            keys = await self._jwk_set(refresh)
            matches = [k for k in keys.keys if kid is None or k.key_id == kid]
            if len(matches) == 1 or (kid is not None and matches):
                return matches[0]
        raise OidcError(f"no signing key for kid {kid!r}")

    async def authorization_url(self, flow: FlowState) -> str:
        p = await self.provider()
        query = urlencode(
            {
                "response_type": "code",
                "client_id": config.DECOY__OIDC_CLIENT_ID,
                "redirect_uri": config.DECOY__OIDC_REDIRECT_URI,
                "scope": config.DECOY__OIDC_SCOPES,
                "state": flow.state,
                "nonce": flow.nonce,
                "code_challenge": pkce_challenge(flow.verifier),
                "code_challenge_method": "S256",
            }
        )
        sep = "&" if "?" in p.authorization_endpoint else "?"
        return f"{p.authorization_endpoint}{sep}{query}"

    async def exchange(self, code: str, verifier: str) -> dict[str, Any]:
        p = await self.provider()
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": config.DECOY__OIDC_REDIRECT_URI,
            "code_verifier": verifier,
            "client_id": config.DECOY__OIDC_CLIENT_ID,
        }
        headers: dict[str, str] = {}
        if secret := config.oidc_client_secret():
            if "client_secret_basic" in p.token_auth_methods:
                # RFC 6749 §2.3.1: form-encode id and secret before Basic encoding.
                pair = f"{quote(config.DECOY__OIDC_CLIENT_ID, safe='')}:{quote(secret, safe='')}"
                headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
            else:
                data["client_secret"] = secret
        r = await self.http.post(p.token_endpoint, data=data, headers=headers)
        if r.status_code != 200:
            raise OidcError(f"token endpoint returned {r.status_code}")
        tokens = r.json()
        if not isinstance(tokens, dict) or not tokens.get("id_token"):
            raise OidcError("token response has no id_token")
        return tokens

    async def verify_id_token(self, id_token: str, nonce: str) -> dict[str, Any]:
        p = await self.provider()
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError as exc:
            raise OidcError(f"malformed id_token: {exc}") from exc
        alg = header.get("alg")
        if alg not in ALLOWED_ALGS:
            raise OidcError(f"id_token algorithm {alg!r} not allowed")
        key = await self._key(header.get("kid"))
        try:
            claims = jwt.decode(
                id_token,
                key.key,
                algorithms=[alg],
                audience=config.DECOY__OIDC_CLIENT_ID,
                issuer=p.issuer,
                leeway=60,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise OidcError(f"id_token rejected: {exc}") from exc
        if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
            raise OidcError("nonce mismatch")
        aud = claims.get("aud")
        if (
            isinstance(aud, list)
            and len(aud) > 1
            and claims.get("azp") != config.DECOY__OIDC_CLIENT_ID
        ):
            raise OidcError("azp does not match the client id")
        return claims

    async def userinfo(self, access_token: str) -> dict[str, Any]:
        p = await self.provider()
        if not p.userinfo_endpoint:
            return {}
        return await self._get_json(
            p.userinfo_endpoint, headers={"Authorization": f"Bearer {access_token}"}
        )


_client: OidcClient | None = None


def get_oidc_client() -> OidcClient:
    global _client
    if _client is None:
        _client = OidcClient()
    return _client


def new_flow(next_path: str | None) -> FlowState:
    return FlowState(
        state=secrets.token_urlsafe(32),
        nonce=secrets.token_urlsafe(32),
        verifier=secrets.token_urlsafe(64),
        next=safe_next(next_path),
    )


def _verified(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.lower() == "true")


def mapped_role(groups: Any) -> MemberRole:
    """Highest role from `DECOY__OIDC_ROLE_MAP` for the user's groups, else the default role."""
    try:
        default = MemberRole(config.DECOY__OIDC_DEFAULT_ROLE)
    except ValueError:
        default = MemberRole.VIEWER
    if default not in SSO_ROLES:
        default = MemberRole.VIEWER
    names = {str(g) for g in groups} if isinstance(groups, list) else set()
    best = default
    for pair in config.DECOY__OIDC_ROLE_MAP:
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


async def sign_in(db: AsyncSession, claims: dict[str, Any]) -> User:
    """Find, link or provision the user for verified ID token (and userinfo) claims."""
    issuer, subject = str(claims["iss"]), str(claims["sub"])
    email = str(claims.get("email") or "").strip().lower()
    if not email or not _verified(claims.get("email_verified")):
        raise OidcError("IdP did not assert a verified email")
    domain = email.rpartition("@")[2]
    if config.DECOY__OIDC_ALLOWED_DOMAINS and domain not in config.DECOY__OIDC_ALLOWED_DOMAINS:
        raise OidcError(f"email domain {domain!r} is not allowed")

    user = await db.scalar(
        select(User).where(User.oidc_issuer == issuer, User.oidc_subject == subject)
    )
    action = "user.sso_login"
    if user is None:
        user = await db.scalar(select(User).where(User.email == email))
        if user is not None:
            if user.oidc_subject is not None:
                raise OidcError("email is linked to a different IdP identity")
            user.oidc_issuer, user.oidc_subject = issuer, subject
            action = "user.sso_link"
    org = (
        await db.scalar(
            select(Organization).where(Organization.slug == config.DECOY__OIDC_DEFAULT_ORG)
        )
        if config.DECOY__OIDC_DEFAULT_ORG
        else None
    )
    if user is None:
        if org is None:
            raise OidcError("no account for this identity and no DECOY__OIDC_DEFAULT_ORG")
        user = User(
            email=email,
            # SSO-only account: a random password nobody knows.
            hashed_password=hash_password(secrets.token_urlsafe(32)),
            name=str(claims.get("name") or email.partition("@")[0])[:255],
            oidc_issuer=issuer,
            oidc_subject=subject,
        )
        db.add(user)
        await db.flush()
        action = "user.sso_provision"
    if org is not None:
        role = mapped_role(claims.get(config.DECOY__OIDC_GROUPS_CLAIM))
        membership = await db.scalar(
            select(Membership).where(
                Membership.user_id == user.id, Membership.organization_id == org.id
            )
        )
        if membership is None:
            db.add(Membership(user_id=user.id, organization_id=org.id, role=role))
        elif config.DECOY__OIDC_ROLE_MAP and membership.role != MemberRole.OWNER:
            membership.role = role  # the IdP groups are the source of truth
    user.last_login_at = func.now()  # type: ignore[assignment]
    await record(
        db,
        Role(type=ActorType.USER, user_id=user.id, organization_id=org.id if org else None),
        action,
        "user",
        user.id,
        organization_id=org.id if org else None,
        meta={"issuer": issuer},
    )
    await db.commit()
    await db.refresh(user)
    logger.info("SSO sign-in for user {} ({})", user.id, action)
    return user
