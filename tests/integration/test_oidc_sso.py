# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""OpenID Connect sign-in against a fake IdP (in-process) and a real Postgres."""

import base64
import hashlib
import json
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from decoy import config
from decoy.api.app import create_app
from decoy.auth import oidc
from decoy.db.engine import get_async_session
from decoy.db.enums import MemberRole
from decoy.db.models import Membership, Organization, User

pytestmark = pytest.mark.anyio

ISSUER = "https://idp.example.com"
CLIENT_ID = "decoy-test"
APP = "http://app.example.com"
PREFIX = "/api/v1/auth/oidc"


class FakeIdp:
    """Discovery, JWKS and token endpoints; checks PKCE and the client secret."""

    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "k1"
        self.claims: dict[str, Any] = {}
        self.challenge = ""
        self.nonce = ""
        self.id_token_override: str | None = None
        self.requested: list[str] = []

    def jwks(self) -> dict[str, Any]:
        jwk = json.loads(RSAAlgorithm.to_jwk(self.key.public_key()))
        return {"keys": [{**jwk, "kid": self.kid, "alg": "RS256", "use": "sig"}]}

    def id_token(self, **overrides: Any) -> str:
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": "idp-user-1",
            "iat": now,
            "exp": now + 300,
            "nonce": self.nonce,
            "email": "ana@example.com",
            "email_verified": True,
            "name": "Ana",
            "groups": ["decoy-admins"],
            **self.claims,
            **overrides,
        }
        return jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": self.kid})

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.requested.append(f"{request.url.host}{path}")
        if path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/authorize",
                    "token_endpoint": f"{ISSUER}/token",
                    "jwks_uri": f"{ISSUER}/jwks",
                    "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                },
            )
        if path == "/jwks":
            return httpx.Response(200, json=self.jwks())
        if path == "/token":
            form = parse_qs(request.content.decode())
            verifier = form["code_verifier"][0]
            digest = hashlib.sha256(verifier.encode()).digest()
            challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
            expected_auth = "Basic " + base64.b64encode(f"{CLIENT_ID}:s3cret".encode()).decode()
            if challenge != self.challenge or request.headers.get("authorization") != expected_auth:
                return httpx.Response(400, json={"error": "invalid_grant"})
            return httpx.Response(
                200,
                json={"id_token": self.id_token_override or self.id_token(), "access_token": "at"},
            )
        return httpx.Response(404)


@pytest.fixture
async def org(db: AsyncSession) -> Organization:
    o = Organization(name="Example", slug=f"example-{uuid.uuid4().hex[:6]}")
    db.add(o)
    await db.commit()
    return o


@pytest.fixture
async def sso(
    monkeypatch: pytest.MonkeyPatch, db_url: str, org: Organization
) -> AsyncIterator[tuple[httpx.AsyncClient, FakeIdp]]:
    monkeypatch.setenv("DECOY__JWT_SECRET", "test-secret-not-used-elsewhere-0123456789")
    monkeypatch.setenv("DECOY__OIDC_CLIENT_SECRET", "s3cret")
    for name, value in {
        "DECOY__OIDC_ISSUER": ISSUER,
        "DECOY__OIDC_CLIENT_ID": CLIENT_ID,
        "DECOY__OIDC_REDIRECT_URI": "http://api.example.com/api/v1/auth/oidc/callback",
        "DECOY__SSO_DEFAULT_ORG": org.slug,
        "DECOY__SSO_ROLE_MAP": ["decoy-admins=admin", "decoy-owners=owner"],
        "DECOY__SSO_ALLOWED_DOMAINS": ["example.com"],
        "DECOY__APP_URL": APP,
    }.items():
        monkeypatch.setattr(config, name, value)
    idp = FakeIdp()
    idp_http = httpx.AsyncClient(transport=httpx.MockTransport(idp.handler))
    monkeypatch.setattr(oidc, "_client", oidc.OidcClient(http=idp_http))

    engine = create_async_engine(db_url)
    maker = async_sessionmaker(engine, expire_on_commit=False)

    async def session() -> AsyncIterator[AsyncSession]:
        async with maker() as s:
            yield s

    app = create_app()
    app.dependency_overrides[get_async_session] = session
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://api.example.com"
    ) as client:
        yield client, idp
    await idp_http.aclose()
    await engine.dispose()


async def _start(client: httpx.AsyncClient, idp: FakeIdp, next_path: str = "/workspaces") -> str:
    r = await client.get(f"{PREFIX}/login", params={"next": next_path})
    assert r.status_code == 303
    location = urlparse(r.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == f"{ISSUER}/authorize"
    q = {k: v[0] for k, v in parse_qs(location.query).items()}
    assert q["code_challenge_method"] == "S256" and q["client_id"] == CLIENT_ID
    idp.challenge, idp.nonce = q["code_challenge"], q["nonce"]
    return q["state"]


async def _finish(client: httpx.AsyncClient, state: str) -> httpx.Response:
    return await client.get(f"{PREFIX}/callback", params={"code": "c0de", "state": state})


async def test_first_sign_in_provisions_user_with_mapped_role(
    sso: tuple[httpx.AsyncClient, FakeIdp], db: AsyncSession, org: Organization
) -> None:
    client, idp = sso
    r = await _finish(client, await _start(client, idp))

    assert r.status_code == 303 and r.headers["location"] == f"{APP}/workspaces"
    assert config.DECOY__SESSION_COOKIE_NAME in r.cookies
    me = await client.get("/api/v1/auth/me")
    assert me.status_code == 200 and me.json()["user"]["email"] == "ana@example.com"
    user = await db.scalar(select(User).where(User.email == "ana@example.com"))
    assert user is not None and (user.sso_issuer, user.sso_subject) == (ISSUER, "idp-user-1")
    membership = await db.scalar(
        select(Membership).where(
            Membership.user_id == user.id, Membership.organization_id == org.id
        )
    )
    assert membership is not None and membership.role == MemberRole.ADMIN


async def test_owner_is_never_granted_and_groups_resync(
    sso: tuple[httpx.AsyncClient, FakeIdp], db: AsyncSession
) -> None:
    client, idp = sso
    idp.claims = {"groups": ["decoy-owners"]}
    assert (await _finish(client, await _start(client, idp))).status_code == 303
    idp.claims = {"groups": []}
    assert (await _finish(client, await _start(client, idp))).status_code == 303
    roles = (await db.scalars(select(Membership.role))).all()
    assert roles == [MemberRole.VIEWER]


async def test_existing_local_account_is_linked_by_verified_email(
    sso: tuple[httpx.AsyncClient, FakeIdp], db: AsyncSession
) -> None:
    client, idp = sso
    db.add(User(email="ana@example.com", hashed_password="x", name="Ana"))
    await db.commit()
    assert (await _finish(client, await _start(client, idp))).headers["location"].startswith(APP)
    # A different IdP subject claiming the same email is refused.
    idp.claims = {"sub": "someone-else"}
    r = await _finish(client, await _start(client, idp))
    assert r.headers["location"] == f"{APP}/sign-in?error=sso"


@pytest.mark.parametrize(
    "case",
    ["state", "nonce", "unverified", "domain", "foreign-key", "hs256", "expired", "audience"],
)
async def test_sign_in_is_refused(sso: tuple[httpx.AsyncClient, FakeIdp], case: str) -> None:
    client, idp = sso
    state = await _start(client, idp)
    if case == "state":
        state = "forged"
    elif case == "nonce":
        idp.claims = {"nonce": "replayed"}
    elif case == "unverified":
        idp.claims = {"email_verified": False}
    elif case == "domain":
        idp.claims = {"email": "ana@evil.example.net"}
    elif case == "foreign-key":
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        claims = jwt.decode(idp.id_token(), options={"verify_signature": False})
        idp.id_token_override = jwt.encode(claims, other, algorithm="RS256", headers={"kid": "k1"})
    elif case == "hs256":
        claims = jwt.decode(idp.id_token(), options={"verify_signature": False})
        idp.id_token_override = jwt.encode(claims, CLIENT_ID, algorithm="HS256")
    elif case == "expired":
        idp.claims = {"exp": int(time.time()) - 600, "iat": int(time.time()) - 900}
    elif case == "audience":
        idp.claims = {"aud": "another-client"}

    r = await _finish(client, state)

    assert r.status_code == 303 and r.headers["location"] == f"{APP}/sign-in?error=sso"
    assert config.DECOY__SESSION_COOKIE_NAME not in r.cookies


async def test_open_redirect_is_blocked(sso: tuple[httpx.AsyncClient, FakeIdp]) -> None:
    client, idp = sso
    r = await _finish(client, await _start(client, idp, next_path="//evil.example.net/x"))
    assert r.headers["location"] == f"{APP}/"


async def test_discovery_from_internal_address(
    sso: tuple[httpx.AsyncClient, FakeIdp], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The API may fetch discovery from an in-cluster address; the issuer must still match."""
    monkeypatch.setattr(
        config,
        "DECOY__OIDC_DISCOVERY_URL",
        "http://idp.internal:8080/.well-known/openid-configuration",
    )
    client, idp = sso
    r = await _finish(client, await _start(client, idp))
    assert r.headers["location"] == f"{APP}/workspaces"
    assert idp.requested[0] == "idp.internal/.well-known/openid-configuration"


async def test_config_endpoint(sso: tuple[httpx.AsyncClient, FakeIdp]) -> None:
    client, _ = sso
    body = (await client.get("/api/v1/auth/sso/config")).json()
    assert body == {"providers": [{"kind": "oidc", "name": "SSO", "login_path": f"{PREFIX}/login"}]}
