# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""OpenID Connect single sign-on: authorization code flow with PKCE, state and nonce.

The browser goes `/auth/oidc/login` → IdP → `/auth/oidc/callback`. The flow state (state,
nonce, PKCE verifier, return path) lives in a short-lived signed cookie, so the API stays
stateless. The ID token is verified against the IdP's JWKS (asymmetric algorithms only),
issuer, audience, expiry and nonce; `decoy.auth.sso.sign_in` then matches the account.
"""

import base64
import hashlib
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode

import httpx
import jwt

from decoy import config
from decoy.auth.sso import SsoError, SsoIdentity, decode_flow, encode_flow, safe_next

FLOW_COOKIE = "decoy_oidc"
FLOW_AUDIENCE = "decoy-oidc-flow"
DISCOVERY_TTL_S = 3600.0
ALLOWED_ALGS = frozenset(
    {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
)
"""Asymmetric only: `none` and HMAC (`HS*`, keyed with the public client id) are rejected."""


class OidcError(SsoError):
    """OIDC sign-in refused."""


def enabled() -> bool:
    return bool(config.DECOY__OIDC_ISSUER and config.DECOY__OIDC_CLIENT_ID)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def pkce_challenge(verifier: str) -> str:
    """S256 code challenge of a PKCE verifier."""
    return _b64url(hashlib.sha256(verifier.encode()).digest())


@dataclass(frozen=True, slots=True)
class FlowState:
    state: str
    nonce: str
    verifier: str
    next: str


def encode_flow_state(flow: FlowState) -> str:
    return encode_flow(
        FLOW_AUDIENCE,
        {"state": flow.state, "nonce": flow.nonce, "verifier": flow.verifier, "next": flow.next},
    )


def decode_flow_state(token: str | None) -> FlowState:
    c = decode_flow(FLOW_AUDIENCE, token)
    try:
        return FlowState(c["state"], c["nonce"], c["verifier"], safe_next(c.get("next")))
    except KeyError as exc:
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
        d = await self._get_json(
            config.DECOY__OIDC_DISCOVERY_URL
            or f"{config.DECOY__OIDC_ISSUER}/.well-known/openid-configuration"
        )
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


def identity(claims: dict[str, Any]) -> SsoIdentity:
    """The verified ID token (plus same-subject userinfo) claims as an SSO identity."""
    verified = claims.get("email_verified")
    groups = claims.get(config.DECOY__OIDC_GROUPS_CLAIM)
    return SsoIdentity(
        method="oidc",
        issuer=str(claims["iss"]),
        subject=str(claims["sub"]),
        email=str(claims.get("email") or ""),
        email_verified=verified is True
        or (isinstance(verified, str) and verified.lower() == "true"),
        name=str(claims.get("name") or ""),
        groups=[str(g) for g in groups] if isinstance(groups, list) else [],
    )
