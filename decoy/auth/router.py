# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Auth routes: register, login, logout, me, and OpenID Connect single sign-on."""

import secrets
from typing import Annotated

import httpx
from fastapi import APIRouter, Cookie, Form, Query, Response, status
from fastapi.responses import RedirectResponse
from loguru import logger

from decoy import config
from decoy.auth import oidc, saml, sso
from decoy.auth.dependencies import CurrentUser
from decoy.auth.schemas import (
    AuthTokenResponse,
    LoginRequest,
    MeRead,
    RegisterRequest,
    SsoConfigRead,
    SsoProviderRead,
)
from decoy.auth.security import create_access_token
from decoy.auth.service import AuthService, clear_session_cookie, set_session_cookie
from decoy.db.engine import AsyncDBSession
from decoy.db.models import User

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def auth_register(
    params: RegisterRequest, response: Response, db: AsyncDBSession
) -> AuthTokenResponse:
    """Create a user (and optionally an organization + default workspace); sets the session cookie."""
    return await AuthService(db).register(params, response)


@router.post("/login")
async def auth_login(
    params: LoginRequest, response: Response, db: AsyncDBSession
) -> AuthTokenResponse:
    """Verify credentials; sets the `decoy_session` httpOnly cookie."""
    return await AuthService(db).login(params, response)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def auth_logout(response: Response) -> None:
    """Clear the session cookie."""
    clear_session_cookie(response)


@router.get("/me")
async def auth_me(user: CurrentUser, db: AsyncDBSession) -> MeRead:
    return await AuthService(db).me(user)


@router.get("/sso/config")
async def auth_sso_config() -> SsoConfigRead:
    """Configured single sign-on providers (public; drives the sign-in buttons)."""
    providers: list[SsoProviderRead] = []
    if oidc.enabled():
        providers.append(
            SsoProviderRead(
                kind="oidc",
                name=config.DECOY__OIDC_PROVIDER_NAME,
                login_path="/api/v1/auth/oidc/login",
            )
        )
    if saml.enabled():
        providers.append(
            SsoProviderRead(
                kind="saml",
                name=config.DECOY__SAML_PROVIDER_NAME,
                login_path="/api/v1/auth/saml/login",
            )
        )
    return SsoConfigRead(providers=providers)


def _sign_in_error() -> RedirectResponse:
    resp = RedirectResponse(f"{config.DECOY__APP_URL}/sign-in?error=sso", status.HTTP_303_SEE_OTHER)
    resp.delete_cookie(oidc.FLOW_COOKIE, path="/")
    resp.delete_cookie(saml.FLOW_COOKIE, path="/")
    return resp


def _signed_in(user: User, next_path: str, flow_cookie: str) -> RedirectResponse:
    token, _ = create_access_token(user.id)
    resp = RedirectResponse(f"{config.DECOY__APP_URL}{next_path}", status.HTTP_303_SEE_OTHER)
    set_session_cookie(resp, token)
    resp.delete_cookie(flow_cookie, path="/")
    return resp


@router.get("/oidc/login", response_class=RedirectResponse, status_code=status.HTTP_303_SEE_OTHER)
async def auth_oidc_login(
    next_path: Annotated[str | None, Query(alias="next")] = None,
) -> RedirectResponse:
    """Start OIDC sign-in: redirect to the IdP with state, nonce and a PKCE challenge."""
    if not oidc.enabled():
        return _sign_in_error()
    flow = oidc.new_flow(next_path)
    try:
        url = await oidc.get_oidc_client().authorization_url(flow)
    except (oidc.OidcError, httpx.HTTPError, ValueError) as exc:
        logger.warning("SSO login could not reach the IdP: {}", exc)
        return _sign_in_error()
    resp = RedirectResponse(url, status.HTTP_303_SEE_OTHER)
    sso.set_flow_cookie(resp, oidc.FLOW_COOKIE, oidc.encode_flow_state(flow), cross_site_post=False)
    return resp


@router.get(
    "/oidc/callback", response_class=RedirectResponse, status_code=status.HTTP_303_SEE_OTHER
)
async def auth_oidc_callback(
    db: AsyncDBSession,
    code: Annotated[str | None, Query()] = None,
    state: Annotated[str | None, Query()] = None,
    error: Annotated[str | None, Query()] = None,
    decoy_oidc: Annotated[str | None, Cookie()] = None,
) -> RedirectResponse:
    """Finish OIDC sign-in: verify state, exchange the code, verify the ID token."""
    if not oidc.enabled():
        return _sign_in_error()
    try:
        if error:
            raise oidc.OidcError(f"IdP returned error {error[:100]!r}")
        flow = oidc.decode_flow_state(decoy_oidc)
        if not code or not state or not secrets.compare_digest(state, flow.state):
            raise oidc.OidcError("state mismatch")
        client = oidc.get_oidc_client()
        tokens = await client.exchange(code, flow.verifier)
        claims = await client.verify_id_token(tokens["id_token"], flow.nonce)
        if not claims.get("email") and tokens.get("access_token"):
            info = await client.userinfo(tokens["access_token"])
            if str(info.get("sub")) == str(claims["sub"]):  # userinfo must be the same subject
                extra = {k: info[k] for k in ("email", "email_verified", "name") if k in info}
                claims = {**claims, **extra}
        user = await sso.sign_in(db, oidc.identity(claims))
    except (sso.SsoError, httpx.HTTPError, ValueError) as exc:
        logger.warning("OIDC sign-in refused: {}", exc)
        return _sign_in_error()
    return _signed_in(user, flow.next, oidc.FLOW_COOKIE)


@router.get("/saml/metadata", response_class=Response)
async def auth_saml_metadata() -> Response:
    """SP metadata to register Decoy at the SAML IdP."""
    return Response(saml.sp_metadata(), media_type="application/samlmetadata+xml")


@router.get("/saml/login", response_class=RedirectResponse, status_code=status.HTTP_303_SEE_OTHER)
async def auth_saml_login(
    next_path: Annotated[str | None, Query(alias="next")] = None,
) -> RedirectResponse:
    """Start SAML sign-in: redirect to the IdP with an AuthnRequest (HTTP-Redirect)."""
    if not saml.enabled():
        return _sign_in_error()
    url, cookie = saml.login_redirect(next_path)
    resp = RedirectResponse(url, status.HTTP_303_SEE_OTHER)
    sso.set_flow_cookie(resp, saml.FLOW_COOKIE, cookie, cross_site_post=True)
    return resp


@router.post("/saml/acs", response_class=RedirectResponse, status_code=status.HTTP_303_SEE_OTHER)
async def auth_saml_acs(
    db: AsyncDBSession,
    saml_response: Annotated[str, Form(alias="SAMLResponse")],
    decoy_saml: Annotated[str | None, Cookie()] = None,
) -> RedirectResponse:
    """Assertion consumer service: verify the IdP Response for the pending request."""
    if not saml.enabled():
        return _sign_in_error()
    try:
        request_id, next_path = saml.flow_from_cookie(decoy_saml)
        user = await sso.sign_in(db, saml.parse_response(saml_response, request_id))
    except (sso.SsoError, ValueError) as exc:
        logger.warning("SAML sign-in refused: {}", exc)
        return _sign_in_error()
    return _signed_in(user, next_path, saml.FLOW_COOKIE)
