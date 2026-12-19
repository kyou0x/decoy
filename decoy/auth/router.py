"""Auth routes: register, login, logout, me, and OpenID Connect single sign-on."""

import secrets
from typing import Annotated

import httpx
from fastapi import APIRouter, Cookie, Query, Response, status
from fastapi.responses import RedirectResponse
from loguru import logger

from decoy import config
from decoy.auth import oidc
from decoy.auth.dependencies import CurrentUser
from decoy.auth.schemas import (
    AuthTokenResponse,
    LoginRequest,
    MeRead,
    OidcConfigRead,
    RegisterRequest,
)
from decoy.auth.security import create_access_token
from decoy.auth.service import AuthService, clear_session_cookie, set_session_cookie
from decoy.db.engine import AsyncDBSession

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


@router.get("/oidc/config")
async def auth_oidc_config() -> OidcConfigRead:
    """Whether SSO is configured (public; drives the sign-in button)."""
    return OidcConfigRead(
        enabled=oidc.enabled(),
        provider_name=config.DECOY__OIDC_PROVIDER_NAME if oidc.enabled() else None,
    )


def _sign_in_error() -> RedirectResponse:
    resp = RedirectResponse(f"{config.DECOY__APP_URL}/sign-in?error=sso", status.HTTP_303_SEE_OTHER)
    resp.delete_cookie(oidc.FLOW_COOKIE, path="/")
    return resp


@router.get("/oidc/login", response_class=RedirectResponse, status_code=status.HTTP_303_SEE_OTHER)
async def auth_oidc_login(
    next_path: Annotated[str | None, Query(alias="next")] = None,
) -> RedirectResponse:
    """Start SSO: redirect to the IdP with state, nonce and a PKCE challenge."""
    if not oidc.enabled():
        return _sign_in_error()
    flow = oidc.new_flow(next_path)
    try:
        url = await oidc.get_oidc_client().authorization_url(flow)
    except (oidc.OidcError, httpx.HTTPError, ValueError) as exc:
        logger.warning("SSO login could not reach the IdP: {}", exc)
        return _sign_in_error()
    resp = RedirectResponse(url, status.HTTP_303_SEE_OTHER)
    resp.set_cookie(
        oidc.FLOW_COOKIE,
        oidc.encode_flow(flow),
        max_age=int(oidc.FLOW_TTL.total_seconds()),
        httponly=True,
        secure=config.DECOY__COOKIE_SECURE,
        samesite="lax",
        path="/",
    )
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
    """Finish SSO: verify state, exchange the code, verify the ID token, set the session."""
    if not oidc.enabled():
        return _sign_in_error()
    try:
        if error:
            raise oidc.OidcError(f"IdP returned error {error[:100]!r}")
        flow = oidc.decode_flow(decoy_oidc)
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
        user = await oidc.sign_in(db, claims)
    except (oidc.OidcError, httpx.HTTPError, ValueError) as exc:
        logger.warning("SSO sign-in refused: {}", exc)
        return _sign_in_error()
    token, _ = create_access_token(user.id)
    resp = RedirectResponse(f"{config.DECOY__APP_URL}{flow.next}", status.HTTP_303_SEE_OTHER)
    set_session_cookie(resp, token)
    resp.delete_cookie(oidc.FLOW_COOKIE, path="/")
    return resp
