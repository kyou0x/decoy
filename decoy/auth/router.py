"""Auth routes: register, login, logout, me."""

from fastapi import APIRouter, Response, status

from decoy.auth.dependencies import CurrentUser
from decoy.auth.schemas import AuthTokenResponse, LoginRequest, MeRead, RegisterRequest
from decoy.auth.service import AuthService, clear_session_cookie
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
