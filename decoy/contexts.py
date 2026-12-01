"""Request-scoped context variables."""

from contextvars import ContextVar

from decoy.auth.types import Role

ctx_role: ContextVar[Role | None] = ContextVar("ctx_role", default=None)
"""Role of the caller, set by the auth dependencies."""

ctx_request_id: ContextVar[str | None] = ContextVar("ctx_request_id", default=None)
