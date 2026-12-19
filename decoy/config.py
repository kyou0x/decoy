"""Runtime configuration. Every env var is prefixed `DECOY__`.

Non-secret settings are module constants with defaults. Required secrets are
read lazily through accessor functions so importing this module (for example
to export the OpenAPI schema) never fails; `validate_required_secrets()` runs
at API and worker startup and raises if any are missing.
"""

import hashlib
import os
from functools import cache


def env_bool(name: str, default: bool = False) -> bool:
    """Parse a boolean env var (`1/true/yes/on` are true, case-insensitive)."""
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name: str, default: int) -> int:
    return int(os.environ.get(name) or default)


def env_list(name: str, default: list[str]) -> list[str]:
    raw = os.environ.get(name)
    if not raw:
        return default
    return [item.strip() for item in raw.split(",") if item.strip()]


class MissingSecretError(RuntimeError):
    """Raised when a required secret env var is unset or empty."""


def _require(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise MissingSecretError(f"Required environment variable {name} is not set")
    return value


# --- Environment -------------------------------------------------------------
DECOY__ENV: str = os.environ.get("DECOY__ENV") or "development"
DECOY__LOG_LEVEL: str = os.environ.get("DECOY__LOG_LEVEL") or "INFO"

# --- Storage -----------------------------------------------------------------
DECOY__DB_URI: str = (
    os.environ.get("DECOY__DB_URI") or "postgresql+asyncpg://decoy:decoy@localhost:5432/decoy"
)
DECOY__DB_POOL_SIZE: int = env_int("DECOY__DB_POOL_SIZE", 10)
DECOY__DB_MAX_OVERFLOW: int = env_int("DECOY__DB_MAX_OVERFLOW", 10)
DECOY__DB_ECHO: bool = env_bool("DECOY__DB_ECHO", False)
DECOY__REDIS_URL: str = os.environ.get("DECOY__REDIS_URL") or "redis://localhost:6379/0"

# --- URLs --------------------------------------------------------------------
DECOY__APP_URL: str = os.environ.get("DECOY__APP_URL") or "http://localhost:8080"
"""Public URL of the web app (used for CORS and links in notifications)."""
DECOY__API_URL: str = os.environ.get("DECOY__API_URL") or "http://localhost:8080/api"
"""Public URL of the control plane API (used in sensor install commands)."""
DECOY__PUBLIC_TRAP_URL: str = (
    os.environ.get("DECOY__PUBLIC_TRAP_URL") or "http://trap.localhost:8080"
)
"""Public base URL of the trap sensor; embedded in decoy material (canary URLs, endpoint_url)."""
DECOY__PUBLIC_TRAP_DB_HOST: str = os.environ.get("DECOY__PUBLIC_TRAP_DB_HOST") or "localhost"
DECOY__PUBLIC_TRAP_DB_PORT: int = env_int("DECOY__PUBLIC_TRAP_DB_PORT", 5433)
DECOY__PUBLIC_SSH_HOST: str = os.environ.get("DECOY__PUBLIC_SSH_HOST") or "localhost"
DECOY__PUBLIC_SSH_PORT: int = env_int("DECOY__PUBLIC_SSH_PORT", 2222)
DECOY__CORS_ORIGINS: list[str] = env_list(
    "DECOY__CORS_ORIGINS", [DECOY__APP_URL, "http://localhost:3000"]
)

# --- Auth --------------------------------------------------------------------
DECOY__JWT_ALGORITHM: str = "HS256"
DECOY__JWT_TTL_SECONDS: int = env_int("DECOY__JWT_TTL_SECONDS", 7 * 24 * 3600)
DECOY__SESSION_COOKIE_NAME: str = "decoy_session"
DECOY__COOKIE_SECURE: bool = env_bool("DECOY__COOKIE_SECURE", False)
DECOY__ALLOW_REGISTRATION: bool = env_bool("DECOY__ALLOW_REGISTRATION", True)

# --- Single sign-on: account matching and roles (OIDC and SAML) --------------
DECOY__SSO_ALLOWED_DOMAINS: list[str] = [
    d.lower() for d in env_list("DECOY__SSO_ALLOWED_DOMAINS", [])
]
"""Email domains allowed to sign in with SSO (empty: any domain the IdP vouches for)."""
DECOY__SSO_DEFAULT_ORG: str = os.environ.get("DECOY__SSO_DEFAULT_ORG") or ""
"""Organization slug SSO users join on first sign-in. Empty: only existing users may sign in."""
DECOY__SSO_DEFAULT_ROLE: str = os.environ.get("DECOY__SSO_DEFAULT_ROLE") or "viewer"
DECOY__SSO_ROLE_MAP: list[str] = env_list("DECOY__SSO_ROLE_MAP", [])
"""`group=role` pairs (roles: viewer, analyst, admin) applied to the default organization on
every SSO sign-in; the highest matching role wins. `owner` is never granted by SSO."""

# --- Single sign-on: OpenID Connect (authorization code + PKCE) --------------
DECOY__OIDC_ISSUER: str = (os.environ.get("DECOY__OIDC_ISSUER") or "").rstrip("/")
"""IdP issuer URL (`/.well-known/openid-configuration` is appended). Empty disables SSO."""
DECOY__OIDC_CLIENT_ID: str = os.environ.get("DECOY__OIDC_CLIENT_ID") or ""
DECOY__OIDC_PROVIDER_NAME: str = os.environ.get("DECOY__OIDC_PROVIDER_NAME") or "SSO"
"""Label of the sign-in button."""
DECOY__OIDC_REDIRECT_URI: str = (
    os.environ.get("DECOY__OIDC_REDIRECT_URI") or f"{DECOY__API_URL}/v1/auth/oidc/callback"
)
DECOY__OIDC_DISCOVERY_URL: str = os.environ.get("DECOY__OIDC_DISCOVERY_URL") or ""
"""Where the API fetches the discovery document when the issuer URL is not reachable from
the API (e.g. the IdP's in-cluster address). The document's `issuer` must still equal
`DECOY__OIDC_ISSUER`. Empty: `<issuer>/.well-known/openid-configuration`."""
DECOY__OIDC_SCOPES: str = os.environ.get("DECOY__OIDC_SCOPES") or "openid email profile"
DECOY__OIDC_GROUPS_CLAIM: str = os.environ.get("DECOY__OIDC_GROUPS_CLAIM") or "groups"

# --- Single sign-on: SAML 2.0 (SP-initiated, HTTP-Redirect + HTTP-POST) ------
DECOY__SAML_IDP_ENTITY_ID: str = os.environ.get("DECOY__SAML_IDP_ENTITY_ID") or ""
"""IdP entity ID (`Issuer` of its assertions). Empty disables SAML."""
DECOY__SAML_IDP_SSO_URL: str = os.environ.get("DECOY__SAML_IDP_SSO_URL") or ""
"""IdP single sign-on URL for the HTTP-Redirect binding."""
DECOY__SAML_IDP_CERT: str = os.environ.get("DECOY__SAML_IDP_CERT") or ""
"""IdP signing certificate(s), PEM (several during rotation; `\\n` escapes accepted)."""
DECOY__SAML_PROVIDER_NAME: str = os.environ.get("DECOY__SAML_PROVIDER_NAME") or "SAML"
DECOY__SAML_SP_ENTITY_ID: str = (
    os.environ.get("DECOY__SAML_SP_ENTITY_ID") or f"{DECOY__API_URL}/v1/auth/saml/metadata"
)
DECOY__SAML_ACS_URL: str = (
    os.environ.get("DECOY__SAML_ACS_URL") or f"{DECOY__API_URL}/v1/auth/saml/acs"
)
DECOY__SAML_EMAIL_ATTRIBUTE: str = os.environ.get("DECOY__SAML_EMAIL_ATTRIBUTE") or "email"
DECOY__SAML_NAME_ATTRIBUTE: str = os.environ.get("DECOY__SAML_NAME_ATTRIBUTE") or "name"
DECOY__SAML_GROUPS_ATTRIBUTE: str = os.environ.get("DECOY__SAML_GROUPS_ATTRIBUTE") or "groups"

# --- Engine ------------------------------------------------------------------
DECOY__SESSION_GAP_SECONDS: int = env_int("DECOY__SESSION_GAP_SECONDS", 30 * 60)
DECOY__SESSION_MAX_EVENTS_FOR_FEATURES: int = env_int("DECOY__SESSION_MAX_EVENTS_FOR_FEATURES", 500)
DECOY__ENGINE_CONSUMER_NAME: str = os.environ.get("DECOY__ENGINE_CONSUMER_NAME") or ""
"""Redis consumer name; empty uses `<hostname>-<pid>`, unique per worker replica."""
DECOY__ENGINE_CONCURRENCY: int = max(1, env_int("DECOY__ENGINE_CONCURRENCY", 8))
"""Partitions (source IPs) one worker processes at once, per stream. Each needs a DB
connection: keep `DB_POOL_SIZE + DB_MAX_OVERFLOW` above twice this value."""
DECOY__REDELIVER_AFTER_SECONDS: int = env_int("DECOY__REDELIVER_AFTER_SECONDS", 120)
"""Stored events still unprocessed after this long are published to the stream again."""
DECOY__REDELIVER_WINDOW_SECONDS: int = env_int("DECOY__REDELIVER_WINDOW_SECONDS", 24 * 3600)
"""Events older than this are not redelivered (poison events stop being retried)."""
DECOY__REDELIVER_BATCH: int = env_int("DECOY__REDELIVER_BATCH", 1000)
DECOY__EVENT_RETENTION_DAYS: int = max(0, env_int("DECOY__EVENT_RETENTION_DAYS", 0))
"""Drop raw events older than this many days, one monthly partition at a time
(0 keeps them forever). Sessions, alerts and IOCs are kept."""

# --- Sensors -----------------------------------------------------------------
DECOY__SENSOR_OFFLINE_AFTER_SECONDS: int = env_int("DECOY__SENSOR_OFFLINE_AFTER_SECONDS", 120)
DECOY__SENSOR_POLL_INTERVAL_SECONDS: int = env_int("DECOY__SENSOR_POLL_INTERVAL_SECONDS", 30)
DECOY__INGEST_MAX_BATCH: int = 100

# --- LLM ---------------------------------------------------------------------
DECOY__LLM_ENABLED: bool = env_bool("DECOY__LLM_ENABLED", False)
DECOY__LLM_PROVIDER: str = (os.environ.get("DECOY__LLM_PROVIDER") or "openai_compatible").lower()
"""`openai_compatible` (default: a local Ollama/vLLM/llama.cpp server, no paid API) or
`anthropic` (bring your own key)."""
DECOY__LLM_BASE_URL: str = os.environ.get("DECOY__LLM_BASE_URL") or "http://localhost:11434/v1"
"""Base URL of the OpenAI-compatible endpoint (`/chat/completions` is appended)."""
DECOY__LLM_MODEL: str = os.environ.get("DECOY__LLM_MODEL") or (
    "claude-sonnet-5-5" if DECOY__LLM_PROVIDER == "anthropic" else ""
)
"""Required for `openai_compatible` (the model name your server serves)."""
DECOY__LLM_FAST_MODEL: str = os.environ.get("DECOY__LLM_FAST_MODEL") or "claude-haiku-5-5"


# --- Agent deception (docs/spec/agent-deception.md) --------------------------
# Env values are the floor: workspace lure settings can add exemptions and lower
# caps, never remove env exemptions or raise env caps.
DECOY__LURE_EXEMPT_CIDRS: list[str] = env_list("DECOY__LURE_EXEMPT_CIDRS", [])
DECOY__LURE_EXEMPT_USER_AGENTS: list[str] = env_list("DECOY__LURE_EXEMPT_USER_AGENTS", [])
DECOY__TARPIT_MAX_BYTES: int = env_int("DECOY__TARPIT_MAX_BYTES", 50 * 1024 * 1024)
DECOY__TARPIT_MAX_SECONDS: int = env_int("DECOY__TARPIT_MAX_SECONDS", 30 * 60)
DECOY__TARPIT_MAX_CONCURRENT: int = env_int("DECOY__TARPIT_MAX_CONCURRENT", 20)
DECOY__HANDOFF_CHAIN_MAX_DEPTH: int = max(0, env_int("DECOY__HANDOFF_CHAIN_MAX_DEPTH", 4))
"""Deepest L3 breadcrumb credential (`chain_depth`) the control plane issues; 0 disables
chains. L2 handoff credentials have depth 0."""


# --- Secrets (required; read lazily) -----------------------------------------
@cache
def jwt_secret() -> str:
    """`DECOY__JWT_SECRET`: HS256 signing key for user session JWTs."""
    return _require("DECOY__JWT_SECRET")


def oidc_client_secret() -> str:
    """`DECOY__OIDC_CLIENT_SECRET` (empty for public clients that rely on PKCE only)."""
    return os.environ.get("DECOY__OIDC_CLIENT_SECRET") or ""


@cache
def encryption_key() -> str:
    """`DECOY__ENCRYPTION_KEY`: Fernet key for secrets at rest (integration config, decoy secrets)."""
    return _require("DECOY__ENCRYPTION_KEY")


@cache
def lure_seed() -> str:
    """`DECOY__LURE_SEED`: per-install seed for lure variant choice, tarpit content and the
    sensors' rendered bait (docs/bait.md).

    Generated by `just init`. Falls back to a value derived from `DECOY__ENCRYPTION_KEY`
    so existing installs keep working; never sent to sensors raw.
    """
    seed = os.environ.get("DECOY__LURE_SEED")
    if seed:
        return seed
    return hashlib.sha256(b"decoy-lure-seed:" + encryption_key().encode()).hexdigest()


def anthropic_api_key() -> str | None:
    """`ANTHROPIC_API_KEY` (or `DECOY__ANTHROPIC_API_KEY`). Optional; LLM features are off without it."""
    return os.environ.get("DECOY__ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_API_KEY") or None


def llm_api_key() -> str | None:
    """Optional bearer key for hosted OpenAI-compatible endpoints (`DECOY__LLM_API_KEY`)."""
    return os.environ.get("DECOY__LLM_API_KEY") or None


def llm_available() -> bool:
    if not DECOY__LLM_ENABLED:
        return False
    if DECOY__LLM_PROVIDER == "anthropic":
        return anthropic_api_key() is not None
    return DECOY__LLM_PROVIDER == "openai_compatible" and bool(DECOY__LLM_MODEL)


def validate_required_secrets() -> None:
    """Fail fast at process startup if a required secret is missing."""
    jwt_secret()
    encryption_key()
