# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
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
DECOY__RETENTION_SWEEP_ENABLED: bool = env_bool("DECOY__RETENTION_SWEEP_ENABLED", True)
"""Run the hourly per-workspace retention sweep (privacy settings: standard and employee
telemetry classes; docs/privacy.md). Off: only `DECOY__EVENT_RETENTION_DAYS` applies."""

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


# --- High-interaction honeynet (docs/honeynet.md) ----------------------------
# Off by default. Cells start only after `decoy doctor --high-interaction` passed for the
# current values of these settings (`decoy.honeynet.settings.HoneynetSettings`).
DECOY__HONEYNET_ENABLED: bool = env_bool("DECOY__HONEYNET_ENABLED", False)
DECOY__HONEYNET_DOCKER_HOST: str = (
    os.environ.get("DECOY__HONEYNET_DOCKER_HOST") or "unix:///var/run/docker.sock"
)
"""Docker Engine API of the dedicated honeynet host: `unix:///path` or `https://host:2376`
(mutual TLS with the three files below)."""
DECOY__HONEYNET_DOCKER_TLS_CA: str = os.environ.get("DECOY__HONEYNET_DOCKER_TLS_CA") or ""
DECOY__HONEYNET_DOCKER_TLS_CERT: str = os.environ.get("DECOY__HONEYNET_DOCKER_TLS_CERT") or ""
DECOY__HONEYNET_DOCKER_TLS_KEY: str = os.environ.get("DECOY__HONEYNET_DOCKER_TLS_KEY") or ""
DECOY__HONEYNET_RUNTIME: str = os.environ.get("DECOY__HONEYNET_RUNTIME") or "runsc"
DECOY__HONEYNET_NODE_LABEL: str = (
    os.environ.get("DECOY__HONEYNET_NODE_LABEL") or "decoy.honeynet=dedicated"
)
"""Docker daemon label (`daemon.json` `labels`) that marks the dedicated honeynet host."""
DECOY__HONEYNET_MAX_CELLS: int = env_int("DECOY__HONEYNET_MAX_CELLS", 3)
DECOY__HONEYNET_CELL_TTL_SECONDS: int = env_int("DECOY__HONEYNET_CELL_TTL_SECONDS", 3600)
DECOY__HONEYNET_IDLE_SECONDS: int = env_int("DECOY__HONEYNET_IDLE_SECONDS", 900)
DECOY__HONEYNET_TRIGGER_MALICIOUS: int = env_int("DECOY__HONEYNET_TRIGGER_MALICIOUS", 80)
"""Allocate a cell when a session's malicious score reaches this value (0 disables)."""
DECOY__HONEYNET_TRIGGER_ON_L3_USE: bool = env_bool("DECOY__HONEYNET_TRIGGER_ON_L3_USE", True)
"""Allocate a cell when a session uses an L3 handoff credential."""
DECOY__HONEYNET_TRIGGER_WINDOW_SECONDS: int = env_int("DECOY__HONEYNET_TRIGGER_WINDOW_SECONDS", 600)
"""Only sessions seen within this window get a cell."""
DECOY__HONEYNET_SWEEP_SECONDS: int = env_int("DECOY__HONEYNET_SWEEP_SECONDS", 15)
DECOY__HONEYNET_PREFLIGHT_MAX_AGE_SECONDS: int = env_int(
    "DECOY__HONEYNET_PREFLIGHT_MAX_AGE_SECONDS", 24 * 3600
)
DECOY__HONEYNET_PREFLIGHT_RERUN_SECONDS: int = env_int(
    "DECOY__HONEYNET_PREFLIGHT_RERUN_SECONDS", 6 * 3600
)
"""Once a preflight passed, the controller re-runs it this often; a failure stops every cell."""
DECOY__HONEYNET_EGRESS_TARGETS: list[str] = env_list("DECOY__HONEYNET_EGRESS_TARGETS", [])
"""`host:port` outside your networks that the preflight probe must NOT reach."""
DECOY__HONEYNET_PRODUCTION_CIDRS: list[str] = env_list("DECOY__HONEYNET_PRODUCTION_CIDRS", [])
DECOY__HONEYNET_PRODUCTION_TARGETS: list[str] = env_list("DECOY__HONEYNET_PRODUCTION_TARGETS", [])
"""`ip:port` inside the production CIDRs (at least one per CIDR) that answer from production;
the probe must reach none of them."""
DECOY__HONEYNET_PROBE_TIMEOUT_SECONDS: int = env_int("DECOY__HONEYNET_PROBE_TIMEOUT_SECONDS", 3)
DECOY__HONEYNET_SENSOR_CONTAINERS: list[str] = env_list("DECOY__HONEYNET_SENSOR_CONTAINERS", [])
"""Trap/SSH sensor containers on the honeynet host attached to every cell network (routing)."""
DECOY__HONEYNET_EGRESS_PROXY_URL: str = os.environ.get("DECOY__HONEYNET_EGRESS_PROXY_URL") or ""
"""Optional download-only proxy for the cells (`http://proxy:3128`). Empty: no egress at all."""
DECOY__HONEYNET_EGRESS_PROXY_CONTAINER: str = (
    os.environ.get("DECOY__HONEYNET_EGRESS_PROXY_CONTAINER") or ""
)
DECOY__HONEYNET_IMAGE_WEB: str = (
    os.environ.get("DECOY__HONEYNET_IMAGE_WEB") or "decoy-honeynet/web:0.1.0"
)
DECOY__HONEYNET_IMAGE_HOST: str = (
    os.environ.get("DECOY__HONEYNET_IMAGE_HOST") or "decoy-honeynet/host:0.1.0"
)
DECOY__HONEYNET_IMAGE_DB: str = (
    os.environ.get("DECOY__HONEYNET_IMAGE_DB") or "decoy-honeynet/db:0.1.0"
)
DECOY__HONEYNET_IMAGE_DC: str = (
    os.environ.get("DECOY__HONEYNET_IMAGE_DC") or "decoy-honeynet/dc:0.1.0"
)
DECOY__HONEYNET_IMAGE_IMDS: str = (
    os.environ.get("DECOY__HONEYNET_IMAGE_IMDS") or "decoy-honeynet/imds:0.1.0"
)
DECOY__HONEYNET_IMAGE_PROBE: str = (
    os.environ.get("DECOY__HONEYNET_IMAGE_PROBE") or "decoy-honeynet/probe:0.1.0"
)
DECOY__HONEYNET_MEMORY_MB: int = env_int("DECOY__HONEYNET_MEMORY_MB", 512)
"""Memory limit per cell container."""
DECOY__HONEYNET_CPUS: float = float(os.environ.get("DECOY__HONEYNET_CPUS") or 0.5)
DECOY__HONEYNET_PIDS_LIMIT: int = env_int("DECOY__HONEYNET_PIDS_LIMIT", 256)
DECOY__HONEYNET_DOMAIN: str = os.environ.get("DECOY__HONEYNET_DOMAIN") or "tessiva.internal"
"""Fictional internal domain of the cell (AD realm, hostnames, e-mail addresses)."""
DECOY__HONEYNET_CANARY_DNS_ZONE: str = os.environ.get("DECOY__HONEYNET_CANARY_DNS_ZONE") or ""
"""Zone of DNS-style canaries planted in cell data (`<canary_id>.<zone>`); empty plants none."""
# --- Analytics plane (optional; docs/analytics.md) ---------------------------
DECOY__CLICKHOUSE_URL: str = (os.environ.get("DECOY__CLICKHOUSE_URL") or "").rstrip("/")
"""ClickHouse HTTP interface, e.g. `http://clickhouse:8123`. Empty disables the analytics
plane (retro-hunts and telemetry detectors)."""
DECOY__CLICKHOUSE_USER: str = os.environ.get("DECOY__CLICKHOUSE_USER") or "default"
DECOY__CLICKHOUSE_DATABASE: str = os.environ.get("DECOY__CLICKHOUSE_DATABASE") or "decoy_telemetry"
DECOY__CLICKHOUSE_MAINTENANCE_USER: str = os.environ.get("DECOY__CLICKHOUSE_MAINTENANCE_USER") or ""
"""User with `ALTER DELETE` / `ALTER MODIFY TTL` on the telemetry tables, for erasure and
retention (`decoy.analytics.clickhouse.TelemetryMaintenance`). Empty: those are unavailable."""
DECOY__CLICKHOUSE_QUERY_TIMEOUT_SECONDS: int = max(
    1, env_int("DECOY__CLICKHOUSE_QUERY_TIMEOUT_SECONDS", 30)
)
"""Server-side `max_execution_time` of every query (the HTTP timeout adds 5 s)."""
DECOY__CLICKHOUSE_MAX_ROWS: int = max(1, env_int("DECOY__CLICKHOUSE_MAX_ROWS", 5000))
"""Row cap of one query (`max_result_rows`, `LIMIT`); a capped hunt is marked truncated."""
DECOY__ANALYTICS_SHARED_TELEMETRY: bool = env_bool("DECOY__ANALYTICS_SHARED_TELEMETRY", True)
"""Telemetry rows with an empty `tenant` are visible to every workspace. Turn off on
multi-tenant installs and set `DECOY_TENANT=<workspace id>` on each collector."""
DECOY__ANALYTICS_INTERNAL_CIDRS: list[str] = env_list(
    "DECOY__ANALYTICS_INTERNAL_CIDRS",
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"],
)
"""Internal address space: only these hosts can be patient-zero candidates or get
detector findings."""
DECOY__ANALYTICS_EXCLUDE_CIDRS: list[str] = env_list("DECOY__ANALYTICS_EXCLUDE_CIDRS", [])
"""Never candidates nor detector subjects: decoy and sensor addresses, resolvers, scanners."""
DECOY__HUNT_LOOKBACK_DAYS: int = max(1, env_int("DECOY__HUNT_LOOKBACK_DAYS", 7))
"""Retro-hunt window starts this many days before the session's first event."""
DECOY__HUNT_BATCH: int = max(1, env_int("DECOY__HUNT_BATCH", 5))
"""Hunts one worker runs per sweep (every 60 s)."""
DECOY__HUNT_MAX_ATTEMPTS: int = max(1, env_int("DECOY__HUNT_MAX_ATTEMPTS", 3))
DECOY__DETECTORS_ENABLED: bool = env_bool("DECOY__DETECTORS_ENABLED", True)
"""Telemetry detectors (window rules, baselines, Isolation Forest, supervised model). Only
run when `DECOY__CLICKHOUSE_URL` is set."""
DECOY__DETECTOR_WINDOW_SECONDS: int = max(60, env_int("DECOY__DETECTOR_WINDOW_SECONDS", 3600))
"""Aggregation window of the detectors; each closed window is analyzed once."""
DECOY__DETECTOR_BASELINE_DAYS: int = max(1, env_int("DECOY__DETECTOR_BASELINE_DAYS", 7))
DECOY__DETECTOR_ZSCORE: float = float(os.environ.get("DECOY__DETECTOR_ZSCORE") or 4.0)
DECOY__DETECTOR_FOREST_THRESHOLD: float = float(
    os.environ.get("DECOY__DETECTOR_FOREST_THRESHOLD") or 0.7
)
"""Isolation Forest anomaly score (0..1) at and above which a host window is reported."""
DECOY__DETECTOR_RULES_DIR: str = os.environ.get("DECOY__DETECTOR_RULES_DIR") or ""
"""Extra window rules (`*.yaml`) on top of the built-in ones; same key overrides."""
DECOY__DETECTOR_MODEL_PATH: str = os.environ.get("DECOY__DETECTOR_MODEL_PATH") or ""
"""Supervised model JSON written by `decoy-detect train`; empty disables that detector."""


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


def pseudonym_key() -> bytes:
    """`DECOY__PSEUDONYM_KEY`: HMAC key of workspace pseudonyms (docs/privacy.md).

    Optional: derived from `DECOY__ENCRYPTION_KEY` when unset. Changing it (or the
    encryption key it derives from) changes every pseudonym, so stored ingest-time
    pseudonyms no longer match new ones.
    """
    key = os.environ.get("DECOY__PSEUDONYM_KEY")
    if key:
        return key.encode()
    return hashlib.sha256(b"decoy-pseudonym-key:" + encryption_key().encode()).digest()


def anthropic_api_key() -> str | None:
    """`ANTHROPIC_API_KEY` (or `DECOY__ANTHROPIC_API_KEY`). Optional; LLM features are off without it."""
    return os.environ.get("DECOY__ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_API_KEY") or None


def llm_api_key() -> str | None:
    """Optional bearer key for hosted OpenAI-compatible endpoints (`DECOY__LLM_API_KEY`)."""
    return os.environ.get("DECOY__LLM_API_KEY") or None


def clickhouse_password() -> str:
    """`DECOY__CLICKHOUSE_PASSWORD` (empty for passwordless users)."""
    return os.environ.get("DECOY__CLICKHOUSE_PASSWORD") or ""


def clickhouse_maintenance_password() -> str:
    """`DECOY__CLICKHOUSE_MAINTENANCE_PASSWORD`."""
    return os.environ.get("DECOY__CLICKHOUSE_MAINTENANCE_PASSWORD") or ""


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
