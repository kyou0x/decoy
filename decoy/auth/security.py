# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Token, password and signature primitives shared by auth, ingest and generators."""

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from decoy import config

API_KEY_PREFIX = "dk_"
SENSOR_TOKEN_PREFIX = "ds_"  # noqa: S105 - public token prefix, not a secret
SIGNATURE_HEADER = "X-Decoy-Signature"
SIGNATURE_SCHEME = "sha256="

_hasher = PasswordHasher()


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    try:
        return _hasher.verify(hashed, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


@dataclass(frozen=True, slots=True)
class AccessTokenClaims:
    user_id: uuid.UUID
    expires_at: datetime


def create_access_token(user_id: uuid.UUID) -> tuple[str, datetime]:
    """Return (jwt, expires_at) for a user session."""
    expires_at = datetime.now(UTC) + timedelta(seconds=config.DECOY__JWT_TTL_SECONDS)
    token = jwt.encode(
        {"sub": str(user_id), "exp": expires_at, "iat": datetime.now(UTC)},
        config.jwt_secret(),
        algorithm=config.DECOY__JWT_ALGORITHM,
    )
    return token, expires_at


def decode_access_token(token: str) -> AccessTokenClaims | None:
    """Return claims, or None if the token is invalid or expired."""
    try:
        payload = jwt.decode(token, config.jwt_secret(), algorithms=[config.DECOY__JWT_ALGORITHM])
        return AccessTokenClaims(
            user_id=uuid.UUID(payload["sub"]),
            expires_at=datetime.fromtimestamp(payload["exp"], UTC),
        )
    except (jwt.PyJWTError, KeyError, ValueError):
        return None


@dataclass(frozen=True, slots=True)
class GeneratedApiKey:
    key: str
    """Full key `dk_<prefix>_<secret>`, shown once."""
    prefix: str
    hashed_key: str


def generate_api_key() -> GeneratedApiKey:
    prefix = secrets.token_hex(4)
    key = f"{API_KEY_PREFIX}{prefix}_{secrets.token_urlsafe(32)}"
    return GeneratedApiKey(key=key, prefix=prefix, hashed_key=sha256_hex(key))


def parse_api_key_prefix(key: str) -> str | None:
    if not key.startswith(API_KEY_PREFIX):
        return None
    parts = key[len(API_KEY_PREFIX) :].split("_", 1)
    return parts[0] if len(parts) == 2 and parts[0] else None


@dataclass(frozen=True, slots=True)
class GeneratedSensorToken:
    token: str
    """Full token `ds_<secret>`, shown once at enrollment."""
    hashed_token: str


def generate_sensor_token() -> GeneratedSensorToken:
    token = f"{SENSOR_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
    return GeneratedSensorToken(token=token, hashed_token=sha256_hex(token))


def sign_body(secret: str, body: bytes) -> str:
    """`sha256=<hex hmac>` header value."""
    return SIGNATURE_SCHEME + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def verify_signature(secret: str, body: bytes, header_value: str | None) -> bool:
    if not header_value:
        return False
    return hmac.compare_digest(sign_body(secret, body), header_value.strip())
