# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Keyed pseudonyms of internal identifiers (source addresses, usernames, credentials).

`anon-<kind>-<16 hex>` = first 64 bits of HMAC-SHA256(key, "<workspace>|<kind>|<value>"):
deterministic per key and workspace (the same employee keeps one pseudonym, so sessions,
correlation and counts still work), not linkable across workspaces, and irreversible
(there is no lookup table). Pure: no DB access.
"""

import hashlib
import hmac
import ipaddress
import re
import uuid
from dataclasses import dataclass
from typing import Any

type Network = ipaddress.IPv4Network | ipaddress.IPv6Network

PREFIX = "anon-"
IP_PREFIX = "anon-ip-"
USER_PREFIX = "anon-user-"
CRED_PREFIX = "anon-cred-"
REDACTED = "[redacted]"
SECRET_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie"})
"""Request headers of internal events replaced by `REDACTED` (an employee's own session
cookie or basic-auth password sent to a decoy)."""

_IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d)(?!\.\d)")
_IPV6 = re.compile(r"(?<![\w:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")


def pseudonym(key: bytes, workspace_id: uuid.UUID, kind: str, value: str) -> str:
    digest = hmac.new(key, f"{workspace_id}|{kind}|{value}".encode(), hashlib.sha256)
    return f"{PREFIX}{kind}-{digest.hexdigest()[:16]}"


def canonical_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def networks(cidrs: list[str]) -> tuple[Network, ...]:
    return tuple(ipaddress.ip_network(c, strict=False) for c in cidrs)


@dataclass(frozen=True, slots=True)
class Pseudonymizer:
    key: bytes
    workspace_id: uuid.UUID
    internal: tuple[Network, ...]

    def is_internal_ip(self, value: str) -> bool:
        """Inside an internal network, or already an address pseudonym."""
        if value.startswith(IP_PREFIX):
            return True
        try:
            ip = ipaddress.ip_address(value.strip())
        except ValueError:
            return False
        return any(ip in n for n in self.internal)

    def ip(self, value: str) -> str:
        """Pseudonym of an internal address; other values unchanged."""
        if value.startswith(IP_PREFIX) or not self.is_internal_ip(value):
            return value
        return pseudonym(self.key, self.workspace_id, "ip", canonical_ip(value) or value)

    def username(self, value: str) -> str:
        if not value or value.startswith(PREFIX):
            return value
        return pseudonym(self.key, self.workspace_id, "user", value)

    def credential(self, value: str) -> str:
        """`user:password` keeps a username pseudonym (erasure by username finds it) and
        drops the password; anything else becomes one opaque pseudonym."""
        if not value or value.startswith(PREFIX):
            return value
        if ":" in value and not value.lower().startswith("bearer "):
            user = value.split(":", 1)[0]
            return f"{self.username(user)}:{REDACTED}"
        return pseudonym(self.key, self.workspace_id, "cred", value)

    def text(self, value: str) -> str:
        """Replace internal addresses embedded in free text (narratives, STIX patterns, CSV)."""
        if not self.internal or not any(c in value for c in ".:"):
            return value

        def sub(m: re.Match[str]) -> str:
            return self.ip(m.group(0)) if canonical_ip(m.group(0)) else m.group(0)

        return _IPV6.sub(sub, _IPV4.sub(sub, value))

    def event(
        self,
        src_ip: str,
        request: dict[str, Any],
        credential_used: str | None,
        canary_hit: bool,
        *,
        keep_ip: bool = False,
    ) -> tuple[str, dict[str, Any], str | None]:
        """Pseudonymize one event if its source is internal: address, SSH/DB usernames,
        typed passwords, secret headers and a presented credential that is not decoy
        material (`canary_hit` false). External events are returned unchanged.
        `keep_ip`: leave the address to the caller (the dataset export has its own key)."""
        if not self.is_internal_ip(src_ip):
            return src_ip, request, credential_used
        req = dict(request)
        if ssh := req.get("ssh"):
            ssh = dict(ssh)
            ssh["username"] = self.username(ssh.get("username") or "")
            if ssh.get("password"):
                ssh["password"] = REDACTED
            req["ssh"] = ssh
        if db := req.get("db"):
            req["db"] = {**db, "username": self.username(db.get("username") or "")}
        if (http := req.get("http")) and (headers := http.get("headers")):
            req["http"] = {
                **http,
                "headers": {
                    k: (REDACTED if k.lower() in SECRET_HEADERS else v) for k, v in headers.items()
                },
            }
        if credential_used and not canary_hit:
            credential_used = self.credential(credential_used)
        return (src_ip if keep_ip else self.ip(src_ip)), req, credential_used

    def scrub(self, obj: Any) -> Any:
        """Pseudonymize a JSON-like API payload: event objects (any dict with `src_ip` and
        `request`) field by field, internal addresses in every string."""
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, list):
            return [self.scrub(v) for v in obj]
        if isinstance(obj, dict):
            d: dict[str, Any] = obj
            if isinstance(d.get("src_ip"), str) and isinstance(d.get("request"), dict):
                src, req, cred = self.event(
                    d["src_ip"], d["request"], d.get("credential_used"), bool(d.get("canary_hit"))
                )
                d = {**d, "src_ip": src, "request": req}
                if "credential_used" in d:
                    d["credential_used"] = cred
            return {k: self.scrub(v) for k, v in d.items()}
        return obj
