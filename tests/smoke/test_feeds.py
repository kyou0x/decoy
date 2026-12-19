# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Block feed entries: allowlist, built-in protections, formats and line safety."""

import base64

import pytest
from pydantic import ValidationError
from starlette.requests import Request

from decoy.auth.dependencies import api_key_token
from decoy.feeds.types import Allowlist, FeedKind, FeedSettings, feed_entries

# Documentation ranges stand in for attackers; the built-in protection that drops them is
# switched off here and tested on its own.
ATTACKERS = ["203.0.113.5", "2001:db8::1", "198.51.100.7"]


def _allow(*entries: str) -> Allowlist:
    a = Allowlist.of(entries)
    return Allowlist(a.networks, a.domains, protect_non_global=False)


def test_builtin_protection_drops_non_global_addresses() -> None:
    values = ["192.0.2.10", "10.1.2.3", "127.0.0.1", "100.64.0.1", "fe80::1", "224.0.0.1"]
    assert feed_entries(FeedKind.IP, values, Allowlist(), 100) == []


def test_ip_feed_applies_allowlist_dedupes_and_skips_junk() -> None:
    values = [*ATTACKERS, "203.0.113.5", "junk"]
    assert feed_entries(FeedKind.IP, values, _allow("198.51.100.0/24"), 100) == ATTACKERS[:2]


def test_url_and_domain_feeds() -> None:
    allow = _allow("partner.example.com")
    values = [
        "https://evil.example.net/drop/payload.sh",
        "http://cdn.partner.example.com/x",
        "http://203.0.113.5/a",
        "ftp://evil.example.net/x",
        "https://evil.example.net/other\nhttps://injected.example.org/",
    ]
    assert feed_entries(FeedKind.URL, values, allow, 100) == [
        "evil.example.net/drop/payload.sh",
        "203.0.113.5/a",
    ]
    assert feed_entries(FeedKind.DOMAIN, values, allow, 100) == ["evil.example.net"]


def test_cap_counts_entries_after_filtering() -> None:
    allow = _allow("192.0.2.0/24")
    assert feed_entries(FeedKind.IP, ["192.0.2.1", *ATTACKERS], allow, 2) == ATTACKERS[:2]


def test_settings_require_an_allowlist_to_enable() -> None:
    with pytest.raises(ValidationError):
        FeedSettings(enabled=True)
    with pytest.raises(ValidationError):
        FeedSettings(allowlist=["not a domain!"])
    s = FeedSettings(enabled=True, allowlist=["203.0.113.0/24", "*.Example.COM.", "198.51.100.7"])
    assert s.allowlist == ["203.0.113.0/24", "example.com", "198.51.100.7/32"]


def _request(auth: str) -> Request:
    return Request({"type": "http", "headers": [(b"authorization", auth.encode())]})


def test_api_key_from_bearer_or_basic_password() -> None:
    key = "dk_abc123_secret"
    basic = base64.b64encode(f"firewall:{key}".encode()).decode()
    assert api_key_token(_request(f"Bearer {key}")) == key
    assert api_key_token(_request(f"Basic {basic}")) == key
    assert api_key_token(_request("Basic " + base64.b64encode(b"u:password").decode())) is None
    assert api_key_token(_request("Basic !!!")) is None
