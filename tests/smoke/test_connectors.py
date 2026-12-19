# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Connector SDK and built-ins against mocked HTTP (no network)."""

from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest
from cryptography.fernet import Fernet
from pydantic import SecretStr

from decoy import crypto
from decoy.connectors import registry
from decoy.connectors import secrets as cfgsec
from decoy.connectors.builtin.abuseipdb import AbuseIpdbConfig, AbuseIpdbConnector
from decoy.connectors.builtin.greynoise import GreyNoiseConfig, GreyNoiseConnector
from decoy.connectors.sdk import ActionRequest, Indicator
from decoy.db.enums import IocType

pytestmark = pytest.mark.anyio
IP = Indicator(IocType.IPV4, "203.0.113.5")


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _abuse(handler: Callable[[httpx.Request], httpx.Response]) -> AbuseIpdbConnector:
    return AbuseIpdbConnector(AbuseIpdbConfig(api_key=SecretStr("k")), _client(handler))


@pytest.mark.parametrize(
    ("data", "verdict"),
    [
        ({"abuseConfidenceScore": 100, "totalReports": 40, "isp": "Example Hosting"}, "malicious"),
        ({"abuseConfidenceScore": 30}, "suspicious"),
        ({"abuseConfidenceScore": 0}, "unknown"),
        ({"abuseConfidenceScore": 0, "isWhitelisted": True}, "benign"),
    ],
)
async def test_abuseipdb_check(data: dict[str, Any], verdict: str) -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json={"data": data})

    result = await _abuse(handler).enrich(IP)
    assert result.verdict == verdict
    assert seen[0].headers["Key"] == "k" and seen[0].url.params["ipAddress"] == IP.value


async def test_abuseipdb_report_categories_and_safe_comment() -> None:
    bodies: list[bytes] = []

    def handler(req: httpx.Request) -> httpx.Response:
        bodies.append(req.content)
        return httpx.Response(200, json={"data": {"abuseConfidenceScore": 55}})

    req = ActionRequest(
        indicator=IP,
        action="report",
        techniques=("T1110", "T1190", "T1595.003"),
        protocols=("http", "ssh"),
        context={"alert": "Decoy credential used on admin.tessivabank.com.br"},
    )
    result = await _abuse(handler).share(req)
    form = dict(x.split("=", 1) for x in bodies[0].decode().split("&"))
    assert result.ok and form["categories"] == "18%2C19%2C21%2C22"
    assert "tessiva" not in bodies[0].decode(), "no hostnames or alert text leave the install"

    limited = await _abuse(lambda _r: httpx.Response(429)).share(req)
    assert not limited.ok and "429" in limited.detail


@pytest.mark.parametrize(
    ("status", "body", "verdict"),
    [
        (200, {"noise": False, "riot": True, "classification": "benign", "name": "CDN"}, "benign"),
        (200, {"noise": True, "classification": "malicious"}, "malicious"),
        (200, {"noise": True, "classification": "unknown"}, "suspicious"),
        (404, {"message": "IP not observed"}, "unknown"),
    ],
)
async def test_greynoise(status: int, body: dict[str, Any], verdict: str) -> None:
    conn = GreyNoiseConnector(
        GreyNoiseConfig(), _client(lambda _r: httpx.Response(status, json=body))
    )
    assert (await conn.enrich(IP)).verdict == verdict


@pytest.fixture
def fernet(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("DECOY__ENCRYPTION_KEY", Fernet.generate_key().decode())
    crypto._fernet.cache_clear()  # pyright: ignore[reportPrivateUsage]
    yield
    crypto._fernet.cache_clear()  # pyright: ignore[reportPrivateUsage]


def test_secrets_round_trip_and_mask(fernet: None) -> None:
    assert cfgsec.secret_fields(AbuseIpdbConfig) == ["api_key"]
    assert cfgsec.secret_fields(GreyNoiseConfig) == ["api_key"]
    stored = cfgsec.encrypt(AbuseIpdbConfig, AbuseIpdbConfig(api_key=SecretStr("s3cret")))
    assert stored["api_key"] != "s3cret"
    assert cfgsec.masked(AbuseIpdbConfig, stored)["api_key"] == cfgsec.MASK
    kept = cfgsec.encrypt(
        AbuseIpdbConfig, AbuseIpdbConfig(api_key=SecretStr(cfgsec.MASK)), previous=stored
    )
    cfg = cfgsec.decrypt(AbuseIpdbConfig, kept)
    assert isinstance(cfg, AbuseIpdbConfig) and cfg.api_key.get_secret_value() == "s3cret"


def test_registry_lists_builtins() -> None:
    assert {"abuseipdb", "greynoise"} <= set(registry.connectors())


async def test_crowdsec_cti() -> None:
    from decoy.connectors.builtin.crowdsec import CrowdSecCtiConfig, CrowdSecCtiConnector

    body = {
        "reputation": "malicious",
        "behaviors": [{"name": "ssh:bruteforce", "label": "SSH Bruteforce"}],
        "background_noise_score": 2,
        "location": {"country": "NL"},
    }
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json=body)

    conn = CrowdSecCtiConnector(CrowdSecCtiConfig(api_key=SecretStr("k")), _client(handler))
    result = await conn.enrich(IP)
    assert (result.verdict, result.tags, result.data["country"]) == (
        "malicious",
        ["SSH Bruteforce"],
        "NL",
    )
    assert seen[0].headers["x-api-key"] == "k" and seen[0].url.path.endswith(IP.value)
    unknown = CrowdSecCtiConnector(
        CrowdSecCtiConfig(api_key=SecretStr("k")), _client(lambda _r: httpx.Response(404))
    )
    assert (await unknown.enrich(IP)).verdict == "unknown"


async def test_crowdsec_lapi_ban() -> None:
    import json
    from datetime import timedelta

    from decoy.connectors.builtin.crowdsec import CrowdSecLapiConfig, CrowdSecLapiConnector

    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if req.url.path == "/v1/watchers/login":
            return httpx.Response(200, json={"token": "jwt", "expire": "x"})
        return httpx.Response(201, json=["42"])

    cfg = CrowdSecLapiConfig(
        lapi_url="http://crowdsec.example.com:8080/", machine_id="decoy", password=SecretStr("p")
    )
    req = ActionRequest(indicator=IP, action="ban", duration=timedelta(hours=24))
    result = await CrowdSecLapiConnector(cfg, _client(handler)).respond(req)
    assert result.ok and result.external_id == "42"
    assert json.loads(seen[0].content) == {"machine_id": "decoy", "password": "p"}
    assert seen[1].headers["Authorization"] == "Bearer jwt"
    (alert,) = json.loads(seen[1].content)
    (decision,) = alert["decisions"]
    assert decision == {
        "duration": "24h",
        "origin": "decoy",
        "scenario": "decoy/deception",
        "scope": "Ip",
        "type": "ban",
        "value": IP.value,
    }


async def test_misp_share_adds_then_sights_and_enriches() -> None:
    import json

    from decoy.connectors.builtin.misp import MispConfig, MispConnector

    seen: list[httpx.Request] = []
    exists = {"value": False}

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if req.url.path == "/attributes/add/7":
            if exists["value"]:
                return httpx.Response(403, json={"errors": "A similar attribute already exists"})
            exists["value"] = True
            return httpx.Response(200, json={"Attribute": {"uuid": "u-1"}})
        if req.url.path == "/sightings/add":
            return httpx.Response(200, json={"Sighting": {}})
        return httpx.Response(
            200, json={"response": {"Attribute": [{"event_id": "7"}, {"event_id": "9"}]}}
        )

    cfg = MispConfig(url="https://misp.example.com/", api_key=SecretStr("k"), event_id=7)
    conn = MispConnector(cfg, _client(handler))
    req = ActionRequest(indicator=IP, action="add_attribute", techniques=("T1110",))
    first = await conn.share(req)
    assert first.ok and first.external_id == "u-1"
    body = json.loads(seen[0].content)
    assert (body["type"], body["value"], seen[0].headers["Authorization"]) == (
        "ip-src",
        IP.value,
        "k",
    )
    again = await conn.share(req)
    assert again.ok and seen[-1].url.path == "/sightings/add"
    found = await conn.enrich(IP)
    assert found.verdict == "suspicious" and found.data["events"] == ["7", "9"]


async def test_geoip(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from decoy.connectors.builtin import geoip

    city, asn = tmp_path / "city.mmdb", tmp_path / "asn.mmdb"
    city.write_bytes(b"")
    asn.write_bytes(b"")
    records = {
        str(city): {
            "country": {"iso_code": "NL", "names": {"en": "Netherlands"}},
            "city": {"names": {"en": "Amsterdam"}},
        },
        str(asn): {"autonomous_system_number": 64500, "autonomous_system_organization": "Example"},
    }

    class Fake:
        def __init__(self, path: str) -> None:
            self.path = path

        def get(self, _ip: str) -> object:
            return records[self.path]

    monkeypatch.setattr(geoip, "_reader", lambda path, _m: Fake(path))
    cfg = geoip.GeoIpConfig(city_db=str(city), asn_db=str(asn))
    result = await geoip.GeoIpConnector(cfg, _client(lambda _r: httpx.Response(500))).enrich(IP)
    assert result.summary == "Amsterdam, Netherlands, Example, AS64500"
    assert result.data == {
        "country": "NL",
        "country_name": "Netherlands",
        "city": "Amsterdam",
        "asn": 64500,
        "as_org": "Example",
    }
    with pytest.raises(ValueError, match="mmdb"):
        geoip.GeoIpConfig(city_db="/etc/passwd")
