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
