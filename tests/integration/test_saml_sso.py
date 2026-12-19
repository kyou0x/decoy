# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""SAML 2.0 sign-in against a fake IdP (in-process signing) and a real Postgres."""

import base64
import copy
import uuid
import zlib
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml.signer import XMLSigner
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from decoy import config
from decoy.api.app import create_app
from decoy.db.engine import get_async_session
from decoy.db.enums import MemberRole
from decoy.db.models import Membership, Organization, User

pytestmark = pytest.mark.anyio

IDP = "https://idp.example.com/saml"
SSO_URL = "https://idp.example.com/saml/sso"
SP = "http://api.example.com/api/v1/auth/saml/metadata"
ACS = "http://api.example.com/api/v1/auth/saml/acs"
APP = "http://app.example.com"
P = "urn:oasis:names:tc:SAML:2.0:protocol"
A = "urn:oasis:names:tc:SAML:2.0:assertion"
EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"


def keypair() -> tuple[rsa.RSAPrivateKey, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp.example.com")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return key, cert.public_bytes(serialization.Encoding.PEM).decode()


IDP_KEY, IDP_CERT = keypair()
OTHER_KEY, OTHER_CERT = keypair()


def _ts(delta: timedelta = timedelta()) -> str:
    return (datetime.now(UTC) + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sign(el: Any, key: rsa.RSAPrivateKey = IDP_KEY, cert: str = IDP_CERT) -> Any:
    signer = XMLSigner(c14n_algorithm=EXC_C14N)
    return signer.sign(el, key=key, cert=cert, reference_uri=el.get("ID"))


def assertion(request_id: str, **over: Any) -> Any:
    o: dict[str, Any] = {
        "issuer": IDP,
        "audience": SP,
        "recipient": ACS,
        "in_response_to": request_id,
        "not_after": timedelta(minutes=5),
        "email": "ana@example.com",
        "groups": ["decoy-admins"],
        "nameid": "ana@example.com",
        **over,
    }
    a = etree.Element(f"{{{A}}}Assertion", nsmap={"saml": A})
    a.set("ID", "_a" + uuid.uuid4().hex)
    a.set("Version", "2.0")
    a.set("IssueInstant", _ts())
    etree.SubElement(a, f"{{{A}}}Issuer").text = o["issuer"]
    subj = etree.SubElement(a, f"{{{A}}}Subject")
    nid = etree.SubElement(subj, f"{{{A}}}NameID")
    nid.set("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
    nid.text = o["nameid"]
    sc = etree.SubElement(subj, f"{{{A}}}SubjectConfirmation")
    sc.set("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
    scd = etree.SubElement(sc, f"{{{A}}}SubjectConfirmationData")
    scd.set("InResponseTo", o["in_response_to"])
    scd.set("Recipient", o["recipient"])
    scd.set("NotOnOrAfter", _ts(o["not_after"]))
    cond = etree.SubElement(a, f"{{{A}}}Conditions")
    cond.set("NotBefore", _ts(timedelta(minutes=-1)))
    cond.set("NotOnOrAfter", _ts(o["not_after"]))
    etree.SubElement(etree.SubElement(cond, f"{{{A}}}AudienceRestriction"), f"{{{A}}}Audience").text = o["audience"]  # fmt: skip
    stmt = etree.SubElement(a, f"{{{A}}}AttributeStatement")
    for name, values in (("email", [o["email"]]), ("name", ["Ana"]), ("groups", o["groups"])):
        attr = etree.SubElement(stmt, f"{{{A}}}Attribute", Name=name)
        for v in values:
            etree.SubElement(attr, f"{{{A}}}AttributeValue").text = v
    return a


def response(request_id: str, assertions: list[Any], status: str = "Success") -> Any:
    r = etree.Element(f"{{{P}}}Response", nsmap={"samlp": P, "saml": A})
    r.set("ID", "_r" + uuid.uuid4().hex)
    r.set("Version", "2.0")
    r.set("IssueInstant", _ts())
    r.set("InResponseTo", request_id)
    r.set("Destination", ACS)
    etree.SubElement(r, f"{{{A}}}Issuer").text = IDP
    st = etree.SubElement(etree.SubElement(r, f"{{{P}}}Status"), f"{{{P}}}StatusCode")
    st.set("Value", f"urn:oasis:names:tc:SAML:2.0:status:{status}")
    for a in assertions:
        r.append(a)
    return r


def encode(el: Any) -> str:
    return base64.b64encode(etree.tostring(el)).decode()


@pytest.fixture
async def org(db: AsyncSession) -> Organization:
    o = Organization(name="Example", slug=f"example-{uuid.uuid4().hex[:6]}")
    db.add(o)
    await db.commit()
    return o


@pytest.fixture
async def client(
    monkeypatch: pytest.MonkeyPatch, db_url: str, org: Organization
) -> AsyncIterator[httpx.AsyncClient]:
    monkeypatch.setenv("DECOY__JWT_SECRET", "test-secret-not-used-elsewhere-0123456789")
    for name, value in {
        "DECOY__SAML_IDP_ENTITY_ID": IDP,
        "DECOY__SAML_IDP_SSO_URL": SSO_URL,
        "DECOY__SAML_IDP_CERT": IDP_CERT,
        "DECOY__SAML_SP_ENTITY_ID": SP,
        "DECOY__SAML_ACS_URL": ACS,
        "DECOY__SSO_DEFAULT_ORG": org.slug,
        "DECOY__SSO_ROLE_MAP": ["decoy-admins=admin"],
        "DECOY__APP_URL": APP,
    }.items():
        monkeypatch.setattr(config, name, value)
    engine = create_async_engine(db_url)
    maker = async_sessionmaker(engine, expire_on_commit=False)

    async def session() -> AsyncIterator[AsyncSession]:
        async with maker() as s:
            yield s

    app = create_app()
    app.dependency_overrides[get_async_session] = session
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://api.example.com"
    ) as c:
        yield c
    await engine.dispose()


async def start(client: httpx.AsyncClient, next_path: str = "/alerts") -> str:
    """Begin sign-in; returns the AuthnRequest ID the Response must answer."""
    r = await client.get("/api/v1/auth/saml/login", params={"next": next_path})
    assert r.status_code == 303
    loc = urlparse(r.headers["location"])
    assert f"{loc.scheme}://{loc.netloc}{loc.path}" == SSO_URL
    raw = base64.b64decode(parse_qs(loc.query)["SAMLRequest"][0])
    req = etree.fromstring(zlib.decompress(raw, -15))
    assert req.get("AssertionConsumerServiceURL") == ACS
    assert req.findtext(f"{{{A}}}Issuer") == SP
    request_id = req.get("ID")
    assert request_id
    return request_id


async def post(client: httpx.AsyncClient, el: Any) -> httpx.Response:
    return await client.post("/api/v1/auth/saml/acs", data={"SAMLResponse": encode(el)})


async def test_signed_assertion_signs_in_with_mapped_role(
    client: httpx.AsyncClient, db: AsyncSession, org: Organization
) -> None:
    rid = await start(client)
    r = await post(client, response(rid, [_sign(assertion(rid))]))

    assert r.status_code == 303 and r.headers["location"] == f"{APP}/alerts"
    assert (await client.get("/api/v1/auth/me")).json()["user"]["email"] == "ana@example.com"
    user = await db.scalar(select(User).where(User.email == "ana@example.com"))
    assert user is not None and (user.sso_issuer, user.sso_subject) == (IDP, "ana@example.com")
    role = await db.scalar(
        select(Membership.role).where(
            Membership.user_id == user.id, Membership.organization_id == org.id
        )
    )
    assert role == MemberRole.ADMIN


async def test_signed_response_signs_in(client: httpx.AsyncClient) -> None:
    rid = await start(client)
    r = await post(client, _sign(response(rid, [assertion(rid)])))
    assert r.headers["location"] == f"{APP}/alerts"


def _tampered(rid: str) -> Any:
    signed = _sign(assertion(rid))
    signed.find(f".//{{{A}}}AttributeValue").text = "mallory@example.com"
    return response(rid, [signed])


def _wrapped(rid: str) -> Any:
    """XML signature wrapping: a valid signed assertion plus an unsigned evil one."""
    good = _sign(assertion(rid, email="ana@example.com"))
    evil = assertion(rid, email="mallory@example.com", nameid="mallory@example.com")
    r = response(rid, [evil])
    ext = etree.SubElement(r, f"{{{P}}}Extensions")
    ext.append(copy.deepcopy(good))
    return r


CASES: dict[str, Callable[[str], Any]] = {
    "unsigned": lambda rid: response(rid, [assertion(rid)]),
    "foreign-key": lambda rid: response(rid, [_sign(assertion(rid), OTHER_KEY, OTHER_CERT)]),
    "tampered": _tampered,
    "wrapping": _wrapped,
    "audience": lambda rid: response(rid, [_sign(assertion(rid, audience="https://other/sp"))]),
    "expired": lambda rid: response(rid, [_sign(assertion(rid, not_after=timedelta(minutes=-5)))]),
    "other-request": lambda rid: response(rid, [_sign(assertion("_other"))]),
    "recipient": lambda rid: response(rid, [_sign(assertion(rid, recipient="https://evil/acs"))]),
    "issuer": lambda rid: response(rid, [_sign(assertion(rid, issuer="https://evil/idp"))]),
    "status": lambda rid: response(rid, [_sign(assertion(rid))], status="Requester"),
}


@pytest.mark.parametrize("case", list(CASES))
async def test_sign_in_is_refused(client: httpx.AsyncClient, case: str) -> None:
    rid = await start(client)
    r = await post(client, CASES[case](rid))
    assert r.status_code == 303 and r.headers["location"] == f"{APP}/sign-in?error=sso"
    assert config.DECOY__SESSION_COOKIE_NAME not in r.cookies


async def test_idp_initiated_response_is_refused(client: httpx.AsyncClient) -> None:
    """No pending request (no flow cookie): unsolicited or replayed responses fail."""
    rid = "_unsolicited"
    r = await post(client, response(rid, [_sign(assertion(rid))]))
    assert r.headers["location"] == f"{APP}/sign-in?error=sso"


async def test_metadata_and_config(client: httpx.AsyncClient) -> None:
    md = etree.fromstring((await client.get("/api/v1/auth/saml/metadata")).content)
    assert md.get("entityID") == SP
    acs = md.find(".//{urn:oasis:names:tc:SAML:2.0:metadata}AssertionConsumerService")
    assert acs is not None and acs.get("Location") == ACS
    body = (await client.get("/api/v1/auth/sso/config")).json()
    assert {"kind": "saml", "name": "SAML", "login_path": "/api/v1/auth/saml/login"} in body[
        "providers"
    ]
