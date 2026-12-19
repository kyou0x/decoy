# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""SAML 2.0 single sign-on (service provider, SP-initiated, HTTP-Redirect + HTTP-POST).

`/auth/saml/login` sends an AuthnRequest to the IdP; the IdP posts a Response to
`/auth/saml/acs`. The request ID and return path live in a short-lived signed cookie, and
the Response must answer that request (`InResponseTo`), so IdP-initiated and replayed
responses are refused.

Signature handling defends against XML signature wrapping: the document must contain
exactly one Assertion, the signature is checked with the configured IdP certificate(s)
(SHA-256 or stronger, RSA or ECDSA), and every claim is read only from the element the
signature covers. Encrypted assertions are not supported.
"""

import base64
import copy
import secrets
import zlib
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode
from xml.sax.saxutils import escape, quoteattr

from cryptography import x509
from lxml import etree
from signxml.algorithms import SignatureMethod
from signxml.exceptions import InvalidInput, InvalidSignature
from signxml.verifier import SignatureConfiguration, XMLVerifier

from decoy import config
from decoy.auth.sso import SsoError, SsoIdentity, decode_flow, encode_flow, safe_next

FLOW_COOKIE = "decoy_saml"
FLOW_AUDIENCE = "decoy-saml-flow"
CLOCK_SKEW = timedelta(seconds=90)
NS = {
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
}
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
EMAIL_ATTRIBUTES = (
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
    "urn:oid:0.9.2342.19200300.100.1.3",
    "mail",
)
SIGNATURE_METHODS = frozenset(
    {
        SignatureMethod.RSA_SHA256,
        SignatureMethod.RSA_SHA384,
        SignatureMethod.RSA_SHA512,
        SignatureMethod.ECDSA_SHA256,
        SignatureMethod.ECDSA_SHA384,
        SignatureMethod.ECDSA_SHA512,
        SignatureMethod.SHA256_RSA_MGF1,
        SignatureMethod.SHA384_RSA_MGF1,
        SignatureMethod.SHA512_RSA_MGF1,
    }
)
_PARSER = etree.XMLParser(
    resolve_entities=False, no_network=True, huge_tree=False, remove_comments=True
)
MAX_RESPONSE_BYTES = 256 * 1024


class SamlError(SsoError):
    """SAML sign-in refused."""


def enabled() -> bool:
    return bool(
        config.DECOY__SAML_IDP_ENTITY_ID
        and config.DECOY__SAML_IDP_SSO_URL
        and config.DECOY__SAML_IDP_CERT
    )


def idp_certificates() -> list[x509.Certificate]:
    """Every PEM certificate in `DECOY__SAML_IDP_CERT` (several during key rotation)."""
    pem = config.DECOY__SAML_IDP_CERT.replace("\\n", "\n").encode()
    try:
        return x509.load_pem_x509_certificates(pem)
    except ValueError as exc:
        raise SamlError(f"DECOY__SAML_IDP_CERT is not valid PEM: {exc}") from exc


def _now() -> datetime:
    return datetime.now(UTC)


def _instant(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def sp_metadata() -> str:
    """SP metadata for the IdP (entity ID, ACS, NameID format, signed assertions wanted)."""
    entity = quoteattr(config.DECOY__SAML_SP_ENTITY_ID)
    acs = quoteattr(config.DECOY__SAML_ACS_URL)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID={entity}>'
        '<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" '
        'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
        "<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>"
        '<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
        f'Location={acs} index="0" isDefault="true"/>'
        "</md:SPSSODescriptor></md:EntityDescriptor>"
    )


def login_redirect(next_path: str | None) -> tuple[str, str]:
    """(IdP URL with a deflated AuthnRequest, flow cookie value)."""
    request_id = "_" + secrets.token_hex(20)
    authn = (
        '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
        'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
        f'ID="{request_id}" Version="2.0" IssueInstant="{_instant(_now())}" '
        f"Destination={quoteattr(config.DECOY__SAML_IDP_SSO_URL)} "
        f"AssertionConsumerServiceURL={quoteattr(config.DECOY__SAML_ACS_URL)} "
        'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
        f"<saml:Issuer>{escape(config.DECOY__SAML_SP_ENTITY_ID)}</saml:Issuer>"
        '<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" '
        'AllowCreate="true"/>'
        "</samlp:AuthnRequest>"
    )
    deflater = zlib.compressobj(wbits=-15)
    raw = deflater.compress(authn.encode()) + deflater.flush()
    query = urlencode({"SAMLRequest": base64.b64encode(raw).decode()})
    sep = "&" if "?" in config.DECOY__SAML_IDP_SSO_URL else "?"
    cookie = encode_flow(FLOW_AUDIENCE, {"rid": request_id, "next": safe_next(next_path)})
    return f"{config.DECOY__SAML_IDP_SSO_URL}{sep}{query}", cookie


def flow_from_cookie(token: str | None) -> tuple[str, str]:
    """(request ID, return path) of the pending sign-in."""
    c = decode_flow(FLOW_AUDIENCE, token)
    if not isinstance(c.get("rid"), str):
        raise SamlError("flow cookie lacks the request ID")
    return c["rid"], safe_next(c.get("next"))


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)
    except ValueError as exc:
        raise SamlError(f"bad timestamp {value!r}") from exc


def _verify(root: Any) -> Any:
    """The signed Assertion element (verified), never the raw document."""
    assertions = root.findall(".//saml:Assertion", NS)
    if root.findall(".//saml:EncryptedAssertion", NS):
        raise SamlError("encrypted assertions are not supported")
    if len(assertions) != 1:
        raise SamlError(f"expected one Assertion, found {len(assertions)}")
    response_signed = root.find("ds:Signature", NS) is not None
    target = root if response_signed else copy.deepcopy(assertions[0])
    expect = SignatureConfiguration(
        location="./", expect_references=1, signature_methods=SIGNATURE_METHODS
    )
    errors: list[str] = []
    for cert in idp_certificates():
        try:
            result = XMLVerifier().verify(
                copy.deepcopy(target), x509_cert=cert, expect_config=expect, id_attribute="ID"
            )
        except (InvalidSignature, InvalidInput) as exc:
            errors.append(str(exc))
            continue
        signed = result.signed_xml  # type: ignore[union-attr]
        if signed is None:
            break
        if etree.QName(signed).localname == "Assertion":
            return signed
        inner = signed.findall("saml:Assertion", NS)
        if len(inner) != 1:
            raise SamlError("signed Response does not contain exactly one Assertion")
        return inner[0]
    raise SamlError(f"signature rejected: {'; '.join(errors) or 'no signature'}")


def _attributes(assertion: Any) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for attr in assertion.findall("saml:AttributeStatement/saml:Attribute", NS):
        names = {attr.get("Name") or "", attr.get("FriendlyName") or ""}
        values = [(v.text or "").strip() for v in attr.findall("saml:AttributeValue", NS)]
        for n in names - {""}:
            out.setdefault(n, []).extend(values)
    return out


def parse_response(saml_response: str, request_id: str) -> SsoIdentity:
    """Verify a base64 `SAMLResponse` posted to the ACS and return the asserted identity."""
    try:
        raw = base64.b64decode(saml_response, validate=False)
    except ValueError as exc:
        raise SamlError("SAMLResponse is not base64") from exc
    if len(raw) > MAX_RESPONSE_BYTES:
        raise SamlError("SAMLResponse too large")
    try:
        root = etree.fromstring(raw, parser=_PARSER)
    except etree.XMLSyntaxError as exc:
        raise SamlError(f"SAMLResponse is not XML: {exc}") from exc
    if etree.QName(root).text != f"{{{NS['samlp']}}}Response":
        raise SamlError("not a SAML Response")
    status_code = root.find("samlp:Status/samlp:StatusCode", NS)
    if status_code is None or status_code.get("Value") != SUCCESS:
        raise SamlError(
            f"IdP status {status_code.get('Value') if status_code is not None else None}"
        )
    if root.get("InResponseTo") not in (None, request_id):
        raise SamlError("Response InResponseTo does not match the pending request")
    if root.get("Destination") not in (None, config.DECOY__SAML_ACS_URL):
        raise SamlError("Response Destination is not this ACS")

    a = _verify(root)
    now = _now()
    issuer = a.findtext("saml:Issuer", namespaces=NS)
    if (issuer or "").strip() != config.DECOY__SAML_IDP_ENTITY_ID:
        raise SamlError(f"unexpected issuer {issuer!r}")
    conditions = a.find("saml:Conditions", NS)
    if conditions is None:
        raise SamlError("assertion has no Conditions")
    not_before = _parse_time(conditions.get("NotBefore"))
    not_after = _parse_time(conditions.get("NotOnOrAfter"))
    if not_before and now + CLOCK_SKEW < not_before:
        raise SamlError("assertion not yet valid")
    if not not_after or now - CLOCK_SKEW >= not_after:
        raise SamlError("assertion expired")
    audiences = {
        (x.text or "").strip()
        for x in conditions.findall("saml:AudienceRestriction/saml:Audience", NS)
    }
    if config.DECOY__SAML_SP_ENTITY_ID not in audiences:
        raise SamlError("assertion audience is not this SP")

    subject = a.find("saml:Subject", NS)
    name_id = subject.find("saml:NameID", NS) if subject is not None else None
    if name_id is None or not (name_id.text or "").strip():
        raise SamlError("assertion has no NameID")
    confirmed = False
    for sc in subject.findall("saml:SubjectConfirmation", NS):  # type: ignore[union-attr]
        data = sc.find("saml:SubjectConfirmationData", NS)
        if sc.get("Method") != BEARER or data is None:
            continue
        until = _parse_time(data.get("NotOnOrAfter"))
        if (
            data.get("InResponseTo") == request_id
            and data.get("Recipient") == config.DECOY__SAML_ACS_URL
            and until is not None
            and now - CLOCK_SKEW < until
        ):
            confirmed = True
    if not confirmed:
        raise SamlError("no valid bearer SubjectConfirmation for this request and ACS")

    attrs = _attributes(a)
    email = next(
        (
            attrs[n][0]
            for n in (config.DECOY__SAML_EMAIL_ATTRIBUTE, *EMAIL_ATTRIBUTES)
            if attrs.get(n)
        ),
        "",
    )
    nameid = name_id.text.strip()
    if not email and name_id.get("Format", "").endswith("emailAddress"):
        email = nameid
    name = (attrs.get(config.DECOY__SAML_NAME_ATTRIBUTE) or [""])[0]
    return SsoIdentity(
        method="saml",
        issuer=config.DECOY__SAML_IDP_ENTITY_ID,
        subject=nameid,
        email=email,
        # The IdP is the directory of record for its users; SAML has no verified flag.
        email_verified=bool(email),
        name=name,
        groups=attrs.get(config.DECOY__SAML_GROUPS_ATTRIBUTE, []),
    )
