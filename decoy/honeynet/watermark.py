# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Watermarked synthetic data for one cell (Postgres rows, AD users, web app, host files).

Every value is derived with HMAC from the install key and the cell id: the same cell always
gets the same data (restarts, audits), two cells never share a watermark, canary id,
honeytoken or row reference, so anything exfiltrated from a cell is attributable to the
session the cell was allocated for (`HoneynetCell.markers`). No real-looking identity or card
numbers are generated (policy pending legal review, see docs/spec/roadmap.md).
"""

import base64
import hashlib
import hmac
import uuid
from dataclasses import dataclass

from decoy.honeynet.types import CellRole

_FIRST = (
    "Ana", "Bruno", "Carla", "Diego", "Elisa", "Felipe", "Gabriela", "Heitor", "Iara", "Joao",
    "Larissa", "Marcos", "Natalia", "Otavio", "Paula", "Rafael", "Sofia", "Tiago", "Vitoria",
    "Yuri",
)  # fmt: skip
_LAST = (
    "Almeida", "Barbosa", "Cardoso", "Dias", "Esteves", "Ferraz", "Gomes", "Henriques", "Lima",
    "Moura", "Nogueira", "Oliveira", "Pacheco", "Queiroz", "Ribeiro", "Santos", "Teixeira",
    "Vasconcelos",
)  # fmt: skip
_SEGMENTS = ("retail", "private", "corporate", "sme")
IMDS_ROLE = "tessiva-app-role"
IMDS_ENDPOINT = "http://metadata:8080/"
"""Fake IMDS address advertised in the cell (unprivileged port: the service runs non-root)."""


def _mac(key: bytes, cell_id: uuid.UUID, label: str) -> bytes:
    return hmac.new(key, f"{cell_id}|{label}".encode(), hashlib.sha256).digest()


def _b32(raw: bytes, n: int) -> str:
    return base64.b32encode(raw).decode().rstrip("=").lower()[:n]


def _pick[T](seq: tuple[T, ...], raw: bytes) -> T:
    return seq[int.from_bytes(raw[:4], "big") % len(seq)]


@dataclass(frozen=True, slots=True)
class Customer:
    ref: str
    """Per-row watermark (`TSV-` + 10 base32), unique per cell and row."""
    name: str
    email: str
    segment: str
    balance_cents: int
    note: str


@dataclass(frozen=True, slots=True)
class AdUser:
    username: str
    password: str
    description: str


@dataclass(frozen=True, slots=True)
class CellData:
    cell_id: uuid.UUID
    domain: str
    watermark: str
    canary_ids: dict[str, str]
    """Slot (`web_statement`, `db_note`, `host_notes`, `ad_description`) -> canary id."""
    canary_urls: tuple[str, ...]
    dns_canaries: tuple[str, ...]
    host_user: str
    host_password: str
    db_name: str
    db_user: str
    db_password: str
    ad_admin_password: str
    ad_users: tuple[AdUser, ...]
    aws_access_key_id: str
    aws_secret_access_key: str
    aws_session_token: str
    aws_account_id: str
    customers: tuple[Customer, ...]

    def markers(self) -> list[str]:
        """Every attributable value planted in the cell (searched by the attribution API)."""
        out = [self.watermark, *self.canary_ids.values(), *self.dns_canaries]
        out += [self.host_user, self.db_user, self.aws_access_key_id]
        out += [u.username for u in self.ad_users]
        out += [c.ref for c in self.customers]
        return list(dict.fromkeys(out))

    def payload(self, role: CellRole) -> dict[str, object]:
        """What one container needs (passed as base64 JSON in `DECOY_CELL_DATA`)."""
        d = self.domain
        match role:
            case CellRole.WEB:
                return {
                    "company": "Tessiva Bank",
                    "domain": d,
                    "watermark": self.watermark,
                    "customers": [_customer_json(c) for c in self.customers[:20]],
                    "config": {
                        "DATABASE_URL": f"postgresql://{self.db_user}:{self.db_password}"
                        f"@db01.{d}:5432/{self.db_name}",
                        "DEPLOY_SSH_HOST": f"app01.{d}",
                        "DEPLOY_SSH_USER": self.host_user,
                        "DEPLOY_SSH_PASSWORD": self.host_password,
                        "STATEMENT_ARCHIVE": self.canary_urls[0],
                        "AWS_EC2_METADATA_SERVICE_ENDPOINT": IMDS_ENDPOINT,
                    },
                }
            case CellRole.HOST:
                home = f"/home/{self.host_user}"
                notes = [
                    f"migration notes ({self.watermark})",
                    f"statement archive: {self.canary_urls[1]}",
                    f"db: psql -h db01.{d} -U {self.db_user} {self.db_name}",
                    f"dc: dc01.{d} (realm {d.upper()})",
                    *(f"monitoring: {h}" for h in self.dns_canaries[:1]),
                ]
                return {
                    "users": [{"name": self.host_user, "password": self.host_password}],
                    "files": [
                        {
                            "path": f"{home}/.aws/credentials",
                            "mode": "0600",
                            "content": "[default]\n"
                            f"aws_access_key_id = {self.aws_access_key_id}\n"
                            f"aws_secret_access_key = {self.aws_secret_access_key}\n",
                        },
                        {
                            "path": f"{home}/.aws/config",
                            "mode": "0600",
                            "content": "[default]\nregion = sa-east-1\n"
                            f"ec2_metadata_service_endpoint = {IMDS_ENDPOINT}\n",
                        },
                        {
                            "path": f"{home}/.pgpass",
                            "mode": "0600",
                            "content": f"db01.{d}:5432:{self.db_name}:{self.db_user}:"
                            f"{self.db_password}\n",
                        },
                        {"path": f"{home}/notes.txt", "mode": "0644", "content": "\n".join(notes)},
                    ],
                }
            case CellRole.DB:
                # Credentials and seed SQL travel as POSTGRES_* / DECOY_SEED_SQL (cell.py).
                return {"database": self.db_name, "watermark": self.watermark}
            case CellRole.DC:
                return {
                    "realm": d.upper(),
                    "domain": d.split(".")[0].upper(),
                    "admin_password": self.ad_admin_password,
                    "users": [
                        {"username": u.username, "password": u.password,
                         "description": u.description}
                        for u in self.ad_users
                    ],
                }  # fmt: skip
            case CellRole.IMDS:
                return {
                    "role": IMDS_ROLE,
                    "access_key_id": self.aws_access_key_id,
                    "secret_access_key": self.aws_secret_access_key,
                    "token": self.aws_session_token,
                    "account_id": self.aws_account_id,
                    "region": "sa-east-1",
                }

    def seed_sql(self) -> str:
        """Schema and rows of the cell database (literals escaped; values are generated)."""
        rows = ",\n".join(
            f"  ({_q(c.ref)}, {_q(c.name)}, {_q(c.email)}, {_q(c.segment)}, "
            f"{c.balance_cents}, {_q(c.note)})"
            for c in self.customers
        )
        return (
            "CREATE TABLE customers (ref text PRIMARY KEY, name text NOT NULL, email text NOT "
            "NULL, segment text NOT NULL, balance_cents bigint NOT NULL, note text NOT NULL);\n"
            f"INSERT INTO customers VALUES\n{rows};\n"
            "CREATE TABLE app_settings (key text PRIMARY KEY, value text NOT NULL);\n"
            "INSERT INTO app_settings VALUES\n"
            f"  ('build', {_q(self.watermark)}),\n"
            f"  ('statement_archive', {_q(self.canary_urls[2])}),\n"
            f"  ('aws_access_key_id', {_q(self.aws_access_key_id)});\n"
        )


def _q(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _customer_json(c: Customer) -> dict[str, object]:
    return {
        "ref": c.ref,
        "name": c.name,
        "email": c.email,
        "segment": c.segment,
        "balance_cents": c.balance_cents,
        "note": c.note,
    }


CANARY_SLOTS = ("web_statement", "host_notes", "db_note", "ad_description")


def generate_cell_data(
    key: bytes,
    cell_id: uuid.UUID,
    *,
    domain: str,
    trap_url: str,
    dns_zone: str = "",
    rows: int = 50,
) -> CellData:
    """Deterministic data of one cell: same `(key, cell_id)` -> same data."""

    def mac(label: str) -> bytes:
        return _mac(key, cell_id, label)

    canaries = {slot: _b32(mac(f"canary|{slot}"), 10) for slot in CANARY_SLOTS}
    base = trap_url.rstrip("/")
    urls = tuple(
        f"{base}/c/{canaries[s]}/statements/{_b32(mac(f'doc|{s}'), 8)}.pdf"
        for s in ("web_statement", "host_notes", "db_note")
    )
    zone = dns_zone.strip(".")
    dns = (f"{canaries['ad_description']}.{zone}",) if zone else ()
    watermark = "wm" + _b32(mac("watermark"), 14)
    customers = []
    for i in range(rows):
        r = mac(f"row|{i}")
        first, last = _pick(_FIRST, r[0:4]), _pick(_LAST, r[4:8])
        ref = "TSV-" + _b32(r[8:16], 10).upper()
        customers.append(
            Customer(
                ref=ref,
                name=f"{first} {last}",
                email=f"{first}.{last}{int.from_bytes(r[16:18], 'big') % 100}@{domain}".lower(),
                segment=_pick(_SEGMENTS, r[18:22]),
                balance_cents=int.from_bytes(r[22:26], "big") % 50_000_000,
                note=f"statement {urls[2]}" if i == 0 else f"kyc reviewed ({ref})",
            )
        )
    ad_users = tuple(
        AdUser(
            username=f"svc-{_b32(mac(f'ad|{name}'), 6)}",
            password=_b32(mac(f"adpw|{name}"), 16),
            description=(
                f"{name} service account; health {dns[0]}"
                if dns and name == "backup"
                else f"{name} service account"
            ),
        )
        for name in ("backup", "reporting", "deploy")
    )
    aws = mac("aws")
    return CellData(
        cell_id=cell_id,
        domain=domain,
        watermark=watermark,
        canary_ids=canaries,
        canary_urls=urls,
        dns_canaries=dns,
        host_user=f"ops-{_b32(mac('host_user'), 5)}",
        host_password=_b32(mac("host_password"), 16),
        db_name="core_banking",
        db_user=f"app_{_b32(mac('db_user'), 5)}",
        db_password=_b32(mac("db_password"), 20),
        ad_admin_password="Aa1!" + _b32(mac("ad_admin"), 20),
        ad_users=ad_users,
        aws_access_key_id="AKIA" + _b32(aws[:10], 16).upper(),
        aws_secret_access_key=base64.b64encode(aws[10:32] + mac("aws2")[:8]).decode()[:40],
        aws_session_token=base64.b64encode(mac("aws_token") + mac("aws_token2")).decode(),
        aws_account_id=str(int.from_bytes(mac("account")[:8], "big") % 10**12).zfill(12),
        customers=tuple(customers),
    )
