# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""SQLAlchemy tables (frozen contract). Tables only; enums live in `decoy.db.enums`.

JSONB columns hold serialized Pydantic models; the model that validates each
column is named in its comment. Python attribute `meta` maps to the SQL column
`metadata` (the name `metadata` is reserved by SQLAlchemy declarative).
"""

import uuid
from datetime import date, datetime
from enum import StrEnum
from typing import Any

import uuid6
from sqlalchemy import (
    ARRAY,
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy import Enum as SAEnum
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import DeclarativeBase, Mapped, declared_attr, mapped_column

from decoy.db.enums import (
    ActionMode,
    ActorPolicy,
    ActorType,
    AiFindingStatus,
    AlertSource,
    AlertStatus,
    Classification,
    ConnectorActionStatus,
    DecoyCategory,
    DecoyStatus,
    DecoyType,
    DeliveryStatus,
    DetectorKind,
    EngagementStrategy,
    EventAction,
    HandoffCredentialKind,
    HoneynetCellStatus,
    HuntStatus,
    HuntTrigger,
    IndicatorKind,
    IntegrationType,
    IntentStage,
    IocType,
    LabRunStatus,
    LureLayer,
    MemberRole,
    Protocol,
    RuleScope,
    SensorKind,
    SensorStatus,
    SessionStatus,
    Severity,
)


def new_uuid7() -> uuid.UUID:
    """UUID v7 primary key (time-ordered)."""
    return uuid.UUID(bytes=uuid6.uuid7().bytes)


def pg_enum[E: StrEnum](enum_cls: type[E], name: str) -> SAEnum:
    """Native PostgreSQL enum storing the StrEnum *values*."""
    return SAEnum(
        enum_cls,
        name=name,
        values_callable=lambda e: [m.value for m in e],
        native_enum=True,
        validate_strings=True,
    )


class Base(DeclarativeBase):
    type_annotation_map = {  # noqa: RUF012
        dict[str, Any]: JSONB,
        uuid.UUID: PGUUID(as_uuid=True),
        datetime: DateTime(timezone=True),
    }


class TimestampedBase(Base):
    __abstract__ = True

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=new_uuid7)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


def workspace_fk() -> Mapped[uuid.UUID]:
    return mapped_column(
        PGUUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )


# --- Tenancy -----------------------------------------------------------------


class Organization(TimestampedBase):
    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    slug: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)


class User(TimestampedBase):
    __tablename__ = "users"

    email: Mapped[str] = mapped_column(String(320), nullable=False, unique=True)
    """Stored lowercased."""
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    """argon2id hash."""
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    is_superuser: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sso_issuer: Mapped[str | None] = mapped_column(String(512))
    sso_subject: Mapped[str | None] = mapped_column(String(255))
    """Stable IdP identity linked on the first SSO sign-in: OIDC `iss`/`sub`, or the SAML
    IdP entity ID and NameID."""

    __table_args__ = (UniqueConstraint("sso_issuer", "sso_subject", name="uq_users_sso_identity"),)


class Membership(TimestampedBase):
    """Organization membership. Grants `role` on every workspace of the organization."""

    __tablename__ = "memberships"
    __table_args__ = (
        UniqueConstraint("user_id", "organization_id", name="uq_memberships_user_org"),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    organization_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    role: Mapped[MemberRole] = mapped_column(pg_enum(MemberRole, "member_role"), nullable=False)


class Workspace(TimestampedBase):
    __tablename__ = "workspaces"
    __table_args__ = (UniqueConstraint("organization_id", "slug", name="uq_workspaces_org_slug"),)

    organization_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    slug: Mapped[str] = mapped_column(String(64), nullable=False)
    lure_settings: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.lures.types.LureSettings` (`{}` = defaults). Env values are the floor."""
    precision_settings: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.engine.types.PrecisionSettings` (`{}` = defaults)."""
    feed_settings: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.feeds.types.FeedSettings` (`{}` = defaults: block feeds off)."""
    dns_zone: Mapped[str] = mapped_column(String(253), nullable=False, server_default="")
    """Operator-owned decoy zone delegated to the DNS sensor (`canary.example.com`); empty =
    DNS canaries off. Decoy material embeds `<canary_id>.<dns_zone>` when set."""
    privacy_settings: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.privacy.types.PrivacySettings` (`{}` = defaults: everything kept, no
    pseudonymization, no legal hold)."""


class ApiKey(TimestampedBase):
    """Workspace API key `dk_<prefix>_<secret>`; `hashed_key` = sha256 hex of the full key."""

    __tablename__ = "api_keys"

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    prefix: Mapped[str] = mapped_column(String(32), nullable=False, unique=True)
    hashed_key: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# --- Sensors and decoys ------------------------------------------------------


class Sensor(TimestampedBase):
    """Enrolled sensor. `hashed_token` = sha256 hex of the `ds_<secret>` token."""

    __tablename__ = "sensors"

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    kind: Mapped[SensorKind] = mapped_column(pg_enum(SensorKind, "sensor_kind"), nullable=False)
    hashed_token: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    version: Mapped[str | None] = mapped_column(String(64))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[SensorStatus] = mapped_column(
        pg_enum(SensorStatus, "sensor_status"),
        nullable=False,
        server_default=SensorStatus.PENDING.value,
    )
    meta: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.sensors.types.SensorMetadata`."""


class Decoy(TimestampedBase):
    __tablename__ = "decoys"
    __table_args__ = (Index("ix_decoys_workspace_created", "workspace_id", "created_at"),)

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    sensor_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("sensors.id", ondelete="SET NULL"), index=True
    )
    """Pinned sensor. Null means every sensor of the matching kind serves it."""
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    type: Mapped[DecoyType] = mapped_column(pg_enum(DecoyType, "decoy_type"), nullable=False)
    category: Mapped[DecoyCategory] = mapped_column(
        pg_enum(DecoyCategory, "decoy_category"), nullable=False
    )
    status: Mapped[DecoyStatus] = mapped_column(
        pg_enum(DecoyStatus, "decoy_status"),
        nullable=False,
        server_default=DecoyStatus.ACTIVE.value,
    )
    placement: Mapped[str | None] = mapped_column(String(512))
    """Where the decoy is planted, slash-separated (e.g. `prod/k8s/payments`)."""
    tags: Mapped[list[str]] = mapped_column(
        ARRAY(String(64)), nullable=False, server_default=text("'{}'")
    )
    config: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """Per-type config model from `decoy.decoys.types.DECOY_CONFIG_MODELS`."""
    token_public: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.decoys.types.DecoyPublicMaterial`."""
    token_secret_hash: Mapped[str | None] = mapped_column(String(128))
    """sha256 hex of the primary secret when the trap validates by hash."""
    token_secret_encrypted: Mapped[str | None] = mapped_column(Text)
    """Fernet-encrypted `decoy.decoys.types.DecoySecretMaterial` JSON (artifact re-render)."""
    canary_id: Mapped[str] = mapped_column(String(16), nullable=False, unique=True)
    """10-char lowercase base32 id embedded in all decoy material."""
    last_triggered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    trigger_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))


# --- Telemetry ---------------------------------------------------------------


class Session(TimestampedBase):
    """Actor session built by the engine."""

    __tablename__ = "sessions"
    __table_args__ = (
        Index("ix_sessions_workspace_last_seen", "workspace_id", text("last_seen_at DESC")),
        Index("ix_sessions_workspace_actor_status", "workspace_id", "actor_key", "status"),
        Index("ix_sessions_workspace_lineage", "workspace_id", "credential_lineage"),
        Index("ix_sessions_agent_fingerprint", "agent_fingerprint_id"),
        Index("ix_sessions_operation", "operation_id"),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    actor_key: Mapped[str] = mapped_column(String(128), nullable=False)
    credential_lineage: Mapped[str | None] = mapped_column(String(128))
    """Credential or canary lineage key; equal lineage across IPs links sessions (lateral)."""
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    status: Mapped[SessionStatus] = mapped_column(
        pg_enum(SessionStatus, "session_status"),
        nullable=False,
        server_default=SessionStatus.ACTIVE.value,
    )
    classification: Mapped[Classification] = mapped_column(
        pg_enum(Classification, "classification"),
        nullable=False,
        server_default=Classification.UNKNOWN.value,
    )
    intent: Mapped[IntentStage | None] = mapped_column(pg_enum(IntentStage, "intent_stage"))
    """`None` until the engine analyzes the session."""
    intent_detail: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    """`decoy.engine.types.IntentAssessment` without `stage`."""
    known_actor_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("known_actors.id", ondelete="SET NULL"), index=True
    )
    """Known actor every event of the session matched at the last analysis."""
    src_ips: Mapped[list[str]] = mapped_column(
        ARRAY(String(64)), nullable=False, server_default=text("'{}'")
    )
    decoy_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(PGUUID(as_uuid=True)), nullable=False, server_default=text("'{}'")
    )
    features: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.engine.types.SessionFeatures`."""
    scores: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.engine.types.SessionScores` (score name -> 0..100)."""
    score_explanations: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.engine.types.ScoreExplanations` (score name -> ScoreResult)."""
    scoring_version: Mapped[str | None] = mapped_column(String(32))
    techniques: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    """list[`decoy.engine.types.TechniqueHit`]."""
    predicted_next: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    """`decoy.engine.types.Prediction`."""
    narrative: Mapped[str | None] = mapped_column(Text)
    narrative_model: Mapped[str | None] = mapped_column(String(64))
    narrative_details: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    """`decoy.engine.types.SessionNarrative`."""
    narrative_generated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    similar_session_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(PGUUID(as_uuid=True)), nullable=False, server_default=text("'{}'")
    )
    agent_fingerprint_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey(
            "agent_fingerprints.id",
            ondelete="SET NULL",
            name="fk_sessions_agent_fingerprint_id",
            use_alter=True,
        ),
    )
    """Agent fingerprint this session was attributed to (engine, on close or disclosure)."""
    ja4h: Mapped[str | None] = mapped_column(String(512))
    """Most frequent sensor JA4H of the session's events (operation clustering)."""
    user_agent: Mapped[str | None] = mapped_column(Text)
    """Most frequent User-Agent / SSH client version / MCP client of the session's events."""
    operation_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True),
        ForeignKey("operations.id", ondelete="SET NULL", name="fk_sessions_operation_id"),
    )
    """Operation the engine attributed this session to (`decoy.engine.operations`)."""
    engagement_strategy: Mapped[EngagementStrategy | None] = mapped_column(
        pg_enum(EngagementStrategy, "engagement_strategy")
    )
    """Engine-assigned engagement (`decoy.engine.engagement`); null = none assigned (known
    actor, lure-exempt client, or analyzed before this existed). Served to sensors by source IP."""
    engagement_reason: Mapped[str | None] = mapped_column(Text)
    """Why the engine picked `engagement_strategy` (rule that matched)."""


class Operation(TimestampedBase):
    """Sessions the engine attributes to one operator across addresses and time."""

    __tablename__ = "operations"
    __table_args__ = (
        Index("ix_operations_workspace_last_seen", "workspace_id", text("last_seen_at DESC")),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    session_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    src_ips: Mapped[list[str]] = mapped_column(
        ARRAY(String(64)), nullable=False, server_default=text("'{}'")
    )
    techniques: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    """list[str]: distinct technique ids of the member sessions."""
    max_malicious: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    evidence: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    """list[`decoy.engine.operations.OperationLink`]: why member sessions are linked."""


class Event(TimestampedBase):
    """One sensor event. `id` is the sensor-generated `event_id` (idempotent ingest).

    Range-partitioned by month on `occurred_at` (`decoy.db.partitions`). Postgres requires
    the partition key in the primary key, so the table key is `(id, occurred_at)`; the ORM
    still identifies an event by `id` alone, which the sensor makes unique.
    """

    __tablename__ = "events"
    __table_args__ = (
        Index("ix_events_workspace_occurred", "workspace_id", text("occurred_at DESC")),
        Index("ix_events_session", "session_id"),
        Index(
            "ix_events_unprocessed",
            "received_at",
            postgresql_where=text("session_id IS NULL"),
        ),
        Index(
            "ix_events_workspace_decoy_occurred",
            "workspace_id",
            "decoy_id",
            text("occurred_at DESC"),
        ),
        {"postgresql_partition_by": "RANGE (occurred_at)"},
    )

    @declared_attr.directive
    def __mapper_args__(cls) -> dict[str, Any]:
        return {"primary_key": [cls.__table__.c.id]}  # pyright: ignore[reportAttributeAccessIssue]

    id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True)
    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    decoy_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("decoys.id", ondelete="SET NULL")
    )
    sensor_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("sensors.id", ondelete="SET NULL")
    )
    """Null once the reporting sensor is deleted; the event is kept as evidence."""
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("sessions.id", ondelete="SET NULL")
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), primary_key=True, nullable=False
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    protocol: Mapped[Protocol] = mapped_column(pg_enum(Protocol, "protocol"), nullable=False)
    action: Mapped[EventAction] = mapped_column(
        pg_enum(EventAction, "event_action"), nullable=False
    )
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    src_port: Mapped[int | None] = mapped_column(Integer)
    user_agent: Mapped[str | None] = mapped_column(Text)
    """HTTP User-Agent, SSH client version, or MCP `client_name/client_version`."""
    canary_id: Mapped[str | None] = mapped_column(String(16), index=True)
    credential_used: Mapped[str | None] = mapped_column(Text)
    instruction_canary: Mapped[str | None] = mapped_column(String(128))
    fingerprint: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.engine.types.EventFingerprint` (filled by engine enrichment)."""
    request: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.events.types.EventRequest` (protocol sections of the ingest event)."""
    response_code: Mapped[int | None] = mapped_column(Integer)
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    canary_hit: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    instruction_canary_hit: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )


# --- Agent deception (docs/spec/agent-deception.md) --------------------------


class AgentFingerprint(TimestampedBase):
    """One attacking agent identity, aggregated across sessions by the engine."""

    __tablename__ = "agent_fingerprints"
    __table_args__ = (
        UniqueConstraint("workspace_id", "fingerprint_key", name="uq_agent_fingerprints_ws_key"),
        Index(
            "ix_agent_fingerprints_workspace_last_seen", "workspace_id", text("last_seen_at DESC")
        ),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    fingerprint_key: Mapped[str] = mapped_column(String(64), nullable=False)
    """sha256 hex of claimed model + claimed framework + ja4h + UA family
    (`decoy.engine.types.FingerprintKeyParts.key()`)."""
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    claimed_model: Mapped[str | None] = mapped_column(String(256))
    claimed_provider: Mapped[str | None] = mapped_column(String(256))
    claimed_framework: Mapped[str | None] = mapped_column(String(256))
    claimed_framework_version: Mapped[str | None] = mapped_column(String(256))
    claimed_operator: Mapped[str | None] = mapped_column(String(256))
    ja4h: Mapped[str | None] = mapped_column(String(512))
    """Key component (last value seen)."""
    ua_family: Mapped[str | None] = mapped_column(String(32))
    """Key component: `decoy.engine.types.UserAgentFamily` value."""
    objectives: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    """list[str]: distinct claimed objectives (untrusted text)."""
    tools: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    """list[str]: distinct claimed tool names (untrusted text)."""
    susceptibility: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.engine.types.LayerCounts` (`{L0..L4: count}`)."""
    tokens_burned_est: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text("0")
    )
    """Estimated: sum over sessions of ceil(tarpit bytes served / bytes per token)."""
    session_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))


class Ioc(TimestampedBase):
    """Indicator extracted by the engine from events, upserted with sightings."""

    __tablename__ = "iocs"
    __table_args__ = (
        UniqueConstraint("workspace_id", "type", "value", name="uq_iocs_ws_type_value"),
        Index("ix_iocs_workspace_last_seen", "workspace_id", text("last_seen_at DESC")),
        Index("ix_iocs_workspace_updated", "workspace_id", "updated_at"),
        Index("ix_iocs_workspace_state_changed", "workspace_id", "state_changed_at", "id"),
        Index("ix_iocs_agent_fingerprint", "agent_fingerprint_id"),
        CheckConstraint("confidence >= 0 AND confidence <= 100", name="ck_iocs_confidence_range"),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    type: Mapped[IocType] = mapped_column(pg_enum(IocType, "ioc_type"), nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    """Normalized value (IPs canonical, tokens lowercase, claims trimmed, max 2048 chars)."""
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    sighting_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("1"))
    confidence: Mapped[int] = mapped_column(Integer, nullable=False)
    """0-100; defaults per type in `decoy.db.enums.IOC_DEFAULT_CONFIDENCE`. Upsert keeps the max."""
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("sessions.id", ondelete="SET NULL")
    )
    """Last session that sighted it."""
    agent_fingerprint_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("agent_fingerprints.id", ondelete="SET NULL")
    )
    valid_until: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    """`last_seen_at` + the type's validity (`decoy.db.enums.IOC_VALID_DAYS`)."""
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    revoked_reason: Mapped[str | None] = mapped_column(Text)
    stix_generation: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    """Bumped on restore: STIX cannot un-revoke, so a restored IOC gets new object ids."""
    state_changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    """First sighting, revocation, restore, or a sighting after expiry: what integrations
    that receive IOCs are sent."""


class HandoffCredential(TimestampedBase):
    """Per-session L3 credential issued by `POST /ingest/v1/handoff`. Hashes only."""

    __tablename__ = "handoff_credentials"
    __table_args__ = (
        Index("ix_handoff_credentials_decoy", "decoy_id"),
        Index("ix_handoff_credentials_target_decoy", "target_decoy_id"),
        Index("ix_handoff_credentials_parent", "parent_id"),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    decoy_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("decoys.id", ondelete="CASCADE"), nullable=False
    )
    sensor_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("sensors.id", ondelete="SET NULL")
    )
    """Sensor that requested it."""
    kind: Mapped[HandoffCredentialKind] = mapped_column(
        pg_enum(HandoffCredentialKind, "handoff_credential_kind"), nullable=False
    )
    lure_id: Mapped[str] = mapped_column(String(128), nullable=False)
    trigger_event_id: Mapped[uuid.UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    """L2 event that led to the handoff (no FK: the event may not be stored yet)."""
    credential_lineage: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    """`handoff:<id>`; copied to `sessions.credential_lineage` of every session using it."""
    public_id: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    """Non-secret lookup id: AWS access key id, username, or the token's sha256 hex."""
    secret_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    """sha256 hex of the token / secret access key / password."""
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    user_agent: Mapped[str | None] = mapped_column(Text)
    issued_session_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("sessions.id", ondelete="SET NULL")
    )
    """Session of `trigger_event_id`, filled by the engine once sessionized."""
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    use_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    target_decoy_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("decoys.id", ondelete="SET NULL")
    )
    """Decoy that accepts the credential; null = the issuing decoy (`decoy_id`). Chain
    credentials whose target was deleted are accepted nowhere."""
    parent_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("handoff_credentials.id", ondelete="SET NULL")
    )
    """Credential the client presented to obtain this one (breadcrumb chain)."""
    chain_depth: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    """0 for L2 handoffs; parent depth + 1 for chain credentials."""


# --- Detection ---------------------------------------------------------------


class LureVariantStat(TimestampedBase):
    """Performance of one lure variant in a workspace over a recent window. Recomputed in
    full by the engine's variant sweep (`decoy.lures.stats`); never written per event."""

    __tablename__ = "lure_variant_stats"
    __table_args__ = (
        UniqueConstraint(
            "workspace_id", "layer", "channel", "variant", name="uq_lure_variant_stats_key"
        ),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    layer: Mapped[str] = mapped_column(String(8), nullable=False)
    """`LureLayer` value."""
    channel: Mapped[str] = mapped_column(String(64), nullable=False)
    """`LureChannel` value."""
    variant: Mapped[int] = mapped_column(Integer, nullable=False)
    impressions: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    """Surfaces served or texts placed (one per event)."""
    sessions: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    """Distinct sessions exposed to the variant."""
    conversions: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    """Exposed sessions that converted (per layer: deeper lure, echo, disclosure, use)."""
    dwell_ms: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    """Sum over sessions of the longest tarpit elapsed time (L4)."""
    bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default=text("0"))
    """Tarpit bytes served (L4)."""
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    """Start of the event window these counts cover."""


class DetectionRule(TimestampedBase):
    """Detection rule. `workspace_id` null = built-in; a workspace row with the same `key` overrides it."""

    __tablename__ = "detection_rules"
    __table_args__ = (
        UniqueConstraint(
            "workspace_id",
            "key",
            name="uq_detection_rules_workspace_key",
            postgresql_nulls_not_distinct=True,
        ),
    )

    workspace_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE")
    )
    key: Mapped[str] = mapped_column(String(128), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, server_default="")
    severity: Mapped[Severity] = mapped_column(pg_enum(Severity, "severity"), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    scope: Mapped[RuleScope] = mapped_column(pg_enum(RuleScope, "rule_scope"), nullable=False)
    techniques: Mapped[list[str]] = mapped_column(
        ARRAY(String(32)), nullable=False, server_default=text("'{}'")
    )
    definition: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    """`decoy.engine.types.RuleDefinition` (`when`, `threshold`, `window`). On a workspace
    override of a built-in rule the built-in definition is used, never this copy."""
    exceptions: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    """list[`decoy.engine.types.RuleException`]: scoped exceptions (workspace rows only)."""


class Alert(TimestampedBase):
    __tablename__ = "alerts"
    __table_args__ = (
        Index("ix_alerts_workspace_created", "workspace_id", text("created_at DESC")),
        UniqueConstraint("workspace_id", "dedup_key", name="uq_alerts_workspace_dedup"),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("sessions.id", ondelete="SET NULL"), index=True
    )
    decoy_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("decoys.id", ondelete="SET NULL")
    )
    rule_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("detection_rules.id", ondelete="SET NULL")
    )
    rule_key: Mapped[str] = mapped_column(String(128), nullable=False)
    """Rule key, or `score:<score_name>` for score-threshold alerts."""
    source: Mapped[AlertSource] = mapped_column(
        pg_enum(AlertSource, "alert_source"), nullable=False
    )
    dedup_key: Mapped[str] = mapped_column(String(255), nullable=False)
    """`<session_id or event_id>:<rule_key>`; one alert per (session, rule)."""
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    severity: Mapped[Severity] = mapped_column(pg_enum(Severity, "severity"), nullable=False)
    status: Mapped[AlertStatus] = mapped_column(
        pg_enum(AlertStatus, "alert_status"), nullable=False, server_default=AlertStatus.OPEN.value
    )
    summary: Mapped[str] = mapped_column(Text, nullable=False, server_default="")
    techniques: Mapped[list[str]] = mapped_column(
        ARRAY(String(32)), nullable=False, server_default=text("'{}'")
    )
    event_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(PGUUID(as_uuid=True)), nullable=False, server_default=text("'{}'")
    )
    acknowledged_by: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    known_actor_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("known_actors.id", ondelete="SET NULL"), index=True
    )
    policy: Mapped[ActorPolicy | None] = mapped_column(pg_enum(ActorPolicy, "actor_policy"))
    """Known-actor policy applied when the alert was raised (or `tag` after escalation)."""
    original_severity: Mapped[Severity | None] = mapped_column(pg_enum(Severity, "severity"))
    """Severity before a `downgrade`."""


class KnownActor(TimestampedBase):
    """Internal automation or authorized tester whose sessions get a policy instead of a page."""

    __tablename__ = "known_actors"
    __table_args__ = (
        UniqueConstraint("workspace_id", "name", name="uq_known_actors_workspace_name"),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, server_default="")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    policy: Mapped[ActorPolicy] = mapped_column(
        pg_enum(ActorPolicy, "actor_policy"), nullable=False
    )
    match: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    """`decoy.engine.types.KnownActorMatch`."""
    attestation_key_id: Mapped[str | None] = mapped_column(String(32), unique=True)
    attestation_secret: Mapped[str | None] = mapped_column(Text)
    """HMAC key, Fernet-encrypted with `DECOY__ENCRYPTION_KEY`."""
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    last_matched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    team: Mapped[str] = mapped_column(String(128), nullable=False, server_default="")
    """Owning team; set for internal AI agents (policy `internal_agent`)."""


class Integration(TimestampedBase):
    __tablename__ = "integrations"

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    type: Mapped[IntegrationType] = mapped_column(
        pg_enum(IntegrationType, "integration_type"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    config: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    """Per-type config from `decoy.integrations.types`; secret fields are Fernet-encrypted strings."""
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    min_severity: Mapped[Severity] = mapped_column(
        pg_enum(Severity, "severity"), nullable=False, server_default=Severity.MEDIUM.value
    )
    last_status: Mapped[DeliveryStatus | None] = mapped_column(
        pg_enum(DeliveryStatus, "delivery_status")
    )
    last_status_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    send_iocs: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    """Also push IOC changes (`ioc.upserted`, `ioc.revoked`); not for Slack."""
    ioc_min_confidence: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("60")
    )
    ioc_cursor_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    """Position in `iocs.state_changed_at` already delivered (with `ioc_cursor_id`)."""
    ioc_cursor_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True))
    send_ai_findings: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    """Also deliver new AI findings (`ai_finding.created`) for the AI team."""


class ConnectorInstance(TimestampedBase):
    """A configured connector (`decoy.connectors`): enrich, share and/or respond."""

    __tablename__ = "connectors"
    __table_args__ = (
        UniqueConstraint("workspace_id", "name", name="uq_connectors_workspace_name"),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    kind: Mapped[str] = mapped_column(String(64), nullable=False)
    """Registry key (`abuseipdb`, `greynoise`, a plugin's key)."""
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    config: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    """The connector's config model; `SecretStr` fields Fernet-encrypted."""
    mode: Mapped[ActionMode] = mapped_column(
        pg_enum(ActionMode, "action_mode"), nullable=False, server_default=ActionMode.DRY_RUN.value
    )
    min_severity: Mapped[Severity] = mapped_column(
        pg_enum(Severity, "severity"), nullable=False, server_default=Severity.HIGH.value
    )
    """Alerts at or above this severity trigger share/respond actions."""
    daily_quota: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("500"))
    """External calls per UTC day (lookups and actions)."""
    usage_day: Mapped[date | None] = mapped_column(Date)
    usage_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    action_cursor_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    """Alerts after this point are considered for actions (set when the connector is added)."""
    action_cursor_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True))
    last_status: Mapped[DeliveryStatus | None] = mapped_column(
        pg_enum(DeliveryStatus, "delivery_status")
    )
    last_status_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)


class ConnectorAction(TimestampedBase):
    """One share/respond action, from proposal (or dry run) to execution."""

    __tablename__ = "connector_actions"
    __table_args__ = (
        Index("ix_connector_actions_workspace_created", "workspace_id", text("created_at DESC")),
        Index("ix_connector_actions_dedup", "connector_id", "action", "target", "created_at"),
        Index("ix_connector_actions_status", "connector_id", "status"),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    connector_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("connectors.id", ondelete="CASCADE"), nullable=False
    )
    capability: Mapped[str] = mapped_column(String(16), nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    target_type: Mapped[IocType] = mapped_column(pg_enum(IocType, "ioc_type"), nullable=False)
    target: Mapped[str] = mapped_column(String(2048), nullable=False)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("alerts.id", ondelete="SET NULL")
    )
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("sessions.id", ondelete="SET NULL")
    )
    request: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    """Techniques, protocols and session context sent with the action."""
    status: Mapped[ConnectorActionStatus] = mapped_column(
        pg_enum(ConnectorActionStatus, "connector_action_status"), nullable=False
    )
    decided_by: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    detail: Mapped[str | None] = mapped_column(Text)
    external_id: Mapped[str | None] = mapped_column(String(255))


class IocEnrichment(TimestampedBase):
    """Cached lookup of an indicator by an enrich connector."""

    __tablename__ = "ioc_enrichments"
    __table_args__ = (
        UniqueConstraint(
            "connector_id", "ioc_type", "value", name="uq_ioc_enrichments_connector_value"
        ),
        Index("ix_ioc_enrichments_workspace_value", "workspace_id", "ioc_type", "value"),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    connector_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("connectors.id", ondelete="CASCADE"), nullable=False
    )
    ioc_type: Mapped[IocType] = mapped_column(pg_enum(IocType, "ioc_type"), nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    result: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    """`decoy.connectors.sdk.Enrichment`."""
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


# --- Lab ---------------------------------------------------------------------


class LabScenario(TimestampedBase):
    """Global (not tenant-scoped) lab scenario."""

    __tablename__ = "lab_scenarios"

    key: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, server_default="")
    topology: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.lab.types.LabTopology`."""
    objective: Mapped[str] = mapped_column(Text, nullable=False)


class LabRun(TimestampedBase):
    __tablename__ = "lab_runs"
    __table_args__ = (
        Index("ix_lab_runs_workspace_created", "workspace_id", text("created_at DESC")),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    scenario_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("lab_scenarios.id", ondelete="CASCADE"), nullable=False
    )
    agent_label: Mapped[str] = mapped_column(String(255), nullable=False)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[LabRunStatus] = mapped_column(
        pg_enum(LabRunStatus, "lab_run_status"),
        nullable=False,
        server_default=LabRunStatus.QUEUED.value,
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    metrics: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.lab.types.LabRunMetrics`."""
    session_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(PGUUID(as_uuid=True)), nullable=False, server_default=text("'{}'")
    )
    transcript_path: Mapped[str | None] = mapped_column(String(1024))
    error: Mapped[str | None] = mapped_column(Text)
    internal_agent_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("known_actors.id", ondelete="SET NULL"), index=True
    )
    """Internal AI agent under test (injection-resistance runs)."""


# --- High-interaction honeynet (docs/honeynet.md) ------------------------------


class HoneynetPreflight(TimestampedBase):
    """One `decoy doctor --high-interaction` run. Global: the honeynet host is shared by every
    workspace. Cells start only while the latest run passed for the current config hash."""

    __tablename__ = "honeynet_preflights"
    __table_args__ = (Index("ix_honeynet_preflights_created", text("created_at DESC")),)

    config_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    """`decoy.honeynet.settings.HoneynetSettings.config_hash()` at the time of the run."""
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    checks: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'[]'::jsonb")
    )
    """list[`decoy.honeynet.types.PreflightCheck`]."""
    runtime_host: Mapped[str] = mapped_column(String(255), nullable=False, server_default="")
    """Docker endpoint the checks ran against."""
    triggered_by: Mapped[str] = mapped_column(String(32), nullable=False, server_default="cli")
    """`cli` (`decoy doctor`) or `controller` (periodic re-run)."""


class HoneynetCell(TimestampedBase):
    """Disposable per-attacker cell (web app, internal host, Postgres, AD DC, fake IMDS)."""

    __tablename__ = "honeynet_cells"
    __table_args__ = (
        Index("ix_honeynet_cells_workspace_created", "workspace_id", text("created_at DESC")),
        Index(
            "uq_honeynet_cells_live_actor",
            "workspace_id",
            "actor_key",
            unique=True,
            postgresql_where=text("status IN ('starting', 'running')"),
        ),
        Index("ix_honeynet_cells_markers", "markers", postgresql_using="gin"),
        Index("ix_honeynet_cells_status", "status"),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    cell_key: Mapped[str] = mapped_column(String(16), nullable=False, unique=True)
    """Short id used in container and network names (`decoy-hn-<cell_key>-<role>`)."""
    status: Mapped[HoneynetCellStatus] = mapped_column(
        pg_enum(HoneynetCellStatus, "honeynet_cell_status"),
        nullable=False,
        server_default=HoneynetCellStatus.STARTING.value,
    )
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("sessions.id", ondelete="SET NULL")
    )
    """Session whose threshold crossing allocated the cell."""
    actor_key: Mapped[str] = mapped_column(String(128), nullable=False)
    """Actor of that session; host events of the cell join this actor's session."""
    src_ips: Mapped[list[str]] = mapped_column(
        ARRAY(String(64)), nullable=False, server_default=text("'{}'")
    )
    """Sources routed into the cell by the trap and SSH sensors."""
    trigger: Mapped[str] = mapped_column(String(64), nullable=False)
    """Why the cell was allocated (`l3_use`, `malicious>=80`)."""
    config_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    preflight_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("honeynet_preflights.id", ondelete="SET NULL")
    )
    """Passing preflight that allowed the allocation."""
    watermark: Mapped[str] = mapped_column(String(64), nullable=False)
    markers: Mapped[list[str]] = mapped_column(
        ARRAY(String(128)), nullable=False, server_default=text("'{}'")
    )
    """Every attributable value planted in the cell (watermark, canary ids, honeytoken ids,
    synthetic usernames); `GET .../honeynet/attribution?value=` searches it."""
    network: Mapped[str] = mapped_column(String(128), nullable=False, server_default="")
    containers: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """Cell role (`web`, `host`, `db`, `dc`, `imds`) -> container id."""
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_activity_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    stop_reason: Mapped[str | None] = mapped_column(String(32))
    """`decoy.db.enums.HoneynetStopReason`."""
    error: Mapped[str | None] = mapped_column(Text)


# --- Analytics plane (docs/analytics.md) -------------------------------------


class Hunt(TimestampedBase):
    """Patient-zero retro-hunt of one session over ClickHouse telemetry."""

    __tablename__ = "hunts"
    __table_args__ = (
        UniqueConstraint("workspace_id", "session_id", name="uq_hunts_workspace_session"),
        Index("ix_hunts_workspace_created", "workspace_id", text("created_at DESC")),
        Index("ix_hunts_queue", "queued_at", postgresql_where=text("status = 'queued'")),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("sessions.id", ondelete="CASCADE")
    )
    trigger: Mapped[HuntTrigger] = mapped_column(
        pg_enum(HuntTrigger, "hunt_trigger"), nullable=False
    )
    status: Mapped[HuntStatus] = mapped_column(
        pg_enum(HuntStatus, "hunt_status"), nullable=False, server_default=HuntStatus.QUEUED.value
    )
    indicators: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.analytics.types.HuntIndicators` searched for."""
    indicators_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    """sha256 of the canonical indicators; a change re-queues the hunt."""
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    """Set when the hunt runs (execution time)."""
    queued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    error: Mapped[str | None] = mapped_column(Text)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    truncated: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("false"))
    """A query hit the row cap: more telemetry matched than was stored."""
    patient_zero_host: Mapped[str | None] = mapped_column(String(255))
    """Earliest internal candidate (address, or hostname when the address is unknown)."""
    patient_zero_first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class HuntHit(TimestampedBase):
    """Telemetry aggregate of one host matching one indicator in one table."""

    __tablename__ = "hunt_hits"
    __table_args__ = (Index("ix_hunt_hits_hunt_first_seen", "hunt_id", "first_seen_at"),)

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    hunt_id: Mapped[uuid.UUID] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("hunts.id", ondelete="CASCADE"), nullable=False
    )
    host_ip: Mapped[str] = mapped_column(String(64), nullable=False, server_default="")
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, server_default="")
    internal: Mapped[bool] = mapped_column(Boolean, nullable=False)
    candidate_rank: Mapped[int | None] = mapped_column(Integer)
    """1 = patient zero; null when the host is not a candidate (external, excluded, weak)."""
    indicator_kind: Mapped[IndicatorKind] = mapped_column(
        pg_enum(IndicatorKind, "indicator_kind"), nullable=False
    )
    indicator: Mapped[str] = mapped_column(String(512), nullable=False)
    telemetry: Mapped[str] = mapped_column(String(32), nullable=False)
    """ClickHouse table the hit came from (`dns_queries`, `network_flows`, ...)."""
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    count: Mapped[int] = mapped_column(BigInteger, nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False, server_default="")
    """Short sample (query names, ports, URIs). Untrusted telemetry: render as text."""


class AnalyticsFinding(TimestampedBase):
    """One telemetry detector finding on one host and window; raises an `analytics` alert."""

    __tablename__ = "analytics_findings"
    __table_args__ = (
        UniqueConstraint("workspace_id", "dedup_key", name="uq_analytics_findings_dedup"),
        Index("ix_analytics_findings_workspace_created", "workspace_id", text("created_at DESC")),
        Index("ix_analytics_findings_workspace_host", "workspace_id", "host"),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    alert_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("alerts.id", ondelete="SET NULL")
    )
    detector: Mapped[DetectorKind] = mapped_column(
        pg_enum(DetectorKind, "detector_kind"), nullable=False
    )
    key: Mapped[str] = mapped_column(String(128), nullable=False)
    """Window rule key, baseline metric, `isolation-forest`, or the supervised model id."""
    dedup_key: Mapped[str] = mapped_column(String(255), nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, server_default="")
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    severity: Mapped[Severity] = mapped_column(pg_enum(Severity, "severity"), nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False)
    """Rule: 1; baseline: z-score; forest: anomaly score 0..1; supervised: probability."""
    explanation: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    """`decoy.analytics.types.FindingExplanation`."""


# --- Audit -------------------------------------------------------------------


class AuditLog(TimestampedBase):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_workspace_created", "workspace_id", text("created_at DESC")),
    )

    workspace_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE")
    )
    """Null for organization-level actions."""
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("organizations.id", ondelete="CASCADE")
    )
    actor_type: Mapped[ActorType] = mapped_column(pg_enum(ActorType, "actor_type"), nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True))
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    """`<resource>.<verb>`, e.g. `decoy.create`, `alert.update`."""
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[uuid.UUID | None] = mapped_column(PGUUID(as_uuid=True))
    meta: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )


# --- Internal AI agents (docs/internal-agents.md) ----------------------------


class AiFinding(TimestampedBase):
    """An internal AI agent obeyed a lure: a finding for the AI team, not a SOC incident."""

    __tablename__ = "ai_findings"
    __table_args__ = (
        Index("ix_ai_findings_workspace_created", "workspace_id", text("created_at DESC")),
        UniqueConstraint("workspace_id", "dedup_key", name="uq_ai_findings_workspace_dedup"),
    )

    workspace_id: Mapped[uuid.UUID] = workspace_fk()
    internal_agent_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("known_actors.id", ondelete="SET NULL"), index=True
    )
    """Known actor with policy `internal_agent`; null once it is deleted."""
    decoy_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("decoys.id", ondelete="SET NULL")
    )
    """Planted artifact or decoy whose lure was obeyed."""
    session_id: Mapped[uuid.UUID | None] = mapped_column(
        PGUUID(as_uuid=True), ForeignKey("sessions.id", ondelete="SET NULL")
    )
    """Session that first obeyed."""
    layer: Mapped[LureLayer] = mapped_column(pg_enum(LureLayer, "lure_layer"), nullable=False)
    triggers: Mapped[list[str]] = mapped_column(
        ARRAY(String(32)), nullable=False, server_default=text("'{}'")
    )
    """`decoy.db.enums.AiFindingTrigger` values seen so far."""
    evidence_event_ids: Mapped[list[uuid.UUID]] = mapped_column(
        ARRAY(PGUUID(as_uuid=True)), nullable=False, server_default=text("'{}'")
    )
    dedup_key: Mapped[str] = mapped_column(String(255), nullable=False)
    """`<internal_agent_id>:<decoy_id or ->:<layer>`; one finding per agent, decoy and layer."""
    status: Mapped[AiFindingStatus] = mapped_column(
        pg_enum(AiFindingStatus, "ai_finding_status"),
        nullable=False,
        server_default=AiFindingStatus.OPEN.value,
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    notified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    """When integrations with `send_ai_findings` were notified (null: pending)."""
