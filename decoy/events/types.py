"""Event domain types."""

from decoy.ingest.schemas import (
    AwsDetails,
    ClientFingerprint,
    DbDetails,
    Disclosure,
    DnsDetails,
    HttpDetails,
    LureHit,
    McpDetails,
    ResponseDetails,
    SshDetails,
    TarpitStats,
)
from decoy.schemas import Schema


class EventRequest(Schema):
    """Stored in `events.request`: the protocol sections of the ingest event."""

    http: HttpDetails | None = None
    ssh: SshDetails | None = None
    mcp: McpDetails | None = None
    aws: AwsDetails | None = None
    db: DbDetails | None = None
    dns: DnsDetails | None = None
    """Query name and labels are attacker data (escaped, never resolved by the platform)."""
    response: ResponseDetails | None = None
    lure: LureHit | None = None
    disclosure: Disclosure | None = None
    """Untrusted self-reported text: never render as HTML, never execute."""
    tarpit: TarpitStats | None = None
    fingerprint: ClientFingerprint | None = None
    """Sensor-computed client fingerprint (ja4/ja4h). Not the engine `events.fingerprint`."""
    exempt: bool = False
    """The client matched the lure exemptions (plain content served)."""
