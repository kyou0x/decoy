# Connectors

Connectors link Decoy to external services with **your own keys**. Nothing is sent
anywhere until you add a connector, and none is required: every feature works without
them.

| Capability | What it does | Runs |
|---|---|---|
| `enrich` | Looks up indicators (reputation, noise, geo) and caches the result | automatically, within the daily quota |
| `share` | Sends an attacker indicator to the service (report, sighting) | per the connector's mode |
| `respond` | Acts on it in the service (block decision) | per the connector's mode |

Built-in connectors:

| Connector | Capabilities | Notes |
|---|---|---|
| AbuseIPDB | enrich (check), share (report) | Reports are public. Follows the AbuseIPDB reporting policy: categories from the observed techniques, a comment with protocols and technique ids only (no hostnames, paths, credentials or payloads). |
| GreyNoise Community | enrich | Tells internet background noise and known business services apart from targeted activity. A key is optional. |
| CrowdSec CTI | enrich | Reputation, behaviors and background-noise score (`/v2/smoke`). Free tier with a key. |
| CrowdSec Local API | respond (ban) | Pushes a 24 h `ban` decision to **your** LAPI as a machine (`cscli machines add decoy --password ...`); your bouncers enforce it. |
| MISP | enrich, share (add attribute) | Appends `ip-src`/`url` attributes to one event you create for Decoy (or adds a sighting when it is already there); lookups list the events that already hold the value. The event's distribution decides who sees it. |
| GeoIP (DB-IP / MaxMind) | enrich | Country, city and ASN from local `.mmdb` files on the worker; offline. [DB-IP Lite](https://db-ip.com/db/lite.php) is free under CC-BY-4.0 (credit "IP Geolocation by DB-IP" where you show it); MaxMind GeoLite2/GeoIP2 follow your MaxMind licence. Decoy ships no database. |

Self-hosted MISP or LAPI behind an internal CA can set `verify_tls: false` on that
connector only.

## Modes for share and respond

| Mode | Behavior |
|---|---|
| `dry_run` (default) | Actions are recorded with what would have been sent; nothing leaves. |
| `approve` | Actions wait under Connectors > "To approve" until an admin approves or rejects each one. |
| `auto` | Approved actions run without review. |

Public reporting and automated blocking are risky (roadmap rule 5), so `auto` fails
closed: it can only be selected when the workspace allowlist (IOCs page, block feeds)
has entries.

## What triggers an action

The worker sweep (about every minute) looks at alerts raised after the connector was
added, at or above its severity (default `high`), that are open or acknowledged. For each
source address of the alert's session it proposes one action per verb the connector
supports, unless:

- the address is covered by the workspace allowlist, this install's hosts, a known
  actor's networks, or is not globally routable;
- the session belongs to a known actor or is classified `background_noise`;
- the alert was suppressed or carries a known actor;
- the indicator was revoked;
- the same connector already acted on that address in the last 24 hours.

Each action stores the techniques, protocols and session context it was based on, and
shows its result (`done`, `failed` with the reason). A failed action can be retried
from the list.

## Quotas and caching

Every external call (lookup or action) counts against the connector's daily quota
(UTC days, default 500). Lookups are cached per indicator for the connector's TTL
(24 hours for the built-ins) and shown in the IOCs table. Addresses that are not
globally routable are never looked up.

## Writing a connector

A connector is a Python class from a package installed next to Decoy, registered in
the `decoy.connectors` entry point group. No change to Decoy is needed.

```toml
[project.entry-points."decoy.connectors"]
mytool = "mytool_decoy.connector:MyToolConnector"
```

```python
from datetime import timedelta
from typing import cast

from pydantic import SecretStr

from decoy.connectors.sdk import (
    ActionRequest,
    ActionResult,
    Capability,
    Connector,
    ConnectorConfig,
    Enrichment,
    Indicator,
)


class MyToolConfig(ConnectorConfig):
    api_key: SecretStr  # SecretStr fields are encrypted at rest and masked in the API


class MyToolConnector(Connector):
    key = "mytool"
    name = "My Tool"
    description = "Looks addresses up in My Tool and reports attackers."
    homepage = "https://mytool.example.com"
    terms = "Reports are shared with the My Tool community."
    capabilities = frozenset({Capability.ENRICH, Capability.SHARE})
    config_model = MyToolConfig
    share_actions = ("report",)
    cache_ttl = timedelta(hours=12)

    async def enrich(self, indicator: Indicator) -> Enrichment:
        cfg = cast(MyToolConfig, self.config)
        resp = await self.http.get(
            f"https://api.mytool.example.com/ip/{indicator.value}",
            headers={"Authorization": f"Bearer {cfg.api_key.get_secret_value()}"},
        )
        resp.raise_for_status()
        score = int(resp.json()["score"])
        return Enrichment(verdict="malicious" if score > 80 else "unknown", score=score)

    async def share(self, request: ActionRequest) -> ActionResult:
        ...
        return ActionResult(ok=True, detail="reported")
```

Rules for connectors:

- Use only `self.http` (an `httpx.AsyncClient` with timeouts set by Decoy).
- Send only what `ActionRequest` carries: the indicator, technique ids, protocols and
  session context. Never add tenant hostnames, credentials or payloads.
- Raise on transport or HTTP errors; Decoy records them and counts the call.
- Keep `Enrichment.data` small; it is stored and shown to analysts.
- Set `sdk_version` only when you target a newer SDK; incompatible plugins are
  skipped with a warning, and a plugin that fails to import never stops Decoy.
