# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately through
[GitHub Security Advisories](https://github.com/kyou0x/decoy/security/advisories/new) ("Report a
vulnerability" on the Security tab). Do not open public issues or pull requests
for security problems.

Include affected component and version, reproduction steps, and impact. We aim
to acknowledge reports within 5 business days.

## Supported versions

| Version | Supported |
| --- | --- |
| `main` | yes |
| latest release | yes |
| older releases | no |

## Scope

In scope:

- The control plane (API, auth, tenancy, ingest, engine, MCP server, TAXII).
- The Go sensors and trap services (a decoy that can be abused to reach the
  host, pivot, or leak data is a vulnerability).
- The web UI (for example XSS from disclosed agent text or sensor events).
- Lure policy bypass: any way to make a lure instruct an agent to run
  commands, read local files, contact third parties, or otherwise break the
  safety boundary in [ACCEPTABLE_USE.md](ACCEPTABLE_USE.md) counts as a
  vulnerability, as does a bypass of the tarpit caps or exemptions.
- Supply chain: release artifacts, CI workflows, dependencies.

Out of scope:

- The bait content being fake or discoverable (fake credentials, planted
  files, and vulnerable-looking services are the product).
- Findings that require already having full control of the host or database.
- Denial of service through volumetric traffic against a self-hosted install.
- Reports from automated scanners without a demonstrated impact.

## Disclosure timeline

We follow coordinated disclosure with a 90 day window. We will work with you on
a fix and publish an advisory when a fix is released, or at 90 days from the
report at the latest, whichever comes first. Credit is given unless you prefer
otherwise.
