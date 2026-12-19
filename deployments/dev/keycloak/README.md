# Local SSO with Keycloak (optional, development only)

A ready-made Keycloak realm to try Decoy's OpenID Connect and SAML sign-in end to end
on your machine. Nothing here is needed to run Decoy, and none of it belongs in
production: it runs Keycloak in dev mode over HTTP with fixed, public credentials.

## Start

With the main stack running (`just up`, then `just seed`):

```bash
just sso-dev
```

This starts Keycloak on <http://localhost:8180> with the `decoy` realm, writes
`deployments/dev/keycloak/sso.env` (git-ignored; it holds the realm's SAML signing
certificate, read at start-up) and recreates the API with it. The sign-in page then shows
"Sign in with Keycloak (OIDC)" and "Sign in with Keycloak (SAML)".

By hand:

```bash
docker compose -f docker-compose.yml -f deployments/dev/keycloak/compose.yml up -d keycloak
deployments/dev/keycloak/env.sh tessiva-bank > deployments/dev/keycloak/sso.env
docker compose -f docker-compose.yml -f deployments/dev/keycloak/compose.yml up -d api
```

The argument of `env.sh` is the organization slug new SSO users join
(`tessiva-bank` after `just seed`).

## Users

| User | Password | Group | Decoy role |
| --- | --- | --- | --- |
| `ana` (`ana@example.com`) | `dev-only-ana` | `decoy-admins` | admin |
| `bruno` (`bruno@example.com`) | `dev-only-bruno` | `soc` | analyst |

Keycloak admin console: <http://localhost:8180/admin>, `admin` / `dev-only-admin`.

## What it shows

- OIDC: authorization code + PKCE against `http://localhost:8180/realms/decoy`; the API
  fetches discovery and keys over the compose network (`DECOY__OIDC_DISCOVERY_URL`).
- SAML: SP-initiated sign-in; Keycloak signs both the response and the assertion
  (RSA-SHA256). Import <http://localhost:8080/api/v1/auth/saml/metadata> into another IdP
  to compare.
- Group mapping: `DECOY__SSO_ROLE_MAP=decoy-admins=admin,soc=analyst`.

## Stop

```bash
docker compose -f docker-compose.yml -f deployments/dev/keycloak/compose.yml rm -sf keycloak
rm deployments/dev/keycloak/sso.env && docker compose up -d api
```
