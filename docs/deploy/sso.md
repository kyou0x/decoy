# Single sign-on (OpenID Connect and SAML 2.0)

Decoy signs users in with any OpenID Connect provider (authorization code flow with
PKCE) or any SAML 2.0 IdP (SP-initiated, HTTP-Redirect and HTTP-POST bindings):
Keycloak, Microsoft Entra ID, Okta, Google Workspace, ADFS, Authentik, Dex, and others.
Both can be enabled together, and password sign-in keeps working next to them. SSO is
optional: with nothing configured, the sign-in page shows only email and password.

To try both protocols end to end on your machine with a ready-made Keycloak realm, run
`just sso-dev` (see `deployments/dev/keycloak/README.md`). If the API cannot reach the
issuer URL that browsers use (containers, clusters), set `DECOY__OIDC_DISCOVERY_URL` to
the IdP's internal discovery address; the advertised issuer must still match.

## Account matching and roles (both protocols)

| Variable | Helm value | Purpose |
| --- | --- | --- |
| `DECOY__SSO_ALLOWED_DOMAINS` | `config.sso.allowedDomains` | Comma-separated email domains allowed to sign in |
| `DECOY__SSO_DEFAULT_ORG` | `config.sso.defaultOrg` | Organization slug new SSO users join. Empty: only users that already exist may sign in |
| `DECOY__SSO_DEFAULT_ROLE` | `config.sso.defaultRole` | Role of new members (`viewer`, `analyst`, `admin`) |
| `DECOY__SSO_ROLE_MAP` | `config.sso.roleMap` | `group=role` pairs; the highest match wins |

With `DECOY__SSO_ROLE_MAP` set, the IdP groups are the source of truth: the role in the
default organization is updated on every sign-in. `owner` is never granted or removed by
SSO; give it in Decoy. Once SSO works for everyone, set `DECOY__ALLOW_REGISTRATION=false`.

Accounts are matched:

1. By IdP identity (OIDC `iss` + `sub`, SAML IdP entity ID + NameID), stored on the first
   SSO sign-in.
2. Otherwise by email: for OIDC only when the IdP asserts `email_verified: true`; for SAML
   the signed assertion is trusted, since the IdP is the directory of record. The account
   is then linked to that identity. An email already linked to another identity is refused.
3. Otherwise a new account is created in `DECOY__SSO_DEFAULT_ORG` (if set).

Every SSO sign-in, link and provisioning is written to the audit log. Failures redirect
to `/sign-in?error=sso`; the reason is only in the API log.

## OpenID Connect

### 1. Register Decoy at the IdP

- Application type: web (confidential client). Public clients without a secret also work
  (PKCE only).
- Redirect URI: `<DECOY__API_URL>/v1/auth/oidc/callback`, for example
  `https://decoy.example.com/api/v1/auth/oidc/callback`.
- Scopes: `openid email profile`. To map roles, add a claim with the user's groups to
  the ID token (often a `groups` scope or mapper).
- Signing: any asymmetric algorithm (RS*, PS*, ES*, EdDSA). Tokens signed with `none` or
  HMAC are refused.

### 2. Configure Decoy

| Variable | Helm value | Purpose |
| --- | --- | --- |
| `DECOY__OIDC_ISSUER` | `config.oidc.issuer` | Issuer URL; empty disables OIDC |
| `DECOY__OIDC_CLIENT_ID` | `config.oidc.clientId` | Client id |
| `DECOY__OIDC_CLIENT_SECRET` | `secrets.oidcClientSecret` | Client secret (empty for public clients) |
| `DECOY__OIDC_PROVIDER_NAME` | `config.oidc.providerName` | Button label ("Sign in with ...") |
| `DECOY__OIDC_REDIRECT_URI` | `config.oidc.redirectUri` | Override the default redirect URI |
| `DECOY__OIDC_SCOPES` | `config.oidc.scopes` | Requested scopes |
| `DECOY__OIDC_GROUPS_CLAIM` | `config.oidc.groupsClaim` | Claim holding the user's groups |

### Security properties

- `state` (CSRF), `nonce` (replay) and PKCE S256 on every sign-in; the flow state lives in
  a signed, `httpOnly`, 10-minute cookie.
- The ID token is verified against the IdP JWKS (keys refreshed on rotation): signature,
  issuer, audience, `azp`, expiry (60 s leeway) and nonce.
- The return path after sign-in is limited to same-origin paths.

## SAML 2.0

### 1. Register Decoy at the IdP

Import `<DECOY__API_URL>/v1/auth/saml/metadata` (or enter its values by hand):

- SP entity ID: `<DECOY__API_URL>/v1/auth/saml/metadata`
- ACS (HTTP-POST): `<DECOY__API_URL>/v1/auth/saml/acs`
- NameID: email address or a persistent ID
- Sign the assertion or the whole response with RSA or ECDSA and SHA-256 or stronger;
  do not encrypt the assertion (encrypted assertions are not supported).
- Send attributes `email` (or the standard email claim URI), `name` and `groups`.

### 2. Configure Decoy

| Variable | Helm value | Purpose |
| --- | --- | --- |
| `DECOY__SAML_IDP_ENTITY_ID` | `config.saml.idpEntityId` | IdP entity ID; empty disables SAML |
| `DECOY__SAML_IDP_SSO_URL` | `config.saml.idpSsoUrl` | IdP sign-on URL (HTTP-Redirect binding) |
| `DECOY__SAML_IDP_CERT` | `config.saml.idpCert` | IdP signing certificate(s), PEM; list old and new during rotation |
| `DECOY__SAML_PROVIDER_NAME` | `config.saml.providerName` | Button label |
| `DECOY__SAML_SP_ENTITY_ID`, `DECOY__SAML_ACS_URL` | `config.saml.spEntityId`, `config.saml.acsUrl` | Override the defaults above |
| `DECOY__SAML_EMAIL_ATTRIBUTE`, `DECOY__SAML_NAME_ATTRIBUTE`, `DECOY__SAML_GROUPS_ATTRIBUTE` | `config.saml.*Attribute` | Attribute names |

The ACS is reached by a cross-site POST from the IdP. Serve Decoy over HTTPS with
`DECOY__COOKIE_SECURE=true` so the flow cookie can be `SameSite=None`; without TLS only
an IdP on the same site (same registrable domain) works.

### Security properties

- SP-initiated only: the Response must answer the pending AuthnRequest of this browser
  (`InResponseTo`, held in a signed 10-minute cookie). Unsolicited (IdP-initiated) and
  replayed responses are refused.
- XML signature wrapping is defeated by structure: the document must contain exactly one
  Assertion, the signature (on the Assertion or the Response) is checked against the
  configured certificate(s), and every claim is read only from the signed element.
- SHA-1, DSA and HMAC signatures are refused; external entities and network access are
  disabled in the XML parser; responses over 256 KiB are refused.
- Checked: issuer, audience, `NotBefore`/`NotOnOrAfter` (90 s skew), bearer
  `SubjectConfirmation` with this ACS as `Recipient`, `Destination`, and status.
