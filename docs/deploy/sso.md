# Single sign-on (OpenID Connect)

Decoy signs users in with any OpenID Connect provider (Keycloak, Microsoft Entra ID,
Okta, Google Workspace, Authentik, Dex, ...) using the authorization code flow with
PKCE. Password sign-in keeps working next to it. For a SAML-only IdP, broker it through
an OIDC provider you already run (Keycloak, Authentik and Dex all accept SAML upstreams).

## 1. Register Decoy at the IdP

- Application type: web (confidential client). Public clients without a secret also work
  (PKCE only).
- Redirect URI: `<DECOY__API_URL>/v1/auth/oidc/callback`, for example
  `https://decoy.example.com/api/v1/auth/oidc/callback`.
- Scopes: `openid email profile`. To map roles, add a claim with the user's groups to
  the ID token (often a `groups` scope or mapper).
- Signing: any asymmetric algorithm (RS*, PS*, ES*, EdDSA). Tokens signed with `none` or
  HMAC are refused.

## 2. Configure Decoy

| Variable | Helm value | Purpose |
| --- | --- | --- |
| `DECOY__OIDC_ISSUER` | `config.oidc.issuer` | Issuer URL; empty disables SSO |
| `DECOY__OIDC_CLIENT_ID` | `config.oidc.clientId` | Client id |
| `DECOY__OIDC_CLIENT_SECRET` | `secrets.oidcClientSecret` | Client secret (empty for public clients) |
| `DECOY__OIDC_PROVIDER_NAME` | `config.oidc.providerName` | Button label ("Sign in with ...") |
| `DECOY__OIDC_REDIRECT_URI` | `config.oidc.redirectUri` | Override the default redirect URI |
| `DECOY__OIDC_SCOPES` | `config.oidc.scopes` | Requested scopes |
| `DECOY__OIDC_ALLOWED_DOMAINS` | `config.oidc.allowedDomains` | Comma-separated email domains allowed to sign in |
| `DECOY__OIDC_DEFAULT_ORG` | `config.oidc.defaultOrg` | Organization slug new SSO users join. Empty: only users that already exist may sign in |
| `DECOY__OIDC_DEFAULT_ROLE` | `config.oidc.defaultRole` | Role of new members (`viewer`, `analyst`, `admin`) |
| `DECOY__OIDC_GROUPS_CLAIM` | `config.oidc.groupsClaim` | Claim holding the user's groups |
| `DECOY__OIDC_ROLE_MAP` | `config.oidc.roleMap` | `group=role` pairs; the highest match wins |

With `DECOY__OIDC_ROLE_MAP` set, the IdP groups are the source of truth: the role in the
default organization is updated on every sign-in. `owner` is never granted or removed by
SSO; give it in Decoy.

Once SSO works for everyone, set `DECOY__ALLOW_REGISTRATION=false`.

## How accounts are matched

1. By IdP identity (`iss` + `sub`), stored on the first SSO sign-in.
2. Otherwise by email, only when the IdP asserts `email_verified: true`; the account is
   then linked to that identity. An email already linked to another identity is refused.
3. Otherwise a new account is created in `DECOY__OIDC_DEFAULT_ORG` (if set).

## Security properties

- `state` (CSRF), `nonce` (replay) and PKCE S256 on every sign-in; the flow state lives in
  a signed, `httpOnly`, 10-minute cookie.
- The ID token is verified against the IdP JWKS (keys refreshed on rotation): signature,
  issuer, audience, `azp`, expiry (60 s leeway) and nonce.
- The return path after sign-in is limited to same-origin paths.
- Failures redirect to `/sign-in?error=sso`; the reason is only in the API log.
- Every SSO sign-in, link and provisioning is written to the audit log.
