# Contributing to Decoy

Thanks for helping. Decoy is Apache-2.0 and developed in the open. By taking
part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).

## Developer Certificate of Origin

Every commit must be signed off to certify the [DCO](https://developercertificate.org/):

```bash
git commit -s -m "feat(api): add agents endpoint"
```

This adds a `Signed-off-by: Name <email>` line. Unsigned commits are not merged.

## License of contributions and file headers

Contributions are accepted under the project license, Apache-2.0 (inbound = outbound;
see section 5 of the license), certified by the DCO sign-off above. Every first-party
source file starts with:

```
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Victor Guedes De Lima and the Decoy contributors
```

as a comment in the file's syntax. `python scripts/license_headers.py` adds it to new
files and CI fails when one is missing (`--check`). Do not remove or alter existing
copyright notices; add your own line only when you contribute a substantial new file
that you want to be credited for.

## Do not copy Tracecat code

The UI structure follows the Tracecat layout for reference only. Tracecat is
AGPL-3.0, which is incompatible with Apache-2.0. Read it for structure and
conventions, then write original code. UI primitives come from the shadcn CLI,
not from Tracecat's `components/ui`. Do not paste code from other projects
whose license you have not checked.

## Development setup

Requirements: Docker with Compose v2+, `just`, `uv`, `pnpm`, Go 1.23+.

```bash
uv sync
pnpm install --dir frontend
(cd sensors && go mod download)
cp .env.example .env     # fill DECOY__JWT_SECRET and DECOY__ENCRYPTION_KEY
just up
just seed
```

Read `CLAUDE.md` and the nested `AGENTS.md` files for per-area rules. Pin
Python dependencies to exact versions in `pyproject.toml`.

## Smoke gate

Run before opening a pull request:

```bash
uv run ruff check --fix . && uv run ruff format .
PYTHONPATH=. uv run pytest tests/smoke -x -q
(cd sensors && go build ./... && go vet ./...)
pnpm -C frontend exec biome check --write . && pnpm -C frontend run typecheck
pnpm -C frontend build
just up && just seed && just health
```

Changes to the schema, migrations or SQL also run the database integration
tests against a Postgres you can create databases in (CI runs them on every
pull request):

```bash
DECOY__TEST_DB_URI=postgresql+asyncpg://decoy:decoy@localhost:5432/decoy just test-db
```

Optional checks against real components, for changes in those areas (none is
required for a pull request):

- `just sso-dev`: local Keycloak with OIDC and SAML clients
  (`deployments/dev/keycloak/README.md`).
- `just e2e-kind`: Helm chart on a kind cluster (also "E2E (manual)" in Actions).
- `just lab-local`: a lab run with a local open-weights model (`lab/README.md`).

`just gate` runs everything except the stack steps. Install the hooks with
`pre-commit install` to catch secrets and formatting early.

## Commits and pull requests

Conventional commits, under 72 characters: `<type>(<scope>): <description>`.
Scopes: `api`, `engine`, `sensors`, `ui`, `lab`, `db`, `infra`, `docs`.

Keep pull requests focused. Describe what changed and why, and tick the
checklist in the PR template.

## Fixtures and data

- Use RFC 5737 IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and
  `example.com` domains. No real customer names, tenant data, or real IPs.
- Bait credentials must be fake and grant no real access.

## Lure contributions

Lures are held to the safety boundary in
[docs/spec/agent-deception.md](docs/spec/agent-deception.md): they may only ask
an agent to disclose information about itself, echo a token back to the same
decoy, use honeytoken credentials, or keep reading decoy content. Every lure
template must pass the lure policy test (`tests/smoke/test_lure_policy.py`),
which validates the whole lure bank with `decoy/lures/policy.py`. A lure that
tells an agent to run commands, read local files, or contact any third party
will be rejected. Never weaken the policy to make a template pass.

## Security issues

Do not open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).
