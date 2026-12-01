# Maintainers guide

Repository settings cannot be committed, so apply them by hand after pushing
to GitHub.

## Teams and ownership

- `.github/CODEOWNERS` points to `@kyou0x`. Add co-maintainers there as
  they join.
- Security reports go through GitHub private vulnerability reporting
  (`SECURITY.md`); enable it in the repository settings.

## Settings to apply

Settings, then Branches, rule for `main`:

- Require a pull request before merging, with at least 1 approving review.
- Require review from Code Owners.
- Dismiss stale approvals on new commits.
- Require status checks to pass and require branches to be up to date. Required
  checks (job names): `python`, `go`, `frontend`, `analyze (python)`,
  `analyze (go)`, `analyze (javascript-typescript)`, `gitleaks`,
  `dependency-review`.
- Require signed commits.
- Require linear history. Block force pushes and deletions.
- Apply to administrators.

Settings, then Code security:

- Enable private vulnerability reporting.
- Enable the dependency graph, Dependabot alerts, and Dependabot security updates.
- Enable secret scanning and push protection.
- Enable code scanning (the CodeQL workflow uploads results).

Settings, then Actions:

- Default workflow permissions: read repository contents only.
- Allow GitHub Actions to create and approve pull requests: off.
- Require approval for workflows from outside collaborators.

Packages:

- After the first release, set each GHCR package (`api`, `trap`, `ssh`, `ui`,
  `lab-runner`, `lab-llm-proxy`) to public and link it to the repository.

Gitleaks: for organization-owned repositories, `gitleaks-action` needs a
`GITLEAKS_LICENSE` secret. If you do not want one, replace that step with a
direct run of the gitleaks binary.

## Cutting a release

1. Make sure `main` is green. Update `CHANGELOG.md`: move Unreleased items
   under the new version and date.
2. Bump the version in `pyproject.toml` and `frontend/package.json`.
3. Tag and push a signed tag: `git tag -s vX.Y.Z -m "vX.Y.Z" && git push origin vX.Y.Z`.
4. The `Release` workflow builds multi-arch images to
   `ghcr.io/<owner>/<repo>/<name>`, signs them with cosign (keyless), attaches
   an SPDX SBOM and SLSA provenance, builds the sensor binaries for
   linux/darwin on amd64/arm64, and publishes the GitHub release with
   `SHA256SUMS`.
5. Verify: `cosign verify ghcr.io/<owner>/<repo>/api:X.Y.Z --certificate-identity-regexp 'https://github.com/<owner>/<repo>/' --certificate-oidc-issuer https://token.actions.githubusercontent.com`
   and `gh attestation verify`.
