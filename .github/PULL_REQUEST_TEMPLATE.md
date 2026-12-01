## What and why

<!-- Describe the change and link issues. -->

## Checklist

- [ ] Commits are signed off (`git commit -s`, DCO) and follow conventional commits.
- [ ] Smoke gate passes: ruff, `pytest tests/smoke`, `go build/vet`, biome, typecheck, frontend build.
- [ ] Safety boundary respected: no lure or decoy asks an agent to run commands, read local files, contact third parties, or attack anything; lures pass the lure policy test.
- [ ] Decoys stay inert, and fixtures use RFC 5737 IPs and `example.com` only.
- [ ] No secrets, real tenant data, or code copied from Tracecat or other incompatible licenses.
- [ ] Docs and `CHANGELOG.md` updated if user-facing.
