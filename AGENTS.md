# Repository AI Operating Rules

## Safety

- Never change production directly. Work through branches, merge requests, CI, canary, and rollback paths.
- Never commit secrets, generated launch evidence, backups, local tool state, or machine-specific directories.
- Before changing product behavior or docs, read `docs/START_HERE.md` first and follow its documentation trust order.
- The public source export lives at `https://github.com/kevinseabourne/decentralised-db`; never make the private repository or private Git history public in place.

## High-Risk Areas

- Treat changes under `client-sdk/src/auth`, `client-sdk/src/sync`, `cloudflare-workers/src`, `scripts/ci`, `scripts/ops`, `libs/jwst-*`, `.gitlab-ci.yml`, `renovate.json`, and package/release config as high risk.
- Preserve the local-first and privacy boundary. Do not widen default cloud sharing, logging, telemetry, or AI data egress without explicit human approval.
- Prefer fail-closed behavior when auth, encryption, session, sync, or AI provider state is ambiguous.

## Validation

- Package and release changes: run `pnpm run pack:sdk`.
- TypeScript runtime or API changes: run `pnpm run typecheck:launch`.
- Public/private export changes: run `pnpm run ci:open-source-export` and a secret scan.
- Launch, CI, or security automation changes: run `bash scripts/enterprise-launch-gates.sh`.

## Automation Policy

- Dependency bots may open merge requests only. They must not push directly to protected branches.
- AI remediation bots may patch merge request branches and rerun CI, but must not bypass approvals or merge red pipelines.
- Security remediations should prefer the smallest safe fix that preserves current launch contracts.
