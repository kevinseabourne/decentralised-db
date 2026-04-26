# Security Policy

DecentralisedDB is intended for local-first and sensitive-data workloads, so security reports are welcome even before broad public launch.

## Supported Surface

The supported public security review surface is the current local-first SDK, passphrase + 24-word recovery auth, optional cloud sync reference implementation, sync/realtime protocol code, and documented Worker API boundaries.

Current supported behavior is defined by:

1. `docs/START_HERE.md`
2. `docs/CURRENT_PRODUCT_SURFACE.md`
3. `docs/ARCHITECTURE_MAP.md`
4. `README.md`
5. code and tests, which override docs on conflict

Historical passkey-first, biometric-only, or private production launch material is not part of the supported public contract unless explicitly promoted in those docs.

## Reporting Vulnerabilities

Do not open a public issue for vulnerabilities that could expose user data, credentials, production topology, or bypass auth/sync controls.

Send a private report to the maintainer/security contact listed for the public project. Include:

- affected component or file path
- reproduction steps
- expected vs actual behavior
- impact assessment
- whether any secret, private data, or production endpoint was touched

If no dedicated contact has been published yet, use the repository maintainer contact and mark the message as a private security report.

## Scope

In scope:

- auth/session/recovery bypasses
- local key handling or secret persistence bugs
- cloud auth challenge/proof replay or impersonation
- cross-user or cross-device sync corruption
- replay, stale, malformed, oversized, or unauthorized sync acceptance
- Worker authorization mistakes
- media/document access-control bugs
- accidental logging or export of sensitive material
- dependency or build-chain issues with credible exploitability

Out of scope unless tied to a concrete security impact:

- generic scanner output without exploitability
- denial-of-service against local development only
- issues in private production evidence, local artifacts, or deployment files that should not exist in the public export

## Public Export Safety

The private repository must not be published directly. Public releases should be generated through the clean export process and pass:

```bash
pnpm run ci:open-source-export
bash scripts/run-gitleaks-repo-scan.sh --no-banner
```

The export must not contain production secrets, local evidence, exact production Wrangler config, private ops scripts, generated databases, logs, or historical Git state.
