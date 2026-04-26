# Open Source Strategy

Status: proposed public/private split plan  
Audience: maintainers, release operators, AI agents  
Decision owner: DecentralisedDB maintainer

Related commercial plan: `docs/COMMERCIAL_STRATEGY.md`

## Decision

Prepare DecentralisedDB for open source now, but do **not** make the current private repository or its Git history public.

Use a clean, history-free public export that includes the privacy-critical client, local-first, crypto, sync, protocol, reference cloud, tests, and canonical docs, while keeping production operations, secrets, live evidence, and infrastructure-specific configuration private.

This gets the trust benefit of open source without publishing operational attack surface or historical secret residue.

## Why Now

- Privacy/security products are more credible when the client, crypto boundaries, sync behavior, and server authorization paths are inspectable.
- The current docs already distinguish canonical current-state material from historical material.
- Doing the split now prevents future cleanup from becoming harder as live pilot artifacts, rollout logs, and production evidence accumulate.
- A one-person team benefits from a repeatable export checklist instead of one-off manual redaction later.

## Security Boundary

### Public audience

- users deciding whether to trust the SDK
- developers integrating the package
- external auditors and researchers
- contributors
- attackers reading public source

### Assets to protect

- production secrets and API tokens
- Cloudflare account IDs, binding IDs, bucket names, and exact live topology where not intentionally disclosed
- internal service tokens and evidence tokens
- local launch evidence, canary artifacts, rollback artifacts, performance traces, and secret rotation proof
- private operator runbooks that would make attacks easier
- any real user, customer, medical, financial, password, account, or recovery data

### Public trust goal

Make it possible to verify that:

- identity is passphrase + 24-word recovery phrase based
- local-first storage is the default
- cloud sync is opt-in
- local secrets stay local
- cloud auth is challenge/proof based and device-bound
- sync rejects replay, stale, malformed, oversized, and unauthorized data
- AI is a provider layer, not the storage boundary

## Commercial Boundary

The open-source split supports the commercial plan in [`docs/COMMERCIAL_STRATEGY.md`](./COMMERCIAL_STRATEGY.md):

- public code earns trust by exposing the local-first, auth, crypto, recovery, sync, and reference cloud-local exchange paths
- paid value stays in managed hosting, operational evidence, support, compliance help, usage management, and dedicated deployments
- private operations protect live secrets, production topology, evidence artifacts, canary/rollback details, and internal incident workflows

The public export should be good enough for developers to build and audit real local-first apps, but it should not contain the private managed-cloud operating machinery.

## Open Source: Include

These should be public in the first export after review and sanitization.

### Core SDK and local-first runtime

- `client-sdk/src/**`
- root package manifests required to build the SDK
- TypeScript configs and build configs required for SDK builds
- Expo and desktop runtime adapters
- auth/session/recovery implementation
- local database, encryption, sync, realtime, media, and cloud client code

### Rust/core libraries

- `libs/jwst-*` libraries that are required for the database, storage, auth, sync, crypto, RPC, codec, migration, logging, and device-sync behavior
- `libs/jwt` and `libs/jwt-react` if they remain part of the public build/test surface
- Rust manifests and lockfiles required for reproducible builds

### Protocol, sync, and integrity code

- `src/api/**`
- `src/database/**`
- `src/integrity/**`
- `src/p2p/**`
- `src/query/**`
- `src/sdk/**`
- `src/services/**` after reviewing for provider/topology leakage
- `src/storage/**`
- `src/types/**`

### Reference Worker/cloud implementation

Publish a sanitized reference cloud implementation because authorization and cloud-local exchange are security-critical:

- `cloudflare-workers/src/**`
- `cloudflare-workers/migrations/**`
- `cloudflare-workers/package.json`
- sanitized Worker tests
- sanitized `wrangler.toml.example`

Do **not** publish the exact production Wrangler config. Replace it with examples using placeholder account IDs, namespace IDs, database IDs, bucket names, routes, and provider settings.

### Tests and verification

- client SDK tests
- Worker tests
- sync/auth/security regression tests
- fuzz harnesses that do not contain private data
- public CI checks for typecheck, test, package, audit, and secret scan

### Canonical documentation

- `README.md`
- `AGENTS.md`
- `docs/START_HERE.md`
- `docs/CURRENT_PRODUCT_SURFACE.md`
- `docs/ARCHITECTURE_MAP.md`
- `docs/DOCUMENTATION_TRUST_MAP.md`
- public threat model and assurance matrix after redaction
- public setup, SDK usage, recovery, sync, and cloud reference docs
- `SECURITY.md`, `CONTRIBUTING.md`, and license/notice files

## Keep Private

These should not be part of the public export.

### Always private

- `.git/` and all existing private Git history
- `local/**`
- `artifacts/**`
- `backups/**`
- `.state/**`
- `.claude/**`
- `.mastracode/**`
- `.superset/**`
- `.env`, `.env.*`, `.envrc`
- `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.cert`, `*.crt`
- generated databases, WALs, SQLite files, logs, backups, and temporary outputs

### Production operations and evidence

Keep private or publish only heavily redacted examples:

- secret rotation evidence
- sensitive residue evidence
- D1 migration drill evidence
- canary release artifacts
- rollback artifacts
- live performance artifacts
- production go-live packets
- Cloudflare/Bunny/R2 provider handoff files
- internal production incident/runbook details that expose operational attack paths

### Production config

Do not publish exact production deployment files such as:

- `cloudflare-workers/wrangler.production.toml`
- any Wrangler file containing real account IDs, namespace IDs, database IDs, route names, production bucket names, or production provider URLs unless deliberately approved
- live GitLab/GitHub release variables or protected-environment config

Instead publish:

- `cloudflare-workers/wrangler.toml.example`
- `.env.example`
- sanitized deployment docs
- sanitized CI templates

### Internal-only automation

Default private unless sanitized:

- scripts that rotate live tokens
- scripts that mutate production Cloudflare/R2/D1 state
- live canary/rollback scripts with production assumptions
- operator-only launch evidence collectors
- internal AI/runtime provider ops scripts

Public versions may exist as safe examples if they are read-only, use placeholders, and cannot target production by accident.

## Review-Dependent Items

These need explicit review before deciding public/private.

- `ultra-core/**`: include only if it is required for the public package or useful as a standalone public module. Otherwise split it into private tooling or remove it from public CI scripts.
- `performance-results/**`: keep private unless converted into synthetic sample reports.
- `.gitlab-ci.yml` and `.github/**`: publish only after removing private project IDs, protected environment assumptions, live evidence requirements, and private runner details.
- `docs/enterprise-launch/**`: publish sanitized assurance/threat-model docs, but keep production secret manifests and live evidence private.
- `scripts/ops/**`: publish only safe examples; keep live production mutation scripts private by default.

## Target Public Repository Shape

Current public source export: <https://github.com/kevinseabourne/decentralised-db>.

The public repository is a clean, history-free export generated from this private source-of-truth via `pnpm run ops:open-source:export`. Keep publishing through that export path until the long-term source-of-truth model is deliberately changed.

Recommended public layout:

```text
client-sdk/
cloudflare-workers/
  src/
  migrations/
  wrangler.toml.example
docs/
examples/
fuzz/
libs/
scripts/
  ci/
  examples/
src/
tests/
types/
.github/workflows/public-ci.yml
AGENTS.md
CONTRIBUTING.md
LICENSE
README.md
SECURITY.md
package.json
pnpm-lock.yaml
```

The public repo should build and test without access to private evidence, production env files, or live Cloudflare credentials.

## Implementation Plan

### Phase 1: Add public/private manifest

The machine-readable policy is `open-source-export.manifest.json`. It allowlists public source paths, denies private paths, and records private package scripts that must be removed from the generated public `package.json`.

The automated checker/generator is `scripts/ci/validate-open-source-export.mjs`.

Run:

```bash
pnpm run ci:open-source-export
pnpm run ops:open-source:export
```

Use it to generate the public export and fail CI if a private path is accidentally included.

### Phase 2: Sanitize public config and docs

- Maintain `cloudflare-workers/wrangler.toml.example` with placeholders only.
- Add root `.env.example` with no real endpoints or tokens before broad public launch.
- Keep `SECURITY.md` current with responsible disclosure process.
- Keep `CONTRIBUTING.md` current with test commands and docs trust order.
- Keep `AGENTS.md` aligned with `docs/START_HERE.md` as the first-read path for agents.
- Redact or split `docs/enterprise-launch/**` into public assurance docs and private evidence docs.

### Phase 3: Split public CI from private release gates

The public export includes `.github/workflows/public-ci.yml` for secret-free validation on GitHub.

Public CI should run without secrets:

- install
- typecheck
- unit/integration tests
- package dry-run
- Rust tests/clippy where feasible
- dependency audit
- secret scan on public tree

Private CI should keep:

- live evidence validation
- production secret rotation checks
- D1 live drills
- R2 residue audits/backfills
- live canary and rollback gates
- protected deploy jobs

### Phase 4: Generate clean public export

Do not use the private Git history.

Recommended export process:

1. create a sibling directory, for example `../decentralised-db-public`
2. copy only allowlisted public/sanitized files
3. rewrite or omit private configs
4. initialize a new Git repository there
5. make the first public commit from the sanitized tree
6. run secret scans against the tree and the new one-commit history

### Phase 5: Verify the public export

The public export must pass:

```bash
pnpm install --frozen-lockfile
pnpm run typecheck:launch
pnpm run test:sensitive
pnpm run pack:sdk
cargo test --workspace --lib --bins
```

If the public export intentionally excludes private-only workspaces or scripts, update public `package.json` scripts so these commands are realistic for external contributors.

Security checks:

```bash
gitleaks detect --no-git --source ../decentralised-db-public
gitleaks detect --source ../decentralised-db-public
```

Also manually search the export for:

- Cloudflare account, database, namespace, bucket, route, and binding IDs
- production domain names
- bearer tokens
- API keys
- private evidence directory names
- private token file names

### Phase 6: Publish staged public repo

- publish the clean export to <https://github.com/kevinseabourne/decentralised-db>
- keep the private repo as the production source of truth initially
- update exported package metadata from `open-source-export.manifest.json` so public links point to the public repository
- add security disclosure contact before inviting broad review
- tag the first public source release only after the export is reproducible and public CI is green

### Phase 7: Decide long-term source-of-truth model

Choose one of two long-term models:

1. **Public repo as source of truth, private ops repo for production**
   - best for trust and external contribution
   - requires clean separation of release/ops automation

2. **Private repo remains source of truth, periodic public exports**
   - safer short-term for one maintainer
   - higher maintenance burden and more risk of public/private drift

Recommendation: start with model 2 for the first public release, then migrate to model 1 once the public/private split is stable.

## Release Criteria

Open source is ready when all are true:

- no current or historical secrets in the public repo
- public repo builds from a fresh clone
- public tests pass without private environment variables
- production-specific configs are examples only
- security disclosure process exists
- license is explicit
- docs clearly state what is supported vs historical
- public cloud implementation cannot be confused with the hosted production config
- private production deploy and evidence workflows still work from the private repo

## Recommended License Decision

Current package metadata says MIT. Keep MIT if the priority is adoption and trust.

Consider Apache-2.0 if patent clarity matters more.

Consider AGPL or source-available only if preventing closed hosted forks matters more than adoption. For this project, MIT or Apache-2.0 best fits the privacy/trust goal.

## Final Recommendation

Yes: do the open-source preparation now.

But publish a clean, sanitized public export; do not publish the private repository in place. Include the client, local-first runtime, crypto/auth/sync behavior, tests, and sanitized reference cloud implementation. Keep live production ops, exact Cloudflare config, evidence, secrets, and private automation out of the public repo.
