# Contributing

Thanks for helping improve DecentralisedDB.

## Start Here

Before changing behavior, read the current-state docs in this order:

1. `docs/START_HERE.md`
2. `docs/CURRENT_PRODUCT_SURFACE.md`
3. `docs/ARCHITECTURE_MAP.md`
4. `README.md`
5. `docs/DOCUMENTATION_TRUST_MAP.md`

When docs conflict, code and tests win first, then Level 1 docs in the trust map.

## Safety Rules

- Do not add secrets, local evidence, generated databases, logs, or private deployment artifacts.
- Do not widen cloud sharing, telemetry, logging, or AI/provider egress without an explicit design and security review.
- Preserve local-first behavior by default.
- Prefer fail-closed behavior for auth, encryption, sync, session, and provider ambiguity.
- Keep production ops, exact live topology, canary/rollback artifacts, and secret-rotation evidence out of public contributions.

## Development Checks

For SDK/runtime changes, run the relevant subset first, then the wider checks before release:

```bash
pnpm install --frozen-lockfile
pnpm run typecheck:launch
pnpm run test:sensitive
pnpm run pack:sdk
```

For sync/auth/security-sensitive changes, also run:

```bash
pnpm run test:signaling
pnpm run ci:open-source-export
```

Rust changes should run the relevant crate tests and clippy. Broad release candidates should run the workspace checks used by maintainers.

## Public Export Discipline

The public repository should be produced from a clean allowlisted export, not by making the private repository or its Git history public.

The export policy lives in `open-source-export.manifest.json` and is enforced by:

```bash
pnpm run ci:open-source-export
pnpm run ops:open-source:export
```

If a file is safe but missing from the public export, update the manifest and explain why it belongs in the public trust boundary.
