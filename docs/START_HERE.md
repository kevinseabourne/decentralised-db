# Start Here

This is the canonical entrypoint for new engineers, operators, and AI agents working on DecentralisedDB.

If you read only one document first, read this one.

## What This Repository Is

DecentralisedDB is a local-first encrypted database with:

- local storage as the default execution model
- optional encrypted cloud sync
- optional realtime collaboration
- passphrase + recovery-phrase identity management
- AI attached as a provider layer, not as the storage model

Production development currently uses this private source-of-truth; public releases are generated through the allowlisted open-source export so production ops, secrets, evidence, and Git history stay private. The current public source export is <https://github.com/kevinseabourne/decentralised-db>.

## Read Order

For the fastest accurate onboarding path, read in this order:

1. [Current Product Surface](./CURRENT_PRODUCT_SURFACE.md)
2. [Architecture Map](./ARCHITECTURE_MAP.md)
3. [README.md](../README.md)
4. [Documentation Trust Map](./DOCUMENTATION_TRUST_MAP.md)
5. [AI Operating Model](./AI_OPERATING_MODEL.md)
6. [GitLab Automation Setup](./GITLAB_AUTOMATION_SETUP.md)

If you are working on identity, recovery, or onboarding UX, also read:

- [Multi-Device Login Guide](./MULTI_DEVICE_LOGIN_GUIDE.md)

If you are working on launch or operations, also read:

- [Enterprise Launch README](./enterprise-launch/README.md)

If you are working on public/private repo strategy or monetization, also read:

- [Open Source Strategy](./OPEN_SOURCE_STRATEGY.md)
- [Commercial Strategy](./COMMERCIAL_STRATEGY.md)

## Trust Order

When documents disagree, trust sources in this order:

1. production-reviewed code paths
2. tests that exercise the current runtime contract
3. canonical current-state docs
4. historical implementation reports and prototype design docs

Applied to this repo:

- current SDK contract lives first in [client-sdk/src/index.ts](../client-sdk/src/index.ts)
- current Worker contract lives first in [cloudflare-workers/src/index.js](../cloudflare-workers/src/index.js)
- repo safety rules for agents live in [AGENTS.md](../AGENTS.md)

## Current Supported Contract

The current supported auth model is:

- `createIdentity(passphrase)`
- `loadIdentity(passphrase)`
- `recoverIdentity(recoveryPhrase, newPassphrase)`

Important boundaries:

- recovery is based on a 24-word recovery phrase
- passkeys are not part of the supported product surface
- local-first is the default
- cloud sync is opt-in
- internal email is an operator-controlled notification capability, not end-user auth

## Fast Setup

```bash
pnpm install
pnpm run pack:sdk
pnpm run typecheck:launch
bash scripts/enterprise-launch-gates.sh
```

Use these when relevant:

- package/release changes: `pnpm run pack:sdk`
- TypeScript runtime/API changes: `pnpm run typecheck:launch`
- CI/launch/security automation changes: `bash scripts/enterprise-launch-gates.sh`

## Where To Start In Code

### SDK and client surface

- [client-sdk/src/index.ts](../client-sdk/src/index.ts)
- [client-sdk/src/auth/auth-manager.ts](../client-sdk/src/auth/auth-manager.ts)
- [client-sdk/src/local/database.ts](../client-sdk/src/local/database.ts)
- [client-sdk/src/sync/cloud-sync.ts](../client-sdk/src/sync/cloud-sync.ts)
- [client-sdk/src/sync/realtime.ts](../client-sdk/src/sync/realtime.ts)

### Worker and public API

- [cloudflare-workers/src/index.js](../cloudflare-workers/src/index.js)
- [cloudflare-workers/src/handlers/sdk-auth.ts](../cloudflare-workers/src/handlers/sdk-auth.ts)
- [cloudflare-workers/src/handlers/sdk-crdt.ts](../cloudflare-workers/src/handlers/sdk-crdt.ts)
- [cloudflare-workers/src/handlers/sdk-ai.js](../cloudflare-workers/src/handlers/sdk-ai.js)
- [cloudflare-workers/src/handlers/sdk-email.js](../cloudflare-workers/src/handlers/sdk-email.js)

### Rust core

- [libs/jwst-core](../libs/jwst-core)
- [libs/jwst-auth](../libs/jwst-auth)
- [libs/jwst-storage](../libs/jwst-storage)
- [libs/jwst-rpc](../libs/jwst-rpc)

## Documentation Policy

This repo contains both current-state documentation and historical design/implementation material.

Historical docs are kept because they explain architectural intent, but they are not authoritative for the current shipped contract unless a canonical current-state doc says so.

Use [Documentation Trust Map](./DOCUMENTATION_TRUST_MAP.md) before relying on older material.
