# Architecture Map

This document maps the current DecentralisedDB architecture to the codebase.

It is intended for engineers and AI agents who need to understand how the system is actually put together, not just what the product promises.

## System At A Glance

DecentralisedDB has four main layers:

1. client SDK and browser-local data handling
2. optional cloud runtime on Cloudflare Workers
3. Rust core/auth/storage/replication libraries
4. GitLab CI/CD and AI-assisted governance

## High-Level Data Flow

```text
App code
  -> client-sdk
    -> local auth + encryption + local database
    -> optional cloud sync + realtime
    -> optional Worker-backed AI/media routes
      -> Cloudflare Worker handlers
        -> D1 / R2 / Durable Objects / provider APIs
          -> Rust core libs support shared logic and storage/runtime internals
```

## Trust Boundaries

### 1. Local device boundary

This is the default trust domain.

- passphrase handling happens locally
- recovery phrase handling happens locally
- encryption happens locally
- local documents are created locally before any optional cloud sync

Key code:

- [client-sdk/src/index.ts](../client-sdk/src/index.ts)
- [client-sdk/src/auth/auth-manager.ts](../client-sdk/src/auth/auth-manager.ts)
- [client-sdk/src/crypto/encryption.ts](../client-sdk/src/crypto/encryption.ts)
- [client-sdk/src/local/database.ts](../client-sdk/src/local/database.ts)

### 2. Optional cloud runtime boundary

This boundary is crossed only when an app enables cloud sync or uses Worker-backed services.

- cloud auth challenge/register/verify
- CRDT/document routes
- media upload/download
- AI chat/completions
- internal operator notification email
- realtime websocket sync

Key code:

- [cloudflare-workers/src/index.js](../cloudflare-workers/src/index.js)
- [cloudflare-workers/src/handlers/sdk-auth.ts](../cloudflare-workers/src/handlers/sdk-auth.ts)
- [cloudflare-workers/src/handlers/sdk-crdt.ts](../cloudflare-workers/src/handlers/sdk-crdt.ts)
- [cloudflare-workers/src/handlers/sdk-ai.js](../cloudflare-workers/src/handlers/sdk-ai.js)
- [cloudflare-workers/src/handlers/sdk-media.js](../cloudflare-workers/src/handlers/sdk-media.js)
- [cloudflare-workers/src/handlers/sdk-email.js](../cloudflare-workers/src/handlers/sdk-email.js)

### 3. External provider boundary

AI egress occurs here.

Current topology:

- DeepInfra for the default Qwen lane
- Chutes for an explicitly supported GLM lane
- optional operator-approved Chutes Kimi lane for explicitly configured workloads

This boundary should stay explicit and minimal.

For sensitive workloads, upstream model selection should remain fail-closed unless operators explicitly allowlist additional model overrides, and those overrides should stay scoped to the selected provider lane.
Apps can query `GET /api/ai/providers` to discover the configured lanes and let users choose one explicitly.

### 4. Governance and release boundary

GitLab is the control plane for:

- merge request review
- CI/CD
- package validation
- SAST and secret detection
- scheduled repo gates
- Duo-assisted review/fix flows

Key docs:

- [docs/AI_OPERATING_MODEL.md](./AI_OPERATING_MODEL.md)
- [docs/GITLAB_AUTOMATION_SETUP.md](./GITLAB_AUTOMATION_SETUP.md)

## Main Runtime Components

### Client SDK

Primary entrypoint:

- [client-sdk/src/index.ts](../client-sdk/src/index.ts)

Responsibilities:

- SDK config validation
- identity creation, load, and recovery orchestration
- local-first CRUD
- optional sync/realtime wiring
- subscriber notifications

Supporting components:

- auth manager: [client-sdk/src/auth/auth-manager.ts](../client-sdk/src/auth/auth-manager.ts)
- account manager: [client-sdk/src/account-manager.ts](../client-sdk/src/account-manager.ts)
- local database: [client-sdk/src/local/database.ts](../client-sdk/src/local/database.ts)
- cloud sync: [client-sdk/src/sync/cloud-sync.ts](../client-sdk/src/sync/cloud-sync.ts)
- realtime sync: [client-sdk/src/sync/realtime.ts](../client-sdk/src/sync/realtime.ts)

### Cloudflare Worker

Primary entrypoint:

- [cloudflare-workers/src/index.js](../cloudflare-workers/src/index.js)

Responsibilities:

- SDK-facing auth endpoints
- CRDT/document endpoints
- media endpoints
- AI completions proxying
- internal runtime/ops endpoints
- internal email send
- websocket entrypoint for sync rooms

### Rust libraries

These are the lower-level core libraries and infrastructure layers.

- [libs/jwst-core](../libs/jwst-core)
  - shared identity, recovery, and core model logic
- [libs/jwst-auth](../libs/jwst-auth)
  - auth-related Rust logic
- [libs/jwst-storage](../libs/jwst-storage)
  - storage and routing logic
- [libs/jwst-rpc](../libs/jwst-rpc)
  - RPC/websocket-related paths

## Primary User Flows

### Local-only create flow

1. app calls `db.create(...)`
2. SDK encrypts locally when encryption is enabled
3. SDK writes locally first
4. SDK notifies local subscribers
5. if cloud sync is enabled, sync work is queued in the background

### Recovery flow

1. app calls `recoverIdentity(recoveryPhrase, newPassphrase)`
2. SDK validates the recovery phrase locally
3. local identity state is restored
4. optional cloud session is re-established if cloud sync is enabled

### Cloud sync flow

1. app enables `cloudSync` with a `cloudEndpoint`
2. SDK establishes cloud session via auth challenge/register/verify
3. writes continue locally first
4. sync queue pushes changes to Worker APIs in the background
5. realtime uses `/ws` when configured

### AI flow

1. trusted app/service calls `/api/ai/chat` or `/api/ai/chat/completions`
2. Worker applies fail-closed lane selection
3. request goes to the configured default provider lane, or to the explicit supported lane requested by the app

### Internal notification email flow

1. trusted internal service calls `POST /internal/email/send`
2. Worker validates internal auth
3. Worker sends via the configured email binding

## High-Risk Areas

These areas deserve extra caution:

- [client-sdk/src/auth](../client-sdk/src/auth)
- [client-sdk/src/sync](../client-sdk/src/sync)
- [cloudflare-workers/src](../cloudflare-workers/src)
- [scripts/ci](../scripts/ci)
- [scripts/ops](../scripts/ops)
- [libs/jwst-*](../libs)
- [/.gitlab-ci.yml](../.gitlab-ci.yml)

The repo rules in [AGENTS.md](../AGENTS.md) apply especially strongly here.

## What To Ignore On First Read

Do not start from these if your goal is understanding the current shipped contract:

- historical passkey prototype material
- old implementation-complete phase docs
- old production snapshot reports
- exploratory cloud-auth API surface that is ahead of the primary SDK contract

Use [Documentation Trust Map](./DOCUMENTATION_TRUST_MAP.md) to classify those docs correctly.
