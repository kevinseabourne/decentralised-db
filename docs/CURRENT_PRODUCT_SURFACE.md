# Current Product Surface

This document defines the current supported product contract for DecentralisedDB.

If another document disagrees with this one, prefer this document unless the code and tests say otherwise.

## Product Boundary

DecentralisedDB currently ships as:

- a local-first encrypted client SDK
- an optional Cloudflare Worker runtime for cloud sync, media, AI, and operator-controlled notifications
- a Rust core/storage/auth stack that backs the TypeScript and Worker layers

It does **not** currently ship as:

- a passkey-first product
- a biometric login product
- a zero-touch cloud-auth platform for every advanced auth/MFA path described in historical design docs
- a public/open-core split repo model
- the legacy `apps/homepage` or `apps/playground` packages as part of the supported launch/runtime surface

## Supported Identity Model

The supported identity and recovery contract is:

- `createIdentity(passphrase)`
- `loadIdentity(passphrase)`
- `recoverIdentity(recoveryPhrase, newPassphrase)`

Current expectations:

- the passphrase is the local unlock mechanism
- newly created local unlock records use Argon2id in the SDK
- legacy PBKDF2-wrapped local unlock records remain readable for backward compatibility
- the recovery phrase is the recovery source of truth
- the recovery phrase is 24 words
- account switching requires the account passphrase
- passkeys are not part of the supported product surface

Primary code references:

- [client-sdk/src/index.ts](../client-sdk/src/index.ts)
- [client-sdk/src/auth/auth-manager.ts](../client-sdk/src/auth/auth-manager.ts)
- [client-sdk/src/account-manager.ts](../client-sdk/src/account-manager.ts)

## Supported Sync Model

The supported sync model is:

- local-first writes through browser IndexedDB-backed data paths
- optional encrypted cloud sync when `cloudSync: true` and a `cloudEndpoint` are provided
- optional realtime collaboration through the Worker websocket path when cloud sync is enabled
- the current Rust `jwst-rpc` launch surface is websocket/memory only; the legacy Rust WebRTC connector is not part of the supported production contract

Current mobile note:

- Expo / React Native has a supported auth/session client path
- native-facing runtime-backed database entrypoints now exist at `decentralised-db/expo` and `decentralised-db/desktop`
- shared SQLite-backed native runtime adapters now exist behind those entrypoints and can be wired to Expo or desktop SQLite providers
- `decentralised-db/expo` now includes convenience factories for `expo-sqlite`, `expo-secure-store`, and `expo-crypto`
- `decentralised-db/desktop` now includes Node `node:sqlite` and keychain-style credential-store adapters
- runtime-backed `accounts` management now works across browser, Expo, and desktop clients
- media upload now accepts browser `File` / `Blob` inputs and native `{ uri, name?, type? }` file descriptors
- media downloads remain authenticated; anonymous/public media delivery is not part of the supported contract
- native mobile and desktop are now real supported SDK paths, but teams still need to pick their app-level SQLite file location and secret-store policy
- see [Mobile And Desktop Architecture Plan](./MOBILE_DESKTOP_ARCHITECTURE_PLAN.md)

Primary code references:

- [client-sdk/src/sync/cloud-sync.ts](../client-sdk/src/sync/cloud-sync.ts)
- [client-sdk/src/sync/realtime.ts](../client-sdk/src/sync/realtime.ts)
- [cloudflare-workers/src/index.js](../cloudflare-workers/src/index.js)

## High-Sensitivity Deployment Expectations

For sensitive deployments, the reviewed local auth/config boundary now supports externally supplied sealing keys:

- `JWST_AUTH_SESSION_SEALING_KEY_B64`
- `JWST_AUTH_REQUIRE_EXTERNAL_SESSION_SEALING_KEY=true`
- `JWST_CLOUD_CONFIG_KEY_B64`
- `JWST_CLOUD_REQUIRE_EXTERNAL_CONFIG_KEY=true`
- `JWST_AUTH_ALLOW_LOCAL_SESSION_SEALING_KEY_IN_PRODUCTION=true` is the explicit opt-out if a production deployment insists on filesystem-local session sealing
- `JWST_CLOUD_ALLOW_LOCAL_CONFIG_KEY_IN_PRODUCTION=true` is the explicit opt-out if a production deployment insists on a filesystem-local encrypted config key

Those settings provide an external secret-manager path and strict fail-closed mode when keys are missing. In production mode (`ENVIRONMENT=production` or `NODE_ENV=production`), the external key path is now the default unless operators set one of the explicit local-key opt-outs above. This still does not, by itself, turn the repo into an OS keychain / HSM-backed deployment.

The `ALLOW FILTERING` removal in the reviewed cloud identity and owner lookup paths also depends on the lookup-table schema in:

- [libs/jwst-cloud/scripts/create_runtime_lookup_tables.cql](../libs/jwst-cloud/scripts/create_runtime_lookup_tables.cql)

Existing deployments need a backfill job for those lookup tables before using the new read path against pre-existing rows.

## Public Worker API Surface

The reviewed external/public Worker paths are:

- `POST /api/auth/challenge`
- `POST /api/auth/register`
- `POST /api/auth/verify`
- `POST /api/crdt`
- `PUT /api/crdt/:id`
- `DELETE /api/crdt/:id?collection=:collection`
- `GET /api/crdt/:collection`
- `GET /api/crdt/user/:userId`
- `POST /api/media/upload`
- `GET /api/media/:fileId`
- `POST /api/ai/chat`
- `POST /api/ai/chat/completions`
- `GET /health`
- `GET /api/health`
- `GET /health/ready`
- `GET /ws` for realtime sync

Primary code reference:

- [cloudflare-workers/src/index.js](../cloudflare-workers/src/index.js)

## Internal / Operator-Only Worker Surface

These routes exist for internal runtime checks, operator tooling, or trusted service-to-service use:

- `GET /internal/ai/runtime`
- `GET /internal/auth/timings`
- `GET /internal/canary/slo`
- `GET /internal/voice-media/runtime`
- `GET /internal/ai/ops/metrics`
- `GET /internal/ai/training/providers`
- `GET /internal/ai/training/providers/source`
- `POST /internal/ai/training/providers/evidence`
- `POST /internal/email/send`

Important boundary:

- `POST /internal/email/send` is an internal notification capability
- it is not part of end-user auth
- it depends on the Worker email binding, not on the client SDK auth flow

Primary code references:

- [cloudflare-workers/src/handlers/sdk-email.js](../cloudflare-workers/src/handlers/sdk-email.js)
- [cloudflare-workers/src/index.js](../cloudflare-workers/src/index.js)

## Current AI Runtime Contract

The current reviewed AI runtime topology is:

- default provider lane: `deepinfra_qwen`
- default model: `Qwen/Qwen3.5-35B-A3B`
- supported provider lane: `chutes_glm`
- supported model: `zai-org/GLM-5.1-TEE`
- optional request-only Chutes Kimi lane: operator-configured through `AI_CHAT_CHUTES_KIMI_MODEL` / `AI_RUNTIME_CHUTES_KIMI_MODEL`
- authenticated apps can inspect the configured lane catalog via `GET /api/ai/providers`

AI is attached as a provider/routing layer, not as a storage model.

Security boundary:

- arbitrary upstream `model` overrides are not part of the reviewed contract for sensitive deployments
- clients may use only configured provider/model lanes unless operators explicitly enable and allowlist model overrides
- when multiple AI lanes are configured, extra models must be allowlisted per lane rather than through a shared global override list
- chat requests do not silently fail over across providers; the app must choose a supported lane or rely on the configured default lane
- the worker forwards the authenticated session subject as the upstream `user` identifier by default; client-supplied overrides are not part of the reviewed sensitive-data contract unless operators opt in explicitly

Primary code reference:

- [cloudflare-workers/src/handlers/sdk-ai.js](../cloudflare-workers/src/handlers/sdk-ai.js)

## What Is Not Canonically Supported

The following ideas may appear in older docs or exploratory code, but they are not the supported product contract unless promoted here:

- passkey/WebAuthn login as a first-class user auth surface
- biometric-only recovery
- historical split-repo assumptions involving `decentralised-db-cloud`
- GitLab Ultimate-only security controls on a Premium-only operating model
- advanced CloudAuth/MFA/revocation APIs as the primary onboarding path for app developers

Specific warning:

- [client-sdk/src/auth/cloud-auth.ts](../client-sdk/src/auth/cloud-auth.ts) contains advanced cloud-auth and migration-facing code, but it should not be treated as the primary onboarding contract for the product

## Canonical Onboarding Sources

Use these first:

- [Start Here](./START_HERE.md)
- [Architecture Map](./ARCHITECTURE_MAP.md)
- [README.md](../README.md)
- [Documentation Trust Map](./DOCUMENTATION_TRUST_MAP.md)
