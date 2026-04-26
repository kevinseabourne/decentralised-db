# Mobile And Desktop Architecture Plan

This document defines the target architecture and execution plan for making DecentralisedDB first-class on:

- Expo / React Native mobile apps
- native iOS and Android apps
- desktop apps on macOS, Windows, and Linux

It is intentionally opinionated. The goal is not to make mobile and desktop "work somehow" by forcing the browser SDK into environments it was not designed for. The goal is to preserve the existing local-first and privacy boundary while promoting native runtimes to first-class product surfaces.

## Executive Summary

### Current state

- Web/PWA is the only fully integrated local-first client path today.
- Expo / React Native now has an auth/session client:
  - [client-sdk/src/auth/expo-auth-session.ts](../client-sdk/src/auth/expo-auth-session.ts)
- Runtime-backed native entrypoints now exist in the published SDK:
  - `decentralised-db/expo`
  - `decentralised-db/desktop`
- Native bindings exist but are still treated as auxiliary:
  - [libs/jwst-binding/jwst-swift](../libs/jwst-binding/jwst-swift)
  - [libs/jwst-binding/jwst-jni](../libs/jwst-binding/jwst-jni)
  - [libs/jwst-binding/jwst-wasm](../libs/jwst-binding/jwst-wasm)
- The device-sync daemon exists and is already hardened for loopback/token-gated use:
  - [libs/jwst-device-sync-daemon](../libs/jwst-device-sync-daemon)

### Target state

- Web remains browser SDK + IndexedDB.
- Mobile becomes native-local-first, not API-first.
- Desktop becomes native-local-first, not API-first.
- The Worker remains:
  - sync transport
  - realtime collaboration surface
  - media/object transport
  - AI provider routing layer
  - internal/operator notification surface

Cloud must not become the primary database engine for mobile or desktop.

## Non-Negotiable Design Rules

1. Local-first remains the default trust model.
2. Passphrase and recovery phrase handling remain local.
3. Native clients must not route normal CRUD through the cloud API as their primary storage path.
4. Secure OS stores are only for secrets and sealed session material, not document payloads.
5. Desktop/mobile sync must fail closed when auth/session state is ambiguous.
6. Cloud sync, realtime, media, and AI remain optional layers.

## Current Gaps

### Web-only assumptions in the client SDK

- Main database runtime is browser-local:
  - [client-sdk/src/index.ts](../client-sdk/src/index.ts)
  - [client-sdk/src/local/database.ts](../client-sdk/src/local/database.ts)
- Local document CRUD is still tied to IndexedDB-backed assumptions.
- Account sizing still reaches for browser quota APIs:
  - [client-sdk/src/account-manager.ts](../client-sdk/src/account-manager.ts)

### Native runtime posture

- Swift/JNI bindings exist but are not the canonical shipped runtime path yet.
- The launch docs still treat platform bindings as auxiliary rather than first-class.
- There is no package-level split between:
  - browser runtime
  - native mobile runtime
  - desktop runtime

## Target Product Surfaces

### 1. Web

Keep:

- browser SDK
- IndexedDB local document store
- optional cloud sync
- optional realtime

### 2. Mobile

Ship a native mobile SDK that provides:

- local identity management
- passphrase unlock
- recovery phrase restore
- local SQLite-backed document store
- encrypted local queue for sync operations
- optional Worker sync/realtime/media/AI access

Recommended delivery shape:

- `@decentralised-db/expo`
- native module bridge to Swift/JNI bindings

### 3. Desktop

Ship a desktop runtime that provides:

- local SQLite-backed document store
- OS-native secret storage
- filesystem-backed attachment/media caching
- optional Worker sync/realtime/media/AI access
- optional loopback device-sync daemon for local peer/device coordination

Recommended delivery shape:

- `@decentralised-db/desktop`
- Tauri-style shell preferred over Electron as the primary path

## Storage Model By Platform

### Browser

- documents: IndexedDB
- identities: IndexedDB
- sealed session material: IndexedDB
- runtime settings: IndexedDB

### Mobile

- documents: SQLite
- metadata/sync queue: SQLite
- recovery/session wrappers: SecureStore / Keychain / Android Keystore-backed store
- attachments: app sandbox filesystem

### Desktop

- documents: SQLite
- metadata/sync queue: SQLite
- secrets: Keychain / Credential Manager / libsecret
- attachments: local filesystem

## Package Strategy

The repo should converge on a package split like this:

### `decentralised-db`

- browser-first SDK
- IndexedDB runtime
- current web/PWA contract

### `decentralised-db/auth/expo-auth-session`

- native auth/session bootstrap
- already implemented first slice

### `@decentralised-db/expo`

- native mobile local database runtime
- secure storage integration
- sync queue and optional cloud transport

### `@decentralised-db/desktop`

- desktop local runtime
- OS secret-store integration
- optional daemon orchestration

## Runtime Contract To Standardize

Native adapters should implement explicit platform contracts instead of depending on browser SDK behavior.

The shared contract needs:

- identity store
- key store
- session store
- runtime settings store
- local document store
- sync queue store
- attachment store
- network reachability probe
- secure secret storage abstraction

The first code step in this repo is to standardize those interfaces in the TypeScript layer so web/native adapters target the same contract.

## Implemented So Far

The repo now has these concrete pieces in place:

- shared runtime contract:
  - [client-sdk/src/platform/runtime.ts](../client-sdk/src/platform/runtime.ts)
- shared runtime-backed database core:
  - [client-sdk/src/runtime-backed-database.ts](../client-sdk/src/runtime-backed-database.ts)
- browser wrapper on top of that core:
  - [client-sdk/src/index.ts](../client-sdk/src/index.ts)
- Expo auth/session client that avoids browser-only storage:
  - [client-sdk/src/auth/expo-auth-session.ts](../client-sdk/src/auth/expo-auth-session.ts)
- native-facing entrypoints for runtime-backed clients:
  - [client-sdk/src/expo/index.ts](../client-sdk/src/expo/index.ts)
  - [client-sdk/src/desktop/index.ts](../client-sdk/src/desktop/index.ts)
- shared SQLite-backed native runtime:
  - [client-sdk/src/native/sqlite-runtime.ts](../client-sdk/src/native/sqlite-runtime.ts)
- Expo convenience adapters:
  - [client-sdk/src/expo/index.ts](../client-sdk/src/expo/index.ts)
- desktop convenience adapters:
  - [client-sdk/src/desktop/index.ts](../client-sdk/src/desktop/index.ts)

This means mobile and desktop no longer need to pretend the browser SDK is the only client shape.

Today the repo has a real native runtime path:

- a shared SQLite-backed runtime that persists identities, keys, runtime settings, and documents in SQLite
- optional secure-store-backed session secrets so native clients do not have to keep session material in normal database rows
- Expo and desktop helper constructors that default namespaces appropriately
- Expo convenience factories for `expo-sqlite`, `expo-secure-store`, and `expo-crypto`
- desktop adapters for keychain-style credential stores and Node `node:sqlite`

The next missing layer is platform packaging and app distribution around those concrete adapters:

- an Expo starter/package that wires these helpers into a real app shell
- a desktop starter/package that chooses a concrete keychain policy and database file layout

## Execution Plan

### Phase 1: Interface Extraction And Platform Contract

Goal:

- define the shared platform runtime contract in the client SDK
- stop leaking browser assumptions into shared logic

Deliverables:

- shared platform interfaces for:
  - runtime settings
  - session storage
  - identity/key storage
  - local document storage
  - sync queue storage
  - attachment metadata
- browser `LocalDatabase` explicitly implementing the web adapter role
- Expo auth/session client aligned to the shared contract

Success criteria:

- browser build stays green
- Expo auth/session stays green
- no auth/session path depends on `localStorage`

### Phase 2: Native Mobile Local Runtime

Goal:

- build a real native local-first runtime for Expo/native mobile

Deliverables:

- SQLite-backed mobile document adapter
- native secure secret store adapter
- sync queue adapter
- Worker sync bridge for optional cloud mode
- package entrypoint for `@decentralised-db/expo`

Success criteria:

- create/load/recover identity fully native
- local CRUD works offline
- sync queue drains on reconnect
- session expiry does not break local access

### Phase 3: Desktop Runtime

Goal:

- build a first-class desktop local runtime

Deliverables:

- SQLite-backed desktop adapter
- OS secret-store integration
- filesystem attachment layer
- package entrypoint for `@decentralised-db/desktop`
- optional daemon bridge for loopback device sync

Success criteria:

- local CRUD and encrypted persistence work offline
- restore/recovery flows work across app restarts
- attachments and sync state survive restarts cleanly

### Phase 4: Cross-Platform Sync And Conflict Validation

Goal:

- validate that web, mobile, and desktop all obey the same sync model

Deliverables:

- vector clock regression tests
- cross-platform merge tests
- session-expiry + recovery drills
- attachment sync tests
- offline/online transition tests

Success criteria:

- same logical document contract across web/mobile/desktop
- same recovery/auth model across platforms
- no platform-specific widening of cloud sharing defaults

### Phase 5: Productization And Packaging

Goal:

- make the platform runtimes consumable by app teams

Deliverables:

- package exports finalized
- platform-specific onboarding docs
- example apps:
  - browser example
  - Expo example
  - desktop example
- CI lanes for mobile/desktop package validation

## Recommended Ship Order

1. Finish Phase 1 completely.
2. Ship mobile runtime before desktop.
3. Promote desktop only after mobile runtime and sync are stable.
4. Keep direct API usage as a bridge path, not the target architecture.

## Risks

### 1. Browser assumptions leaking into native packages

Mitigation:

- enforce the shared platform contract
- isolate web-only code paths behind adapters

### 2. Native secret storage misused for document payloads

Mitigation:

- document strict storage rules
- keep only secrets/session wrappers in secure stores

### 3. Native clients drifting into cloud-first behavior

Mitigation:

- local write path must remain authoritative
- sync queue must remain optional and asynchronous

### 4. Silent fallback to memory storage in bindings

Mitigation:

- fail closed when storage initialization is not real
- explicit per-platform validation

## Immediate Next Steps

These are the concrete next repo actions after this document lands:

1. Extract the shared platform runtime interfaces into the TypeScript SDK.
2. Mark the browser `LocalDatabase` as the web adapter implementation.
3. Keep Expo auth/session on the shared storage contract.
4. Start the native mobile SQLite adapter behind a dedicated package boundary.
