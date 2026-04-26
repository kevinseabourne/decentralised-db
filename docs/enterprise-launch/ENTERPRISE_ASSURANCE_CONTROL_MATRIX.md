# Enterprise Assurance Control Matrix

Date: 2026-04-25  
Owner: Kevin Seabourne

## Executive decision

This matrix is the IBM-style control/evidence index for DecentralisedDB when handling medical, finance, password, account, or other highly sensitive data.

- **Repo-side release posture:** `GREEN` when MR/CI, sensitive launch gates, and private release audit gates pass for the release candidate.
- **Highly sensitive production-data posture:** `EVIDENCE-GATED GO`. Treat as `NO-GO` unless the operator supplies passing private live evidence for secret rotation, residue audit, and migration drill controls.
- **AI/vector posture:** raw content egress stays fail-closed for sensitive launch. Provider tokens can use cutoff evidence only when approved private controls pass.

## System boundary

| Boundary | Included surfaces | Primary failure mode |
| --- | --- | --- |
| Client identity/session | `client-sdk/src/auth/*`, local/session storage, native SQLite runtime | Account switch confusion, session resurrection, plaintext token persistence |
| Cloud auth/runtime | `cloudflare-workers/src/handlers/sdk-auth.ts`, `sdk-runtime.ts`, D1/KV session state | Replay, challenge reuse, caller/user mismatch, oversized ingress |
| Document/media at rest | `client-sdk/src/enhanced-database.ts`, `cloudflare-workers/src/handlers/sdk-media.js`, D1/R2/KV | Plaintext residue, owner bypass, legacy fallback leak |
| Sync/collaboration | `client-sdk/src/sync/*`, `src/services/*sync*`, `libs/jwst-device-sync-daemon` | Replay, stale frames, oversized envelopes, queue corruption |
| AI/vector | `cloudflare-workers/src/handlers/sdk-ai.js`, `client-sdk/src/search/vectorize-service.ts` | Sensitive content egress to external providers |
| Operator/CI | Private CI pipeline, production ops controls, launch evidence files | Secret drift, unprovable rotation/cutoff, migration rollback gap |

## Control and evidence matrix

| Control area | Required control | Evidence source | Current evidence status | Residual risk / owner action |
| --- | --- | --- | --- | --- |
| Production secret inventory | Required secrets defined without values; app-owned active data-path secrets rotate; provider/operator tokens use rotation or approved cutoff. | Private secret inventory, live rotation evidence, and sensitive launch gates. | Gate-backed. App-owned secrets require rotation evidence; external provider token cutoff is allowed only with explicit controls. | Keep provider rotation cadence and incident triggers assigned. Never commit live evidence. |
| Local/operator secret hygiene | Ignored environment files, local secret directories, and launch evidence stay outside git; operator scans local workstations. | `.gitignore`; public secret scan script; private workstation hygiene gate. | Repo gate and secret scan are mandatory before release sign-off. | Rotate any locally exposed provider credentials at source. |
| Auth challenge/session integrity | Challenges are signed, short-lived, consumed, rate-limited, and bound to user/device/auth public key. | `cloudflare-workers/src/handlers/sdk-auth.test.ts`; `client-sdk/src/auth/*test.ts`; `client-sdk/src/index.recovery.test.ts` | Broad deterministic coverage exists for oversized bodies, challenge proof, identity conflict, session ordering, sealed sessions, and recovery. | Add/keep regressions for already-redeemed challenge replay and mismatched returned `userId`. |
| Multi-identity and account switch safety | Explicit `identityId` required for ambiguous local identities; account switch clears old transport, key, and queue state. | `client-sdk/src/auth/auth-manager.test.ts`; `client-sdk/src/runtime-backed-database.test.ts`; `client-sdk/src/local/database.test.ts`; `client-sdk/src/native/sqlite-runtime.test.ts` | Edge-case coverage now includes stale/future session ordering, orphaned identity rows, per-identity logout, and SQLite parity. | Keep browser/native parity tests in every auth MR. |
| Document encryption at rest | D1/R2 document payloads use ciphertext envelope; legacy plaintext reads are disabled for sensitive launch. | `client-sdk/src/enhanced-database.ts`; private residue audit evidence; sensitive launch gates. | Gate-backed. Evidence must show zero active plaintext in required scopes. | Run residue audit after migration, import, or backfill work. |
| Media encryption and CDN/R2 fallback | R2 media objects require AES-GCM metadata and authenticated owner-scoped reads. | `cloudflare-workers/src/handlers/sdk-media.js`; `cloudflare-workers/src/handlers/sdk-runtime.test.ts`; private residue audit/backfill evidence. | Gate-backed with reversible quarantine/backfill automation. | Keep private manifests in ignored local evidence storage only. |
| Vector/AI egress cutoff | Raw AI chat egress, structured sensitive content, client user override, and vector content embedding are disabled unless separately approved. | `cloudflare-workers/src/handlers/sdk-ai.js`; `client-sdk/src/search/vectorize-service.ts`; private secret inventory; sensitive launch gates. | Fail-closed source markers are checked by the sensitive launch gate. | Any opt-in must be a separate approval window with data-classification evidence. |
| Sync anti-corruption | Reject replayed/stale/future/malformed/oversized frames; bound queues; isolate stale websocket auth contexts. | `src/services/p2p-sync-service.test.ts`; `src/services/sync-bridge.test.ts`; `client-sdk/src/sync/realtime.test.ts`; `libs/jwst-device-sync-daemon` tests | Strong deterministic coverage for signatures, nonce, replay, queue bounds, stale sockets, and device-sync oversize/replay paths. | Continue adding deterministic chaos regressions before broad fuzzing. |
| Cloud sync consistency | Remote failures fail closed; partial push failures retain only failed queued changes; cloud pull cannot move sync cursor backward. | `client-sdk/src/sync/cloud-sync.test.ts`; `src/services/sync-bridge.test.ts`; `client-sdk/src/runtime-backed-database.test.ts` | Deterministic coverage exists for upload descriptors, non-ok writes, queue persistence, coalescing, and cursor monotonicity. | Add production telemetry for repeated 401/stale token loops before high-scale rollout. |
| Sensitive harness coverage | Critical auth, session, recovery, local runtime, sync, P2P, worker, media, vector, and native test seams meet explicit coverage floors before release. | Public sensitive coverage config plus private CI coverage artifacts. | Release-blocking preflight gate runs sensitive coverage after the wide signaling harness. | Raise per-surface thresholds as dead zones are closed; do not chase global 100% at the expense of high-risk branch coverage. |
| D1 migration safety | Production/shadow migration apply and rollback are proven before launch. | Private migration drill evidence, public migration validator, and `cloudflare-workers/migrations/*`. | Gate-backed. Sensitive launch validation requires passing live drill evidence. | Rerun after every migration file change. |
| Recovery and resilience | Backup/restore and rollback procedures have checksum-backed drills. | Private DR rehearsal evidence and recovery runbooks. | Mandatory operational gate. | Keep cadence and owner assignment current. |
| CI and release authority | Private MR pipeline, sensitive gates, dependency audit, and secret detection must be green. | Private MR pipeline, dependency audit, and release audit gate. | MR pipeline and local audit are release blockers. | Do not merge red pipelines or bypass approvals. |

## Exceptions and waivers

| Exception | Status | Evidence / owner action |
| --- | --- | --- |
| Analytics lookup SLO waiver | Approved launch exception for non-sensitive analytics path only. | Private performance waiver evidence. |
| Provider token non-rotation at launch | Allowed only for approved provider/operator tokens with cutoff evidence. | Private token cutoff evidence. |
| Raw AI/vector sensitive-content egress | Not approved for sensitive launch. | Gate must keep raw egress and vector content embedding disabled. |

## Sign-off rule

A release is signable for highly sensitive production data only when all are true:

1. Private MR pipeline is green and mergeable.
2. Private release audit passes with live evidence paths set.
3. Sensitive launch gates pass with live-evidence requirements enabled through the audit path.
4. Secret/residue/migration evidence files remain local, ignored, and secret-free.
5. No unresolved high-severity security finding exists for auth, encryption, sync, storage, deployment, or recovery.
