# DecentralisedDB Threat Model

Date: 2026-04-13

Latest review: 2026-04-13 after Cloudflare worker websocket/auth/origin hardening, internal AI endpoint bearer gating, DR rehearsal hardening, reproducible lockfile enforcement, and operator env-hygiene enforcement changes.

## Scope

In scope:

- `libs/jwst-auth`
- `libs/jwst-cloud`
- `libs/jwst-storage`
- `libs/jwt`
- `libs/jwst-device-sync-daemon`
- `src/p2p/*`

Out of scope:

- generic examples and demos
- non-runtime benchmark code
- external infrastructure not represented in this repo

## System Summary

DecentralisedDB spans local identity and session management, cloud-backed provisioning and storage, CRDT document storage and search indexing, and collaboration/device-sync surfaces. The highest-value assets are tenant/workspace-scoped document state, auth/signing material, recovery material, backup artifacts, and durable audit trails.

## Trust Boundaries

1. Client/device to signaling and collaboration surfaces.
2. Service runtime to cloud database credentials and keyspace boundaries.
3. Operator and CI systems to deployment secrets.
4. Backup storage to application runtime.
5. Workspace/document identity boundary inside storage and search indexing.

## High-Priority Assets

- JWT signing material and other auth secrets
- Astra / DataStax credentials and keyspaces
- workspace/document contents
- recovery phrases, local device keys, backup encryption keys
- audit logs for auth, provisioning, and destructive actions

## Attacker Models

1. Internet attacker probing public collaboration or signaling surfaces.
2. Tenant or malicious client attempting cross-workspace data access.
3. CI or deployment compromise leading to secret theft.
4. Insider or operator mistake exposing backups or skipping restore validation.
5. Compromised device attempting to retain access after revocation.

## Top Threats

### T1. Cross-workspace document confusion

- Goal: read, overwrite, or delete another workspace's root document by exploiting GUID collisions.
- Impact: high integrity and confidentiality loss across tenants/workspaces.
- Current mitigation: storage now fails closed on ambiguous root GUID lookups and deletes, and regression coverage exists for that edge case.

### T2. Public collaboration/auth bypass

- Goal: connect to collaboration or device-sync surfaces without the intended authenticated server contract.
- Impact: high, because it can reopen unauthorized sync or message injection.
- Current mitigation: legacy `libs/jwt` Keck transport is retired by default, device-sync requires loopback or an explicit auth token, websocket and IPC connections are now pinned to a single registered app identity, UDS peers must match the daemon UID, websocket/IPC ingress rejects oversized or malformed sync envelopes before daemon fanout, Windows named-pipe is explicit opt-in and now verifies the connecting client resolves to the same Windows user before handling messages, and the Cloudflare realtime path rejects missing or unapproved origins and no longer accepts query-string bearer auth before allowing authenticated subscriptions.

### T3. Secret leakage through deployment or CI

- Goal: steal JWT signing keys, DB tokens, or backup keys from repo, CI, or runtime environment.
- Impact: high, because it enables forged sessions, database access, or backup decryption.
- Current mitigation: environment loaders reject placeholder values, secure local config uses encrypted storage, secret scanning no longer excludes `libs/jwst-auth`, and operator env-hygiene checks now fail when ignored local env files keep inline secret values.

### T4. Audit blind spots during auth or destructive actions

- Goal: perform sensitive auth, revocation, or deletion actions without leaving durable evidence.
- Impact: high for forensics and enterprise accountability.
- Current mitigation: durable audit records now exist for local auth/session paths and cloud provisioning/deprovisioning flows.

### T5. Backup restore failure during incident

- Goal: force prolonged outage or permanent data loss by relying on untested backups.
- Impact: high availability and potential permanent integrity loss.
- Current mitigation: repository-backed restore runbooks now point to the checksum-verified backup/restore script, the Cloudflare shadow drill tooling produces verifiable artifacts, and staged restore drills remain mandatory before launch.

## Recommended Ongoing Controls

1. Keep the launch gate script green in staging and production branches.
2. Require restore drills, not just backup creation.
3. Keep durable audit records for new auth flows as they are added.
4. Enforce separate secrets and keyspaces per environment.
5. Treat ambiguous storage identity conditions as hard failures, never fallbacks.
