# Commercial Strategy

Status: proposed commercial/product plan  
Audience: maintainer, operators, AI agents, future contributors  
Decision owner: DecentralisedDB maintainer

## Decision

Yes: monetize the **full managed system**, not the trust-critical local-first core.

DecentralisedDB should compete as a privacy-first, local-first application data platform with a paid managed cloud, enterprise controls, and sensitive-data assurance evidence. The open-source core should prove that the client, auth, encryption, recovery, sync, and reference cloud-local exchange are inspectable. Revenue should come from the hosted/managed system, operational guarantees, compliance support, support contracts, and dedicated deployments.

## Positioning

Do not compete with Supabase by trying to be a generic Postgres backend clone.

Compete on a sharper wedge:

> Local-first encrypted app data, device-bound sync, recovery-safe auth, realtime collaboration, media/document handling, and AI/provider routing with enterprise evidence gates for sensitive apps.

Supabase is strong at hosted Postgres, Auth, Realtime, Edge Functions, Storage, and fast developer experience. DecentralisedDB should be strongest where app developers need:

- local-first operation by default
- passphrase + 24-word recovery identity
- encrypted client/runtime behavior that can be audited
- optional cloud sync rather than mandatory cloud storage
- replay/stale/malformed/oversized sync rejection
- sensitive-data launch evidence
- controlled AI/provider egress
- private/dedicated deployment options

## Source Notes

Current public market references used to shape this strategy:

- Supabase docs present Database, Auth, Storage, Realtime, and Edge Functions as core platform products: https://supabase.com/docs/resources
- Supabase billing docs describe Free, Pro, Team, and Enterprise plans with fixed subscription fees plus variable usage fees and project add-ons: https://supabase.com/docs/guides/platform/billing-on-supabase
- Supabase self-hosting docs make operators responsible for provisioning, hardening, updates, Postgres maintenance, backups, and disaster recovery: https://supabase.com/docs/guides/self-hosting
- IBM Cloud Framework for Financial Services describes structured security, compliance, resilience, and control requirements for regulated workloads: https://cloud.ibm.com/docs/framework-financial-services-controls?topic=framework-financial-services-controls-overview

This document uses “IBM standard” as shorthand for enterprise-grade control discipline, evidence, auditability, rollback, resilience, and supportability. It does **not** claim IBM certification or endorsement.

## Product Lines

### 1. Open Source Core

Purpose: trust, adoption, auditability, and ecosystem growth.

Public capabilities:

- local-first database/client SDK
- auth, passphrase unlock, and 24-word recovery phrase implementation
- local encryption/key handling
- sync protocol and anti-corruption behavior
- reference Worker/cloud implementation with sanitized config
- tests, fuzzing, threat model, and public assurance docs

Commercial value: creates trust and developer adoption. It should be useful without paid cloud.

### 2. Managed Cloud

Purpose: the default paid product.

Paid capabilities:

- hosted encrypted sync
- realtime collaboration
- media/document storage
- AI/provider routing with controlled lanes
- managed backups and restore drills
- admin dashboard
- project/team management
- usage metrics
- security event logs
- managed key rotation workflows
- evidence export for audits

Commercial value: saves teams from operating Cloudflare/D1/R2/KV, secret rotation, backup drills, evidence generation, and live incident response themselves.

### 3. Sensitive Data / Business Tier

Purpose: higher-trust production apps handling health, finance, password/account, legal, or private operational data.

Paid capabilities:

- stronger audit logs
- exportable control/evidence packets
- production preflight reports
- D1/R2 residue and restore proof
- formal incident response workflow
- support SLA
- stricter AI/vector egress controls
- configurable data retention
- team access controls
- deployment review checklist

Commercial value: reduces buyer risk and provides decision evidence to technical/legal stakeholders.

### 4. Dedicated Enterprise Deployment

Purpose: high-value regulated customers.

Paid capabilities:

- dedicated isolated deployment
- customer-owned Cloudflare/account deployment option
- private network or restricted-origin configuration where applicable
- custom backup/restore/RPO/RTO targets
- onboarding and migration support
- named support channel
- architecture/security review
- custom evidence/control mapping

Commercial value: consulting + platform margin + long-term support.

## Pricing Shape

Initial simple packaging:

| Tier | Target user | Product | Notes |
| --- | --- | --- | --- |
| Open Source | individual developers | free core | local-first DB, SDK, reference cloud, tests, docs |
| Developer Cloud | indie apps | low fixed monthly + usage | managed sync/storage/realtime for small projects |
| Team Cloud | startups/small teams | higher fixed monthly + usage | teams, dashboards, backups, audit logs |
| Sensitive Data | serious production apps | premium monthly + usage | evidence export, stricter gates, security review support |
| Dedicated Enterprise | regulated orgs | annual contract | isolated deployment, SLA, migration, custom controls |

Avoid complicated pricing until the first paying users exist. Start with clear limits around projects, users/devices, storage, realtime connections, bandwidth, evidence exports, and support response time.

## Why This Can Compete

Supabase wins when teams want a fast hosted Postgres backend.

DecentralisedDB can win when teams want a secure local-first app database where cloud is optional and sync is built around device identity, encrypted operation, recovery, offline behavior, and sensitive-data controls.

The strongest wedge is not “better Supabase.” It is:

> Supabase for cloud-first Postgres apps. DecentralisedDB for local-first sensitive apps that need optional managed sync and audit-grade security evidence.

## IBM-Style Quality Bar

Before selling the full system as production-grade, require evidence in these areas.

### Security controls

- documented trust boundaries
- secrets never committed
- production secrets only in secret manager/runtime bindings
- challenge/proof auth with short-lived, consumed challenges
- device-bound sessions
- fail-closed AI/vector egress
- encrypted document/media storage path
- explicit recovery and delete-account behavior
- public security disclosure process

### Reliability controls

- backup/restore drill evidence
- RPO/RTO targets for hosted tiers
- migration apply/rollback drill
- canary rollout with rollback path
- live readiness and health checks
- error budget / incident threshold
- queue bounds and retry behavior documented

### Data integrity controls

- WAL/checkpoint/corruption behavior documented
- sync replay/stale/future/malformed/oversized rejection
- cloud cursor monotonicity
- partial failure retry semantics
- local-first write guarantee
- conflict policy documented and tested

### Operational controls

- release checklist
- support runbook
- incident response runbook
- key rotation runbook
- customer export/delete workflow
- dependency/security scanning
- SBOM/provenance for releases
- evidence artifact retention policy

### Governance controls

- public/private repo split enforced by export validator
- docs trust map enforced for AI agents and contributors
- license and trademark rules explicit
- privacy policy, terms, DPA, and support terms before paid sensitive-data sales

## Minimum Commercial MVP

The first revenue-capable version should include:

1. public open-source core export
2. hosted managed sync for controlled pilot customers
3. billing-ready project/account model
4. usage metering for storage, sync, realtime, and AI/provider calls
5. admin dashboard or operator CLI for projects, keys, usage, and evidence status
6. support/security contact path
7. production preflight gate on exact release commit
8. live backup/restore proof
9. basic incident/rollback runbook
10. clear paid terms and privacy policy

Defer marketplace-style extensibility, broad plugin systems, advanced analytics, and many provider options until paying users validate demand.

## Engineering Workstreams

### Workstream A: Public trust foundation

- generate clean public export
- add public/private manifest and validator
- add `SECURITY.md`, `CONTRIBUTING.md`, and license
- sanitize Worker config examples
- public CI without production secrets

### Workstream B: Managed cloud product surface

- define project/account/team model
- define paid feature flags and quotas
- meter storage, sync, realtime, media, and AI usage
- expose project status and evidence status
- separate public API from internal operator API

### Workstream C: Enterprise assurance

- maintain control/evidence matrix
- produce customer-safe evidence packet
- automate backup/restore proof
- automate migration drill proof
- automate secret-rotation proof without leaking secret material
- add support runbooks and incident templates

### Workstream D: Billing and legal readiness

- choose billing provider
- add plan metadata and usage aggregation
- draft privacy policy, terms, DPA, and SLA language with legal review
- define trademark/brand policy
- define vulnerability disclosure policy

### Workstream E: Developer experience

- polished quickstart
- local-only app example
- cloud-sync app example
- Expo/mobile app example
- desktop app example
- migration guide from common local/browser storage patterns

## 30/60/90-Day Plan

### First 30 days

- finish public/private export automation
- publish clean public repo or private preview export
- create public docs and examples
- run fresh-clone test and secret scan
- keep production source private
- identify 3-5 controlled pilot app scenarios

### Days 31-60

- add project/team/usage model
- add first billing-ready quota system
- create customer-safe evidence packet
- harden hosted sync observability
- run real-device mobile/desktop/web pilot tests
- document support/incident/key-rotation runbooks

### Days 61-90

- onboard first paid pilot or design partner
- add dashboard/CLI for usage and evidence
- set initial paid tiers
- run live restore drill on release candidate
- complete legal/commercial basics
- prepare public launch narrative around local-first sensitive apps

## Go/No-Go for Charging Money

Do not charge real production customers until these are true:

- public or private customer contract terms exist
- support path exists
- customer data handling terms are clear
- exact release commit passes CI and sensitive preflight
- hosted environment has restore proof
- billing/usage numbers are explainable
- security disclosure channel exists
- rollback is tested
- docs clearly state what is and is not guaranteed

You can charge design partners earlier only if expectations are explicit and the agreement says pilot/beta.

## Strategic Risks

- Trying to out-Supabase Supabase instead of owning the local-first sensitive-data wedge.
- Overclaiming compliance before legal and operational proof exists.
- Publishing private ops or production topology by accident.
- Making the open-source core too weak, reducing trust.
- Making hosted cloud too hard to operate as a one-person team.
- Charging before support, incident, billing, and restore workflows are credible.

## Final Recommendation

Yes, pursue commercial monetization for the full system.

The best path is:

1. open-source the inspectable privacy/local-first core
2. keep production ops private
3. sell managed sync, storage, realtime, AI routing, evidence, support, and dedicated deployments
4. compete with Supabase by being the trusted local-first sensitive-data platform, not by cloning a cloud-first Postgres backend
5. hold the paid product to an enterprise evidence standard before calling it production-ready
