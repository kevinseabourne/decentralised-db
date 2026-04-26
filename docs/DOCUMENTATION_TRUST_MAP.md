# Documentation Trust Map

This document tells you which docs to trust first.

The repo contains both current-state documentation and historical design/implementation material. That is useful, but only if readers know which is which.

## Trust Levels

### Level 1: Canonical current-state docs

These are the best entrypoints for current product truth:

- [Start Here](./START_HERE.md)
- [Current Product Surface](./CURRENT_PRODUCT_SURFACE.md)
- [Architecture Map](./ARCHITECTURE_MAP.md)
- [README.md](../README.md)
- [AGENTS.md](../AGENTS.md)

Use these first for onboarding, implementation, and agent behavior. The current public source export is <https://github.com/kevinseabourne/decentralised-db>; this private repository remains the production source of truth unless that model is deliberately changed.

### Level 2: Current operational/supporting docs

These describe current workflows or supporting behavior, but should still be read after Level 1:

- [AI Operating Model](./AI_OPERATING_MODEL.md)
- [GitLab Automation Setup](./GITLAB_AUTOMATION_SETUP.md)
- [Multi-Device Login Guide](./MULTI_DEVICE_LOGIN_GUIDE.md)
- [Enterprise launch docs](./enterprise-launch/README.md)
- [Migration Guide](./MIGRATION_GUIDE.md)
- [Open Source Strategy](./OPEN_SOURCE_STRATEGY.md)
- [Commercial Strategy](./COMMERCIAL_STRATEGY.md)

### Level 3: Historical or design-intent docs

These are worth keeping, but they are not the default source of truth for the current shipped contract:

- [How It Works](./HOW_IT_WORKS.md)

Read these for architectural history, rationale, and older design exploration. Do not build new work from them without checking Level 1 and the code.

## If Docs Conflict

Use this resolution order:

1. code and tests for the reviewed runtime path
2. Level 1 canonical docs
3. Level 2 operational docs
4. Level 3 historical docs

## Current Known Areas Of Drift

These are the main ways older docs can mislead new readers:

- some older Git history and design artifacts described passkey and broader MFA/cloud-auth experiments, but those are not part of the current supported product surface
- some older material described 12-word recovery phrases, while the current supported recovery contract is 24 words

## Documentation Standard Going Forward

When adding or updating docs:

- put current contract changes into Level 1 docs
- put workflow and operator behavior into Level 2 docs
- label historical docs explicitly if they are kept
- never introduce a new feature claim in docs without matching code or an explicit “design/proposal” label
