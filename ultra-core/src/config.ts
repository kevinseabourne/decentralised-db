import type { TeamModelMap, UltraCoreSettings } from './types.js';

export const DEFAULT_SETTINGS: UltraCoreSettings = {
  defaultMode: 'ultra',
  memory: {
    backend: 'memory-stack',
    destructiveCompaction: false,
    maxRecentEvents: 24,
    rolloverEventCount: 400,
    warnEventCount: 250,
  },
  models: {
    modeDefaults: {
      ultra: 'openai/gpt-5.4',
      architect: 'openai/gpt-5.4',
      product: 'openai/gpt-5.4',
      reviewer: 'openai/gpt-5.4',
    },
    subagentDefaults: {
      execute: 'openai/gpt-5.4',
      plan: 'openai/gpt-5.4',
      explore: 'openai/gpt-5.4',
      researcher: 'openai/gpt-5.4',
      testing: 'openai/gpt-5.4',
      security: 'openai/gpt-5.4',
      architecture: 'openai/gpt-5.4',
      mobile: 'openai/gpt-5.4',
      data: 'openai/gpt-5.4',
      designer: 'openai/gpt-5.4',
      reviewer: 'openai/gpt-5.4',
    },
    roleDefaults: {
      general: 'openai/gpt-5.4',
      reviewer: 'openai/gpt-5.4',
      orchestrator: 'openai/gpt-5.4',
      designer: 'openai/gpt-5.4',
    },
    providerFallbacks: ['openai/gpt-5.4', 'anthropic/claude-opus-4-6'],
  },
};

export function mergeSettings(overrides: Partial<UltraCoreSettings> = {}): UltraCoreSettings {
  return {
    ...DEFAULT_SETTINGS,
    ...overrides,
    memory: {
      ...DEFAULT_SETTINGS.memory,
      ...overrides.memory,
      destructiveCompaction: false,
    },
    models: {
      ...DEFAULT_SETTINGS.models,
      ...overrides.models,
      modeDefaults: {
        ...DEFAULT_SETTINGS.models.modeDefaults,
        ...overrides.models?.modeDefaults,
      },
      subagentDefaults: {
        ...DEFAULT_SETTINGS.models.subagentDefaults,
        ...overrides.models?.subagentDefaults,
      },
      roleDefaults: {
        ...DEFAULT_SETTINGS.models.roleDefaults,
        ...overrides.models?.roleDefaults,
      },
      providerFallbacks: overrides.models?.providerFallbacks ?? DEFAULT_SETTINGS.models.providerFallbacks,
    },
  };
}

export function normalizeTeamModelMap(input: TeamModelMap): TeamModelMap {
  return Object.fromEntries(Object.entries(input).filter(([, value]) => Boolean(value)));
}
