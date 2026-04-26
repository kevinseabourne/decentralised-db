import type { ModelDescriptor, ModelProvider, ModelSource, TeamModelMap, UltraCoreSettings } from './types.js';

export interface ResolveModelInput {
  target: string;
  mode?: string;
  roleFallback?: string;
  teamModels: TeamModelMap;
  settings: UltraCoreSettings;
  availableModels?: Set<string>;
}

export interface ResolvedModel {
  modelId: string;
  source: ModelSource;
}

export function inferProvider(modelId: string): ModelProvider {
  if (modelId.startsWith('openai/')) return 'openai';
  if (modelId.startsWith('anthropic/')) return 'anthropic';
  if (modelId.startsWith('google/')) return 'google';
  if (modelId.startsWith('custom:')) return 'custom';
  return 'local';
}

export function describeModel(modelId: string, available = true): ModelDescriptor {
  return {
    id: modelId,
    provider: inferProvider(modelId),
    label: modelId,
    available,
  };
}

export function resolveModel(input: ResolveModelInput): ResolvedModel {
  const { target, mode, roleFallback, teamModels, settings, availableModels } = input;

  const candidates: Array<{ modelId: string | undefined; source: ModelSource }> = [
    { modelId: teamModels[target], source: 'team-override' },
    { modelId: mode ? settings.models.modeDefaults[mode] : undefined, source: 'mode-default' },
    { modelId: settings.models.subagentDefaults[target], source: 'subagent-default' },
    { modelId: roleFallback ? settings.models.roleDefaults[roleFallback] : undefined, source: 'role-fallback' },
  ];

  for (const candidate of candidates) {
    if (!candidate.modelId) continue;
    if (!availableModels || availableModels.has(candidate.modelId) || candidate.modelId.startsWith('custom:')) {
      return { modelId: candidate.modelId, source: candidate.source };
    }
  }

  for (const fallback of settings.models.providerFallbacks) {
    if (!availableModels || availableModels.has(fallback)) {
      return { modelId: fallback, source: 'provider-fallback' };
    }
  }

  return { modelId: settings.models.providerFallbacks[0], source: 'provider-fallback' };
}
