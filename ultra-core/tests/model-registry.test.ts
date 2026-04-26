import { describe, expect, it } from 'vitest';

import { DEFAULT_SETTINGS } from '../src/config.js';
import { describeModel, inferProvider, resolveModel } from '../src/model-registry.js';

describe('model registry', () => {
  it('prefers explicit team overrides', () => {
    const result = resolveModel({
      target: 'execute',
      teamModels: { execute: 'anthropic/claude-opus-4-6' },
      settings: DEFAULT_SETTINGS,
    });

    expect(result).toEqual({ modelId: 'anthropic/claude-opus-4-6', source: 'team-override' });
  });

  it('falls back to subagent defaults before role fallbacks', () => {
    const result = resolveModel({
      target: 'execute',
      roleFallback: 'general',
      teamModels: {},
      settings: DEFAULT_SETTINGS,
    });

    expect(result).toEqual({ modelId: 'openai/gpt-5.4', source: 'subagent-default' });
  });

  it('uses provider fallbacks when preferred models are unavailable', () => {
    const result = resolveModel({
      target: 'ultra',
      mode: 'ultra',
      teamModels: {},
      settings: DEFAULT_SETTINGS,
      availableModels: new Set(['anthropic/claude-opus-4-6']),
    });

    expect(result).toEqual({ modelId: 'anthropic/claude-opus-4-6', source: 'provider-fallback' });
  });

  it('describes custom models correctly', () => {
    expect(inferProvider('custom:ollama-llama3')).toBe('custom');
    expect(describeModel('custom:ollama-llama3')).toMatchObject({
      provider: 'custom',
      id: 'custom:ollama-llama3',
    });
  });
});
