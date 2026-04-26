import { describe, expect, it } from 'vitest';

import {
  getAgentById,
  getDefaultRegistrySnapshot,
  getWorkflowById,
  selectWorkflowForRisk,
} from '../src/agent-registry.js';

describe('agent registry', () => {
  it('exposes default agents and workflows', () => {
    const registry = getDefaultRegistrySnapshot();

    expect(getAgentById(registry, 'ultra')?.role).toBe('orchestrator');
    expect(getWorkflowById(registry, 'critical-review')?.agents).toContain('security');
  });

  it('selects a workflow by risk level', () => {
    const registry = getDefaultRegistrySnapshot();

    expect(selectWorkflowForRisk(registry, 't4').id).toBe('critical-review');
    expect(selectWorkflowForRisk(registry, 't0').id).toBe('bounded-autonomous-pass');
  });

});
