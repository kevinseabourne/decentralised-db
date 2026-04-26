import { describe, expect, it } from 'vitest';

import { getDefaultRegistrySnapshot } from '../src/agent-registry.js';
import { buildRoutingSnapshot } from '../src/routing-policy.js';

describe('routing snapshot', () => {
  it('builds app-facing routing state with registry and policy summaries', () => {
    const snapshot = buildRoutingSnapshot(getDefaultRegistrySnapshot(), {
      changeSurface: 'cross-cutting',
      hasAuth: true,
      needsResearch: true,
    });

    expect(snapshot.intent.changeSurface).toBe('cross-cutting');
    expect(snapshot.decision.workflowId).toBe('critical-review');
    expect(snapshot.decision.diagnostics.matchedRuleId).toBe('auth-or-sensitive');
    expect(snapshot.registry.agentCount).toBeGreaterThan(0);
    expect(snapshot.registry.workflowCount).toBeGreaterThan(0);
    expect(snapshot.registry.availableAgents).toContain('ultra');
    expect(snapshot.registry.availableWorkflows.some((workflow) => workflow.id === 'critical-review')).toBe(true);
    expect(snapshot.policy.riskMatrixRuleIds).toContain('money-flow');
    expect(snapshot.policy.reviewGateAgentsByRisk.t5).toContain('security');
    expect(snapshot.policy.criticalRiskLevels).toContain('t5');
  });
});
