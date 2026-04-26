import { describe, expect, it } from 'vitest';

import { getDefaultRegistrySnapshot } from '../src/agent-registry.js';
import { classifyRisk, enforceReviewGates, resolveRoutingDecision, selectSpecialists } from '../src/routing-policy.js';

describe('routing policy', () => {
  it('classifies elevated risk deterministically through the risk matrix', () => {
    expect(classifyRisk({ hasMoney: true }).riskLevel).toBe('t6');
    expect(classifyRisk({ hasMoney: true }).matchedRule.id).toBe('money-flow');
    expect(classifyRisk({ hasAuth: true }).riskLevel).toBe('t5');
    expect(classifyRisk({ dataMigration: true }).riskLevel).toBe('t4');
    expect(classifyRisk({ performanceCritical: true }).riskLevel).toBe('t3');
  });

  it('selects specialists based on intent', () => {
    const security = selectSpecialists({ hasSensitiveData: true }, 't5');
    const ui = selectSpecialists({ userFacing: true, needsDesign: true }, 't2');
    const architecture = selectSpecialists({ changeSurface: 'cross-cutting', performanceCritical: true }, 't4');

    expect(security.specialists).toContain('security');
    expect(ui.specialists).toEqual(expect.arrayContaining(['product', 'designer']));
    expect(architecture.specialists).toEqual(expect.arrayContaining(['explore', 'architecture']));
  });

  it('routes critical auth-cross-cutting work through the critical review workflow', () => {
    const registry = getDefaultRegistrySnapshot();
    const decision = resolveRoutingDecision(registry, {
      changeSurface: 'cross-cutting',
      hasAuth: true,
      needsResearch: true,
    });

    expect(decision.workflowId).toBe('critical-review');
    expect(decision.agents).toEqual(expect.arrayContaining(['explore', 'architecture', 'security', 'plan', 'execute', 'testing', 'reviewer']));
    expect(decision.reasons.join(' ')).toContain('Selected Critical Review due to elevated risk tier.');
    expect(decision.reasons.join(' ')).toContain('Added security review');
    expect(decision.diagnostics.matchedRuleId).toBe('auth-or-sensitive');
    expect(decision.diagnostics.specialistAgents).toEqual(expect.arrayContaining(['explore', 'architecture', 'security']));
    expect(decision.diagnostics.reviewGateAgents).toEqual(['security', 'testing', 'reviewer']);
  });

  it('enforces missing review gates explicitly', () => {
    const enforced = enforceReviewGates(['ultra', 'execute'], 't5');

    expect(enforced.agents).toEqual(expect.arrayContaining(['ultra', 'execute', 'security', 'testing', 'reviewer']));
    expect(enforced.enforcedAgents).toEqual(['security', 'testing', 'reviewer']);
  });

  it('still resolves critical routes with mandatory review agents present', () => {
    const registry = getDefaultRegistrySnapshot();
    const decision = resolveRoutingDecision(registry, { hasMoney: true });

    expect(decision.agents).toEqual(expect.arrayContaining(['security', 'testing', 'reviewer']));
    expect(decision.diagnostics.enforcedAgents).toEqual(expect.any(Array));
  });
});
