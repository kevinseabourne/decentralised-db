import { getWorkflowById, selectWorkflowForRisk, type RegistrySnapshot } from './agent-registry.js';
import { REVIEW_GATES, RISK_MATRIX, WORKFLOW_SELECTION_PRIORITY } from './routing-policy-config.js';
import type { RiskLevel, RiskRule, RoutingDecision, RoutingIntent, RoutingSnapshot } from './types.js';

function pushUnique(values: string[], value: string): void {
  if (!values.includes(value)) {
    values.push(value);
  }
}

export function classifyRisk(intent: RoutingIntent): { riskLevel: RiskLevel; reasons: string[]; matchedRule: RiskRule } {
  const matchedRule = RISK_MATRIX.find((rule) => rule.when(intent)) ?? RISK_MATRIX[RISK_MATRIX.length - 1];
  return {
    riskLevel: matchedRule.riskLevel,
    reasons: [matchedRule.reason],
    matchedRule,
  };
}

export function selectSpecialists(intent: RoutingIntent, riskLevel: RiskLevel): { specialists: string[]; reasons: string[] } {
  const specialists: string[] = [];
  const reasons: string[] = [];

  if (intent.changeSurface === 'shared' || intent.changeSurface === 'cross-cutting') {
    pushUnique(specialists, 'explore');
    pushUnique(specialists, 'architecture');
    reasons.push('Added explore and architecture for shared or cross-cutting impact.');
  }

  if (intent.hasAuth || intent.hasSensitiveData || intent.hasMoney) {
    pushUnique(specialists, 'security');
    reasons.push('Added security review for trust-boundary-sensitive work.');
  }

  if (intent.userFacing || intent.needsDesign) {
    pushUnique(specialists, 'product');
    pushUnique(specialists, 'designer');
    reasons.push('Added product and designer for user-facing/design-heavy work.');
  }

  if (intent.mobileSpecific) {
    pushUnique(specialists, 'mobile');
    reasons.push('Added mobile specialist for mobile-specific behavior.');
  }

  if (intent.dataMigration) {
    pushUnique(specialists, 'data');
    reasons.push('Added data specialist for migration/storage concerns.');
  }

  if (intent.performanceCritical) {
    pushUnique(specialists, 'architecture');
    reasons.push('Added architecture review for performance-sensitive path changes.');
  }

  if (intent.needsResearch) {
    pushUnique(specialists, 'explore');
    reasons.push('Added explore for research/unknown impact discovery.');
  }

  if (riskLevel === 't5' || riskLevel === 't6') {
    pushUnique(specialists, 'security');
    reasons.push('Kept security in chain because risk tier is critical.');
  }

  return { specialists, reasons };
}

function mergeAgents(baseAgents: string[], specialists: string[]): string[] {
  const merged = [...baseAgents];
  for (const specialist of specialists) {
    if (!merged.includes(specialist)) {
      const executeIndex = merged.indexOf('execute');
      if (executeIndex === -1) {
        merged.push(specialist);
      } else {
        merged.splice(executeIndex, 0, specialist);
      }
    }
  }
  return merged;
}

export function enforceReviewGates(agents: string[], riskLevel: RiskLevel): { agents: string[]; enforcedAgents: string[] } {
  const enforcedAgents: string[] = [];
  const merged = [...agents];
  for (const gateAgent of REVIEW_GATES[riskLevel]) {
    if (!merged.includes(gateAgent)) {
      merged.push(gateAgent);
      enforcedAgents.push(gateAgent);
    }
  }
  return { agents: merged, enforcedAgents };
}

function selectWorkflow(snapshot: RegistrySnapshot, intent: RoutingIntent, riskLevel: RiskLevel): { workflowId: string; workflowLabel: string; workflowAgents: string[]; workflowReason: string } {
  let workflow = selectWorkflowForRisk(snapshot, riskLevel);
  let workflowReason = 'Selected default workflow for the computed risk tier.';

  if (WORKFLOW_SELECTION_PRIORITY.criticalRiskLevels.includes(riskLevel)) {
    workflow = getWorkflowById(snapshot, 'critical-review') ?? workflow;
    workflowReason = 'Selected Critical Review due to elevated risk tier.';
  } else if (WORKFLOW_SELECTION_PRIORITY.uiSignals.some((signal) => Boolean(intent[signal]))) {
    workflow = getWorkflowById(snapshot, 'ship-ui') ?? workflow;
    workflowReason = 'Selected Ship UI workflow for user-facing/design-heavy work.';
  } else if (intent.changeSurface === 'shared' || intent.changeSurface === 'cross-cutting' || WORKFLOW_SELECTION_PRIORITY.architectureSignals.some((signal) => Boolean(intent[signal]))) {
    workflow = getWorkflowById(snapshot, 'architecture-pass') ?? workflow;
    workflowReason = 'Selected Architecture Pass for shared, cross-cutting, or performance-sensitive changes.';
  }

  return {
    workflowId: workflow.id,
    workflowLabel: workflow.label,
    workflowAgents: workflow.agents,
    workflowReason,
  };
}

export function resolveRoutingDecision(snapshot: RegistrySnapshot, intent: RoutingIntent): RoutingDecision {
  const { riskLevel, reasons, matchedRule } = classifyRisk(intent);
  const workflowSelection = selectWorkflow(snapshot, intent, riskLevel);
  const specialistSelection = selectSpecialists(intent, riskLevel);
  const mergedAgents = mergeAgents(workflowSelection.workflowAgents, specialistSelection.specialists);
  const gatedAgents = enforceReviewGates(mergedAgents, riskLevel);

  return {
    riskLevel,
    workflowId: workflowSelection.workflowId,
    workflowLabel: workflowSelection.workflowLabel,
    agents: gatedAgents.agents,
    reasons: [
      ...reasons,
      workflowSelection.workflowReason,
      ...specialistSelection.reasons,
      ...(gatedAgents.enforcedAgents.length > 0 ? [`Enforced review gates for ${riskLevel}: ${gatedAgents.enforcedAgents.join(', ')}.`] : []),
    ],
    diagnostics: {
      matchedRuleId: matchedRule.id,
      matchedRuleReason: matchedRule.reason,
      workflowReason: workflowSelection.workflowReason,
      specialistReasons: specialistSelection.reasons,
      enforcedAgents: gatedAgents.enforcedAgents,
      specialistAgents: specialistSelection.specialists,
      reviewGateAgents: REVIEW_GATES[riskLevel],
    },
  };
}

export function buildRoutingSnapshot(snapshot: RegistrySnapshot, intent: RoutingIntent): RoutingSnapshot {
  return {
    intent,
    decision: resolveRoutingDecision(snapshot, intent),
    registry: {
      agentCount: snapshot.agents.length,
      workflowCount: snapshot.workflows.length,
      availableAgents: snapshot.agents.map((agent) => agent.id),
      availableWorkflows: snapshot.workflows.map((workflow) => ({
        id: workflow.id,
        label: workflow.label,
        description: workflow.description,
        agents: workflow.agents,
      })),
    },
    policy: {
      riskMatrixRuleIds: RISK_MATRIX.map((rule) => rule.id),
      reviewGateAgentsByRisk: REVIEW_GATES,
      criticalRiskLevels: [...WORKFLOW_SELECTION_PRIORITY.criticalRiskLevels],
    },
  };
}
