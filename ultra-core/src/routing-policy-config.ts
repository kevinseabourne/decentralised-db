import type { RiskLevel, RiskRule } from './types.js';

export const RISK_MATRIX: RiskRule[] = [
  {
    id: 'money-flow',
    riskLevel: 't6',
    when: (intent) => Boolean(intent.hasMoney),
    reason: 'Touches money flows.',
  },
  {
    id: 'auth-or-sensitive',
    riskLevel: 't5',
    when: (intent) => Boolean(intent.hasAuth || intent.hasSensitiveData),
    reason: 'Touches authentication, permissions, or sensitive data.',
  },
  {
    id: 'migration-or-cross-cutting',
    riskLevel: 't4',
    when: (intent) => Boolean(intent.dataMigration || intent.changeSurface === 'cross-cutting'),
    reason: 'Includes migration risk or cross-cutting changes.',
  },
  {
    id: 'shared-or-performance',
    riskLevel: 't3',
    when: (intent) => Boolean(intent.performanceCritical || intent.changeSurface === 'shared'),
    reason: 'Touches shared abstractions or performance-critical paths.',
  },
  {
    id: 'user-facing-or-research',
    riskLevel: 't2',
    when: (intent) => Boolean(intent.userFacing || intent.needsDesign || intent.mobileSpecific || intent.needsResearch),
    reason: 'Affects user-facing, design, mobile, or research-sensitive work.',
  },
  {
    id: 'local-bounded',
    riskLevel: 't1',
    when: () => true,
    reason: 'Local bounded change with low blast radius.',
  },
];

export const REVIEW_GATES: Record<RiskLevel, string[]> = {
  t0: ['testing'],
  t1: ['testing', 'reviewer'],
  t2: ['testing', 'reviewer'],
  t3: ['testing', 'reviewer'],
  t4: ['testing', 'reviewer'],
  t5: ['security', 'testing', 'reviewer'],
  t6: ['security', 'testing', 'reviewer'],
};

export const WORKFLOW_SELECTION_PRIORITY = {
  criticalRiskLevels: ['t4', 't5', 't6'] as RiskLevel[],
  uiSignals: ['userFacing', 'needsDesign', 'mobileSpecific'] as const,
  architectureSignals: ['performanceCritical'] as const,
};
