import type { RiskLevel } from './types.js';

export interface AgentDefinition {
  id: string;
  label: string;
  role: 'orchestrator' | 'general' | 'reviewer' | 'designer' | 'specialist';
  defaultMode?: string;
  defaultModelTarget?: string;
  riskTags: RiskLevel[];
}

export interface WorkflowDefinition {
  id: string;
  label: string;
  description: string;
  agents: string[];
  appliesToRiskLevels: RiskLevel[];
}

export interface RegistrySnapshot {
  agents: AgentDefinition[];
  workflows: WorkflowDefinition[];
}

const DEFAULT_AGENTS: AgentDefinition[] = [
  { id: 'ultra', label: 'Ultra', role: 'orchestrator', defaultMode: 'ultra', defaultModelTarget: 'ultra', riskTags: ['t0', 't1', 't2', 't3', 't4', 't5', 't6'] },
  { id: 'architect', label: 'Architect', role: 'general', defaultMode: 'architect', defaultModelTarget: 'architect', riskTags: ['t2', 't3', 't4', 't5', 't6'] },
  { id: 'product', label: 'Product', role: 'general', defaultMode: 'product', defaultModelTarget: 'product', riskTags: ['t0', 't1', 't2', 't3'] },
  { id: 'reviewer', label: 'Reviewer', role: 'reviewer', defaultMode: 'reviewer', defaultModelTarget: 'reviewer', riskTags: ['t1', 't2', 't3', 't4', 't5', 't6'] },
  { id: 'execute', label: 'Execute', role: 'specialist', defaultModelTarget: 'execute', riskTags: ['t0', 't1', 't2', 't3', 't4'] },
  { id: 'plan', label: 'Plan', role: 'specialist', defaultModelTarget: 'plan', riskTags: ['t1', 't2', 't3', 't4', 't5', 't6'] },
  { id: 'explore', label: 'Explore', role: 'specialist', defaultModelTarget: 'explore', riskTags: ['t1', 't2', 't3', 't4', 't5', 't6'] },
  { id: 'testing', label: 'Testing', role: 'specialist', defaultModelTarget: 'testing', riskTags: ['t0', 't1', 't2', 't3', 't4', 't5', 't6'] },
  { id: 'security', label: 'Security Review', role: 'specialist', defaultModelTarget: 'security', riskTags: ['t3', 't4', 't5', 't6'] },
  { id: 'architecture', label: 'Architecture Review', role: 'specialist', defaultModelTarget: 'architecture', riskTags: ['t2', 't3', 't4', 't5', 't6'] },
  { id: 'mobile', label: 'Mobile', role: 'specialist', defaultModelTarget: 'mobile', riskTags: ['t0', 't1', 't2', 't3'] },
  { id: 'data', label: 'Data', role: 'specialist', defaultModelTarget: 'data', riskTags: ['t2', 't3', 't4', 't5', 't6'] },
  { id: 'designer', label: 'Designer', role: 'designer', defaultModelTarget: 'designer', riskTags: ['t0', 't1', 't2', 't3'] },
];

const DEFAULT_WORKFLOWS: WorkflowDefinition[] = [
  {
    id: 'bounded-autonomous-pass',
    label: 'Bounded Autonomous Pass',
    description: 'Plan, execute, test, and review within bounded scope.',
    agents: ['ultra', 'plan', 'execute', 'testing', 'reviewer'],
    appliesToRiskLevels: ['t0', 't1', 't2', 't3'],
  },
  {
    id: 'critical-review',
    label: 'Critical Review',
    description: 'Security-sensitive chain with explicit review before ship.',
    agents: ['ultra', 'plan', 'execute', 'security', 'testing', 'reviewer'],
    appliesToRiskLevels: ['t3', 't4', 't5', 't6'],
  },
  {
    id: 'ship-ui',
    label: 'Ship UI',
    description: 'User-facing workflow with design and validation stages.',
    agents: ['ultra', 'product', 'designer', 'execute', 'testing', 'reviewer'],
    appliesToRiskLevels: ['t0', 't1', 't2', 't3'],
  },
  {
    id: 'architecture-pass',
    label: 'Architecture Pass',
    description: 'Design-heavy workflow for shared abstractions and cross-cutting changes.',
    agents: ['ultra', 'explore', 'plan', 'architecture', 'execute', 'testing', 'reviewer'],
    appliesToRiskLevels: ['t2', 't3', 't4', 't5', 't6'],
  },
];

export function getDefaultRegistrySnapshot(): RegistrySnapshot {
  return {
    agents: DEFAULT_AGENTS,
    workflows: DEFAULT_WORKFLOWS,
  };
}

export function getAgentById(snapshot: RegistrySnapshot, agentId: string): AgentDefinition | undefined {
  return snapshot.agents.find((agent) => agent.id === agentId);
}

export function getWorkflowById(snapshot: RegistrySnapshot, workflowId: string): WorkflowDefinition | undefined {
  return snapshot.workflows.find((workflow) => workflow.id === workflowId);
}

export function selectWorkflowForRisk(snapshot: RegistrySnapshot, riskLevel: RiskLevel): WorkflowDefinition {
  return (
    snapshot.workflows.find((workflow) => workflow.appliesToRiskLevels.includes(riskLevel)) ??
    snapshot.workflows[0]
  );
}
