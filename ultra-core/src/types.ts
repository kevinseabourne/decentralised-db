export type ModelProvider = 'openai' | 'anthropic' | 'google' | 'custom' | 'local';

export type ModelSource = 'team-override' | 'mode-default' | 'subagent-default' | 'role-fallback' | 'provider-fallback';

export interface ModelDescriptor {
  id: string;
  provider: ModelProvider;
  label: string;
  available?: boolean;
}

export interface TeamModelMap {
  [target: string]: string | undefined;
}

export interface UltraCoreSettings {
  defaultMode: string;
  memory: {
    backend: 'memory-stack' | 'local-file';
    destructiveCompaction: false;
    maxRecentEvents: number;
    rolloverEventCount: number;
    warnEventCount: number;
  };
  models: {
    modeDefaults: Record<string, string>;
    subagentDefaults: Record<string, string>;
    roleDefaults: Record<string, string>;
    providerFallbacks: string[];
  };
}

export interface MemoryEvent {
  id: string;
  role: 'user' | 'assistant' | 'system' | 'tool';
  content: string;
  timestamp: string;
  tags?: string[];
  metadata?: Record<string, unknown>;
}

export interface MemoryObservation {
  id: string;
  summary: string;
  confidence: number;
  tags: string[];
  metadata?: Record<string, unknown>;
}

export interface MemoryBrief {
  summary: string;
  activeTasks: string[];
  importantDecisions: string[];
  source?: 'memory-stack' | 'generated-local';
}

export interface TaskRecord {
  id: string;
  title: string;
  status: string;
  percentComplete?: number | null;
  blocker?: string | null;
  agentId?: string | null;
}

export interface PlanRecord {
  id: string;
  title: string;
  content: string;
  status?: string;
}

export interface ContextPack {
  systemDirectives: string[];
  recentEvents: MemoryEvent[];
  recalledObservations: MemoryObservation[];
  brief: MemoryBrief | null;
  activeTask: string | null;
  activePlan: PlanRecord | null;
  openTasks: TaskRecord[];
}

export interface SessionHealth {
  eventCount: number;
  status: 'healthy' | 'warn' | 'rollover';
  needsRollover: boolean;
}

export type RiskLevel = 't0' | 't1' | 't2' | 't3' | 't4' | 't5' | 't6';

export interface RoutingIntent {
  changeSurface?: 'local' | 'shared' | 'cross-cutting';
  userFacing?: boolean;
  hasAuth?: boolean;
  hasMoney?: boolean;
  hasSensitiveData?: boolean;
  needsResearch?: boolean;
  needsDesign?: boolean;
  mobileSpecific?: boolean;
  dataMigration?: boolean;
  performanceCritical?: boolean;
}

export interface RiskRule {
  id: string;
  riskLevel: RiskLevel;
  when(intent: RoutingIntent): boolean;
  reason: string;
}

export interface RoutingDiagnostics {
  matchedRuleId: string;
  matchedRuleReason: string;
  workflowReason: string;
  specialistReasons: string[];
  enforcedAgents: string[];
  specialistAgents: string[];
  reviewGateAgents: string[];
}

export interface RoutingDecision {
  riskLevel: RiskLevel;
  workflowId: string;
  workflowLabel: string;
  agents: string[];
  reasons: string[];
  diagnostics: RoutingDiagnostics;
}

export interface RoutingSnapshotWorkflowCard {
  id: string;
  label: string;
  description: string;
  agents: string[];
}

export interface RoutingSnapshotRegistrySummary {
  agentCount: number;
  workflowCount: number;
  availableAgents: string[];
  availableWorkflows: RoutingSnapshotWorkflowCard[];
}

export interface RoutingSnapshotPolicySummary {
  riskMatrixRuleIds: string[];
  reviewGateAgentsByRisk: Record<RiskLevel, string[]>;
  criticalRiskLevels: RiskLevel[];
}

export interface RoutingSnapshot {
  intent: RoutingIntent;
  decision: RoutingDecision;
  registry: RoutingSnapshotRegistrySummary;
  policy: RoutingSnapshotPolicySummary;
}

export type ExecutionStepStatus = 'pending' | 'ready' | 'active' | 'completed' | 'blocked';
export type ExecutionGateStatus = 'pending' | 'passed' | 'failed' | 'blocked';
export type ExecutionRunStatus = 'draft' | 'ready' | 'running' | 'completed' | 'blocked';

export interface ExecutionStepTransition {
  timestamp: string;
  fromStatus: ExecutionStepStatus | null;
  toStatus: ExecutionStepStatus;
  note?: string;
  evidence?: string[];
}

export interface ExecutionStepSnapshot {
  agentId: string;
  label: string;
  status: ExecutionStepStatus;
  required: boolean;
  kind: 'orchestrator' | 'specialist' | 'gate';
  notes: string[];
  evidence: string[];
  transitions: ExecutionStepTransition[];
}

export interface ExecutionGateSnapshot {
  agentId: string;
  required: boolean;
  present: boolean;
  enforced: boolean;
  status: ExecutionGateStatus;
}

export interface ExecutionRunEvent {
  id: string;
  timestamp: string;
  type:
    | 'run-started'
    | 'step-status-changed'
    | 'step-completed'
    | 'step-blocked'
    | 'run-advanced'
    | 'run-completed';
  agentId?: string;
  stepIndex?: number;
  fromStatus?: ExecutionStepStatus | null;
  toStatus?: ExecutionStepStatus;
  note?: string;
  evidence?: string[];
  metadata?: Record<string, unknown>;
}

export interface ExecutionRunSnapshot {
  runId: string;
  status: ExecutionRunStatus;
  createdAt: string;
  updatedAt: string;
  currentStepIndex: number;
  currentAgentId: string | null;
  workflowId: string;
  workflowLabel: string;
  riskLevel: RiskLevel;
  intent: RoutingIntent;
  agents: string[];
  steps: ExecutionStepSnapshot[];
  gates: ExecutionGateSnapshot[];
  reasons: string[];
  history: ExecutionRunEvent[];
}

export interface ExecutionSnapshot {
  routing: RoutingSnapshot;
  run: ExecutionRunSnapshot;
}

export interface RuntimeIdentity {
  userId: string;
  projectId: string;
  sessionId: string;
  agentId?: string;
}

export interface ThreadState {
  userId: string;
  projectId: string;
  sessionId: string;
  agentId?: string;
  activeTask: string | null;
  updatedAt: string;
  lastBrief: MemoryBrief | null;
  eventCount: number;
}

export interface MemoryBackend {
  appendEvent(event: MemoryEvent): Promise<void>;
  getRecentEvents(limit: number): Promise<MemoryEvent[]>;
  searchObservations(tags: string[], query?: string): Promise<MemoryObservation[]>;
  getLatestBrief(): Promise<MemoryBrief | null>;
  getActivePlan(): Promise<PlanRecord | null>;
  getOpenTasks(limit: number): Promise<TaskRecord[]>;
  generateBrief(input: { activeTask: string | null; recentEvents: MemoryEvent[]; openTasks: TaskRecord[]; activePlan: PlanRecord | null }): Promise<MemoryBrief | null>;
}
