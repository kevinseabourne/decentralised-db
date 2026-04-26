import path from 'node:path';

import { getAgentById, getDefaultRegistrySnapshot } from './agent-registry.js';
import { DEFAULT_SETTINGS } from './config.js';
import { buildContextPack } from './context-builder.js';
import { MemoryStackAdapter, MemoryStackCliClient } from './memory-adapter.js';
import { buildRoutingSnapshot } from './routing-policy.js';
import { RunStateStore } from './run-state-store.js';
import { getSessionHealth } from './session-health.js';
import { ThreadStateStore } from './thread-state.js';
import type {
  ContextPack,
  ExecutionGateSnapshot,
  ExecutionGateStatus,
  ExecutionRunEvent,
  ExecutionRunSnapshot,
  ExecutionRunStatus,
  ExecutionSnapshot,
  ExecutionStepSnapshot,
  ExecutionStepStatus,
  RoutingIntent,
  RuntimeIdentity,
  SessionHealth,
  ThreadState,
  UltraCoreSettings,
} from './types.js';

export interface UltraRuntimeOptions {
  settings?: UltraCoreSettings;
  memoryStackServerPath: string;
  pythonExecutable?: string;
  stateDir: string;
  identity: RuntimeIdentity;
}

export class UltraRuntime {
  private readonly settings: UltraCoreSettings;
  private readonly backend: MemoryStackAdapter;
  private readonly stateStore: ThreadStateStore;
  private readonly runStateStore: RunStateStore;

  constructor(private readonly options: UltraRuntimeOptions) {
    this.settings = options.settings ?? DEFAULT_SETTINGS;
    this.backend = new MemoryStackAdapter(
      new MemoryStackCliClient({
        pythonExecutable: options.pythonExecutable,
        serverScriptPath: options.memoryStackServerPath,
        identity: options.identity,
      }),
    );
    this.stateStore = new ThreadStateStore(options.stateDir);
    this.runStateStore = new RunStateStore(options.stateDir);
  }

  async appendEvent(role: 'user' | 'assistant' | 'system' | 'tool', content: string): Promise<void> {
    const timestamp = new Date().toISOString();
    await this.backend.appendEvent({
      id: `${this.options.identity.sessionId}:${Date.now()}`,
      role,
      content,
      timestamp,
    });

    const current = await this.loadThreadState();
    await this.stateStore.save({
      userId: this.options.identity.userId,
      projectId: this.options.identity.projectId,
      sessionId: this.options.identity.sessionId,
      agentId: this.options.identity.agentId,
      activeTask: current?.activeTask ?? null,
      updatedAt: timestamp,
      lastBrief: current?.lastBrief ?? null,
      eventCount: (current?.eventCount ?? 0) + 1,
    });
  }

  async buildContext(query?: string): Promise<{ context: ContextPack; state: ThreadState; health: SessionHealth }> {
    const current = await this.loadThreadState();
    const context = await buildContextPack({
      backend: this.backend,
      settings: this.settings,
      activeTask: current?.activeTask ?? null,
      observationTags: ['ultra-core', this.options.identity.projectId],
      query,
    });

    const eventCount = context.recentEvents.length;
    const state: ThreadState = {
      userId: this.options.identity.userId,
      projectId: this.options.identity.projectId,
      sessionId: this.options.identity.sessionId,
      agentId: this.options.identity.agentId,
      activeTask: current?.activeTask ?? context.openTasks[0]?.title ?? null,
      updatedAt: new Date().toISOString(),
      lastBrief: context.brief,
      eventCount: Math.max(current?.eventCount ?? 0, eventCount),
    };

    await this.stateStore.save(state);

    return {
      context,
      state,
      health: getSessionHealth(state.eventCount, this.settings),
    };
  }

  async loadThreadState(): Promise<ThreadState | null> {
    return this.stateStore.load(this.options.identity.projectId, this.options.identity.sessionId);
  }

  async startExecutionRun(intent: RoutingIntent, options?: { forceNew?: boolean }): Promise<ExecutionRunSnapshot> {
    const existing = await this.runStateStore.load(this.options.identity.projectId, this.options.identity.sessionId);
    if (existing && !options?.forceNew) {
      return existing;
    }

    const registry = getDefaultRegistrySnapshot();
    const routing = buildRoutingSnapshot(registry, intent);
    const now = new Date().toISOString();
    const steps: ExecutionStepSnapshot[] = routing.decision.agents.map((agentId, index) => {
      const agent = getAgentById(registry, agentId);
      const isGate = routing.decision.diagnostics.reviewGateAgents.includes(agentId);
      return {
        agentId,
        label: agent?.label ?? agentId,
        status: index === 0 ? 'ready' : 'pending',
        required: isGate,
        kind: agent?.role === 'orchestrator' ? 'orchestrator' : isGate ? 'gate' : 'specialist',
        notes: [],
        evidence: [],
        transitions: [
          {
            timestamp: now,
            fromStatus: null,
            toStatus: index === 0 ? 'ready' : 'pending',
            note: index === 0 ? 'Run started and first step is ready.' : 'Step initialized as pending.',
          },
        ],
      };
    });

    const run: ExecutionRunSnapshot = {
      runId: `${this.options.identity.sessionId}:${Date.now()}`,
      status: 'ready',
      createdAt: now,
      updatedAt: now,
      currentStepIndex: 0,
      currentAgentId: steps[0]?.agentId ?? null,
      workflowId: routing.decision.workflowId,
      workflowLabel: routing.decision.workflowLabel,
      riskLevel: routing.decision.riskLevel,
      intent,
      agents: routing.decision.agents,
      steps,
      gates: routing.decision.diagnostics.reviewGateAgents.map((agentId) => ({
        agentId,
        required: true,
        present: routing.decision.agents.includes(agentId),
        enforced: routing.decision.diagnostics.enforcedAgents.includes(agentId),
        status: 'pending',
      })),
      reasons: routing.decision.reasons,
      history: [
        {
          id: `${this.options.identity.sessionId}:${Date.now()}:run-started`,
          timestamp: now,
          type: 'run-started',
          agentId: steps[0]?.agentId,
          stepIndex: 0,
          toStatus: steps[0]?.status,
          note: `Started ${routing.decision.workflowLabel}.`,
          metadata: {
            workflowId: routing.decision.workflowId,
            riskLevel: routing.decision.riskLevel,
          },
        },
      ],
    };

    await this.saveRun(run);
    return run;
  }

  async inspectExecutionRun(intent: RoutingIntent): Promise<ExecutionSnapshot> {
    const registry = getDefaultRegistrySnapshot();
    const routing = buildRoutingSnapshot(registry, intent);
    const existing = await this.runStateStore.load(this.options.identity.projectId, this.options.identity.sessionId);

    if (existing) {
      return {
        routing,
        run: existing,
      };
    }

    return {
      routing,
      run: await this.startExecutionRun(intent),
    };
  }

  async completeCurrentStep(note?: string, evidence: string[] = []): Promise<ExecutionRunSnapshot> {
    const run = await this.requireRun();
    const currentStep = run.steps[run.currentStepIndex];
    if (!currentStep) {
      throw new Error('No current execution step to complete');
    }
    if (currentStep.status === 'blocked') {
      throw new Error(`Cannot complete blocked step: ${currentStep.agentId}`);
    }

    const updated = this.withStepStatus(run, run.currentStepIndex, 'completed', { note, evidence });
    return this.advanceFromStep(updated, run.currentStepIndex, {
      note: note ?? `Completed ${currentStep.agentId}.`,
      evidence,
      eventType: 'step-completed',
    });
  }

  async advanceExecutionRun(note?: string): Promise<ExecutionRunSnapshot> {
    const run = await this.requireRun();
    if (run.status === 'completed') {
      return run;
    }
    if (run.status === 'blocked') {
      throw new Error('Cannot advance a blocked run');
    }

    const currentStep = run.steps[run.currentStepIndex];
    if (!currentStep) {
      throw new Error('No current execution step to advance');
    }
    if (currentStep.status !== 'completed') {
      throw new Error(`Current step must be completed before advancing: ${currentStep.agentId}`);
    }

    return this.advanceFromStep(run, run.currentStepIndex, {
      note: note ?? `Advanced past ${currentStep.agentId}.`,
      eventType: 'run-advanced',
    });
  }

  async blockCurrentStep(reason?: string, evidence: string[] = []): Promise<ExecutionRunSnapshot> {
    const run = await this.requireRun();
    const currentStep = run.steps[run.currentStepIndex];
    if (!currentStep) {
      throw new Error('No current execution step to block');
    }

    const blocked = this.withStepStatus(run, run.currentStepIndex, 'blocked', {
      note: reason,
      evidence,
    });
    return this.saveRun({
      ...blocked,
      status: 'blocked',
      reasons: reason ? [...blocked.reasons, reason] : blocked.reasons,
      history: this.appendRunEvent(blocked.history, {
        type: 'step-blocked',
        agentId: currentStep.agentId,
        stepIndex: run.currentStepIndex,
        fromStatus: currentStep.status,
        toStatus: 'blocked',
        note: reason,
        evidence,
      }),
    });
  }

  async setCurrentStepStatus(
    agentId: string,
    status: ExecutionStepStatus,
    options?: { note?: string; evidence?: string[] },
  ): Promise<ExecutionRunSnapshot> {
    const run = await this.requireRun();
    const stepIndex = run.steps.findIndex((step) => step.agentId === agentId);
    if (stepIndex === -1) {
      throw new Error(`Unknown execution step: ${agentId}`);
    }

    const updated = this.withStepStatus(run, stepIndex, status, {
      note: options?.note,
      evidence: options?.evidence,
    });

    if (status === 'completed' && stepIndex === run.currentStepIndex) {
      return this.advanceFromStep(updated, stepIndex, {
        note: options?.note ?? `Completed ${agentId}.`,
        evidence: options?.evidence ?? [],
        eventType: 'step-completed',
      });
    }

    const nextRunStatus: ExecutionRunStatus =
      status === 'blocked'
        ? 'blocked'
        : updated.steps.every((step) => step.status === 'completed')
          ? 'completed'
          : status === 'active' || updated.status === 'running'
            ? 'running'
            : updated.status;

    return this.saveRun({
      ...updated,
      status: nextRunStatus,
      currentStepIndex: status === 'active' ? stepIndex : updated.currentStepIndex,
      currentAgentId: status === 'active' ? updated.steps[stepIndex]?.agentId ?? null : updated.currentAgentId,
      history: this.appendRunEvent(updated.history, {
        type: 'step-status-changed',
        agentId,
        stepIndex,
        fromStatus: run.steps[stepIndex]?.status ?? null,
        toStatus: status,
        note: options?.note,
        evidence: options?.evidence,
      }),
    });
  }

  private async requireRun(): Promise<ExecutionRunSnapshot> {
    const run = await this.runStateStore.load(this.options.identity.projectId, this.options.identity.sessionId);
    if (!run) {
      throw new Error('No execution run found for this session. Start a run first.');
    }
    return run;
  }

  private async saveRun(run: ExecutionRunSnapshot): Promise<ExecutionRunSnapshot> {
    const next = {
      ...run,
      updatedAt: new Date().toISOString(),
    };
    await this.runStateStore.save(this.options.identity.projectId, this.options.identity.sessionId, next);
    return next;
  }

  private withStepStatus(
    run: ExecutionRunSnapshot,
    stepIndex: number,
    status: ExecutionStepStatus,
    options?: { note?: string; evidence?: string[] },
  ): ExecutionRunSnapshot {
    const timestamp = new Date().toISOString();
    const steps = run.steps.map((step, index) => {
      if (index !== stepIndex) {
        return step;
      }
      const note = options?.note?.trim();
      const evidence = options?.evidence ?? [];
      return {
        ...step,
        status,
        notes: note ? [...step.notes, note] : step.notes,
        evidence: evidence.length ? [...step.evidence, ...evidence] : step.evidence,
        transitions: [
          ...step.transitions,
          {
            timestamp,
            fromStatus: step.status,
            toStatus: status,
            note,
            evidence: evidence.length ? evidence : undefined,
          },
        ],
      };
    });
    const gates = this.syncGateStatuses(run.gates, steps);
    return {
      ...run,
      steps,
      gates,
    };
  }

  private syncGateStatuses(gates: ExecutionGateSnapshot[], steps: ExecutionStepSnapshot[]): ExecutionGateSnapshot[] {
    return gates.map((gate) => ({
      ...gate,
      status: this.mapStepStatusToGateStatus(steps.find((step) => step.agentId === gate.agentId)?.status),
    }));
  }

  private mapStepStatusToGateStatus(status: ExecutionStepStatus | undefined): ExecutionGateStatus {
    switch (status) {
      case 'completed':
        return 'passed';
      case 'blocked':
        return 'blocked';
      case 'active':
      case 'ready':
      case 'pending':
      default:
        return 'pending';
    }
  }

  private async advanceFromStep(
    run: ExecutionRunSnapshot,
    completedIndex: number,
    options?: { note?: string; evidence?: string[]; eventType?: ExecutionRunEvent['type'] },
  ): Promise<ExecutionRunSnapshot> {
    const nextIndex = run.steps.findIndex((step, index) => index > completedIndex && step.status !== 'completed');

    if (nextIndex === -1) {
      return this.saveRun({
        ...run,
        status: 'completed',
        currentStepIndex: run.steps.length - 1,
        currentAgentId: null,
        history: this.appendRunEvent(run.history, {
          type: 'run-completed',
          agentId: run.steps[completedIndex]?.agentId,
          stepIndex: completedIndex,
          fromStatus:
            run.steps[completedIndex]?.transitions[run.steps[completedIndex].transitions.length - 2]?.toStatus ??
            run.steps[completedIndex]?.status ??
            null,
          toStatus: 'completed',
          note: options?.note ?? 'Run completed.',
          evidence: options?.evidence,
        }),
      });
    }

    const timestamp = new Date().toISOString();
    const steps = run.steps.map((step, index) => {
      if (index === nextIndex && step.status === 'pending') {
        return {
          ...step,
          status: 'ready' as ExecutionStepStatus,
          transitions: [
            ...step.transitions,
            {
              timestamp,
              fromStatus: 'pending' as ExecutionStepStatus,
              toStatus: 'ready' as ExecutionStepStatus,
              note: `Advanced to ${step.agentId}.`,
            },
          ],
        };
      }
      return step;
    });

    return this.saveRun({
      ...run,
      status: 'running',
      currentStepIndex: nextIndex,
      currentAgentId: steps[nextIndex]?.agentId ?? null,
      steps,
      gates: this.syncGateStatuses(run.gates, steps),
      history: this.appendRunEvent(run.history, {
        type: options?.eventType ?? 'run-advanced',
        agentId: run.steps[completedIndex]?.agentId ?? null,
        stepIndex: completedIndex,
        fromStatus: run.steps[completedIndex]?.status ?? null,
        toStatus: run.steps[completedIndex]?.status,
        note: options?.note ?? `Advanced to ${steps[nextIndex]?.agentId ?? 'next step'}.`,
        evidence: options?.evidence,
        metadata: {
          completedAgentId: run.steps[completedIndex]?.agentId,
          nextAgentId: steps[nextIndex]?.agentId ?? null,
          nextStepIndex: nextIndex,
        },
      }),
    });
  }

  private appendRunEvent(history: ExecutionRunEvent[], event: Omit<ExecutionRunEvent, 'id' | 'timestamp'> & { timestamp?: string }): ExecutionRunEvent[] {
    const timestamp = event.timestamp ?? new Date().toISOString();
    return [
      ...history,
      {
        ...event,
        id: `${this.options.identity.sessionId}:${Date.now()}:${history.length}`,
        timestamp,
      },
    ];
  }
}

export function getDefaultStateDir(): string {
  return path.join(process.cwd(), 'ultra-core', '.state');
}
