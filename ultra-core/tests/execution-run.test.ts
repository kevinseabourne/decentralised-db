import { afterEach, describe, expect, it } from 'vitest';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { UltraRuntime } from '../src/runtime.js';

const memoryStackRoot = '/Volumes/NVME-4TB/Projects/memory-stack';
const pythonExecutable = path.join(memoryStackRoot, '.venv', 'bin', 'python');
const memoryStackServerPath = path.join(memoryStackRoot, 'openmemory-mcp-server.py');

async function makeRuntime(sessionId: string): Promise<{ runtime: UltraRuntime; stateDir: string }> {
  const stateDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ultra-run-state-'));
  return {
    runtime: new UltraRuntime({
      memoryStackServerPath,
      pythonExecutable,
      stateDir,
      identity: {
        userId: 'local-user',
        projectId: 'decentralised-db',
        sessionId,
        agentId: 'ultra',
      },
    }),
    stateDir,
  };
}

describe('execution run', () => {
  afterEach(async (context) => {
    const stateDir = context.task.meta.stateDir as string | undefined;
    if (stateDir) {
      await fs.rm(stateDir, { recursive: true, force: true });
    }
  });

  it('starts a run with step and gate snapshots', async (context) => {
    const { runtime, stateDir } = await makeRuntime(`run-${Date.now()}`);
    context.task.meta.stateDir = stateDir;

    const run = await runtime.startExecutionRun({
      changeSurface: 'cross-cutting',
      hasAuth: true,
      needsResearch: true,
    });

    expect(run.workflowId).toBe('critical-review');
    expect(run.status).toBe('ready');
    expect(run.currentStepIndex).toBe(0);
    expect(run.currentAgentId).toBe('ultra');
    expect(run.steps[0]?.status).toBe('ready');
    expect(run.steps.some((step) => step.agentId === 'security' && step.kind === 'gate')).toBe(true);
    expect(run.gates.some((gate) => gate.agentId === 'security' && gate.present)).toBe(true);
  });

  it('reuses persisted run state during inspection', async (context) => {
    const sessionId = `inspect-${Date.now()}`;
    const { runtime, stateDir } = await makeRuntime(sessionId);
    context.task.meta.stateDir = stateDir;

    const started = await runtime.startExecutionRun({
      userFacing: true,
      needsDesign: true,
      mobileSpecific: true,
    });

    const inspected = await runtime.inspectExecutionRun({
      userFacing: true,
      needsDesign: true,
      mobileSpecific: true,
    });

    expect(inspected.run.runId).toBe(started.runId);
    expect(inspected.routing.decision.workflowId).toBe('ship-ui');
    expect(inspected.run.steps.map((step) => step.agentId)).toEqual(started.steps.map((step) => step.agentId));
  });

  it('does not silently replace an existing run unless forceNew is set', async (context) => {
    const sessionId = `stable-${Date.now()}`;
    const { runtime, stateDir } = await makeRuntime(sessionId);
    context.task.meta.stateDir = stateDir;

    const first = await runtime.startExecutionRun({
      changeSurface: 'cross-cutting',
      hasAuth: true,
      needsResearch: true,
    });

    const second = await runtime.startExecutionRun({
      userFacing: true,
      needsDesign: true,
      mobileSpecific: true,
    });

    const forced = await runtime.startExecutionRun(
      {
        userFacing: true,
        needsDesign: true,
        mobileSpecific: true,
      },
      { forceNew: true },
    );

    expect(second.runId).toBe(first.runId);
    expect(second.workflowId).toBe(first.workflowId);
    expect(forced.runId).not.toBe(first.runId);
    expect(forced.workflowId).toBe('ship-ui');
  });

  it('progresses a run through completion and auto-advances when the current step is explicitly completed', async (context) => {
    const sessionId = `progress-${Date.now()}`;
    const { runtime, stateDir } = await makeRuntime(sessionId);
    context.task.meta.stateDir = stateDir;

    await runtime.startExecutionRun({
      changeSurface: 'cross-cutting',
      hasAuth: true,
      needsResearch: true,
    });

    const completed = await runtime.completeCurrentStep('Initial orchestration finished.', ['plan://orchestrator']);

    expect(completed.status).toBe('running');
    expect(completed.currentStepIndex).toBe(1);
    expect(completed.currentAgentId).toBe(completed.steps[1]?.agentId ?? null);
    expect(completed.steps[0]?.status).toBe('completed');
    expect(completed.steps[0]?.notes).toContain('Initial orchestration finished.');
    expect(completed.steps[0]?.evidence).toContain('plan://orchestrator');
    expect(completed.steps[1]?.status).toBe('ready');
    const latestCompletedEvent = completed.history[completed.history.length - 1];
    expect(latestCompletedEvent?.type).toBe('step-completed');
    expect(latestCompletedEvent?.agentId).toBe('ultra');
    expect(latestCompletedEvent?.metadata?.nextAgentId).toBe('plan');

    const advanced = await runtime.setCurrentStepStatus(completed.currentAgentId ?? 'plan', 'completed', {
      note: 'Planning complete.',
      evidence: ['plan://approved'],
    });

    expect(advanced.steps[1]?.status).toBe('completed');
    expect(advanced.steps[1]?.notes).toContain('Planning complete.');
    expect(advanced.steps[1]?.evidence).toContain('plan://approved');
    expect(advanced.currentStepIndex).toBe(2);
    expect(advanced.currentAgentId).toBe('explore');
    expect(advanced.steps[2]?.status).toBe('ready');
  });

  it('completes the full run and marks review gates as passed', async (context) => {
    const sessionId = `finish-${Date.now()}`;
    const { runtime, stateDir } = await makeRuntime(sessionId);
    context.task.meta.stateDir = stateDir;

    let run = await runtime.startExecutionRun({
      changeSurface: 'cross-cutting',
      hasAuth: true,
      needsResearch: true,
    });

    for (const agentId of run.agents) {
      run = await runtime.setCurrentStepStatus(agentId, 'completed');
    }

    expect(run.status).toBe('completed');
    expect(run.currentAgentId).toBeNull();
    expect(run.steps.every((step) => step.status === 'completed')).toBe(true);
    expect(run.gates.find((gate) => gate.agentId === 'security')?.status).toBe('passed');
    expect(run.gates.find((gate) => gate.agentId === 'testing')?.status).toBe('passed');
    expect(run.gates.find((gate) => gate.agentId === 'reviewer')?.status).toBe('passed');
  });

  it('blocks the current step and reflects blocked gate state when a gate is blocked directly', async (context) => {
    const sessionId = `blocked-${Date.now()}`;
    const { runtime, stateDir } = await makeRuntime(sessionId);
    context.task.meta.stateDir = stateDir;

    await runtime.startExecutionRun({
      changeSurface: 'cross-cutting',
      hasAuth: true,
      needsResearch: true,
    });

    const blocked = await runtime.blockCurrentStep('waiting on user input', ['review://pending']);
    expect(blocked.status).toBe('blocked');
    expect(blocked.steps[0]?.status).toBe('blocked');
    expect(blocked.steps[0]?.notes).toContain('waiting on user input');
    expect(blocked.steps[0]?.evidence).toContain('review://pending');
    expect(blocked.reasons[blocked.reasons.length - 1]).toBe('waiting on user input');

    const fresh = await runtime.startExecutionRun(
      {
        changeSurface: 'cross-cutting',
        hasAuth: true,
        needsResearch: true,
      },
      { forceNew: true },
    );
    const securityRun = await runtime.setCurrentStepStatus('security', 'blocked', {
      note: 'Security review rejected.',
      evidence: ['security://issue-1'],
    });

    expect(fresh.gates.find((gate) => gate.agentId === 'security')?.status).toBe('pending');
    expect(securityRun.status).toBe('blocked');
    expect(securityRun.steps.find((step) => step.agentId === 'security')?.notes).toContain('Security review rejected.');
    expect(securityRun.gates.find((gate) => gate.agentId === 'security')?.status).toBe('blocked');
  });

  it('records execution history for run transitions', async (context) => {
    const sessionId = `history-${Date.now()}`;
    const { runtime, stateDir } = await makeRuntime(sessionId);
    context.task.meta.stateDir = stateDir;

    await runtime.startExecutionRun({
      changeSurface: 'cross-cutting',
      hasAuth: true,
      needsResearch: true,
    });

    const completed = await runtime.completeCurrentStep('Orchestrator done.', ['orchestrator://done']);
    const blocked = await runtime.blockCurrentStep('Plan blocked.', ['plan://blocked']);

    expect(completed.history[0]?.type).toBe('run-started');
    expect(completed.history.some((event) => event.type === 'step-completed' && event.note === 'Orchestrator done.')).toBe(true);
    expect(blocked.history.some((event) => event.type === 'step-blocked' && event.note === 'Plan blocked.')).toBe(true);
    const latestBlockedEvent = blocked.history[blocked.history.length - 1];
    expect(latestBlockedEvent?.evidence).toContain('plan://blocked');
  });
});
