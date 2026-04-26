#!/usr/bin/env node
import { getDefaultRegistrySnapshot, getWorkflowById, selectWorkflowForRisk } from './agent-registry.js';
import { buildRoutingSnapshot, resolveRoutingDecision } from './routing-policy.js';
import { DEFAULT_SETTINGS } from './config.js';
import { resolveModel } from './model-registry.js';
import { getDefaultMemoryStackServerPath, getPreferredPythonExecutable } from './python-resolution.js';
import { UltraRuntime, getDefaultStateDir } from './runtime.js';
import { TeamModelStore, getDefaultTeamModelsPath } from './team-model-store.js';

function getCliArgs(): string[] {
  return process.argv.slice(2).filter((arg, index, args) => !(arg === '--' && index === 1 && args[0]));
}

function getArg(args: string[], flag: string): string | undefined {
  const index = args.indexOf(flag);
  if (index === -1) {
    return undefined;
  }
  return args[index + 1];
}

async function main(): Promise<void> {
  const args = getCliArgs();
  const command = args[0] ?? 'inspect-context';
  const projectId = getArg(args, '--project') ?? 'decentralised-db';
  const userId = getArg(args, '--user') ?? 'local-user';
  const sessionId = getArg(args, '--session') ?? 'ultra-session';
  const agentId = getArg(args, '--agent') ?? 'ultra';
  const query = getArg(args, '--query');
  const stateDir = getArg(args, '--state-dir') ?? getDefaultStateDir();
  const memoryStackRoot = getArg(args, '--memory-stack-root');
  const teamModelsPath = getArg(args, '--team-models-path') ?? getDefaultTeamModelsPath();
  const teamModelStore = new TeamModelStore(teamModelsPath);
  const serverPath = getArg(args, '--memory-stack-server') ?? getDefaultMemoryStackServerPath(memoryStackRoot);
  const pythonExecutable = getPreferredPythonExecutable({
    explicitPython: getArg(args, '--python'),
    memoryStackRoot,
  });

  const registry = getDefaultRegistrySnapshot();
  const runtime = new UltraRuntime({
    memoryStackServerPath: serverPath,
    pythonExecutable,
    stateDir,
    identity: { userId, projectId, sessionId, agentId },
  });

  if (command === 'append-event') {
    const role = (getArg(args, '--role') ?? 'user') as 'user' | 'assistant' | 'system' | 'tool';
    const content = getArg(args, '--content') ?? '';
    if (!content) {
      throw new Error('append-event requires --content');
    }
    await runtime.appendEvent(role, content);
    console.log(JSON.stringify({ ok: true, command, role, sessionId, pythonExecutable }, null, 2));
    return;
  }

  if (command === 'inspect-context') {
    const result = await runtime.buildContext(query);
    console.log(JSON.stringify({ ...result, pythonExecutable }, null, 2));
    return;
  }

  if (command === 'inspect-state') {
    const state = await runtime.loadThreadState();
    console.log(JSON.stringify({ state, pythonExecutable }, null, 2));
    return;
  }

  if (command === 'team-models') {
    const teamModels = await teamModelStore.load();
    console.log(JSON.stringify({ teamModelsPath, teamModels }, null, 2));
    return;
  }

  if (command === 'set-model') {
    const target = getArg(args, '--target');
    const modelId = getArg(args, '--model');
    if (!target || !modelId) {
      throw new Error('set-model requires --target and --model');
    }
    const teamModels = await teamModelStore.set(target, modelId);
    const resolved = resolveModel({
      target,
      mode: target,
      teamModels,
      settings: DEFAULT_SETTINGS,
    });
    console.log(JSON.stringify({ ok: true, target, modelId, resolved, teamModelsPath }, null, 2));
    return;
  }

  if (command === 'clear-model') {
    const target = getArg(args, '--target');
    if (!target) {
      throw new Error('clear-model requires --target');
    }
    const teamModels = await teamModelStore.clear(target);
    console.log(JSON.stringify({ ok: true, target, teamModels, teamModelsPath }, null, 2));
    return;
  }

  if (command === 'registry') {
    console.log(JSON.stringify({ registry }, null, 2));
    return;
  }

  if (command === 'select-workflow') {
    const workflowId = getArg(args, '--workflow');
    const riskLevel = (getArg(args, '--risk') ?? 't1') as 't0' | 't1' | 't2' | 't3' | 't4' | 't5' | 't6';
    const workflow = workflowId ? getWorkflowById(registry, workflowId) : selectWorkflowForRisk(registry, riskLevel);
    if (!workflow) {
      throw new Error(`Unknown workflow: ${workflowId}`);
    }
    console.log(JSON.stringify({ workflow, riskLevel }, null, 2));
    return;
  }

  if (
    command === 'route' ||
    command === 'inspect-routing' ||
    command === 'start-run' ||
    command === 'inspect-run' ||
    command === 'advance-run' ||
    command === 'complete-step' ||
    command === 'block-step' ||
    command === 'set-step-status'
  ) {
    const intent = {
      changeSurface: (getArg(args, '--change-surface') as 'local' | 'shared' | 'cross-cutting' | undefined) ?? 'local',
      userFacing: args.includes('--user-facing'),
      hasAuth: args.includes('--auth'),
      hasMoney: args.includes('--money'),
      hasSensitiveData: args.includes('--sensitive-data'),
      needsResearch: args.includes('--research'),
      needsDesign: args.includes('--design'),
      mobileSpecific: args.includes('--mobile'),
      dataMigration: args.includes('--data-migration'),
      performanceCritical: args.includes('--performance'),
    };
    if (command === 'inspect-routing') {
      const snapshot = buildRoutingSnapshot(registry, intent);
      console.log(JSON.stringify(snapshot, null, 2));
      return;
    }
    if (command === 'start-run') {
      const run = await runtime.startExecutionRun(intent, { forceNew: args.includes('--force-new') });
      console.log(JSON.stringify({ intent, run, pythonExecutable }, null, 2));
      return;
    }
    if (command === 'inspect-run') {
      const snapshot = await runtime.inspectExecutionRun(intent);
      console.log(JSON.stringify({ ...snapshot, pythonExecutable }, null, 2));
      return;
    }
    if (command === 'advance-run') {
      const run = await runtime.advanceExecutionRun();
      console.log(JSON.stringify({ run, pythonExecutable }, null, 2));
      return;
    }
    if (command === 'complete-step') {
      const run = await runtime.completeCurrentStep();
      console.log(JSON.stringify({ run, pythonExecutable }, null, 2));
      return;
    }
    if (command === 'block-step') {
      const reason = getArg(args, '--reason');
      const run = await runtime.blockCurrentStep(reason);
      console.log(JSON.stringify({ run, pythonExecutable }, null, 2));
      return;
    }
    if (command === 'set-step-status') {
      const agent = getArg(args, '--agent');
      const status = getArg(args, '--status') as 'pending' | 'ready' | 'active' | 'completed' | 'blocked' | undefined;
      if (!agent || !status) {
        throw new Error('set-step-status requires --agent and --status');
      }
      const run = await runtime.setCurrentStepStatus(agent, status);
      console.log(JSON.stringify({ run, pythonExecutable }, null, 2));
      return;
    }
    const decision = resolveRoutingDecision(registry, intent);
    console.log(JSON.stringify({ intent, decision }, null, 2));
    return;
  }

  throw new Error(`Unknown command: ${command}`);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  });
}

export { getCliArgs };
