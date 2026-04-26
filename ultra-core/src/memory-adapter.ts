import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

import type {
  MemoryBackend,
  MemoryBrief,
  MemoryEvent,
  MemoryObservation,
  PlanRecord,
  RuntimeIdentity,
  TaskRecord,
} from './types.js';

const execFileAsync = promisify(execFile);

type MemoryStackToolName =
  | 'append_events'
  | 'get_events'
  | 'search_memory'
  | 'get_agent_brief'
  | 'load_active_plan'
  | 'list_open_tasks';

interface MemoryStackCliClientOptions {
  pythonExecutable?: string;
  serverScriptPath: string;
  identity: RuntimeIdentity;
  sourceType?: string;
}

function getString(record: Record<string, unknown>, key: string): string | undefined {
  const value = record[key];
  return typeof value === 'string' ? value : undefined;
}

function getNumber(record: Record<string, unknown>, key: string): number | undefined {
  const value = record[key];
  return typeof value === 'number' ? value : undefined;
}

function getRecord(record: Record<string, unknown>, key: string): Record<string, unknown> | undefined {
  const value = record[key];
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function getArray(record: Record<string, unknown>, key: string): unknown[] | undefined {
  const value = record[key];
  return Array.isArray(value) ? value : undefined;
}

function normalizeTaskRecord(task: Record<string, unknown>): TaskRecord {
  return {
    id: String(getString(task, 'task_id') ?? getString(task, 'id') ?? ''),
    title: String(getString(task, 'title') ?? getString(task, 'content') ?? getString(task, 'summary') ?? 'Untitled task'),
    status: String(getString(task, 'status') ?? 'unknown'),
    percentComplete: getNumber(task, 'percent_complete') ?? getNumber(task, 'percentComplete') ?? null,
    blocker: getString(task, 'blocker') ?? null,
    agentId: getString(task, 'agent_id') ?? getString(task, 'agentId') ?? null,
  };
}

function normalizePlanRecord(payload: Record<string, unknown>): PlanRecord | null {
  const plan = getRecord(payload, 'plan') ?? getRecord(payload, 'active_plan');
  if (!plan) {
    return null;
  }

  return {
    id: String(getString(plan, 'plan_id') ?? getString(plan, 'id') ?? ''),
    title: String(getString(plan, 'title') ?? 'Untitled plan'),
    content: String(getString(plan, 'content') ?? ''),
    status: getString(plan, 'status'),
  };
}

function createDerivedBrief(input: {
  activeTask: string | null;
  recentEvents: MemoryEvent[];
  openTasks: TaskRecord[];
  activePlan: PlanRecord | null;
}): MemoryBrief | null {
  const { activeTask, recentEvents, openTasks, activePlan } = input;
  const recentAssistant = [...recentEvents].reverse().find((event) => event.role === 'assistant');
  const summaryParts = [
    activeTask ? `Active task: ${activeTask}` : null,
    activePlan?.title ? `Plan: ${activePlan.title}` : null,
    recentAssistant?.content ? `Last assistant turn: ${recentAssistant.content.slice(0, 180)}` : null,
  ].filter(Boolean);

  if (summaryParts.length === 0 && openTasks.length === 0) {
    return null;
  }

  return {
    summary: summaryParts.join(' | '),
    activeTasks: openTasks.slice(0, 5).map((task) => task.title),
    importantDecisions: activePlan ? [activePlan.title] : [],
    source: 'generated-local',
  };
}

export class InMemoryMemoryBackend implements MemoryBackend {
  constructor(
    private readonly events: MemoryEvent[] = [],
    private readonly observations: MemoryObservation[] = [],
    private readonly brief: MemoryBrief | null = null,
    private readonly activePlan: PlanRecord | null = null,
    private readonly openTasks: TaskRecord[] = [],
  ) {}

  async appendEvent(event: MemoryEvent): Promise<void> {
    this.events.push(event);
  }

  async getRecentEvents(limit: number): Promise<MemoryEvent[]> {
    return this.events.slice(-limit);
  }

  async searchObservations(tags: string[], query?: string): Promise<MemoryObservation[]> {
    return this.observations.filter((observation) => {
      const tagMatch = tags.length === 0 || tags.every((tag) => observation.tags.includes(tag));
      const queryMatch = !query || observation.summary.toLowerCase().includes(query.toLowerCase());
      return tagMatch && queryMatch;
    });
  }

  async getLatestBrief(): Promise<MemoryBrief | null> {
    return this.brief;
  }

  async getActivePlan(): Promise<PlanRecord | null> {
    return this.activePlan;
  }

  async getOpenTasks(limit: number): Promise<TaskRecord[]> {
    return this.openTasks.slice(0, limit);
  }

  async generateBrief(input: {
    activeTask: string | null;
    recentEvents: MemoryEvent[];
    openTasks: TaskRecord[];
    activePlan: PlanRecord | null;
  }): Promise<MemoryBrief | null> {
    return createDerivedBrief(input);
  }
}

export class MemoryStackCliClient {
  private readonly pythonExecutable: string;
  private readonly sourceType: string;

  constructor(private readonly options: MemoryStackCliClientOptions) {
    this.pythonExecutable = options.pythonExecutable ?? 'python3';
    this.sourceType = options.sourceType ?? 'mastracodeultra';
  }

  private async invoke<T>(toolName: MemoryStackToolName, payload: Record<string, unknown>): Promise<T> {
    const script = `
import importlib.util
import json
import pathlib

server_path = pathlib.Path(${JSON.stringify(this.options.serverScriptPath)})
spec = importlib.util.spec_from_file_location('memory_stack_server', server_path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
result = getattr(module, ${JSON.stringify(toolName)})(**json.loads(${JSON.stringify(JSON.stringify(payload))}))
print(json.dumps(result))
`.trim();

    const { stdout } = await execFileAsync(this.pythonExecutable, ['-c', script], {
      maxBuffer: 1024 * 1024 * 10,
    });

    return JSON.parse(stdout) as T;
  }

  async appendEvent(event: MemoryEvent): Promise<void> {
    await this.invoke('append_events', {
      user_id: this.options.identity.userId,
      project_id: this.options.identity.projectId,
      session_id: this.options.identity.sessionId,
      source_type: this.sourceType,
      agent_id: this.options.identity.agentId,
      derive_observations: true,
      observe_tasks: false,
      events: [
        {
          role: event.role,
          content: event.content,
          created_at: event.timestamp,
          metadata: {
            ...(event.metadata ?? {}),
            tags: event.tags ?? [],
            id: event.id,
          },
        },
      ],
    });
  }

  async listRecentEvents(limit: number): Promise<MemoryEvent[]> {
    const events = await this.invoke<Array<Record<string, unknown>>>('get_events', {
      session_id: this.options.identity.sessionId,
      limit,
    });

    return events.map((event, index) => {
      const tags = getArray(event, 'tags');
      const metadata = getRecord(event, 'metadata');
      return {
        id: String(getString(event, 'event_id') ?? getString(event, 'id') ?? `event-${index}`),
        role: String(getString(event, 'role') ?? 'system') as MemoryEvent['role'],
        content: String(getString(event, 'content') ?? ''),
        timestamp: String(getString(event, 'created_at') ?? getString(event, 'timestamp') ?? new Date().toISOString()),
        tags: tags?.map(String) ?? [],
        metadata,
      };
    });
  }

  async searchObservations(tags: string[], query?: string): Promise<MemoryObservation[]> {
    const textQuery = [query, ...tags].filter(Boolean).join(' ').trim();
    if (!textQuery) {
      return [];
    }

    const results = await this.invoke<Array<Record<string, unknown>>>('search_memory', {
      user_id: this.options.identity.userId,
      query: textQuery,
      limit: 8,
    });

    return results.map((item, index) => ({
      id: String(getString(item, 'memory_id') ?? getString(item, 'observation_id') ?? getString(item, 'id') ?? `observation-${index}`),
      summary: String(getString(item, 'content') ?? getString(item, 'summary') ?? ''),
      confidence: getNumber(item, 'confidence') ?? 0.75,
      tags,
      metadata: getRecord(item, 'metadata'),
    }));
  }

  async getLatestBrief(): Promise<MemoryBrief | null> {
    const brief = await this.invoke<Record<string, unknown>>('get_agent_brief', {
      user_id: this.options.identity.userId,
      project_id: this.options.identity.projectId,
      agent_id: this.options.identity.agentId,
      event_limit: 8,
      task_limit: 8,
      memory_limit: 6,
      auto_reflect: false,
    });

    const summary = getString(brief, 'summary') ?? getString(brief, 'project_summary') ?? '';
    const openTasks = (getArray(brief, 'tasks') ?? []).map((task) => normalizeTaskRecord(task as Record<string, unknown>).title);
    const decisions = (getArray(brief, 'memories') ?? [])
      .map((item) => {
        if (typeof item === 'string') {
          return item;
        }
        if (item && typeof item === 'object' && !Array.isArray(item)) {
          const record = item as Record<string, unknown>;
          return String(getString(record, 'content') ?? getString(record, 'summary') ?? '');
        }
        return '';
      })
      .filter(Boolean)
      .slice(0, 5);

    if (!summary && openTasks.length === 0 && decisions.length === 0) {
      return null;
    }

    return {
      summary,
      activeTasks: openTasks,
      importantDecisions: decisions,
      source: 'memory-stack',
    };
  }

  async getActivePlan(): Promise<PlanRecord | null> {
    const payload = await this.invoke<Record<string, unknown>>('load_active_plan', {
      user_id: this.options.identity.userId,
      project_id: this.options.identity.projectId,
      include_completed: true,
      task_limit: 50,
      event_limit: 10,
    });

    return normalizePlanRecord(payload);
  }

  async getOpenTasks(limit: number): Promise<TaskRecord[]> {
    const tasks = await this.invoke<Array<Record<string, unknown>>>('list_open_tasks', {
      user_id: this.options.identity.userId,
      project_id: this.options.identity.projectId,
      agent_id: this.options.identity.agentId,
      limit,
    });

    return tasks.map(normalizeTaskRecord);
  }
}

export class MemoryStackAdapter implements MemoryBackend {
  constructor(private readonly client: MemoryStackCliClient) {}

  appendEvent(event: MemoryEvent): Promise<void> {
    return this.client.appendEvent(event);
  }

  getRecentEvents(limit: number): Promise<MemoryEvent[]> {
    return this.client.listRecentEvents(limit);
  }

  searchObservations(tags: string[], query?: string): Promise<MemoryObservation[]> {
    return this.client.searchObservations(tags, query);
  }

  getLatestBrief(): Promise<MemoryBrief | null> {
    return this.client.getLatestBrief();
  }

  getActivePlan(): Promise<PlanRecord | null> {
    return this.client.getActivePlan();
  }

  getOpenTasks(limit: number): Promise<TaskRecord[]> {
    return this.client.getOpenTasks(limit);
  }

  async generateBrief(input: {
    activeTask: string | null;
    recentEvents: MemoryEvent[];
    openTasks: TaskRecord[];
    activePlan: PlanRecord | null;
  }): Promise<MemoryBrief | null> {
    const remoteBrief = await this.client.getLatestBrief();
    return remoteBrief ?? createDerivedBrief(input);
  }
}
