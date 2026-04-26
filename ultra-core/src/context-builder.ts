import type { ContextPack, MemoryBackend, UltraCoreSettings } from './types.js';

export interface BuildContextInput {
  backend: MemoryBackend;
  settings: UltraCoreSettings;
  activeTask: string | null;
  observationTags?: string[];
  query?: string;
  taskLimit?: number;
}

export async function buildContextPack(input: BuildContextInput): Promise<ContextPack> {
  const { backend, settings, activeTask, observationTags = [], query, taskLimit = 8 } = input;
  const [recentEvents, recalledObservations, latestBrief, activePlan, openTasks] = await Promise.all([
    backend.getRecentEvents(settings.memory.maxRecentEvents),
    backend.searchObservations(observationTags, query),
    backend.getLatestBrief(),
    backend.getActivePlan(),
    backend.getOpenTasks(taskLimit),
  ]);

  const brief = latestBrief ?? (await backend.generateBrief({ activeTask, recentEvents, openTasks, activePlan }));

  return {
    systemDirectives: [
      'Canonical history is append-only. Do not destructively compact source-of-truth memory.',
      'Use summaries and briefs only as derived helpers.',
      'Prefer recalled durable observations over speculative continuity.',
      'If session health degrades, create a handoff brief instead of mutating history.',
    ],
    recentEvents,
    recalledObservations,
    brief,
    activeTask,
    activePlan,
    openTasks,
  };
}
