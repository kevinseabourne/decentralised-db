import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

import { normalizeTeamModelMap } from './config.js';
import type { TeamModelMap } from './types.js';

export class TeamModelStore {
  constructor(private readonly filePath: string) {}

  async load(): Promise<TeamModelMap> {
    try {
      const raw = await readFile(this.filePath, 'utf8');
      return normalizeTeamModelMap(JSON.parse(raw) as TeamModelMap);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
        return {};
      }
      throw error;
    }
  }

  async save(models: TeamModelMap): Promise<void> {
    await mkdir(path.dirname(this.filePath), { recursive: true });
    await writeFile(this.filePath, `${JSON.stringify(normalizeTeamModelMap(models), null, 2)}\n`, 'utf8');
  }

  async set(target: string, modelId: string): Promise<TeamModelMap> {
    const current = await this.load();
    const next = { ...current, [target]: modelId };
    await this.save(next);
    return next;
  }

  async clear(target: string): Promise<TeamModelMap> {
    const current = await this.load();
    const next = { ...current };
    delete next[target];
    await this.save(next);
    return next;
  }
}

export function getDefaultTeamModelsPath(): string {
  return path.join(process.cwd(), 'ultra-core', '.state', 'team-models.json');
}
