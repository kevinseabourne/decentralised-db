import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

import type { ThreadState } from './types.js';

export class ThreadStateStore {
  constructor(private readonly baseDir: string) {}

  private getFilePath(projectId: string, sessionId: string): string {
    return path.join(this.baseDir, projectId, `${sessionId}.json`);
  }

  async load(projectId: string, sessionId: string): Promise<ThreadState | null> {
    const filePath = this.getFilePath(projectId, sessionId);
    try {
      const raw = await readFile(filePath, 'utf8');
      return JSON.parse(raw) as ThreadState;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
        return null;
      }
      throw error;
    }
  }

  async save(state: ThreadState): Promise<void> {
    const filePath = this.getFilePath(state.projectId, state.sessionId);
    await mkdir(path.dirname(filePath), { recursive: true });
    await writeFile(filePath, `${JSON.stringify(state, null, 2)}\n`, 'utf8');
  }
}
