import fs from 'node:fs/promises';
import path from 'node:path';

import type { ExecutionRunSnapshot } from './types.js';

export class RunStateStore {
  constructor(private readonly stateDir: string) {}

  async load(projectId: string, sessionId: string): Promise<ExecutionRunSnapshot | null> {
    try {
      const filePath = this.getFilePath(projectId, sessionId);
      const raw = await fs.readFile(filePath, 'utf8');
      return JSON.parse(raw) as ExecutionRunSnapshot;
    } catch {
      return null;
    }
  }

  async save(projectId: string, sessionId: string, snapshot: ExecutionRunSnapshot): Promise<void> {
    const filePath = this.getFilePath(projectId, sessionId);
    await fs.mkdir(path.dirname(filePath), { recursive: true });
    const tempPath = `${filePath}.${process.pid}.tmp`;
    await fs.writeFile(tempPath, JSON.stringify(snapshot, null, 2), 'utf8');
    await fs.rename(tempPath, filePath);
  }

  private getFilePath(projectId: string, sessionId: string): string {
    return path.join(this.stateDir, `${projectId}__${sessionId}.run.json`);
  }
}
