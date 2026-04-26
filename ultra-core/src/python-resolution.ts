import fs from 'node:fs';
import path from 'node:path';

const DEFAULT_MEMORY_STACK_ROOT = '/Volumes/NVME-4TB/Projects/memory-stack';

export function getDefaultMemoryStackRoot(): string {
  return process.env.MEMORY_STACK_ROOT ?? DEFAULT_MEMORY_STACK_ROOT;
}

export function getDefaultMemoryStackServerPath(memoryStackRoot = getDefaultMemoryStackRoot()): string {
  return path.join(memoryStackRoot, 'openmemory-mcp-server.py');
}

export function getPreferredPythonExecutable(options?: {
  explicitPython?: string;
  memoryStackRoot?: string;
}): string {
  if (options?.explicitPython) {
    return options.explicitPython;
  }

  const memoryStackRoot = options?.memoryStackRoot ?? getDefaultMemoryStackRoot();
  const venvPython = path.join(memoryStackRoot, '.venv', 'bin', 'python');
  if (fs.existsSync(venvPython)) {
    return venvPython;
  }

  return 'python3';
}
