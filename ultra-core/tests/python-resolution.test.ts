import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  getDefaultMemoryStackServerPath,
  getPreferredPythonExecutable,
} from '../src/python-resolution.js';

describe('python resolution', () => {
  it('prefers explicit python over detected venv', () => {
    const resolved = getPreferredPythonExecutable({
      explicitPython: '/custom/python',
      memoryStackRoot: '/tmp/memory-stack',
    });

    expect(resolved).toBe('/custom/python');
  });

  it('prefers memory-stack venv when present', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ultra-core-memory-stack-'));
    const venvPython = path.join(root, '.venv', 'bin', 'python');
    fs.mkdirSync(path.dirname(venvPython), { recursive: true });
    fs.writeFileSync(venvPython, '#!/usr/bin/env python3\n');

    const resolved = getPreferredPythonExecutable({ memoryStackRoot: root });
    expect(resolved).toBe(venvPython);
  });

  it('falls back to python3 when no venv is present', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ultra-core-memory-stack-missing-'));
    const resolved = getPreferredPythonExecutable({ memoryStackRoot: root });
    expect(resolved).toBe('python3');
  });

  it('builds the default server path from the memory-stack root', () => {
    expect(getDefaultMemoryStackServerPath('/tmp/memory-stack')).toBe(
      path.join('/tmp/memory-stack', 'openmemory-mcp-server.py'),
    );
  });
});
