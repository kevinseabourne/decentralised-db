import { defineConfig } from 'vitest/config';

import { sensitiveTestFiles } from './vitest.sensitive.config';

const coverageStableTestFiles = sensitiveTestFiles.filter(
  file => file !== 'client-sdk/src/index.recovery.test.ts'
);

export default defineConfig({
  test: {
    include: coverageStableTestFiles,
    testTimeout: 60_000,
    coverage: {
      provider: 'v8',
      reportsDirectory: 'coverage/sensitive',
      reporter: ['text', 'json-summary'],
      include: [
        'client-sdk/src/auth/**/*.ts',
        'client-sdk/src/local/database.ts',
        'client-sdk/src/native/sqlite-runtime.ts',
        'client-sdk/src/runtime-backed-database.ts',
        'client-sdk/src/sync/**/*.ts',
        'cloudflare-workers/src/handlers/sdk-auth.ts',
        'cloudflare-workers/src/handlers/sdk-runtime.ts',
        'src/api/document-api.ts',
        'src/p2p/signaling-auth.ts',
        'src/p2p/signaling-server.ts',
        'src/services/p2p-sync-service.ts',
        'src/services/sync-bridge.ts',
        'src/services/vectorize-service.ts',
      ],
      exclude: [
        '**/*.test.ts',
        '**/*.d.ts',
        '**/node_modules/**',
        '**/dist/**',
      ],
      thresholds: {
        statements: 65,
        branches: 56,
        functions: 69,
        lines: 66,
      },
    },
  },
});
