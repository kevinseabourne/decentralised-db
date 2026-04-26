import { defineConfig } from 'vitest/config';

export const sensitiveTestFiles = [
  'client-sdk/src/auth/auth-manager.test.ts',
  'client-sdk/src/auth/cloud-auth.test.ts',
  'client-sdk/src/auth/expo-auth-session.test.ts',
  'client-sdk/src/index.recovery.test.ts',
  'client-sdk/src/local/database.test.ts',
  'client-sdk/src/native/sqlite-runtime.test.ts',
  'client-sdk/src/runtime-backed-database.test.ts',
  'client-sdk/src/sync/cloud-sync.test.ts',
  'client-sdk/src/sync/realtime.test.ts',
  'cloudflare-workers/src/handlers/sdk-auth.test.ts',
  'cloudflare-workers/src/handlers/sdk-runtime.test.ts',
  'src/api/document-api.test.ts',
  'src/p2p/signaling-auth.test.ts',
  'src/p2p/signaling-server.test.ts',
  'src/services/p2p-sync-service.test.ts',
  'src/services/sync-bridge.test.ts',
  'src/services/vectorize-service.test.ts',
];

export default defineConfig({
  test: {
    include: sensitiveTestFiles,
    testTimeout: 60_000,
  },
});
