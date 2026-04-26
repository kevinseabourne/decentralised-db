import { resolve } from 'node:path';
import { defineConfig } from 'vite';

export default defineConfig({
  build: {
    emptyOutDir: true,
    outDir: 'dist',
    sourcemap: false,
    target: 'es2020',
    rollupOptions: {
      preserveEntrySignatures: 'strict',
      input: {
        index: resolve(__dirname, 'client-sdk/src/index.ts'),
        'cloud-client': resolve(__dirname, 'client-sdk/src/cloud-client.ts'),
        'auth/cloud-auth': resolve(__dirname, 'client-sdk/src/auth/cloud-auth.ts'),
        'auth/expo-auth-session': resolve(__dirname, 'client-sdk/src/auth/expo-auth-session.ts'),
        'expo/index': resolve(__dirname, 'client-sdk/src/expo/index.ts'),
        'desktop/index': resolve(__dirname, 'client-sdk/src/desktop/index.ts'),
      },
      external: ['react', 'react-dom', 'ws'],
      output: {
        format: 'es',
        entryFileNames: '[name].js',
        chunkFileNames: 'chunks/[name]-[hash].js',
      },
    },
  },
});
