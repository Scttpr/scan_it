import { fileURLToPath } from 'node:url';

import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

// The mock transport is only reachable behind `import.meta.env.VITE_SCANIT_MOCK === '1'`,
// which Vite replaces statically, so production builds drop the mock chunk entirely.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) },
  },
  build: {
    target: 'es2023',
    sourcemap: false,
    // No inlined scripts or data-URI module preloads: keeps a strict CSP workable.
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    chunkSizeWarningLimit: 500,
    rolldownOptions: {
      output: {
        // Stable vendor chunks: the entry chunk holds only the shell, and a UI release does
        // not invalidate the cached framework and RPC runtime.
        codeSplitting: {
          groups: [
            {
              name: 'react',
              test: /node_modules[\\/](react|react-dom|react-router|scheduler)[\\/]/,
              priority: 30,
            },
            {
              name: 'rpc',
              test: /node_modules[\\/](@bufbuild|@connectrpc)[\\/]|src[\\/]gen[\\/]/,
              priority: 20,
            },
            {
              name: 'ui-kit',
              test: /node_modules[\\/](@radix-ui|radix-ui|@floating-ui|lucide-react|@tanstack|aria-hidden|react-remove-scroll)/,
              priority: 10,
            },
          ],
        },
      },
    },
  },
  server: { port: 51730, strictPort: true },
  preview: { port: 51731, strictPort: true },
  test: {
    environment: 'jsdom',
    globals: false,
    setupFiles: ['./src/test/setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    css: false,
  },
});
