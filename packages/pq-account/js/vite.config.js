import { resolve } from 'path';
import { defineConfig } from 'vite';
import { nodePolyfills } from 'vite-plugin-node-polyfills';

export default defineConfig({
  publicDir: 'public',
  plugins: [nodePolyfills()],
  build: {
    target: 'esnext',
    outDir: 'dist',
    emptyOutDir: true,
    rollupOptions: {
      external: ['/public/vendor/ledgerjs_bundle.js'],
      input: {
        'create-account': resolve(__dirname, 'create-account.html'),
        'send-tx': resolve(__dirname, 'send-tx.html'),
        'minimal': resolve(__dirname, 'minimal.html'),
        'docs': resolve(__dirname, 'docs.html'),
      },
    },
  },
});
