import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const spectropayDir = fileURLToPath(new URL('../Zeno-SpectroPay', import.meta.url));

// One `npm run build` for both apps: Zeno SpectroPay is built into <outDir>/app.
function spectropay() {
  let config;
  return {
    name: 'zeno-spectropay',
    apply: 'build',
    configResolved(resolved) {
      config = resolved;
    },
    closeBundle() {
      if (!existsSync(path.join(spectropayDir, 'node_modules'))) {
        throw new Error('Zeno SpectroPay is not installed: run "npm ci" in the Zeno-SpectroPay folder.');
      }
      const api = (config.env.VITE_API_BASE_URL || 'https://vestoncore.com/zeno/api').replace(/\/+$/, '');
      const result = spawnSync(process.execPath, ['scripts/build.mjs'], {
        cwd: spectropayDir,
        stdio: 'inherit',
        env: { ...process.env, SP_OUT: path.resolve(config.root, config.build.outDir, 'app'), SP_BASE: '/app/', SP_API: `${api}/sp` },
      });
      if (result.status) throw new Error('Zeno SpectroPay build failed.');
    },
  };
}

export default defineConfig({
  plugins: [react(), spectropay()],
  // Not "assets": that is also a page of the app (/assets).
  build: { assetsDir: 'static' },
  server: {
    port: 5173,
    proxy: {
      // Zeno SpectroPay's page, served by the backend. The pattern keeps /applications in this app.
      '^/app(/|$)': {
        target: 'http://127.0.0.1:8010',
        changeOrigin: true,
      },
      '/api': {
        target: 'http://127.0.0.1:8010',
        changeOrigin: true,
      },
    },
  },
});
