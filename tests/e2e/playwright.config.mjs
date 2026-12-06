// SPDX-License-Identifier: AGPL-3.0-only
import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: '.',
  timeout: 240_000,
  expect: { timeout: 30_000 },
  fullyParallel: false,
  // Each file brings its own site and hub (random ports), so files run side by side.
  workers: Number(process.env.E2E_WORKERS ?? 4),
  reporter: [['list']],
  use: { trace: 'retain-on-failure', actionTimeout: 15_000 },
});
