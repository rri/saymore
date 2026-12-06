// SPDX-License-Identifier: AGPL-3.0-only
// Every screen, once per colour scheme; the two run side by side.
import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: '.',
  timeout: 400_000,
  expect: { timeout: 30_000 },
  workers: 2,
  reporter: [['list']],
  use: { actionTimeout: 15_000 },
  projects: [
    { name: 'light', use: { colorScheme: 'light' } },
    { name: 'dark', use: { colorScheme: 'dark' } },
  ],
});
