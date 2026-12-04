// SPDX-License-Identifier: AGPL-3.0-only
import { initWasm, initWasmSync } from './wasm.ts';
import {
  initDefaultMemoryStateSync,
  initializeAppState,
  processUrlHashActionOnBoot,
  subscribe,
  tickClock,
} from './state.ts';
import { startMeshNetworking } from './webrtc.ts';
import { bindGlobalEvents, renderApp, updateLiveTimersInPlace } from './ui.ts';

async function boot(): Promise<void> {
  try {
    initWasmSync();
    initDefaultMemoryStateSync();
  } catch {
    await initWasm();
  }
  subscribe(renderApp);
  bindGlobalEvents();
  renderApp();

  await initializeAppState();
  renderApp();
  await startMeshNetworking();
  await processUrlHashActionOnBoot();

  setInterval(() => {
    tickClock();
    updateLiveTimersInPlace();
  }, 1000);
}

void boot();
