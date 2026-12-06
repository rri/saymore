// SPDX-License-Identifier: AGPL-3.0-only
// Module main — boot: take a link out of the address bar (T30), load the core and storage,
// start the interface, and offer verified updates (D19, F3).

import { initCore } from './core/wasm.ts';
import { load, parseLink } from './domain/api.ts';
import { app } from './domain/state.ts';
import { setUpdate, start } from './ui/app.ts';

async function boot(): Promise<void> {
  // A link's fragment never reaches the server. Take it, then clear it from the address bar.
  const link = parseLink(location.hash);
  if (link) {
    app.pendingLink = link;
    history.replaceState(null, '', location.pathname + location.search);
  }
  await initCore();
  start(document.getElementById('app')!);
  await load();
  registerServiceWorker();
}

/// The service worker checks each update against the signed release manifest and installs it
/// only when the user agrees (D19).
function registerServiceWorker(): void {
  if (!('serviceWorker' in navigator) || !(location.protocol === 'https:' || location.hostname === 'localhost')) return;
  navigator.serviceWorker.register('sw.js').then((reg) => {
    const offer = (w: ServiceWorker): void => {
      const ch = new MessageChannel();
      ch.port1.onmessage = (e) => setUpdate(() => w.postMessage('activate'), String(e.data ?? 'verified'));
      w.postMessage('describe', [ch.port2]);
    };
    // A waiting version is offered even without a controller (a Shift+Reload bypasses the
    // service worker for that load only), so an older version never stays stuck in place.
    if (reg.waiting && (navigator.serviceWorker.controller || reg.active)) offer(reg.waiting);
    reg.addEventListener('updatefound', () => {
      const w = reg.installing;
      w?.addEventListener('statechange', () => {
        if (w.state === 'installed' && (navigator.serviceWorker.controller || reg.active)) offer(w);
      });
    });
    setInterval(() => void reg.update().catch(() => undefined), 6 * 3600 * 1000);
  });
  // Reload only when an update the user accepted takes over, not on the very first install.
  const hadController = !!navigator.serviceWorker.controller;
  let reloaded = false;
  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (hadController && !reloaded) {
      reloaded = true;
      location.reload();
    }
  });
}

void boot();
