// SPDX-License-Identifier: AGPL-3.0-only
// The service worker (D19). It serves the app from a cache that holds only files whose
// SHA-256 matches the release manifest, which must carry a valid signature from the release
// key built into this file. A new version waits until the user agrees to it.

import './sw-push.ts';

const sw = self as unknown as ServiceWorkerGlobalScope;
declare const RELEASE_PUB: string;
/// A digest of the app's files: it makes this script differ between releases, which is how
/// browsers notice an update at all (the version number may stay the same).
declare const RELEASE_ID: string;
(self as unknown as { saymoreBuild: string }).saymoreBuild = RELEASE_ID;

const TAG = 'saymore/release/1';
let described = 'unverified';

const unhex = (s: string): Uint8Array => Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16));
const hex = (b: ArrayBuffer): string => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');

async function verifiedManifest(): Promise<{ version: string; files: Map<string, string>; id: string }> {
  const text = await (await fetch('releases/manifest', { cache: 'no-store' })).text();
  const at = text.lastIndexOf('\nsig ') + 1;
  if (at <= 0) throw new Error('unsigned release');
  const body = new TextEncoder().encode(text.slice(0, at));
  const sig = unhex(text.slice(at + 4).trim());
  const tag = new TextEncoder().encode(TAG);
  const input = new Uint8Array(4 + tag.length + body.length);
  new DataView(input.buffer).setUint32(0, tag.length);
  input.set(tag, 4);
  input.set(body, 4 + tag.length);
  const key = await crypto.subtle.importKey('raw', unhex(RELEASE_PUB) as BufferSource, { name: 'Ed25519' }, false, ['verify']);
  if (!(await crypto.subtle.verify({ name: 'Ed25519' }, key, sig as BufferSource, input as BufferSource))) throw new Error('bad release signature');
  const files = new Map<string, string>();
  let version = '';
  for (const l of text.slice(0, at).split('\n')) {
    const f = l.split(' ');
    if (f[0] === 'version') version = f[1];
    if (f[0] === 'sha256' && f[1].startsWith('web/')) files.set(f[1].slice(4), f[2]);
  }
  return { version, files, id: hex(await crypto.subtle.digest('SHA-256', body as BufferSource)).slice(0, 16) };
}

sw.addEventListener('install', (e: ExtendableEvent) => {
  e.waitUntil(
    (async () => {
      const m = await verifiedManifest();
      // One cache per release (not per version number), so an update never overwrites the files
      // of the version still running.
      const name = `saymore-${m.version}-${m.id}`;
      const cache = await caches.open(name);
      await (await caches.open('saymore-meta')).put('installed', new Response(name));
      for (const [name, sha] of m.files) {
        const res = await fetch(name === 'index.html' ? './' : name, { cache: 'no-store' });
        const buf = await res.clone().arrayBuffer();
        if (hex(await crypto.subtle.digest('SHA-256', buf)) !== sha) throw new Error(`${name} doesn’t match the signed release`);
        await cache.put(name === 'index.html' ? './' : name, res);
      }
      described = `version ${m.version}, release ${m.id}`;
      // The very first install activates at once: there is nothing older to keep.
      if (!sw.registration.active) await sw.skipWaiting();
    })(),
  );
});

sw.addEventListener('activate', (e: ExtendableEvent) => {
  e.waitUntil(
    (async () => {
      // Only the version the user agreed to becomes the one served.
      const meta = await caches.open('saymore-meta');
      const mine = await (await meta.match('installed'))?.text();
      if (mine) await meta.put('active', new Response(mine));
      for (const k of await caches.keys()) if (k.startsWith('saymore-') && k !== 'saymore-meta' && k !== mine) await caches.delete(k);
      await sw.clients.claim();
    })(),
  );
});

async function currentCache(): Promise<string | undefined> {
  return (await (await caches.open('saymore-meta')).match('active'))?.text();
}

sw.addEventListener('message', (e: ExtendableMessageEvent) => {
  if (e.data === 'activate') void sw.skipWaiting();
  if (e.data === 'describe') e.ports[0]?.postMessage(described);
});

sw.addEventListener('fetch', (e: FetchEvent) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== location.origin || url.pathname.includes('/releases/')) return;
  e.respondWith(
    (async () => {
      const name = await currentCache();
      if (name) {
        const cache = await caches.open(name);
        const hit = await cache.match(e.request.mode === 'navigate' ? './' : e.request, { ignoreSearch: true });
        if (hit) return hit;
      }
      return fetch(e.request);
    })(),
  );
});
