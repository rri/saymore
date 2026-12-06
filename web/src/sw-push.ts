// SPDX-License-Identifier: AGPL-3.0-only
// Notifications in the service worker (round 7): a push from an own hub (domain/push), opened
// here, shown by the system; a tap opens saymore there.
//
// Spec:
// - Payload (hub::notify): `1 kind ...`; 1 a message `conv[32] message`, 4 a call `conv[32]
//   message`, 3 a message too long to carry `conv[32]`, 2 an approval waiting `pool[32]`.
// - A message is opened with the conversation key this device keeps (IndexedDB): the title is
//   the contact or channel, the text what was said ("Photo", "Attachment: name", "Video call").
//   With the device lock on, or without the key, it says only "New message" (and from whom
//   isn't shown either). One tag per message, so the same message from two hubs shows once.
// - A call shows "<name> is calling" with Answer and Decline where the system offers buttons.
// - A tap focuses an open saymore (told which conversation to open, and whether to answer) or
//   opens one at `./?open=<conv>` (`&answer=1`).

import { hex } from './lib/bytes.ts';
import { type Content, decodeContent, decodeMessage, envelope } from './proto/msg.ts';
import * as db from './store/db.ts';

const sw = self as unknown as ServiceWorkerGlobalScope;

interface Shown {
  title: string;
  options: NotificationOptions & { actions?: { action: string; title: string }[] };
}

async function openSealed(conv: string, m: ReturnType<typeof decodeMessage>): Promise<Content | null> {
  const ct = m.content;
  if (ct.t !== 'sealed') return ct;
  const keys = (await db.get<Record<string, { key: string; conv: string }>>('kv', 'conv-keys')) ?? {};
  const k = keys[hex(ct.kid)];
  if (!k || k.conv !== conv) return null;
  const raw = Uint8Array.from(k.key.match(/../g) ?? [], (h) => parseInt(h, 16));
  try {
    const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ct.nonce as BufferSource, additionalData: envelope(m) as BufferSource }, key, ct.ct as BufferSource);
    return decodeContent(new Uint8Array(plain));
  } catch {
    return null;
  }
}

const say = (c: Content | null): string => {
  if (!c) return 'New message';
  if (c.t === 'text') return c.text.length > 160 ? `${c.text.slice(0, 157)}…` : c.text;
  if (c.t === 'attachment') return c.mime.startsWith('image/') ? 'Photo' : c.mime.startsWith('video/') ? 'Video' : `Attachment: ${c.name}`;
  if (c.t === 'private-invite') return 'Offered a private chat';
  if (c.t === 'call') return c.video ? 'Video call' : 'Call';
  return 'New message';
};

/// What a push shows, or null for a payload this version doesn't know.
export async function describePush(p: Uint8Array): Promise<Shown | null> {
  if (p.length < 34 || p[0] !== 1) return null;
  const kind = p[1];
  const icon = 'icon-192.png';
  if (kind === 2) return { title: 'Approval needed', options: { body: 'A new recovery code was set on another of your devices. Open saymore to approve or reject it.', tag: 'approval', icon, data: { open: '' } } };
  const conv = hex(p.subarray(2, 34));
  await db.openDb();
  const locked = (await db.get<{ stored?: { lock?: string } }>('kv', 'identity'))?.stored?.lock === 'device';
  const c = await db.get<{ kind: number; peer?: string; name?: string }>('convs', conv);
  const nameOf = async (pool: string): Promise<string> => (await db.get<{ name: string }>('contacts', pool))?.name ?? 'Someone';
  const channel = c?.kind === 2 ? c.name || 'Channel' : null;
  let m: ReturnType<typeof decodeMessage> | null = null;
  try {
    m = kind === 1 || kind === 4 ? decodeMessage(p.subarray(34)) : null;
  } catch {
    m = null;
  }
  if (locked || !c) return { title: 'saymore', options: { body: kind === 4 ? 'Incoming call' : 'New message', tag: conv, icon, data: { open: locked ? '' : conv } } };
  const from = m ? await nameOf(hex(m.pool)) : c.peer ? await nameOf(c.peer) : 'Someone';
  const content = m ? await openSealed(conv, m) : null;
  const tag = m ? hex(new Uint8Array(await crypto.subtle.digest('SHA-256', p.subarray(34) as BufferSource))).slice(0, 32) : conv;
  if (kind === 4 || content?.t === 'call') {
    const video = content?.t === 'call' && content.video;
    return {
      title: `${from} is calling${channel ? ` in “${channel}”` : ''}`,
      options: { body: video ? 'Video call' : 'Call', tag: `call:${conv}`, icon, requireInteraction: true, data: { open: conv, call: true }, actions: [{ action: 'answer', title: 'Answer' }, { action: 'decline', title: 'Decline' }] },
    };
  }
  const text = say(content);
  return { title: channel ?? from, options: { body: channel ? `${from}: ${text}` : text, tag, icon, data: { open: conv } } };
}

async function show(p: Uint8Array | null): Promise<void> {
  const shown = p ? await describePush(p).catch(() => null) : null;
  // Every push must show something (browsers withdraw a subscription that wakes silently).
  await sw.registration.showNotification(shown?.title ?? 'saymore', shown?.options ?? { body: 'Something new in saymore', tag: 'saymore', icon: 'icon-192.png' });
}

sw.addEventListener('push', (e: PushEvent) => {
  e.waitUntil(show(e.data ? new Uint8Array(e.data.arrayBuffer()) : null));
});

/// Tests and diagnostics: an open saymore page may hand the worker a payload as if pushed.
sw.addEventListener('message', (e: ExtendableMessageEvent) => {
  if (e.data?.t === 'push' && e.data.data instanceof Uint8Array) e.waitUntil(show(e.data.data));
});

sw.addEventListener('notificationclick', (e: NotificationEvent) => {
  e.notification.close();
  if (e.action === 'decline') return;
  const d = (e.notification.data ?? {}) as { open?: string; call?: boolean };
  const answer = !!d.call && e.action === 'answer';
  e.waitUntil(
    (async () => {
      const wins = await sw.clients.matchAll({ type: 'window', includeUncontrolled: true });
      const win = wins[0] as WindowClient | undefined;
      if (win) {
        win.postMessage({ t: 'open', conv: d.open ?? '', answer });
        await win.focus().catch(() => undefined);
        return;
      }
      const url = new URL('./', sw.registration.scope);
      if (d.open) url.searchParams.set('open', d.open);
      if (answer) url.searchParams.set('answer', '1');
      await sw.clients.openWindow(url.href);
    })(),
  );
});

