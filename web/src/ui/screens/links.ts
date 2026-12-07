// SPDX-License-Identifier: AGPL-3.0-only
// Module ui/screens/links — invites and links (I1–I4), the camera (K1–K3) and pairing (PA1).

import * as A from '../../domain/api.ts';
import { app } from '../../domain/state.ts';
import { hex } from '../../lib/bytes.ts';
import { esc } from '../../lib/format.ts';
import { cameraElement, startCamera, stopCamera, takePhoto } from '../../media/camera.ts';
import type { Invite } from '../../proto/link.ts';
import { btn, checkRow, rerender, slot, val } from '../dom.ts';
import { frame } from '../frame.ts';
import { type Screen, close, onEnter, onLeave, pop, push, swap, top } from '../nav.ts';
import { type Action, guarded, qr, share, sigil } from '../parts.ts';

export function invite(link?: string): string {
  if (link)
    return frame({
      title: 'Invite link',
      body: `<p>Send this link through email or any messenger. It works once and expires in 7 days.</p><textarea readonly rows="4" id="invlink">${esc(link)}</textarea><div class="qr">${qr(link)}</div>`,
      footer: share(link),
    });
  return frame({
    title: 'Invite someone',
    body: `<label>Who is this for? Only you see this name.<input id="note" placeholder="e.g. Mom"></label>
      ${A.ownTickets().length ? '' : '<p class="note">You don’t have a hub, so this works only if they have one. Their app will give them a reply to send back to you.</p>'}
      ${A.ownedHubs().length ? checkRow('Share my hub with them', 'invite-share', true, 'So they get notifications and messages while you’re offline, without a hub of their own') : ''}`,
    footer: btn('Create invite link', 'make-invite', '', 'primary'),
  });
}

export const paste = (): string =>
  frame({ title: 'Paste a link', body: '<label>An invite, a reply, or a hub pairing link<textarea id="pasted" rows="5"></textarea></label>', footer: btn('Open', 'use-pasted', '', 'primary') });

export function accept(inv: Invite): string {
  // Neither side has a hub: they can't add each other, so say so before asking anything (I3).
  if (inv.needsReply && !A.ownTickets().length)
    return frame({
      title: 'You’ve been invited',
      body: `<div class="who">${sigil(hex(inv.pool), 64)}</div><p>The person who invited you doesn’t have a hub, and neither do you, so you can’t add each other yet. One of you needs a hub, or a contact who has one can let you use it.</p>`,
      footer: btn('Hubs', 'go', 'data-go="hubs"', 'primary'),
    });
  return frame({
    title: 'You’ve been invited',
    body: `<div class="who">${sigil(hex(inv.pool), 64)}</div><label>What do you want to call them? Only you see this name.<input id="cname" placeholder="e.g. Alice"></label>`,
    footer: btn('Add contact', 'accept-invite', '', 'primary'),
  });
}

export const reply = (link: string, name: string): string =>
  frame({
    title: 'Send this reply back',
    body: `<p>${esc(name || 'They')} don’t have a hub, so send them this reply through the same channel. When they open it, you’re connected.</p><textarea readonly rows="4">${esc(link)}</textarea><div class="qr">${qr(link)}</div>`,
    footer: share(link),
  });

export function pair(inv: Invite): string {
  const t = inv.tickets[0];
  return frame({
    title: 'Add this hub?',
    body: `<p>This adds the hub at <b>${esc((t?.rec.addrs ?? []).join(', '))}</b> (port ${t?.rec.port ?? '?'}) to your identity. It will carry your conversations and hold messages while your devices are offline.</p>`,
    footer: btn('Add hub', 'pair', '', 'primary'),
  });
}

export const camera = (): string =>
  frame({ title: 'Camera', body: slot('camera', cameraElement), footer: `${btn('Take a photo', 'shutter', '', 'primary')}${btn('Paste a link', 'go', 'data-go="paste"')}` });

export function photo(url: string): string {
  const convs = [...app.convs.values()].filter((c) => c.id !== A.selfConvId() && !c.left.includes(A.myPool())).sort((a, b) => b.last - a.last);
  const rows = convs
    .map((c) => `<button type="button" class="row" data-action="send-photo" data-conv="${c.id}">${c.kind === 1 ? sigil(c.peer!, 40) : '<span class="chan">#</span>'}<span class="row-text"><span>${esc(A.convTitle(c))}</span></span></button>`)
    .join('');
  return frame({
    title: 'Send the photo to…',
    body: `<img class="photo" src="${url}" alt="The photo you took">${rows ? `<nav class="list">${rows}</nav>` : '<p class="hint">You have no conversations yet. Invite someone first.</p>'}`,
    footer: btn('Retake', 'retake'),
  });
}

/// A link opened before setup, while locked, pasted or scanned (R2).
export async function processPendingLink(): Promise<void> {
  const p = app.pendingLink;
  if (!p || !app.identity?.pool || A.isLocked()) return;
  app.pendingLink = null;
  try {
    if (p.kind === 'i') {
      const inv = A.inspectInvite(p.data);
      if (inv.kind === A.InviteKind.Device) A.notify('This is an old device link. Devices now link by camera: Options → Devices → Link a new device.', 'error');
      else if (inv.kind === A.InviteKind.HubPairing) push({ t: 'pair', inv });
      else push({ t: 'accept', inv });
    } else if (p.kind === 'r') {
      await A.acceptReply(p.data);
      A.notify('Contact added.');
    } else {
      push({ t: 'pair', inv: A.inspectInvite(p.data) });
    }
  } catch (e) {
    A.notify((e as Error).message, 'error');
  }
  rerender();
}

// The camera runs while its screen is on top (K1).
onEnter((s) => {
  if (s.t !== 'camera') return;
  void startCamera({
    link(link) {
      close(s);
      app.pendingLink = link;
      void processPendingLink();
    },
    // Another own device's sync code: continue on the sync screen with the camera running.
    syncCode() {
      swap(s, { t: 'sync', mode: 'sync', camera: true });
    },
  });
});
onLeave((s) => {
  if (s.t === 'camera') stopCamera();
  if (s.t === 'photo') URL.revokeObjectURL(s.url);
});

export const linkActions: Record<string, Action> = {
  'make-invite': ({ s }) =>
    guarded(async () => {
      const share = document.querySelector<HTMLInputElement>('input[data-action=invite-share]')?.checked ?? false;
      swap(s, { t: 'invite', link: await A.createContactInvite(val('note'), share) });
    }),
  'use-pasted': ({ s }) => {
    const p = A.parseLink(val('pasted'));
    if (!p) return A.notify('That doesn’t look like a saymore link.', 'error');
    app.pendingLink = p;
    close(s);
    // The camera screen it was opened from is done too (K3).
    if (top().t === 'camera') pop();
    return processPendingLink();
  },
  'accept-invite': ({ s }) =>
    guarded(async () => {
      if (s.t !== 'accept') return;
      const name = val('cname');
      try {
        const link = await A.acceptContactInvite(s.inv, name);
        if (link) swap(s, { t: 'reply', link, name });
        else {
          close(s);
          A.notify('Contact added.');
        }
      } catch (err) {
        if ((err as Error).message !== 'needs-hub') throw err;
        swap(s, { t: 'hubs' });
      }
    }),
  pair: ({ s }) =>
    guarded(async () => {
      if (s.t !== 'pair') return;
      await A.pairHub(s.inv);
      close(s);
    }),
  shutter: ({ s }) =>
    guarded(async () => {
      if (s.t !== 'camera') return;
      const blob = await takePhoto();
      if (!blob) throw new Error('The camera isn’t ready yet.');
      swap(s, { t: 'photo', blob, url: URL.createObjectURL(blob) });
    }),
  retake: ({ s }) => (s.t === 'photo' ? swap(s, { t: 'camera' }) : undefined),
  'send-photo': ({ d, s }) =>
    guarded(async () => {
      if (s.t !== 'photo') return;
      const conv = app.convs.get(d.conv!);
      if (!conv) return;
      if (!A.convTickets(conv).length) return swap(s, { t: 'hubs' });
      const stamp = new Date().toISOString().slice(0, 19).replace(/[T:]/g, '-');
      await A.sendFile(conv.id, new File([(s as Extract<Screen, { t: 'photo' }>).blob], `photo-${stamp}.jpg`, { type: 'image/jpeg' }));
      swap(s, { t: 'conv', id: conv.id });
    }),
  copy: ({ d }) =>
    navigator.clipboard.writeText(d.text!).then(
      () => A.notify('Copied.'),
      () => A.notify('Couldn’t copy. Select the text and copy it instead.', 'error'),
    ),
  share: ({ d }) => navigator.share({ text: d.text!, title: 'saymore' }).catch(() => undefined),
};
