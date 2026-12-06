// SPDX-License-Identifier: AGPL-3.0-only
// Module ui/screens/convs — the conversation list (H1), a conversation (C1, C2), contact and
// channel details (C3, C4), a new channel (N1) and the call screen (CA2, CA3).

import * as A from '../../domain/api.ts';
import type { Conv, Msg } from '../../domain/state.ts';
import { app } from '../../domain/state.ts';
import { MIN_CHANNEL_CONTACTS, memberOrder } from '../../domain/rules.ts';
import { hex, unhex } from '../../lib/bytes.ts';
import { clock, dayLabel, esc, fileSize } from '../../lib/format.ts';
import type { Invite } from '../../proto/link.ts';
import { btn, checkRow, val } from '../dom.ts';
import { ICON, ICONS, WORDMARK, frame } from '../frame.ts';
import { push, reset, swap } from '../nav.ts';
import { type Action, guarded, hashRows, sigil } from '../parts.ts';

const convIcon = (c: Conv, px: number): string => (c.kind === 1 ? sigil(c.peer!, px) : `<span class="chan ${px < 40 ? 'small' : ''}">#</span>`);

/// H1, C1: whether the other person (or anyone in a channel) is online, or that no hub carries
/// the conversation now.
function presenceText(c: Conv): string {
  if (!A.convOnline(c)) return 'No hub online';
  if (c.kind === 2) {
    const n = c.members.filter((m) => m !== A.myPool() && !c.left.includes(m) && A.isOnline(m)).length;
    return n ? `${n} online` : 'Nobody else online';
  }
  return A.convPresent(c) ? 'Online' : 'Offline';
}

export function home(): string {
  const convs = [...app.convs.values()].filter((c) => c.id !== A.selfConvId()).sort((a, b) => b.last - a.last);
  const rows = convs
    .map((c) => {
      const present = A.convOnline(c) && A.convPresent(c);
      return `<button type="button" class="row conv-item" data-action="open" data-conv="${c.id}">${convIcon(c, 40)}<span class="row-text"><span class="ci-title">${esc(A.convTitle(c))}</span><span class="sub">${presenceText(c)}</span></span>${c.unread ? `<span class="badge">${c.unread}</span>` : ''}<span class="dot ${present ? 'on' : ''}"></span></button>`;
    })
    .join('');
  const fewContacts = app.contacts.size < MIN_CHANNEL_CONTACTS;
  return frame({
    title: 'saymore',
    head: `<span class="home-brand">${ICON('hi', 32)}${WORDMARK('hw', 92)}</span>`,
    tools: `<button type="button" class="icon" data-action="go" data-go="camera" aria-label="Camera" title="Camera">${ICONS.camera}</button><button type="button" class="icon me" data-action="go" data-go="settings" aria-label="Options" title="Options">${sigil(A.myPool(), 32)}</button>`,
    body: rows ? `<nav class="list">${rows}</nav>` : '<div class="empty"><h2>Start by inviting someone</h2></div>',
    footer: `${btn('Invite someone', 'go', 'data-go="invite"', 'primary')}${btn('New channel', 'go', `data-go="channel" ${fewContacts ? 'disabled title="A channel needs at least one contact"' : ''}`)}`,
  });
}

/// C1: what happened to a message of mine, in words: Sending…, Sent, Delivered, Read.
function statusMark(m: Msg): string {
  const map = { pending: ['Sending…', 'Not yet on a hub'], hub: ['✓ Sent', 'On a hub'], delivered: ['✓✓ Delivered', 'On their device'], read: ['✓✓ Read', 'Read'], received: ['', ''] };
  const [s, t] = map[m.status];
  return s ? `<span class="st st-${m.status}" title="${t}">${s}</span>` : '';
}

function attachment(conv: string, hash: Uint8Array, mime: string, name: string, size: number, fileKey?: Uint8Array): string {
  const key = hex(hash);
  const url = app.blobUrls.get(key);
  const tr = app.transfers.get(key);
  const progress = tr ? `<progress value="${tr.done}" max="${tr.total}"></progress>` : '';
  if (url && mime.startsWith('image/')) return `<img class="att" src="${url}" alt="${esc(name)}">`;
  if (url && mime.startsWith('video/')) return `<video class="att" src="${url}" controls></video>`;
  if (url && mime.startsWith('audio/')) return `<audio src="${url}" controls></audio>`;
  if (url) return `<a class="file" href="${url}" download="${esc(name)}">${esc(name)}</a>`;
  return `<button type="button" class="file" data-action="download" data-conv="${conv}" data-hash="${key}" data-mime="${esc(mime)}" ${fileKey ? `data-fkey="${hex(fileKey)}"` : ''}>${esc(name)} <span class="sub">(${fileSize(size)})</span></button>${progress}`;
}

function messageRow(c: Conv, m: Msg): string {
  const mine = m.pool === A.myPool();
  const ct = A.contentOf(m);
  let body = '';
  if (ct.t === 'text') body = `<p>${esc(ct.text).replace(/\n/g, '<br>')}</p>`;
  else if (ct.t === 'attachment') body = attachment(c.id, ct.hash, ct.mime, ct.name, ct.size, ct.key);
  else if (ct.t === 'leave') return `<div class="event">${esc(A.memberName(m.pool))} left the channel.</div>`;
  else if (ct.t === 'call') return `<div class="event">${mine ? 'You' : esc(A.memberName(m.pool))} started a ${ct.video ? 'video ' : ''}call.</div>`;
  else if (ct.t === 'channel-name') return `<div class="event">${esc(A.memberName(m.pool))} named the channel “${esc(ct.name)}”.</div>`;
  else if (ct.t === 'private-invite') {
    let inv: Invite | null = null;
    try {
      inv = A.inspectInvite(ct.invite);
    } catch {
      /* expired */
    }
    const forMe = inv && hex(inv.bound) === A.myPool();
    body = mine
      ? '<p class="hint">You offered a private chat.</p>'
      : forMe
        ? `<p>${esc(A.memberName(m.pool))} invited you to a private chat.</p>${btn('Accept', 'accept-private', `data-msg="${m.id}"`)}`
        : `<p class="hint">${esc(A.memberName(m.pool))} offered someone a private chat.</p>`;
  }
  const who = c.kind === 2 && !mine ? `<span class="who-name">${esc(A.memberName(m.pool))}</span>` : '';
  return `<div class="msg ${mine ? 'mine' : ''}">${who}${body}<span class="meta">${clock(m.ts)} ${mine ? statusMark(m) : ''}</span></div>`;
}

export function conversation(c: Conv): string {
  const online = A.convOnline(c);
  const left = c.left.includes(A.myPool());
  let lastDay = '';
  const rows = (app.msgs.get(c.id) ?? [])
    .filter(A.isVisible)
    .map((m) => {
      const d = dayLabel(m.ts);
      const sep = d !== lastDay ? `<div class="day">${d}</div>` : '';
      lastDay = d;
      return sep + messageRow(c, m);
    })
    .join('');
  const own = new Set(A.ownTickets().map((t) => hex(t.hub)));
  const via = online ? `${presenceText(c)} · via ${[...new Set(A.convHubs(c).map((h) => (own.has(h.key) ? 'your hub' : 'their hub')))].join(', ')}` : 'No hub online';
  const sending = [...app.uploads.values()]
    .filter((u) => u.conv === c.id)
    .map((u) => `<div class="msg mine sending"><p>${esc(u.name)}</p><progress max="${u.total || 1}" value="${u.done}"></progress><span class="meta">Sending…</span></div>`)
    .join('');
  const callable = online && !left ? '' : 'disabled';
  return frame({
    title: A.convTitle(c),
    head: `${convIcon(c, 32)}<span class="bar-text"><b>${esc(A.convTitle(c))}</b><span class="sub">${esc(via)}</span></span>`,
    tools: `<button type="button" class="icon" title="Voice call" aria-label="Voice call" data-action="call" data-video="0" ${callable}>${ICONS.phone}</button><button type="button" class="icon" title="Video call" aria-label="Video call" data-action="call" data-video="1" ${callable}>${ICONS.video}</button><button type="button" class="icon" title="Details" aria-label="Details" data-action="go" data-go="info">${ICONS.info}</button>`,
    body: `<div id="messages" class="messages">${rows || sending ? rows + sending : '<p class="hint center">No messages yet.</p>'}</div>`,
    bottom: true,
    footer: left
      ? '<p class="hint">You left this channel.</p>'
      : `<form class="composer" data-action="send"><button type="button" class="icon" data-action="attach" title="Attach a file" aria-label="Attach a file">${ICONS.attach}</button><textarea id="compose" rows="1" placeholder="Message" aria-label="Message"></textarea><button class="primary" type="submit">Send</button></form>`,
  });
}


export function info(id: string): string {
  const c = app.convs.get(id);
  if (!c) return home();
  const rr = checkRow('Send read receipts', 'toggle-rr', !!c.readReceipts);
  if (c.kind === 1) {
    const ct = app.contacts.get(c.peer!);
    const sharing = A.ownedHubs().length && ct ? checkRow(`Let ${esc(ct.name)} use my hub`, 'share-hub', !!ct.shareHub, 'Your hub can’t read their conversations, but it sees when they’re active and who they talk with.') : '';
    return frame({
      title: 'Contact',
      // C3: changes save as they're made; deleting asks first.
      body: `<div class="who">${sigil(c.peer!, 64)}${hashRows(c.peer!)}</div><label>Name (only you see it)<input id="rename" data-action="rename" value="${esc(ct?.name ?? '')}" autocomplete="off"></label>${rr}${sharing}`,
      footer: btn('Delete contact', 'delete-contact', '', 'danger'),
    });
  }
  const members = memberOrder(c.members, A.myPool(), A.memberName)
    .map((p) => `<li class="row">${sigil(p, 32)}<span class="row-text"><span>${esc(A.memberName(p))}</span>${c.left.includes(p) ? '<span class="sub">left</span>' : ''}</span>${p !== A.myPool() && !app.contacts.has(p) && !c.left.includes(p) ? btn('Private chat', 'private', `data-pool="${p}"`) : ''}</li>`)
    .join('');
  return frame({
    title: 'Channel',
    // C4: the name is the channel's, for every member; any member may change it.
    body: `<label>Name<input id="rename" data-action="rename" value="${esc(c.name ?? '')}" autocomplete="off"></label><h2>Members</h2><ul class="list">${members}</ul>${rr}`,
    footer: btn('Leave channel', 'leave', '', 'danger'),
  });
}

export function newChannel(): string {
  const opts = [...app.contacts.values()]
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((c) => `<label class="row check"><input type="checkbox" name="member" value="${c.pool}">${sigil(c.pool, 32)}<span>${esc(c.name)}</span></label>`)
    .join('');
  return frame({
    title: 'New channel',
    body: `<p class="hint">Members are fixed when you create it. People can leave, but nobody can be added later.</p><div class="list">${opts}</div><label>Name<input id="chname"></label>`,
    footer: btn('Create channel', 'make-channel', '', 'primary'),
  });
}

/// The call, full screen; `top` (the notices) shows over it.
export function callView(top = ''): string {
  const call = app.call!;
  const vids = [...call.remote.keys()].map((id) => `<video autoplay playsinline data-stream="${id}"></video>`).join('');
  return `<div class="call">${top}<div class="videos"><video autoplay playsinline muted data-stream="local" class="self"></video>${vids || '<p class="hint">Waiting for others to join…</p>'}</div>
    <div class="call-bar"><span>${call.participants.length} in call · ${call.direct ? 'direct' : 'via hub'} · <span class="lock">encrypted</span></span><button type="button" class="danger" data-action="hangup">Hang up</button></div></div>`;
}

/// Puts the call's streams into their video elements after each render.
export function attachMedia(): void {
  const call = app.call;
  if (!call) return;
  for (const v of document.querySelectorAll<HTMLVideoElement>('video[data-stream]')) {
    const s = v.dataset.stream === 'local' ? call.local : call.remote.get(v.dataset.stream!);
    if (s && v.srcObject !== s) v.srcObject = s;
  }
}

export const convActions: Record<string, Action> = {
  open: ({ d }) => push({ t: 'conv', id: d.conv! }),
  send: ({ e, s }) => {
    e.preventDefault();
    const text = val('compose').trim();
    if (!text || s.t !== 'conv') return;
    // Nobody in the conversation has a hub: say what's missing (P5).
    if (!A.convTickets(app.convs.get(s.id)!).length) return push({ t: 'hubs' });
    (document.getElementById('compose') as HTMLTextAreaElement).value = '';
    return guarded(() => A.send(s.id, { t: 'text', text }));
  },
  // The file input lives outside the rendered page (ui/app.ts), so a render while the picker is
  // open can't lose the chosen file.
  attach: () => document.getElementById('file')?.click(),
  download: ({ d }) => guarded(() => A.blobUrl(d.conv!, unhex(d.hash!), d.mime!, d.fkey ? unhex(d.fkey) : undefined)),
  // Fires on change (the field loses focus, or Enter): saved as typed.
  rename: ({ s }) =>
    guarded(async () => {
      if (s.t !== 'info') return;
      const c = app.convs.get(s.conv);
      if (!c || !val('rename').trim()) return;
      if (c.kind === 1) await A.renameContact(c.peer!, val('rename'));
      else await A.renameChannel(c.id, val('rename'));
    }),
  'delete-contact': ({ s }) => {
    const c = s.t === 'info' ? app.convs.get(s.conv) : undefined;
    if (!c?.peer) return;
    const name = A.convTitle(c);
    A.ask(
      `Delete ${name}? Your conversation with them and its attachments are erased on all your devices, and they can’t reach you unless you exchange a new invite. Channels you share stay.`,
      'Delete',
      async () => {
        await A.deleteContact(c.peer!);
        reset();
        A.notify(`${name} was deleted.`);
      },
      'danger',
    );
  },
  'toggle-rr': ({ el, s }) => (s.t === 'info' ? A.setReadReceipts(s.conv, (el as HTMLInputElement).checked) : undefined),
  'share-hub': ({ el, s }) => {
    const peer = s.t === 'info' ? app.convs.get(s.conv)?.peer : undefined;
    return peer ? guarded(() => A.setShareHub(peer, (el as HTMLInputElement).checked)) : undefined;
  },
  // C4: once left, the channel is gone from the list (and every own device).
  leave: ({ s }) => {
    if (s.t !== 'info') return;
    A.ask(
      'Leave this channel? It disappears from your list, and you can’t come back.',
      'Leave',
      async () => {
        await A.leaveChannel(s.conv);
        reset();
      },
      'danger',
    );
  },
  private: ({ d, s }) =>
    guarded(async () => {
      if (s.t !== 'info') return;
      await A.offerPrivateChat(s.conv, d.pool!);
      A.notify('Private chat offered.');
    }),
  'accept-private': ({ d }) =>
    guarded(async () => {
      const msg = [...app.msgs.values()].flat().find((m) => m.id === d.msg);
      if (!msg) return;
      const ct = A.contentOf(msg);
      if (ct.t !== 'private-invite') return;
      await A.acceptContactInvite(A.inspectInvite(ct.invite), A.memberName(msg.pool));
      A.notify('Private chat ready.');
    }),
  'make-channel': ({ s }) =>
    guarded(async () => {
      const members = [...document.querySelectorAll<HTMLInputElement>('input[name=member]:checked')].map((x) => x.value);
      if (members.length < MIN_CHANNEL_CONTACTS) throw new Error('Choose at least one contact.');
      try {
        swap(s, { t: 'conv', id: await A.createChannel(members, val('chname')) });
      } catch (err) {
        if ((err as Error).message !== 'needs-hub') throw err;
        swap(s, { t: 'hubs' });
      }
    }),
  call: ({ d, s }) => (s.t === 'conv' ? guarded(() => A.startCall(s.id, d.video === '1')) : undefined),
  'join-call': ({ d, s }) => {
    if (s.t !== 'conv' || s.id !== d.conv) push({ t: 'conv', id: d.conv! });
    return guarded(() => A.startCall(d.conv!, d.video === '1'));
  },
  'dismiss-call': ({ d }) => {
    app.incomingCalls.delete(d.conv!);
    A.changed();
  },
  hangup: () => A.endCall(),
};
