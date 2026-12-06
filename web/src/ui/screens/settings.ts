// SPDX-License-Identifier: AGPL-3.0-only
// Module ui/screens/settings — settings (ST1–ST5), the recovery code (RC1), hubs (HB1) and
// settling a dispute (RS1).

import * as A from '../../domain/api.ts';
import { app } from '../../domain/state.ts';
import { deviceLockAvailable, newRecoveryCode } from '../../crypto/keys.ts';
import { sameCode } from '../../domain/rules.ts';
import { hex, unhex } from '../../lib/bytes.ts';
import { esc, plural, utcStamp } from '../../lib/format.ts';
import type { Ticket } from '../../proto/link.ts';
import { btn, checkRow, navRow, val } from '../dom.ts';
import { HUB_NEEDED, frame } from '../frame.ts';
import { close, push, swap } from '../nav.ts';
import { type Action, guarded, hashRows, sigil } from '../parts.ts';

const RELEASES = 'releases/latest';
export const settingsState = { lockAvailable: false };
void deviceLockAvailable().then((ok) => {
  settingsState.lockAvailable = ok;
  A.changed();
});

export function settings(): string {
  const st = A.myState();
  const devs = st?.keys.filter((k) => k.role === A.Role.Device).length ?? 1;
  const hubs = A.ownTickets().length;
  const weeks = app.fetchSettings.weeks;
  const lock = settingsState.lockAvailable ? `Device lock ${A.lockKind() === 'device' ? 'on' : 'off'} · ` : '';
  return frame({
    title: 'Options',
    body: `<nav class="list">
      ${navRow('Profile', 'profile', esc(app.profile.name || 'No display name'))}
      ${navRow('Security', 'security', `${lock}Recovery code ${st?.recovery ? 'set' : 'not set'}`)}
      ${navRow('Devices', 'devices', plural(devs, 'device'))}
      ${navRow('Sync preferences', 'prefs', `Recent conversations: ${weeks ? plural(weeks, 'week') : 'everything'}`)}
      ${navRow('Hubs', 'hubs', hubs ? plural(hubs, 'hub') : 'None')}
      <button type="button" class="row nav danger" data-action="sign-out"><span class="row-text"><span>Sign out</span><span class="sub">Remove this device from your identity and erase it</span></span></button>
    </nav>`,
  });
}

export const profile = (): string =>
  frame({
    title: 'Profile',
    body: `<p class="label">Identity metadata:</p><div class="who">${sigil(A.myPool(), 64)}${hashRows(A.myPool())}</div><label>Display name<input id="dname" value="${esc(app.profile.name)}"></label>`,
    footer: btn('Save', 'save-name', '', 'primary'),
  });

export function security(): string {
  const st = A.myState()!;
  const lock = settingsState.lockAvailable ? checkRow('Lock with this device’s unlock', 'device-lock', A.lockKind() === 'device', 'Face ID, fingerprint or screen lock, when saymore opens and after a minute away') : '';
  return frame({
    title: 'Security',
    body: `${lock}<p class="row">Recovery code: <b>${st.recovery ? 'set' : 'not set'}</b></p>`,
    footer: btn(st.recovery ? 'Regenerate recovery code' : 'Generate recovery code', 'recovery', '', st.recovery ? '' : 'primary'),
  });
}

export const recovery = (code: string, replacing: boolean): string =>
  frame({
    title: 'Recovery code',
    body: `${replacing ? '<p class="note">Your current recovery code stops working once you save this one.</p>' : ''}
      <p>It settles disagreements between your devices, for example if a stolen device fights back. Write it down and keep it somewhere safe; it isn’t stored anywhere.</p>
      <p class="code">${esc(code)}</p><label>Type it again to confirm<input id="rconfirm" autocomplete="off"></label>`,
    footer: btn('I’ve saved it', 'confirm-recovery', '', 'primary'),
  });

export function devices(): string {
  const st = A.myState()!;
  const devs = st.keys.filter((k) => k.role === A.Role.Device);
  const rows = devs
    .map((k) => {
      const h = hex(k.key);
      const mine = A.eq(k.key, A.myPub());
      // A state is a label (a pill, not a button), in the same column as the Suspend buttons.
      const end = mine ? '<span class="end"><span class="tag">This device</span></span>' : A.isSuspended(st, k.key) ? '<span class="end"><span class="tag warn">Suspended</span></span>' : btn('Suspend', 'suspend', `data-key="${h}"`, 'danger end');
      // ST4: when it was added (date, time, UTC), then which device.
      return `<li class="row"><span class="row-text"><code class="date">${utcStamp(k.added)}</code><span>${esc(app.deviceNames[h] ?? `Device ${h.slice(0, 4)}`)}</span></span>${end}</li>`;
    })
    .join('');
  const others = devs.some((k) => !A.eq(k.key, A.myPub()) && !A.isSuspended(st, k.key));
  return frame({
    title: 'Devices',
    body: `<ul class="list bullets">${rows}</ul>${others ? `<p class="hint">${SUSPEND_NOTE}</p>` : ''}`,
    footer: `${btn('Link a new device', 'link-device', '', 'primary')}${devs.length > 1 ? btn('Sync with another device', 'sync') : ''}`,
  });
}
const SUSPEND_NOTE = 'When you suspend a lost or stolen device, it can no longer send or receive messages as you. It is automatically removed after 7 days, unless you contest the suspension with a recovery code within that period.';

export function prefs(): string {
  const f = app.fetchSettings;
  const opts = ([[1, '1 week'], [2, '2 weeks'], [4, '4 weeks'], [0, 'Everything']] as const).map(([v, l]) => `<option value="${v}" ${f.weeks === v ? 'selected' : ''}>${l}</option>`).join('');
  return frame({
    title: 'Sync preferences',
    body: `<label>Sync recent conversations up to:<select id="fweeks" data-action="fetch-weeks">${opts}</select></label>${checkRow('Limit data transferred on low-bandwidth connections', 'fetch-limit', f.limit)}`,
  });
}

/// HB1: every hub this identity can use, in the order added; one in use at a time (D42).
export function hubs(): string {
  const inUse = A.ownHubOrder();
  const offered = A.offeredHubs().filter((o) => !inUse.some((t) => A.eq(t.hub, o.ticket.hub)));
  const row = (t: Ticket, from: string | undefined, on: boolean): string => {
    const k = hex(t.hub);
    const adm = app.hubAdmin.get(k);
    const s = A.hubState(k);
    const status = !on ? 'not used' : k === app.primaryHub ? (s === 'open' ? 'in use' : 'connecting') : 'standby';
    const head = `<p><b>${from ? `Shared by ${esc(A.memberName(from))}` : 'Your hub'}</b> <span class="dot ${on && s === 'open' ? 'on' : ''}"></span> ${status}</p><p class="sub">${esc(t.rec.addrs.join(', '))} · port ${t.rec.port}</p>`;
    if (from) return `<li class="hub">${head}${checkRow('Use this hub', 'use-hub', on, `${esc(A.memberName(from))} can’t read your conversations, but their hub sees when you’re active and who you talk with.`, `data-key="${k}"`)}</li>`;
    const last = adm?.last_external ? `confirmed reachable ${Math.round((Date.now() - Number(adm.last_external)) / 60000)} min ago` : 'not yet confirmed from another network';
    return `<li class="hub">${head}
      ${adm ? `<p class="sub">v${esc(adm.version ?? '')} · ${last} · ${(Number(adm.usage_bytes ?? 0) / 1e6).toFixed(1)} MB · calls up to ${esc(adm.call_cap ?? '?')}</p><label>Keep history (days, 0 = forever)<input id="ret-${k}" value="${esc(adm.retention_days || '0')}"></label>` : ''}
      <div class="pair-row">${adm ? btn('Save', 'hub-save', `data-key="${k}"`) : s === 'open' ? btn('Details', 'hub-admin', `data-key="${k}"`) : ''}${btn('Remove', 'hub-remove', `data-key="${k}"`, 'danger')}</div></li>`;
  };
  const rows = [...inUse.map((t) => row(t, A.sharedBy(hex(t.hub)), true)), ...offered.map((o) => row(o.ticket, o.from, false))].join('');
  // HB1: someone with their own hub sees it and nothing about installing one; everyone else,
  // shared hubs or not, gets the full explanation and the download.
  const owns = A.ownedHubs().length > 0;
  const install = `<p>${HUB_NEEDED}</p>
      <h2>Install a hub</h2>
      <p>On the Linux computer, unpack the download, then run:</p>
      <pre class="cmds">sudo ./install.sh
sudo -u saymore-hub saymore-hub pair</pre>
      <p>Scan the code it prints with saymore’s camera button, or open the link it prints.</p>`;
  return frame({
    title: 'Hubs',
    body: `${rows ? `<ul class="list">${rows}</ul>` : ''}${owns ? '' : install}`,
    footer: owns ? '' : `<a class="button primary" href="${RELEASES}/saymore-hub-x86_64-linux.tar.gz" download>Download for x86-64</a><a class="button" href="${RELEASES}/saymore-hub-aarch64-linux.tar.gz" download>Download for ARM64</a>`,
  });
}

export function resolve(): string {
  const st = A.myState()!;
  const parties = new Set<string>();
  for (const s of st.suspensions.filter((x) => x.contested)) parties.add(hex(s.by)).add(hex(s.target));
  const opts = [...parties]
    .map((k) => `<label class="row check"><input type="checkbox" name="rm" value="${k}"><span>${k === hex(A.myPub()) ? 'This device' : esc(app.deviceNames[k] ?? `Device ${k.slice(0, 4)}`)}</span></label>`)
    .join('');
  return frame({
    title: 'Settle with your recovery code',
    body: `<p>Choose the device(s) to remove.</p><div class="list">${opts}</div><label>Recovery code<input id="rcode" autocomplete="off"></label>`,
    footer: btn('Remove', 'resolve', '', 'danger'),
  });
}


export const settingsActions: Record<string, Action> = {
  'save-name': () =>
    guarded(async () => {
      await A.setDisplayName(val('dname'));
      A.notify('Saved.');
    }),
  'device-lock': ({ el }) => {
    const on = (el as HTMLInputElement).checked;
    return guarded(async () => {
      try {
        await A.setDeviceLock(on);
      } catch (err) {
        if ((err as Error).message === 'no-prf') {
          settingsState.lockAvailable = false;
          throw new Error('This device’s unlock can’t protect saymore’s key, so the device lock isn’t available here.');
        }
        throw new Error(on ? 'The device lock wasn’t turned on.' : 'The device lock is still on.');
      }
    });
  },
  'fetch-weeks': ({ el }) => A.setFetchSettings({ weeks: Number((el as HTMLSelectElement).value) as 0 | 1 | 2 | 4 }),
  'fetch-limit': ({ el }) => A.setFetchSettings({ limit: (el as HTMLInputElement).checked }),
  recovery: () => push({ t: 'recovery', code: newRecoveryCode(), replacing: !!A.myState()?.recovery }),
  'confirm-recovery': ({ s }) =>
    guarded(async () => {
      if (s.t !== 'recovery') return;
      if (!sameCode(val('rconfirm'), s.code)) throw new Error('That doesn’t match. Check what you wrote down.');
      await A.confirmPresence();
      await A.setRecovery(s.code);
      if (s.next === 'link') swap(s, { t: 'sync', mode: 'link' });
      else {
        close(s);
        A.notify('Recovery code saved.');
      }
    }),
  'link-device': () => (A.myState()?.recovery ? push({ t: 'sync', mode: 'link' }) : push({ t: 'recovery', code: newRecoveryCode(), replacing: false, next: 'link' })),
  sync: () => push({ t: 'sync', mode: 'sync' }),
  suspend: ({ d }) => {
    if (!confirm(`Suspend this device? ${SUSPEND_NOTE.replace('When you suspend a lost or stolen device, it', 'It')}`)) return;
    return guarded(() => A.suspendKey(unhex(d.key!)));
  },
  contest: () => guarded(() => A.contestSuspension()),
  resolve: ({ s }) =>
    guarded(async () => {
      const rm = [...document.querySelectorAll<HTMLInputElement>('input[name=rm]:checked')].map((x) => unhex(x.value));
      if (!rm.length) throw new Error('Choose at least one device.');
      await A.resolveDispute(val('rcode'), rm);
      close(s);
    }),
  approve: ({ d }) => guarded(() => A.approveProposal(d.h!)),
  reject: ({ d }) => A.rejectProposal(d.h!),
  'hub-admin': ({ d }) => A.hubAdmin(d.key!),
  'hub-save': ({ d }) => {
    A.hubAdmin(d.key!, { retention_days: val(`ret-${d.key}`) });
    A.notify('Saved.');
  },
  'hub-remove': ({ d }) => {
    if (!confirm('Remove this hub from your identity? Conversations it carried continue only through other hubs.')) return;
    return guarded(() => A.removeHub(unhex(d.key!)));
  },
  'sign-out': () => {
    const others = (A.myState()?.keys ?? []).filter((k) => k.role === A.Role.Device && !A.eq(k.key, A.myPub()) && !A.isSuspended(A.myState()!, k.key)).length;
    const warn = others ? 'This device is removed from your identity and everything on it is erased. Your other devices, contacts and conversations stay. To use saymore here again, link it from another device.' : 'This is your only device: signing out ends your identity. Your contacts and conversations are erased with it and can’t be recovered.';
    if (!confirm(`Sign out? ${warn}`)) return;
    return guarded(() => A.signOut());
  },
  'use-hub': ({ el, d }) => guarded(() => A.setHubUse(d.key!, (el as HTMLInputElement).checked)),
};
