// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/signals — short-lived signals between devices through a hub (calls, presence).
//
// Spec (D46, THREAT T3):
// - A signal is `kind` and a JSON body about one conversation, sealed under the conversation key
//   with the conversation, sender device and recipient device as associated data:
//   SIGNAL payload = conv[32] ‖ key id[16] ‖ nonce[12] ‖ ciphertext. The hub routes it to the
//   recipient device's session and can neither read nor change it.
// - Received signals are opened, checked to come from a member pool of that conversation, and
//   handed to the handler registered for their kind; anything else is dropped.
// Tests: tests/e2e/flow.spec.mjs (calls), tests/e2e/spec.spec.mjs (presence).

import { type Bytes, concat, fromUtf8, hex, unhex, utf8 } from '../lib/bytes.ts';
import type { HubConn } from '../net/hubconn.ts';
import { handle } from '../net/router.ts';
import * as F from '../proto/frames.ts';
import { myPub } from './identity.ts';
import { openBytes, sealBytes } from './keyring.ts';
import { type Conv, app } from './state.ts';

export type SignalBody = { conv: string; [k: string]: unknown };
export type SignalHandler = (c: HubConn, from: Bytes, fromPool: string, conv: Conv, body: SignalBody) => void | Promise<void>;
const kinds = new Map<string, SignalHandler>();
export const onSignal = (kind: string, fn: SignalHandler): void => void kinds.set(kind, fn);

export function sendSignal(hub: HubConn, to: Bytes, kind: string, body: SignalBody): void {
  const conv = app.convs.get(body.conv);
  if (!conv) return;
  const cid = unhex(conv.id);
  void sealBytes(conv, utf8(`${kind}:${JSON.stringify(body)}`), concat(cid, myPub(), to))
    .then(({ kid, nonce, ct }) => hub.send({ t: F.SIGNAL, vals: [to, concat(cid, kid, nonce, ct)] }))
    .catch((e) => console.warn('signal:', e));
}

handle(F.SIGNAL_FROM, async (c, f) => {
  const from = f.vals[0] as Bytes;
  const fromPool = hex(f.vals[1] as Bytes);
  const sealed = f.vals[2] as Bytes;
  if (!(sealed instanceof Uint8Array) || sealed.length < 32 + 16 + 12 + 16) return;
  const conv = app.convs.get(hex(sealed.subarray(0, 32)));
  if (!conv || !conv.members.includes(fromPool)) return;
  const data = await openBytes(conv, sealed.subarray(32, 48), sealed.subarray(48, 60), sealed.subarray(60), concat(sealed.subarray(0, 32), from, myPub()));
  if (!data) return;
  let text: string;
  let body: SignalBody;
  try {
    text = fromUtf8(data);
    body = JSON.parse(text.slice(text.indexOf(':') + 1));
  } catch {
    return;
  }
  if (body?.conv !== conv.id) return;
  await kinds.get(text.slice(0, text.indexOf(':')))?.(c, from, fromPool, conv, body);
});
