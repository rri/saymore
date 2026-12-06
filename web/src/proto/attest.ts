// SPDX-License-Identifier: AGPL-3.0-only
// Module proto/attest — the first frame of every session (SPECIFICATION §4).
//
// Spec: Attest = key[32] pool[32] peer[32] local_fp[32] remote_fp[32] nonce[16] ts:u64 sig[64]
// under TAG_ATTEST; the signer binds its own DTLS fingerprint and the peer's to its key. The core
// checks it (`checkAttest`): both fingerprints match the session and |ts − now| ≤ 10 minutes.
// Tests: tests/unit/wire.test.mjs.

import type { Bytes } from '../lib/bytes.ts';
import { Reader, Writer } from '../lib/codec.ts';

export const TAG_ATTEST = 'saymore/attest/1';

export interface Attest {
  key: Bytes;
  pool: Bytes;
  peer: Bytes;
  localFp: Bytes;
  remoteFp: Bytes;
  nonce: Bytes;
  ts: number;
}
export const attestBody = (a: Attest): Bytes => new Writer().fixed(a.key).fixed(a.pool).fixed(a.peer).fixed(a.localFp).fixed(a.remoteFp).fixed(a.nonce).u64(a.ts).finish();
export function decodeAttest(buf: Bytes): Attest & { sig: Bytes } {
  const r = new Reader(buf);
  const a = { key: r.fixed(32), pool: r.fixed(32), peer: r.fixed(32), localFp: r.fixed(32), remoteFp: r.fixed(32), nonce: r.fixed(16), ts: r.u64(), sig: r.fixed(64) };
  r.end();
  return a;
}
