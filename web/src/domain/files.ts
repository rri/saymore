// SPDX-License-Identifier: AGPL-3.0-only
// Module domain/files — attachments (UX C2, D41).
//
// Spec:
// - Up to 100 MB. A file is sealed under its own random key; the hub stores the ciphertext,
//   addressed by its BLAKE3 hash, uploaded in 64 KiB chunks to every hub of the conversation
//   online, then announced in a sealed attachment message carrying the file key.
// - The sender keeps the plaintext locally. A download tries each hub of the conversation in
//   turn, checks the hash of the ciphertext, decrypts, and keeps the plaintext locally.
// - `blobMatches(hash, data)`: whether a plaintext fetched from an own device is that attachment
//   (re-encrypting under its key gives the hashed ciphertext).
// Tests: tests/unit/crypto.test.mjs (file sealing), browser tests.

import { blake3 } from '../core/wasm.ts';
import { openFile, seal, sealFile } from '../crypto/box.ts';
import { type Bytes, concat, eq, hex, unhex, utf8 } from '../lib/bytes.ts';
import type { HubConn } from '../net/hubconn.ts';
import { convHubs, waitFor } from '../net/hubs.ts';
import { handle } from '../net/router.ts';
import type { Frame } from '../proto/frame.ts';
import * as F from '../proto/frames.ts';
import * as db from '../store/db.ts';
import { send } from './convs.ts';
import { app, changed } from './state.ts';

export const MAX_ATTACHMENT = 100 * 1024 * 1024;

/// Photos larger than this (either side) are scaled down before sending, as messengers do.
const MAX_SIDE = 2560;

/// A large still image scaled to fit MAX_SIDE, as JPEG; anything else unchanged.
async function shrink(file: File): Promise<File> {
  if (!/^image\/(jpeg|png|webp)$/.test(file.type) || file.size < 1_500_000 || typeof createImageBitmap !== 'function') return file;
  try {
    const bmp = await createImageBitmap(file);
    const scale = Math.min(1, MAX_SIDE / Math.max(bmp.width, bmp.height));
    if (scale === 1 && file.type === 'image/jpeg') return file;
    const c = new OffscreenCanvas(Math.round(bmp.width * scale), Math.round(bmp.height * scale));
    c.getContext('2d')!.drawImage(bmp, 0, 0, c.width, c.height);
    const blob = await c.convertToBlob({ type: 'image/jpeg', quality: 0.86 });
    return blob.size < file.size ? new File([blob], file.name.replace(/\.\w+$/, '') + '.jpg', { type: 'image/jpeg' }) : file;
  } catch {
    return file;
  }
}

/// Uploads one file to one hub in chunks, reporting progress.
async function upload(h: HubConn, hash: Bytes, data: Bytes, progress: (done: number) => void): Promise<void> {
  for (let off = 0; off < data.length || off === 0; off += F.CHUNK) {
    await h.drain();
    if (!h.send({ t: F.BLOB_PUT, vals: [hash, off, data.length, data.subarray(off, off + F.CHUNK)] })) throw new Error('The connection to the hub closed. Send it again.');
    progress(Math.min(off + F.CHUNK, data.length));
    if (data.length === 0) break;
  }
}

/// UX C2: the file shows at once as on its way, goes to every hub of the conversation in
/// parallel, and its message is sent as soon as one hub has all of it.
export async function sendFile(convId: string, picked: File): Promise<void> {
  const conv = app.convs.get(convId)!;
  const hubs = convHubs(conv);
  if (!hubs.length) throw new Error('No hub for this conversation is online.');
  if (picked.size > MAX_ATTACHMENT) throw new Error('Files can be up to 100 MB.');
  const id = `up-${Date.now()}-${Math.random()}`;
  app.uploads.set(id, { conv: convId, name: picked.name, done: 0, total: picked.size, ts: Date.now() });
  changed();
  try {
    const file = await shrink(picked);
    const plain = new Uint8Array(await file.arrayBuffer());
    // Encrypted under its own key (D41); the hub stores and checks the ciphertext's hash.
    const { key: fileKey, ct: data } = await sealFile(plain);
    const hash = blake3(data);
    await db.put('blobs', hex(hash), new Blob([plain], { type: file.type }));
    const done = new Map<HubConn, number>();
    const report = (): void => {
      const u = app.uploads.get(id);
      if (u) {
        u.total = data.length;
        u.done = Math.max(0, ...done.values());
        changed();
      }
    };
    let sent = false;
    const announce = async (): Promise<void> => {
      if (sent) return;
      sent = true;
      app.uploads.delete(id);
      await send(convId, { t: 'attachment', hash, size: plain.length, mime: file.type || 'application/octet-stream', name: file.name, key: fileKey });
    };
    const results = await Promise.allSettled(
      hubs.map(async (h) => {
        await upload(h, hash, data, (n) => {
          done.set(h, n);
          report();
        });
        await announce();
      }),
    );
    if (!sent) throw (results.find((r) => r.status === 'rejected') as PromiseRejectedResult)?.reason ?? new Error('The file couldn’t be sent.');
  } finally {
    app.uploads.delete(id);
    changed();
  }
}

/// Whether `data`, a file as the user sees it, is the attachment named by `hash` (the hash of
/// its ciphertext): encrypting it again under its key gives the same bytes.
export async function blobMatches(hash: Bytes, data: Bytes): Promise<boolean> {
  if (hex(blake3(data)) === hex(hash)) return true;
  for (const list of app.msgs.values())
    for (const m of list) {
      const c = m.plain;
      if (c?.t === 'attachment' && c.key && eq(c.hash, hash)) {
        const { ct } = await seal(c.key, data, utf8('saymore/file/1'), new Uint8Array(12));
        return hex(blake3(ct)) === hex(hash);
      }
    }
  return false;
}

const downloads = new Map<string, { parts: Bytes[]; got: number; total: number; mime: string; fileKey?: Bytes; resolve: (u: string) => void; reject: (e: Error) => void; hub: HubConn }>();

/// Fetches an attachment from a hub, checks its BLAKE3 hash, and returns an object URL.
export async function blobUrl(convId: string, hash: Bytes, mime: string, fileKey?: Bytes): Promise<string> {
  const key = hex(hash);
  const known = app.blobUrls.get(key);
  if (known) return known;
  const local = await db.get<Blob>('blobs', key);
  if (local) {
    const u = URL.createObjectURL(local);
    app.blobUrls.set(key, u);
    return u;
  }
  const conv = app.convs.get(convId)!;
  const hubs = convHubs(conv);
  if (!hubs.length) throw new Error('No hub for this conversation is online.');
  let lastErr: Error | null = null;
  // Try each hub in turn: an attachment may be on only some of them.
  for (const hub of hubs) {
    try {
      return await new Promise<string>((resolve, reject) => {
        downloads.set(key, { parts: [], got: 0, total: 0, mime, fileKey, resolve, reject, hub });
        const err = waitFor(hub, [F.ERROR], 15_000);
        err.then((f) => reject(new Error(new TextDecoder().decode(f.vals[1] as Bytes)))).catch(() => undefined);
        hub.send({ t: F.BLOB_GET, vals: [hash, 0] });
      });
    } catch (e) {
      downloads.delete(key);
      lastErr = e as Error;
    }
  }
  throw lastErr ?? new Error('No hub has this attachment.');
}

function onBlobData(f: Frame): void {
  const key = hex(f.vals[0] as Bytes);
  const d = downloads.get(key);
  const data = f.vals[3] as Bytes;
  if (!d || data.length === 0) return;
  d.parts.push(data);
  d.got += data.length;
  d.total = f.vals[2] as number;
  app.transfers.set(key, { done: d.got, total: d.total });
  changed();
  if (d.got < d.total) {
    d.hub.send({ t: F.BLOB_GET, vals: [unhex(key), d.got] });
    return;
  }
  downloads.delete(key);
  app.transfers.delete(key);
  const all = concat(...d.parts);
  if (hex(blake3(all)) !== key) {
    d.reject(new Error('The attachment doesn’t match its hash.'));
    return;
  }
  void (async () => {
    let plain = all;
    if (d.fileKey) {
      try {
        plain = await openFile(d.fileKey, all);
      } catch {
        d.reject(new Error('The attachment couldn’t be decrypted.'));
        return;
      }
    }
    const blob = new Blob([plain as Uint8Array<ArrayBuffer>], { type: d.mime });
    void db.put('blobs', key, blob);
    const u = URL.createObjectURL(blob);
    app.blobUrls.set(key, u);
    d.resolve(u);
    changed();
  })();
}

handle(F.BLOB_DATA, (_c, f) => onBlobData(f));
