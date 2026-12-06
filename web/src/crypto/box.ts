// SPDX-License-Identifier: AGPL-3.0-only
// Module crypto/box — the end-to-end encryption primitives (D41). Pure: no app state.
// Tests: tests/unit/crypto.test.mjs.
// End-to-end encryption (D41): what hubs store is ciphertext.
//
// - Each device has an X25519 "device box" key and publishes its public half in the pool log.
// - Each pool has an X25519 "pool box" key, shared by its devices: published in the pool log,
//   its private half wrapped for each device's box key (and carried by a fetch). It changes
//   when a device is suspended, so a lost device can't read what's sent afterwards.
// - A 1:1 conversation's key is agreed from the two pools' current box keys (both sides
//   derive it; nothing is sent). A channel's key is random, sent wrapped to each member pool's
//   box key in a `keys` message, and replaced when a member leaves or changes its box key.
// - Content is sealed with AES-256-GCM under the conversation key, with the message envelope
//   as associated data; attachments under their own random key, carried in the sealed content.
//
// Plain WebCrypto: X25519, HKDF-SHA-256 and AES-GCM.

import { blake3Tagged } from '../core/wasm.ts';
import { type Bytes, compare as compareBytes, concat } from '../lib/bytes.ts';

const subtle = (): SubtleCrypto => globalThis.crypto.subtle;
const buf = (b: Bytes): ArrayBuffer => b.slice().buffer as ArrayBuffer;
const enc = (s: string): Bytes => new TextEncoder().encode(s);
const PKCS8_X25519 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);

export interface BoxPair {
  pub: Bytes;
  priv: Bytes;
}

export async function newBox(): Promise<BoxPair> {
  const k = (await subtle().generateKey({ name: 'X25519' }, true, ['deriveBits'])) as CryptoKeyPair;
  const pub = new Uint8Array(await subtle().exportKey('raw', k.publicKey));
  const p8 = new Uint8Array(await subtle().exportKey('pkcs8', k.privateKey));
  return { pub, priv: p8.slice(p8.length - 32) };
}

/// X25519 between a private key and a public key.
export async function dh(priv: Bytes, pub: Bytes): Promise<Bytes> {
  const sk = await subtle().importKey('pkcs8', buf(concat(PKCS8_X25519, priv)), { name: 'X25519' }, false, ['deriveBits']);
  const pk = await subtle().importKey('raw', buf(pub), { name: 'X25519' }, false, []);
  return new Uint8Array(await subtle().deriveBits({ name: 'X25519', public: pk }, sk, 256));
}

async function hkdf(ikm: Bytes, salt: Bytes, info: Bytes, bytes: number): Promise<Bytes> {
  const k = await subtle().importKey('raw', buf(ikm), 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await subtle().deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: buf(salt), info: buf(info) }, k, bytes * 8));
}

async function aes(key: Bytes, use: 'encrypt' | 'decrypt'): Promise<CryptoKey> {
  return subtle().importKey('raw', buf(key), 'AES-GCM', false, [use]);
}

export async function seal(key: Bytes, plain: Bytes, ad: Bytes, nonce = crypto.getRandomValues(new Uint8Array(12))): Promise<{ nonce: Bytes; ct: Bytes }> {
  const ct = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv: buf(nonce), additionalData: buf(ad) }, await aes(key, 'encrypt'), buf(plain)));
  return { nonce, ct };
}

/// Opens sealed data; throws if the key is wrong or the data was changed.
export async function open(key: Bytes, nonce: Bytes, ct: Bytes, ad: Bytes): Promise<Bytes> {
  return new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv: buf(nonce), additionalData: buf(ad) }, await aes(key, 'decrypt'), buf(ct)));
}

/// A conversation key's 16-byte identifier, carried in each sealed message.
export const keyId = (key: Bytes): Bytes => blake3Tagged('saymore/kid/1', [key]).slice(0, 16);

/// A 1:1 conversation's key (and the pool's own conversation's, with both boxes its own):
/// agreed between the two pools' box keys, bound to the conversation.
export async function pairKey(myPriv: Bytes, myPub: Bytes, theirPub: Bytes, conv: Bytes): Promise<Bytes> {
  const [a, b] = compareBytes(myPub, theirPub) <= 0 ? [myPub, theirPub] : [theirPub, myPub];
  return hkdf(await dh(myPriv, theirPub), conv, concat(enc('saymore/conv/1'), a, b), 32);
}

/// Wraps a 32-byte secret (a pool box key, a channel key) for the holder of `to`'s private
/// half: 48 bytes. `ctx` binds it to its pool or conversation.
export async function wrap(secret: Bytes, ephPriv: Bytes, ephPub: Bytes, to: Bytes, ctx: Bytes): Promise<Bytes> {
  const okm = await hkdf(await dh(ephPriv, to), ctx, concat(enc('saymore/wrap/1'), ephPub, to), 44);
  return (await seal(okm.slice(0, 32), secret, ctx, okm.slice(32))).ct;
}

export async function unwrap(ct: Bytes, myPriv: Bytes, myPub: Bytes, ephPub: Bytes, ctx: Bytes): Promise<Bytes> {
  const okm = await hkdf(await dh(myPriv, ephPub), ctx, concat(enc('saymore/wrap/1'), ephPub, myPub), 44);
  return open(okm.slice(0, 32), okm.slice(32), ct, ctx);
}

/// A file's own key encrypts it before upload; the hub stores and checks the ciphertext.
export async function sealFile(data: Bytes): Promise<{ key: Bytes; ct: Bytes }> {
  const key = crypto.getRandomValues(new Uint8Array(32));
  // One key per file, so a fixed nonce is safe.
  const { ct } = await seal(key, data, enc('saymore/file/1'), new Uint8Array(12));
  return { key, ct };
}

export const openFile = (key: Bytes, ct: Bytes): Promise<Bytes> => open(key, new Uint8Array(12), ct, enc('saymore/file/1'));
