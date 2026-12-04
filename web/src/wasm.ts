// SPDX-License-Identifier: AGPL-3.0-only
// TypeScript bindings to embedded saymore-wasm (Ed25519, X25519, ChaCha20-Poly1305, BLAKE3, Quorum/Grace)

declare const __SAYMORE_WASM_B64__: string;

interface WasmExports {
  memory: WebAssembly.Memory;
  wasm_scratch_ptr(): number;
  wasm_scratch_cap(): number;
  wasm_blake3(inOff: number, inLen: number, outOff: number): number;
  wasm_ed25519_pubkey(seedOff: number, outOff: number): number;
  wasm_ed25519_sign(seedOff: number, msgOff: number, msgLen: number, sigOutOff: number): number;
  wasm_ed25519_verify(pubOff: number, msgOff: number, msgLen: number, sigOff: number): number;
  wasm_x25519_pubkey(secOff: number, outOff: number): number;
  wasm_ecdh_derive(
    secOff: number,
    pubOff: number,
    ctxOff: number,
    ctxLen: number,
    outOff: number
  ): number;
  wasm_aead_seal(
    keyOff: number,
    nonceOff: number,
    aadOff: number,
    aadLen: number,
    bufOff: number,
    bufLen: number,
    tagOutOff: number
  ): number;
  wasm_aead_open(
    keyOff: number,
    nonceOff: number,
    aadOff: number,
    aadLen: number,
    bufOff: number,
    bufLen: number,
    tagOff: number
  ): number;
  wasm_quorum_required(activeCount: number): number;
  wasm_is_key_accepted(
    inActive: number,
    hasOmitted: number,
    omittedMs: bigint,
    nowMs: bigint
  ): number;
}

let wasm: WasmExports | null = null;
let scratchPtr = 0;
let scratchCap = 0;

export function initWasmSync(): void {
  if (wasm) return;
  const binStr = atob(__SAYMORE_WASM_B64__);
  const bytes = new Uint8Array(binStr.length);
  for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
  const mod = new WebAssembly.Module(bytes);
  const instance = new WebAssembly.Instance(mod, {});
  wasm = instance.exports as unknown as WasmExports;
  scratchPtr = wasm.wasm_scratch_ptr();
  scratchCap = wasm.wasm_scratch_cap();
}

export async function initWasm(): Promise<void> {
  if (wasm) return;
  try {
    initWasmSync();
  } catch {
    const binStr = atob(__SAYMORE_WASM_B64__);
    const bytes = new Uint8Array(binStr.length);
    for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
    const { instance } = await WebAssembly.instantiate(bytes, {});
    wasm = instance.exports as unknown as WasmExports;
    scratchPtr = wasm.wasm_scratch_ptr();
    scratchCap = wasm.wasm_scratch_cap();
  }
}

function scratchView(): Uint8Array {
  if (!wasm) throw new Error('saymore-wasm not initialized');
  return new Uint8Array(wasm.memory.buffer, scratchPtr, scratchCap);
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    return new Uint8Array(0);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToB64(bytes: Uint8Array): string {
  let bin = '';
  const step = 8192;
  for (let i = 0; i < bytes.length; i += step) {
    bin += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(bin);
}

export function b64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function wasmBlake3(data: Uint8Array): Uint8Array {
  if (!wasm) throw new Error('WASM uninitialized');
  // Hash in chunks if > 65536, otherwise single call; for > 65536 hash sequential block list
  const maxSlice = 66000;
  if (data.length <= maxSlice) {
    const mem = scratchView();
    mem.set(data, 64);
    wasm.wasm_blake3(64, data.length, 0);
    return mem.slice(0, 32);
  }
  // Hash concatenation of 64 KiB chunk BLAKE3 digests for multi-chunk blobs
  const parts = new Uint8Array(Math.ceil(data.length / 65536) * 32);
  let idx = 0;
  for (let off = 0; off < data.length; off += 65536) {
    const sub = data.subarray(off, Math.min(off + 65536, data.length));
    const mem = scratchView();
    mem.set(sub, 64);
    wasm.wasm_blake3(64, sub.length, 0);
    parts.set(mem.subarray(0, 32), idx * 32);
    idx++;
  }
  return wasmBlake3(parts);
}

export function wasmBlake3Hex(data: Uint8Array): string {
  return bytesToHex(wasmBlake3(data));
}

export function wasmEd25519KeypairFromSeed(seed32: Uint8Array): {
  seedHex: string;
  pubHex: string;
} {
  if (!wasm || seed32.length !== 32) throw new Error('Invalid Ed25519 seed');
  const mem = scratchView();
  mem.set(seed32, 0);
  wasm.wasm_ed25519_pubkey(0, 32);
  const pubHex = bytesToHex(mem.slice(32, 64));
  mem.fill(0, 0, 64);
  return { seedHex: bytesToHex(seed32), pubHex };
}

export function wasmEd25519Sign(seedHex: string, messageUtf8: string): string {
  if (!wasm) throw new Error('WASM uninitialized');
  const seed = hexToBytes(seedHex);
  const msg = new TextEncoder().encode(messageUtf8);
  if (seed.length !== 32 || 128 + msg.length > scratchCap) {
    throw new Error('Invalid sign inputs');
  }
  const mem = scratchView();
  mem.set(seed, 0);
  mem.set(msg, 128);
  wasm.wasm_ed25519_sign(0, 128, msg.length, 32);
  const sigHex = bytesToHex(mem.slice(32, 96));
  mem.fill(0, 0, 96);
  return sigHex;
}

export function wasmEd25519Verify(
  pubHex: string,
  messageUtf8: string,
  sigHex: string
): boolean {
  if (!wasm) return false;
  const pub = hexToBytes(pubHex);
  const sig = hexToBytes(sigHex);
  const msg = new TextEncoder().encode(messageUtf8);
  if (pub.length !== 32 || sig.length !== 64 || 128 + msg.length > scratchCap) {
    return false;
  }
  const mem = scratchView();
  mem.set(pub, 0);
  mem.set(sig, 32);
  mem.set(msg, 128);
  return wasm.wasm_ed25519_verify(0, 128, msg.length, 32) === 1;
}

export function wasmX25519Pubkey(secret32: Uint8Array): string {
  if (!wasm || secret32.length !== 32) throw new Error('Invalid X25519 secret');
  const mem = scratchView();
  mem.set(secret32, 0);
  wasm.wasm_x25519_pubkey(0, 32);
  const pubHex = bytesToHex(mem.slice(32, 64));
  mem.fill(0, 0, 64);
  return pubHex;
}

export function wasmEcdhDeriveKey(
  myX25519SecHex: string,
  peerX25519PubHex: string,
  context: string
): Uint8Array | null {
  if (!wasm) return null;
  const sec = hexToBytes(myX25519SecHex);
  const pub = hexToBytes(peerX25519PubHex);
  const ctx = new TextEncoder().encode(context);
  if (sec.length !== 32 || pub.length !== 32 || ctx.length > 512) return null;
  const mem = scratchView();
  mem.set(sec, 0);
  mem.set(pub, 32);
  mem.set(ctx, 128);
  const ok = wasm.wasm_ecdh_derive(0, 32, 128, ctx.length, 64);
  const out = ok === 1 ? mem.slice(64, 96) : null;
  mem.fill(0, 0, 96);
  return out;
}

export function wasmAeadSeal(
  key32: Uint8Array,
  aadText: string,
  plaintext: Uint8Array
): Uint8Array {
  if (!wasm || key32.length !== 32 || plaintext.length > 66000) {
    throw new Error('Invalid AEAD seal input');
  }
  const nonce = new Uint8Array(12);
  crypto.getRandomValues(nonce);
  const aad = new TextEncoder().encode(aadText);
  if (aad.length > 256) throw new Error('AAD too long');

  // Layout inside 73,728-byte scratch:
  // [0..32]=key, [32..44]=nonce, [44..60]=tag, [64..320]=aad, [320..320+pt.len]=buf
  const mem = scratchView();
  const endOff = 320 + plaintext.length;
  try {
    mem.set(key32, 0);
    mem.set(nonce, 32);
    mem.set(aad, 64);
    mem.set(plaintext, 320);

    const ok = wasm.wasm_aead_seal(0, 32, 64, aad.length, 320, plaintext.length, 44);
    if (ok !== 1) {
      throw new Error('WASM AEAD seal failed');
    }
    const out = new Uint8Array(12 + plaintext.length + 16);
    out.set(nonce, 0);
    out.set(mem.subarray(320, endOff), 12);
    out.set(mem.subarray(44, 60), 12 + plaintext.length);
    return out;
  } finally {
    mem.fill(0, 0, endOff);
  }
}

export function wasmAeadOpen(
  key32: Uint8Array,
  aadText: string,
  sealed: Uint8Array
): Uint8Array | null {
  if (!wasm || key32.length !== 32 || sealed.length < 28 || sealed.length > 66028) {
    return null;
  }
  const aad = new TextEncoder().encode(aadText);
  if (aad.length > 256) return null;
  const ctLen = sealed.length - 28;
  const endOff = 320 + ctLen;

  const mem = scratchView();
  try {
    mem.set(key32, 0);
    mem.set(sealed.subarray(0, 12), 32);
    mem.set(sealed.subarray(12 + ctLen, 28 + ctLen), 44);
    mem.set(aad, 64);
    mem.set(sealed.subarray(12, 12 + ctLen), 320);

    const ok = wasm.wasm_aead_open(0, 32, 64, aad.length, 320, ctLen, 44);
    return ok === 1 ? mem.slice(320, endOff) : null;
  } finally {
    mem.fill(0, 0, endOff);
  }
}

export function wasmQuorumRequired(activeCount: number): number {
  return wasm ? wasm.wasm_quorum_required(activeCount) : Math.min(Math.floor(activeCount / 2) + 1, 3);
}

export function wasmIsKeyAccepted(
  inActive: boolean,
  omittedAtMs: number | null,
  nowMs: number
): boolean {
  if (!wasm) {
    if (inActive) return true;
    return omittedAtMs !== null && nowMs - omittedAtMs < 3600_000;
  }
  return (
    wasm.wasm_is_key_accepted(
      inActive ? 1 : 0,
      omittedAtMs !== null ? 1 : 0,
      BigInt(Math.max(0, Math.floor(omittedAtMs ?? 0))),
      BigInt(Math.max(0, Math.floor(nowMs)))
    ) === 1
  );
}
