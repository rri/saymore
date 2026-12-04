// SPDX-License-Identifier: AGPL-3.0-only
// Automated security & protocol regression suite verifying fixes for VULN-01 through BUG-08.
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { spawn } from 'node:child_process';

let failures = 0;
function check(name, cond, detail = '') {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? '  ' + detail : ''}`);
  if (!cond) failures++;
}

// Extract Core WASM from compiled saymore_wasm.wasm
const comp = readFileSync('target/wasm32-wasip2/release/saymore_wasm.wasm');
let pos = 8;
let coreWasm;
while (pos < comp.length) {
  const id = comp[pos++];
  let len = 0;
  let shift = 0;
  while (true) {
    const b = comp[pos++];
    len |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
  }
  if (id === 1) {
    coreWasm = comp.subarray(pos, pos + len);
    break;
  }
  pos += len;
}

const { instance } = await WebAssembly.instantiate(coreWasm, {});
const ex = instance.exports;
const ptr = ex.wasm_scratch_ptr();
const cap = ex.wasm_scratch_cap();

// 1. Out-of-bounds WASM linear memory protection
check('WASM rejects out-of-bounds read/write offsets', ex.wasm_blake3(cap - 10, 32, 0) === 0);
check('WASM rejects integer overflow offset+len', ex.wasm_blake3(0xfffffff0, 64, 0) === 0);
check('WASM rejects overlapping AAD & ciphertext in AEAD', ex.wasm_aead_seal(0, 32, 300, 40, 320, 40, 44) === 0);

// 2. Ed25519 signature malleability check (S >= L must be rejected per RFC 8032 Sec 5.1.7)
const mem = new Uint8Array(ex.memory.buffer, ptr, cap);
mem.fill(7, 0, 32); // seed
ex.wasm_ed25519_pubkey(0, 32); // pub at 32..64
mem.set(new TextEncoder().encode('hello saymore'), 128);
ex.wasm_ed25519_sign(0, 128, 10, 64); // sig at 64..128
mem.copyWithin(0, 32, 64); // pub at 0..32
check('Valid Ed25519 signature accepted', ex.wasm_ed25519_verify(0, 128, 10, 64) === 1);

// Set S (bytes 96..128) to all 0xFF (> group order L) -> must reject!
const savedS31 = mem[127];
mem[127] = 0xff;
check('Malleable non-canonical S >= L signature rejected', ex.wasm_ed25519_verify(0, 128, 10, 64) === 0);
mem[127] = savedS31;

// 3. 1-Hour (3,600,000 ms) key forgetting boundary in WASM
check('Retiring key accepted at +3,599,999 ms (inside 1h grace)', ex.wasm_is_key_accepted(0, 1, 1000n, 3600999n) === 1);
check('Retiring key rejected at +3,600,000 ms (forgotten after 1h)', ex.wasm_is_key_accepted(0, 1, 1000n, 3601000n) === 0);

// 4. Load compiled state.ts + wasm.ts in VM context to test VULN-01, VULN-02, VULN-03, VULN-07
const wasmB64 = Buffer.from(coreWasm).toString('base64');
const loadTs = (p) =>
  stripTypeScriptTypes(readFileSync(p, 'utf8'))
    .replace(/^\s*import\s+[\s\S]*?\s+from\s+['"]\.\/[^'"]+['"]\s*;?/gm, '')
    .replace(/^\s*export\s+(?=(async\s+function|function|const|let|class)\b)/gm, '');

const combined = `
const __SAYMORE_WASM_B64__ = "${wasmB64}";
${loadTs('web/src/wasm.ts')}
${loadTs('web/src/sigil.ts')}
const loadPersistedSnapshot = async () => ({ ok: true, snapshot: null });
const savePersistedSnapshot = async () => {};
const hydrateAttachmentUrl = async () => {};
${loadTs('web/src/state.ts')}
return {
  initWasmSync, initDefaultMemoryStateSync, state,
  canonicalMessagePreimage, canonicalManifestPreimage,
  applyIncomingPoolManifest, generatePoolLinkUri, consumeIssuedPoolLinkToken,
  wasmAeadSeal, wasmAeadOpen, wasmEd25519KeypairFromSeed, wasmEd25519Sign,
  wasmX25519Pubkey, wasmBlake3Hex, hexToBytes
};
`;

globalThis.window = {
  location: { search: '', hash: '', hostname: '127.0.0.1', host: '127.0.0.1:7440' },
  history: { replaceState: () => {} },
};
globalThis.document = { documentElement: { removeAttribute: () => {}, setAttribute: () => {} } };

const api = new Function(combined)();
api.initWasmSync();
api.initDefaultMemoryStateSync();

// VULN-03: Canonical preimage delimiter collision test
const p1 = api.canonicalMessagePreimage('id1', 'th1', 'pool1', 100, 'abc|def', '');
const p2 = api.canonicalMessagePreimage('id1', 'th1', 'pool1', 100, 'abc', 'def');
check('VULN-03 length-prefixed preimages prevent | collision', p1 !== p2);

// VULN-07: WASM scratch memory zeroization after AEAD seal & open
const testKey = new Uint8Array(32).fill(0x42);
const secretPt = new TextEncoder().encode('TOP_SECRET_MESSAGE_PAYLOAD_12345');
const sealed = api.wasmAeadSeal(testKey, 'aad', secretPt);
const scratchAfterSeal = new Uint8Array(ex.memory.buffer, ptr, 400);
const leakedSeal = Buffer.from(scratchAfterSeal).includes(Buffer.from('TOP_SECRET'));
check('VULN-07 WASM scratch zeroized after wasmAeadSeal', !leakedSeal);

const opened = api.wasmAeadOpen(testKey, 'aad', sealed);
const leakedOpen = Buffer.from(new Uint8Array(ex.memory.buffer, ptr, 400)).includes(Buffer.from('TOP_SECRET'));
check('VULN-07 WASM scratch zeroized after wasmAeadOpen', !leakedOpen && new TextDecoder().decode(opened) === 'TOP_SECRET_MESSAGE_PAYLOAD_12345');

// VULN-01: Single-use pool-link token enforcement
const uri = api.generatePoolLinkUri();
const tok = new URLSearchParams(uri.split('#')[1]).get('tok');
check('VULN-01 rejects forged pool-link token', api.consumeIssuedPoolLinkToken('forged_token') === false);
check('VULN-01 accepts valid issued token once', api.consumeIssuedPoolLinkToken(tok) === true);
check('VULN-01 rejects replay of consumed token', api.consumeIssuedPoolLinkToken(tok) === false);

// VULN-02: Genesis poolId spoofing & quorum downgrade attack
const attackerSeed = new Uint8Array(32).fill(9);
const attackerKp = api.wasmEd25519KeypairFromSeed(attackerSeed);
const attackerX = api.wasmX25519Pubkey(new Uint8Array(32).fill(11));
const fakePoolId = 'a'.repeat(64); // Does NOT match BLAKE3(attackerKp.pubHex)!
const fakeKeys = [{ keyId: attackerKp.pubHex, x25519PubHex: attackerX, label: '', isCurrentInstance: false, verifiedEvents: 1, lastActiveTs: 1 }];
const fakePre = api.canonicalManifestPreimage(fakePoolId, 1, fakeKeys, []);
const fakeSig = api.wasmEd25519Sign(attackerKp.seedHex, fakePre);
check(
  'VULN-02 rejects genesis manifest with spoofed poolId != BLAKE3(pubkey)',
  api.applyIncomingPoolManifest({
    poolId: fakePoolId,
    mergedFrom: [],
    epoch: 1,
    activeKeys: fakeKeys,
    retiringKeys: [],
    forgottenKeyIds: [],
    signatures: { [attackerKp.pubHex]: fakeSig },
    pendingProposal: null,
  }) === false
);

// Build a valid 3-key pool (quorum = 2), then attempt a 1-signature quorum downgrade via fake mergedFrom while omitting 2 keys!
const k1 = api.wasmEd25519KeypairFromSeed(new Uint8Array(32).fill(21));
const k2 = api.wasmEd25519KeypairFromSeed(new Uint8Array(32).fill(22));
const k3 = api.wasmEd25519KeypairFromSeed(new Uint8Array(32).fill(23));
const pid3 = api.wasmBlake3Hex(api.hexToBytes(k1.pubHex));
const keys3 = [k1, k2, k3].map((k) => ({
  keyId: k.pubHex,
  x25519PubHex: attackerX,
  label: '',
  isCurrentInstance: false,
  verifiedEvents: 5,
  lastActiveTs: 10,
}));
const preEp2 = api.canonicalManifestPreimage(pid3, 2, keys3, ['b'.repeat(64)]);
const sigs3 = {
  [k1.pubHex]: api.wasmEd25519Sign(k1.seedHex, preEp2),
  [k2.pubHex]: api.wasmEd25519Sign(k2.seedHex, preEp2),
  [k3.pubHex]: api.wasmEd25519Sign(k3.seedHex, preEp2),
};
check(
  'Valid 3-key pool manifest accepted',
  api.applyIncomingPoolManifest({
    poolId: pid3,
    mergedFrom: ['b'.repeat(64)],
    epoch: 2,
    activeKeys: keys3,
    retiringKeys: [],
    forgottenKeyIds: [],
    signatures: sigs3,
    pendingProposal: null,
  }) === true
);

// Compromised single key k1 tries to omit k2 & k3 by spoofing a new mergedFrom entry with only 1 signature:
const downgradeKeys = [keys3[0]];
const downgradePre = api.canonicalManifestPreimage(pid3, 3, downgradeKeys, ['b'.repeat(64), 'c'.repeat(64)]);
const downgradeSig = { [k1.pubHex]: api.wasmEd25519Sign(k1.seedHex, downgradePre) };
check(
  'VULN-02 blocks 1-key quorum-downgrade prune attack on 3-key pool',
  api.applyIncomingPoolManifest({
    poolId: pid3,
    mergedFrom: ['b'.repeat(64), 'c'.repeat(64)],
    epoch: 3,
    activeKeys: downgradeKeys,
    retiringKeys: [],
    forgottenKeyIds: [],
    signatures: downgradeSig,
    pendingProposal: null,
  }) === false
);

// 5. VULN-04: Daemon SSRF guard (blocks signaling to privileged port 22 and local UI port)
const daemon = spawn(
  './target/release/saymore-daemon',
  ['--no-open', '--bind', '127.0.0.1', '--ui-port', '18441', '--peer-port', '18440', '--stun-port', '14478'],
  { stdio: 'pipe' }
);
await new Promise((r) => {
  daemon.stdout.on('data', (c) => { if (String(c).includes('active')) r(); });
  setTimeout(r, 800);
});
try {
  const ssrfSsh = await (await fetch('http://127.0.0.1:18441/api/local/signal/send', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Saymore-Local': '1' },
    body: JSON.stringify({ toEndpoint: '127.0.0.1:22', sigType: 'sdp' }),
  })).json();
  check('VULN-04 daemon blocks SSRF to privileged port <1024', ssrfSsh.ok === false);

  const ssrfUi = await (await fetch('http://127.0.0.1:18441/api/local/signal/send', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Saymore-Local': '1' },
    body: JSON.stringify({ toEndpoint: '127.0.0.1:18441', sigType: 'sdp' }),
  })).json();
  check('VULN-04 daemon blocks SSRF bounce to its own UI port', ssrfUi.ok === false);
} finally {
  daemon.kill('SIGTERM');
}

console.log(failures === 0 ? '\nALL SECURITY REGRESSION TESTS PASSED' : `\n${failures} FAILURE(S)`);
process.exit(failures ? 1 : 0);
