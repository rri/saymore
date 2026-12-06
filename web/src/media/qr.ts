// SPDX-License-Identifier: AGPL-3.0-only
// Module media/qr — QR code encoder (the reader is the WASM core's, D34).
// Spec: byte mode, error correction L, versions 1–20; `encodeQrBytes(data, minVersion)` picks the
// smallest version that fits; `matrixSvg`/`renderQrCodeSvg` draw it with a 4-module quiet zone.
// Tests: tests/unit/qr.test.mjs (decoded back by the core's reader).
// Compact, zero-dependency ISO/IEC 18004 QR Code encoder (byte mode, EC level L, versions 1–20).
// The camera reader is the WASM core's (crates/saymore-wasm/src/qr.rs, D34).

interface VersionSpec {
  ecPerBlock: number;
  blocks: number[];
}

const rep = (n: number, d: number): number[] => Array<number>(n).fill(d);
const SPECS: VersionSpec[] = [
  { ecPerBlock: 0, blocks: [] }, // placeholder index 0
  { ecPerBlock: 7, blocks: [19] },
  { ecPerBlock: 10, blocks: [34] },
  { ecPerBlock: 15, blocks: [55] },
  { ecPerBlock: 20, blocks: [80] },
  { ecPerBlock: 26, blocks: [108] },
  { ecPerBlock: 18, blocks: [68, 68] },
  { ecPerBlock: 20, blocks: [78, 78] },
  { ecPerBlock: 24, blocks: [97, 97] },
  { ecPerBlock: 30, blocks: [116, 116] },
  { ecPerBlock: 18, blocks: [68, 68, 69, 69] },
  { ecPerBlock: 20, blocks: rep(4, 81) },
  { ecPerBlock: 24, blocks: [92, 92, 93, 93] },
  { ecPerBlock: 26, blocks: rep(4, 107) },
  { ecPerBlock: 30, blocks: [115, 115, 115, 116] },
  { ecPerBlock: 22, blocks: [...rep(5, 87), 88] },
  { ecPerBlock: 24, blocks: [...rep(5, 98), 99] },
  { ecPerBlock: 28, blocks: [107, ...rep(5, 108)] },
  { ecPerBlock: 30, blocks: [...rep(5, 120), 121] },
  { ecPerBlock: 28, blocks: [...rep(3, 113), ...rep(4, 114)] },
  { ecPerBlock: 28, blocks: [...rep(3, 107), ...rep(5, 108)] },
];
export const MAX_VERSION = 20;

/// Alignment pattern centres along one axis.
function alignPositions(v: number): number[] {
  if (v === 1) return [];
  const size = 17 + 4 * v;
  const n = Math.floor(v / 7) + 2;
  const step = v === 32 ? 26 : Math.floor((v * 4 + n * 2 + 1) / (n * 2 - 2)) * 2;
  const out = [6];
  for (let i = n - 1, pos = size - 7; i >= 1; i--, pos -= step) out[i] = pos;
  return out;
}

/// The most bytes a version holds in byte mode.
export function capacity(v: number): number {
  const totalDataCw = SPECS[v].blocks.reduce((a, b) => a + b, 0);
  return Math.floor((totalDataCw * 8 - 4 - (v <= 9 ? 8 : 16)) / 8);
}

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data: Uint8Array, ecLen: number): Uint8Array {
  const gen = rsGeneratorPoly(ecLen);
  const rem = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

function pickVersion(byteLen: number, min: number): number {
  for (let v = min; v <= MAX_VERSION; v++) if (byteLen <= capacity(v)) return v;
  throw new Error(`QR payload (${byteLen} bytes) exceeds the Version ${MAX_VERSION}-L capacity`);
}

function buildCodewords(utf8: Uint8Array, version: number): Uint8Array {
  const spec = SPECS[version];
  const totalDataCw = spec.blocks.reduce((a, b) => a + b, 0);
  const bits: number[] = [];

  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };

  // Byte mode = 0100
  pushBits(0b0100, 4);
  pushBits(utf8.length, version <= 9 ? 8 : 16);
  for (let i = 0; i < utf8.length; i++) pushBits(utf8[i], 8);

  const capacityBits = totalDataCw * 8;
  const termLen = Math.min(4, capacityBits - bits.length);
  pushBits(0, termLen);
  while (bits.length % 8 !== 0) bits.push(0);

  const dataBytes = new Uint8Array(totalDataCw);
  const byteCount = bits.length / 8;
  for (let i = 0; i < byteCount; i++) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i * 8 + j];
    dataBytes[i] = b;
  }
  const pads = [0xec, 0x11];
  for (let i = byteCount; i < totalDataCw; i++) {
    dataBytes[i] = pads[(i - byteCount) % 2];
  }

  // Split into RS blocks & compute EC
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (const bLen of spec.blocks) {
    const slice = dataBytes.subarray(offset, offset + bLen);
    offset += bLen;
    dataBlocks.push(slice);
    ecBlocks.push(rsRemainder(slice, spec.ecPerBlock));
  }

  // Interleave
  const out: number[] = [];
  const maxDataLen = Math.max(...spec.blocks);
  for (let col = 0; col < maxDataLen; col++) {
    for (const blk of dataBlocks) {
      if (col < blk.length) out.push(blk[col]);
    }
  }
  for (let col = 0; col < spec.ecPerBlock; col++) {
    for (const ec of ecBlocks) out.push(ec[col]);
  }
  return new Uint8Array(out);
}

function applyMaskBit(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function formatBits(mask: number): number {
  // EC Level L = 01
  const data = (0b01 << 3) | mask;
  let rem = data << 10;
  for (let i = 14; i >= 10; i--) {
    if ((rem >>> i) & 1) rem ^= 0x537 << (i - 10);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function versionBits(version: number): number {
  let rem = version << 12;
  for (let i = 17; i >= 12; i--) {
    if ((rem >>> i) & 1) rem ^= 0x1f25 << (i - 12);
  }
  return (version << 12) | rem;
}

function penaltyScore(modules: Uint8Array, size: number): number {
  let score = 0;
  // Adjacent runs in rows & cols
  for (let i = 0; i < size; i++) {
    let rowRun = 1;
    let colRun = 1;
    for (let j = 1; j < size; j++) {
      if (modules[i * size + j] === modules[i * size + j - 1]) {
        rowRun++;
        if (rowRun === 5) score += 3;
        else if (rowRun > 5) score += 1;
      } else rowRun = 1;

      if (modules[j * size + i] === modules[(j - 1) * size + i]) {
        colRun++;
        if (colRun === 5) score += 3;
        else if (colRun > 5) score += 1;
      } else colRun = 1;
    }
  }
  // 2x2 blocks
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = modules[r * size + c];
      if (
        v === modules[r * size + c + 1] &&
        v === modules[(r + 1) * size + c] &&
        v === modules[(r + 1) * size + c + 1]
      ) {
        score += 3;
      }
    }
  }
  return score;
}

export function encodeQrMatrix(text: string): { modules: Uint8Array; size: number } {
  return encodeQrBytes(new TextEncoder().encode(text));
}

/// Encodes bytes in the smallest version from `minVersion` up that holds them.
export function encodeQrBytes(utf8: Uint8Array, minVersion = 1): { modules: Uint8Array; size: number } {
  const version = pickVersion(utf8.length, minVersion);
  const size = 17 + version * 4;
  const codewords = buildCodewords(utf8, version);

  const base = new Uint8Array(size * size);
  const isFunc = new Uint8Array(size * size);

  const setFunc = (r: number, c: number, dark: boolean) => {
    if (r < 0 || r >= size || c < 0 || c >= size) return;
    base[r * size + c] = dark ? 1 : 0;
    isFunc[r * size + c] = 1;
  };

  // Finder patterns + separators
  const drawFinder = (top: number, left: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onRing = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCore = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFunc(top + dr, left + dc, inOuter && (onRing || inCore));
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Alignment patterns
  const align = alignPositions(version);
  for (let i = 0; i < align.length; i++) {
    for (let j = 0; j < align.length; j++) {
      if (
        (i === 0 && j === 0) ||
        (i === 0 && j === align.length - 1) ||
        (i === align.length - 1 && j === 0)
      ) {
        continue;
      }
      const cr = align[i];
      const cc = align[j];
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          setFunc(cr + dr, cc + dc, dark);
        }
      }
    }
  }

  // Dark module & reserve format info slots
  setFunc(size - 8, 8, true);
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      if (!isFunc[8 * size + i]) setFunc(8, i, false);
      if (!isFunc[i * size + 8]) setFunc(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i++) {
    setFunc(8, size - 1 - i, false);
    if (i < 7) setFunc(size - 1 - i, 8, false);
  }

  // Version info (V >= 7)
  if (version >= 7) {
    const vBits = versionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = ((vBits >>> i) & 1) === 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFunc(b, a, bit);
      setFunc(a, b, bit);
    }
  }

  // Place data bits in 2-col zigzag
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      const r = upward ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (!isFunc[r * size + c]) {
          let dark = false;
          if (bitIdx < totalBits) {
            dark = ((codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) === 1;
            bitIdx++;
          }
          base[r * size + c] = dark ? 1 : 0;
        }
      }
    }
    upward = !upward;
  }

  // Write format info & pick lowest-penalty mask
  const writeFormat = (grid: Uint8Array, mask: number) => {
    const f = formatBits(mask);
    for (let i = 0; i <= 5; i++) grid[8 * size + i] = (f >>> (14 - i)) & 1;
    grid[8 * size + 7] = (f >>> 8) & 1;
    grid[8 * size + 8] = (f >>> 7) & 1;
    grid[7 * size + 8] = (f >>> 6) & 1;
    for (let i = 9; i < 15; i++) grid[(14 - i) * size + 8] = (f >>> (14 - i)) & 1;

    for (let i = 0; i < 8; i++) grid[8 * size + (size - 1 - i)] = (f >>> i) & 1;
    for (let i = 8; i < 15; i++) grid[(size - 15 + i) * size + 8] = (f >>> i) & 1;
    grid[(size - 8) * size + 8] = 1;
  };

  let bestGrid = base;
  let bestScore = Infinity;
  for (let m = 0; m < 8; m++) {
    const candidate = new Uint8Array(base);
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!isFunc[r * size + c] && applyMaskBit(m, r, c)) {
          candidate[r * size + c] ^= 1;
        }
      }
    }
    writeFormat(candidate, m);
    const sc = penaltyScore(candidate, size);
    if (sc < bestScore) {
      bestScore = sc;
      bestGrid = candidate;
    }
  }

  return { modules: bestGrid, size };
}

export function renderQrCodeSvg(text: string, displayPx: number = 220): string {
  return matrixSvg(encodeQrMatrix(text), displayPx);
}

export function matrixSvg({ modules, size }: { modules: Uint8Array; size: number }, displayPx: number = 220): string {
  const quiet = 4;
  const viewSize = size + quiet * 2;
  let path = '';
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r * size + c]) {
        path += `M${c + quiet},${r + quiet}h1v1h-1z`;
      }
    }
  }
  return `<svg class="qr-svg" width="${displayPx}" height="${displayPx}" viewBox="0 0 ${viewSize} ${viewSize}" shape-rendering="crispEdges" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="QR Code for sharing saymore"><rect width="${viewSize}" height="${viewSize}" rx="2" fill="#ffffff"/><path d="${path}" fill="#111111"/></svg>`;
}

/// A camera frame (RGBA) in grayscale for the reader; `invert` reads a light-on-dark code.
export function grayFrame(rgba: Uint8ClampedArray | Uint8Array, invert = false): Uint8Array {
  const gray = new Uint8Array(rgba.length >> 2);
  const flip = invert ? 255 : 0;
  for (let i = 0, j = 0; i < gray.length; i++, j += 4) gray[i] = flip ^ ((rgba[j] * 77 + rgba[j + 1] * 150 + rgba[j + 2] * 29) >> 8);
  return gray;
}
