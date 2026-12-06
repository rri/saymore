// SPDX-License-Identifier: AGPL-3.0-only
// Module media/sigil — an identity's picture, derived from its pool ID (UX C3, THREAT T17).
// Spec: deterministic; a 5×5 mirrored pattern of 15 bits and a hue, both from the BLAKE3-free
// first 16 hex characters of the ID; drawn as an SVG with its own soft background. A sigil is a
// recognition aid, not authentication: the hash rows and local names are.
// Tests: tests/unit/lib.test.mjs.

export function sigilSvg(poolId: string, px = 36): string {
  let seed = 0;
  for (let i = 0; i < Math.min(poolId.length, 16); i++) seed = (seed * 31 + parseInt(poolId[i], 16)) >>> 0;
  const hue = seed % 360;
  const fg = `hsl(${hue}, 60%, 50%)`;
  const bg = `hsla(${hue}, 65%, 52%, 0.18)`;
  const bits = parseInt(poolId.slice(0, 8), 16) >>> 0;
  let rects = '';
  let i = 0;
  for (let y = 0; y < 5; y++)
    for (let x = 0; x < 3; x++) {
      if (((bits >>> (i++ % 30)) & 1) !== 1) continue;
      rects += `<rect x="${x}" y="${y}" width="0.92" height="0.92" rx="0.22" fill="${fg}"/>`;
      if (x < 2) rects += `<rect x="${4 - x}" y="${y}" width="0.92" height="0.92" rx="0.22" fill="${fg}"/>`;
    }
  return `<svg class="sigil" width="${px}" height="${px}" viewBox="-0.8 -0.8 6.6 6.6" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><rect x="-0.8" y="-0.8" width="6.6" height="6.6" rx="1.8" fill="${bg}"/>${rects}</svg>`;
}
