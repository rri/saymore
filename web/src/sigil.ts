// SPDX-License-Identifier: AGPL-3.0-only
export function shortId(hexId: string): string {
  if (hexId.length <= 10) return hexId;
  return `${hexId.slice(0, 4)}…${hexId.slice(-4)}`;
}

export function friendlyCode(hexId: string): string {
  return hexId.slice(0, 4).toUpperCase();
}

export function quorumForPoolSize(activeCount: number): number {
  if (activeCount <= 1) return 1;
  return Math.min(Math.floor(activeCount / 2) + 1, 3);
}

/**
 * Friendly, soft-toned symmetric avatar pattern derived deterministically from poolId.
 */
export function renderSigilSvg(poolId: string, sizePx: number = 36): string {
  let seed = 0;
  for (let i = 0; i < Math.min(poolId.length, 16); i++) {
    seed = (seed * 31 + parseInt(poolId[i], 16)) >>> 0;
  }
  const hue = seed % 360;
  const fg = `hsl(${hue}, 60%, 50%)`;
  const bg = `hsla(${hue}, 65%, 52%, 0.18)`;

  let rects = '';
  let bitIdx = 0;
  const bits = parseInt(poolId.slice(0, 8), 16) >>> 0;
  for (let y = 0; y < 5; y++) {
    for (let x = 0; x < 3; x++) {
      const on = ((bits >>> (bitIdx % 30)) & 1) === 1;
      bitIdx++;
      if (on) {
        rects += `<rect x="${x}" y="${y}" width="0.92" height="0.92" rx="0.22" fill="${fg}"/>`;
        if (x < 2) {
          rects += `<rect x="${4 - x}" y="${y}" width="0.92" height="0.92" rx="0.22" fill="${fg}"/>`;
        }
      }
    }
  }

  return `<svg class="sigil" width="${sizePx}" height="${sizePx}" viewBox="-0.8 -0.8 6.6 6.6" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><rect x="-0.8" y="-0.8" width="6.6" height="6.6" rx="1.8" fill="${bg}"/>${rects}</svg>`;
}

export interface PoolLabelParts {
  primary: string;
  monoSuffix: string | null;
  hasLocalPetname: boolean;
}

export function resolvePoolDisplay(
  poolId: string,
  localPetnames: Record<string, string>,
  selfPoolId: string
): PoolLabelParts {
  const custom = (localPetnames[poolId] || '').trim();
  const sid = shortId(poolId);
  if (poolId === selfPoolId) {
    return {
      primary: custom || 'Me',
      monoSuffix: sid,
      hasLocalPetname: Boolean(custom),
    };
  }
  if (custom) {
    return {
      primary: custom,
      monoSuffix: sid,
      hasLocalPetname: true,
    };
  }
  return {
    primary: `Contact ${friendlyCode(poolId)}`,
    monoSuffix: sid,
    hasLocalPetname: false,
  };
}

export function randomHex(len: number): string {
  const arr = new Uint8Array(Math.ceil(len / 2));
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, '0'))
    .join('')
    .slice(0, len);
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatCountdown(remainingMs: number): string {
  const clamped = Math.max(0, Math.ceil(remainingMs / 1000));
  const mins = Math.floor(clamped / 60);
  const secs = clamped % 60;
  if (mins > 0) return `${mins} min ${secs} sec`;
  return `${secs} sec`;
}

export function formatClock(tsMs: number): string {
  const d = new Date(tsMs);
  let hours = d.getHours();
  const mins = String(d.getMinutes()).padStart(2, '0');
  const ampm = hours >= 12 ? 'PM' : 'AM';
  hours = hours % 12 || 12;
  return `${hours}:${mins} ${ampm}`;
}
