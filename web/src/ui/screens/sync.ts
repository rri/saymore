// SPDX-License-Identifier: AGPL-3.0-only
// Module ui/screens/sync — the sync screen (UX SY1, D32): a guided process across two devices
// around a card with two sides. The front shows this device's animated code (the other device
// fetches from it); the back is this device's camera (it fetches from the other one). Each scan
// moves data one way; flipping the card between them completes the exchange, and the direct
// connection that follows carries the rest.
//
// Steps: "Scan this code using the other app's camera", "Flip the card", "Scan the other app's
// code using this camera", "Done", in the order the card faces at the start (a flip before any
// scan reorders them). A step done is struck through; after the first scan the card flips by
// itself and the Flip button goes. With an own hub online, the device that scanned tells the
// other one through it (a signal carrying its WebRTC answer): that device knows its code was
// read, the direct connection comes up, syncs both ways, and both skip to Done after one scan.
//
// The screen lives in its own element, kept across the app's re-renders, so the camera and
// the animation keep running; ui.ts places it into the page.

import { decodeQr } from '../../core/wasm.ts';
import * as A from '../../domain/api.ts';
import { Direct, type Outcome, RESULT_ITEMS, type Results, apply, open, sealed } from '../../domain/fetch.ts';
import { app } from '../../domain/state.ts';
import { FountainDecoder, FountainEncoder } from '../../media/fountain.ts';
import { capacity, encodeQrBytes, grayFrame } from '../../media/qr.ts';
import { unhex } from '../../lib/bytes.ts';

/// QR version of each animated frame: 77×77 modules, 520 bytes.
const FRAME_VERSION = 15;
/// How long each frame stays on screen.
const FRAME_MS = 150;

export type SyncMode = 'sync' | 'link' | 'join';

const fx = {
  mode: 'sync' as SyncMode,
  active: false,
  /// The card shows the camera (true) or this device's code (false).
  flipped: false,
  /// Which side the steps start from: the side the card faced before any scan.
  firstSide: 'code' as 'code' | 'camera',
  /// The other device read this device's code (it said so through a hub, or its code said so).
  codeRead: false,
  direct: null as Direct | null,
  /// What this device fetched, and what the other device reported fetching.
  mine: null as Results | null,
  theirs: null as Results | null,
  error: '',
  progress: 0,
  busy: false,
  encoder: null as FountainEncoder | null,
  stopShow: null as null | (() => void),
  stopScan: null as null | (() => void),
  onDone: (() => undefined) as () => void,
  seed: undefined as Uint8Array | undefined,
};

let root: HTMLElement | null = null;

/// The screen's element (created once per sync).
export function syncElement(): HTMLElement {
  if (!root) {
    root = document.createElement('div');
    root.className = 'sync';
    root.addEventListener('click', (e) => {
      const b = (e.target as HTMLElement).closest<HTMLElement>('[data-sx]');
      if (b) void act(b.dataset.sx!);
    });
    draw();
  }
  return root;
}

/// Called after the app re-renders and re-inserts the element: a moved video pauses.
export function syncAttached(): void {
  const v = root?.querySelector('video');
  if (v && v.srcObject) void v.play().catch(() => undefined);
}

export const syncActive = (): boolean => fx.active;
export const syncJoining = (): boolean => fx.active && fx.mode === 'join';
export const syncTitle = (): string => (fx.mode === 'link' ? 'Link a new device' : fx.mode === 'join' ? 'Link this device' : 'Sync with another device');

/// Starts a sync. `link`: this device lets a new device join; `join`: this new device joins.
/// `camera`: start on the camera side (the other device's code was already seen).
export function startSync(mode: SyncMode, onDone: () => void, camera = false): void {
  stopSync();
  Object.assign(fx, { mode, active: true, flipped: mode === 'join' || camera, firstSide: mode === 'join' || camera ? 'camera' : 'code', codeRead: false, direct: null, mine: null, theirs: null, error: '', progress: 0, busy: false, encoder: null, onDone, seed: undefined });
  syncElement();
  if (fx.flipped) void startCamera();
  else void prepareCode();
}

/// Stops the camera and the animation. A direct transfer under way keeps going.
export function stopSync(): void {
  fx.stopShow?.();
  fx.stopScan?.();
  fx.stopShow = fx.stopScan = null;
  const d = fx.direct;
  if (d && d.state !== 'open') d.close();
  fx.active = false;
  root = null;
}

/// What's done: this device's code read by the other one, the other device's code read here,
/// and the whole exchange (both ways, or the direct connection finished).
function progress(): { readMine: boolean; readTheirs: boolean; finished: boolean } {
  const direct = fx.direct?.state === 'done';
  const readMine = direct || fx.codeRead || !!fx.theirs;
  const readTheirs = direct || !!fx.mine;
  return { readMine, readTheirs, finished: direct || (readMine && readTheirs && fx.direct?.state !== 'open') };
}
const anyScan = (): boolean => fx.codeRead || !!fx.mine || !!fx.theirs;

async function act(a: string): Promise<void> {
  if (a === 'flip') return flip(!fx.flipped);
  if (a === 'recovery') {
    stopSync();
    document.dispatchEvent(new CustomEvent('saymore-recovery'));
    return;
  }
  if (a === 'done') {
    const done = fx.onDone;
    stopSync();
    done();
  }
}

async function flip(toCamera: boolean): Promise<void> {
  fx.flipped = toCamera;
  // Before any scan, a flip changes where the steps start.
  if (!anyScan()) fx.firstSide = toCamera ? 'camera' : 'code';
  draw();
  if (toCamera) {
    fx.stopShow?.();
    fx.stopShow = null;
    await startCamera();
  } else {
    fx.stopScan?.();
    fx.stopScan = null;
    await prepareCode();
  }
}

// ---- the front: this device's code -----------------------------------------------------------

/// Builds this device's code (once per state: a later code carries the answer and results).
async function prepareCode(): Promise<void> {
  if (!app.identity?.pool) return;
  try {
    if (!fx.encoder) {
      if (fx.mode === 'link' && !fx.seed) fx.seed = await A.createAdmit();
      let offer: string | undefined;
      let answer: string | undefined;
      const d = fx.direct;
      if (d?.pc.localDescription?.type === 'answer') answer = d.pc.localDescription.sdp;
      else if (!d) {
        fx.direct = watch(new Direct());
        offer = await fx.direct.offer();
      }
      const data = await sealed({ full: false, seed: fx.seed, offer, answer, results: fx.mine ?? undefined });
      fx.encoder = new FountainEncoder(data, capacity(FRAME_VERSION));
    }
    animate();
  } catch (e) {
    if ((e as Error).message === 'needs-recovery') fx.error = 'needs-recovery';
    else A.notify((e as Error).message, 'error');
    draw();
  }
}

function animate(): void {
  fx.stopShow?.();
  const enc = fx.encoder;
  if (!enc || fx.flipped) return;
  const tick = (): void => {
    const canvas = root?.querySelector<HTMLCanvasElement>('canvas.code');
    if (canvas) paint(canvas, enc.frame());
  };
  tick();
  const t = setInterval(tick, FRAME_MS);
  fx.stopShow = () => clearInterval(t);
}

function paint(canvas: HTMLCanvasElement, frame: Uint8Array): void {
  const side = Math.round(canvas.getBoundingClientRect().width * devicePixelRatio) || 480;
  if (canvas.width !== side) canvas.width = canvas.height = side;
  const { modules, size } = encodeQrBytes(frame, FRAME_VERSION);
  const n = size + 8;
  const px = Math.floor(side / n);
  const off = Math.floor((side - px * n) / 2) + 4 * px;
  const g = canvas.getContext('2d')!;
  g.fillStyle = '#fff';
  g.fillRect(0, 0, side, side);
  g.fillStyle = '#000';
  for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) if (modules[r * size + c]) g.fillRect(off + c * px, off + r * px, px, px);
}

// ---- the back: this device's camera ----------------------------------------------------------

async function startCamera(): Promise<void> {
  fx.progress = 0;
  let stream: MediaStream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } }, audio: false });
  } catch {
    A.notify('saymore can’t use the camera. Allow camera access for saymore in your browser’s settings, then flip the card again.', 'error');
    draw();
    return;
  }
  const video = root?.querySelector<HTMLVideoElement>('video');
  if (!video || !fx.flipped) {
    for (const t of stream.getTracks()) t.stop();
    return;
  }
  video.srcObject = stream;
  await video.play().catch(() => undefined);
  const canvas = document.createElement('canvas');
  const g = canvas.getContext('2d', { willReadFrequently: true })!;
  const dec = new FountainDecoder();
  let running = true;
  let raf = 0;
  fx.stopScan = () => {
    running = false;
    cancelAnimationFrame(raf);
    for (const t of stream.getTracks()) t.stop();
  };
  const loop = (): void => {
    if (!running) return;
    raf = requestAnimationFrame(loop);
    if (video.readyState < 2 || !video.videoWidth) return;
    const scale = Math.min(1, 960 / video.videoWidth);
    const w = Math.round(video.videoWidth * scale);
    const h = Math.round(video.videoHeight * scale);
    if (canvas.width !== w) {
      canvas.width = w;
      canvas.height = h;
    }
    g.drawImage(video, 0, 0, w, h);
    const bytes = decodeQr(grayFrame(g.getImageData(0, 0, w, h).data), w, h);
    if (!bytes || !dec.add(bytes)) return;
    fx.progress = dec.progress;
    const bar = root?.querySelector<HTMLProgressElement>('progress.scan');
    if (bar) bar.value = fx.progress;
    const data = dec.result();
    if (data) {
      fx.stopScan?.();
      fx.stopScan = null;
      void received(data);
    }
  };
  loop();
}

async function received(data: Uint8Array): Promise<void> {
  fx.busy = true;
  draw();
  try {
    const p = await open(data);
    fx.mine = await apply(p);
    if (p.meta.results) fx.theirs = p.meta.results;
    if (p.meta.offer) {
      fx.direct?.close();
      fx.direct = watch(new Direct());
      const answer = await fx.direct.answer(p.meta.offer);
      // With an own hub, the other device needn't scan back: tell it through the hub.
      void tellScanned(p.meta.from, answer, fx.direct);
    } else if (p.meta.answer && fx.direct?.pc.signalingState === 'have-local-offer') {
      await fx.direct.accept(p.meta.answer);
    }
    // The next code this device shows carries the answer and what it fetched.
    fx.encoder = null;
    fx.busy = false;
    if (fx.theirs) {
      // Both ways done: step 3.
      fx.flipped = false;
      draw();
    } else {
      // Step 2: show this device's code to the other one.
      await flip(false);
    }
    A.changed();
  } catch (e) {
    fx.busy = false;
    A.notify((e as Error).message, 'error');
    draw();
    if (fx.flipped) void startCamera();
  }
}

/// Sends this device's answer to the device whose code it read, through an own hub, once this
/// device is a member there (a new device joins first). Gives up after a minute: the second
/// scan still works.
async function tellScanned(to: string, answer: string, d: Direct): Promise<void> {
  for (let i = 0; i < 60 && fx.direct === d && d.state !== 'done'; i++) {
    const hub = A.ownHubs().find((c) => c.member);
    if (hub && app.convs.has(A.selfConvId())) {
      A.sendSignal(hub, unhex(to), 'sync-answer', { conv: A.selfConvId(), answer });
      return;
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
}

// The device that read this device's code answered through a hub: the code was read; flip to
// the camera (the second scan, if the direct connection doesn't come up) and connect.
A.onSignal('sync-answer', async (_c, _from, fromPool, conv, body) => {
  const d = fx.direct;
  if (!fx.active || fromPool !== A.myPool() || conv.id !== A.selfConvId() || typeof body.answer !== 'string') return;
  if (!d || d.pc.signalingState !== 'have-local-offer') return;
  fx.codeRead = true;
  await d.accept(body.answer);
  if (!fx.mine && !fx.flipped) await flip(true);
  else draw();
  A.changed();
});

function watch(d: Direct): Direct {
  d.onChange = () => {
    if (d.state === 'done') {
      fx.mine = d.mine;
      fx.theirs = d.theirs;
      fx.stopShow?.();
      fx.stopShow = null;
      fx.stopScan?.();
      fx.stopScan = null;
      fx.flipped = false;
    }
    const bar = root?.querySelector<HTMLProgressElement>('progress.direct');
    if (bar && d.state === 'open') bar.value = d.progress;
    else draw();
    A.changed();
  };
  return d;
}

// ---- drawing ----------------------------------------------------------------------------------

const ICON: Record<Outcome, string> = {
  ok: '<span class="ico ok" role="img" aria-label="fetched">✓</span>',
  failed: '<span class="ico failed" role="img" aria-label="failed">✗</span>',
  skipped: '<span class="ico skipped" role="img" aria-label="skipped">–</span>',
};

function results(r: Results): string {
  const rows = RESULT_ITEMS.map(([k, label]) => `<li data-item="${k}" data-outcome="${r[k]}">${ICON[r[k]]}<span>${label}</span></li>`).join('');
  const skipped = RESULT_ITEMS.some(([k]) => r[k] === 'skipped');
  return `<ul class="results">${rows}</ul>${skipped ? '<p class="hint">Skipped items come later through a hub or a direct connection, as your sync preferences say.</p>' : ''}`;
}

function steps(): string {
  const { readMine, readTheirs, finished } = progress();
  const mine: [string, boolean] = ['Scan this code using the other app’s camera', readMine];
  const theirs: [string, boolean] = ['Scan the other app’s code using this camera', readTheirs];
  const [first, second] = fx.firstSide === 'code' ? [mine, theirs] : [theirs, mine];
  const items: [string, boolean][] = [first, ['Flip the card', first[1] || second[1]], second, ['Done', false]];
  const now = finished ? 3 : items.findIndex(([, done]) => !done);
  return `<ol class="steps">${items.map(([t, done], i) => `<li class="${done ? 'past' : i === now ? 'now' : ''}">${t}</li>`).join('')}</ol>`;
}

function draw(): void {
  if (!root || !fx.active) return;
  const video = root.querySelector('video');
  const canvas = root.querySelector('canvas.code');
  const d = fx.direct;
  const transferring = d?.state === 'open';
  const { finished } = progress();
  let body: string;
  if (fx.error === 'needs-recovery') {
    body = '<p>Recovery code: <b>not set</b></p><p class="hint">Your identity needs a recovery code before a second device joins.</p>';
  } else {
    const say = fx.busy ? 'Taking in what was fetched…' : fx.flipped ? 'Point this camera at the code on your other device.' : fx.mode === 'link'
        ? 'On the new device, open saymore.fyi, choose “Link to my existing identity on another device”, and point its camera at this code.'
        : 'On your other device, open saymore, tap the camera button and point it at this code.';
    const card = finished
      ? ''
      : `<div class="card ${fx.flipped ? 'flipped' : ''}"><div class="card-in">
          <div class="face front"><canvas class="code" aria-label="This device’s sync code"></canvas></div>
          <div class="face back"><video playsinline muted aria-label="Camera"></video><div class="aim"></div></div>
        </div></div>
        <p class="say">${say}</p>${fx.flipped ? `<progress class="scan" max="1" value="${fx.progress}"></progress>` : ''}`;
    body = `${steps()}${card}
      ${transferring ? `<p class="say">Syncing older conversations and attachments…</p><progress class="direct" max="1" value="${d!.progress}"></progress>` : ''}
      ${fx.mine ? results(fx.mine) : ''}`;
  }
  const joining = fx.mode === 'join' && !app.identity?.pool;
  const footer =
    fx.error === 'needs-recovery'
      ? '<button class="primary" data-sx="recovery">Generate a recovery code</button>'
      : `${!finished && !joining && !anyScan() ? `<button data-sx="flip">${fx.flipped ? 'Flip to this device’s code' : 'Flip to the camera'}</button>` : ''}${joining ? '' : `<button class="${finished ? 'primary' : ''}" data-sx="done">Done</button>`}`;
  root.innerHTML = `<div class="body">${body}</div><footer class="actions">${footer}</footer>`;
  // Keep a running camera or animation across redraws.
  const v2 = root.querySelector('video');
  if (video && v2) {
    v2.replaceWith(video);
    void (video as HTMLVideoElement).play().catch(() => undefined);
  }
  const c2 = root.querySelector('canvas.code');
  if (canvas && c2) c2.replaceWith(canvas);
}

