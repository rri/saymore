// SPDX-License-Identifier: AGPL-3.0-only
// The fetch screen (D32): a full-screen layer outside the app's re-rendered tree, so the camera
// preview and the animated code keep running while the rest of the app updates.

import * as A from './app.ts';
import { app } from './app.ts';
import { decodeQr } from './core.ts';
import { Direct, RESULT_ITEMS, type Results, apply, open, sealed } from './fetch.ts';
import { FountainDecoder, FountainEncoder } from './fountain.ts';
import { capacity, encodeQrBytes } from './qr.ts';

/// QR version of each animated frame: 77×77 modules, 520 bytes.
const FRAME_VERSION = 15;
/// How long each frame stays on screen.
const FRAME_MS = 150;

type Step = 'choose' | 'show' | 'scan' | 'result';

const fx = {
  step: null as Step | null,
  /// This is a link code for a new device (it carries an admit seed).
  link: false,
  direct: null as Direct | null,
  mine: null as Results | null,
  theirs: null as Results | null,
  error: '',
  progress: 0,
  stopShow: null as null | (() => void),
  stopScan: null as null | (() => void),
  busy: false,
};

const esc = (s: string): string => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

function layer(): HTMLElement {
  let el = document.getElementById('fx');
  if (!el) {
    el = document.createElement('div');
    el.id = 'fx';
    el.className = 'fx';
    document.body.appendChild(el);
    el.addEventListener('click', (e) => {
      const b = (e.target as HTMLElement).closest<HTMLElement>('[data-fx]');
      if (b) void act(b.dataset.fx!);
    });
  }
  return el;
}

export const fetchOpen = (): boolean => fx.step !== null;

/// Opens the fetch screen: choosing a direction, scanning, or showing a link code.
export function openFetch(step: 'choose' | 'scan' | 'link'): void {
  reset();
  if (step === 'link') void startShow(true);
  else if (step === 'scan') void startScan();
  else {
    fx.step = 'choose';
    draw();
  }
}

function reset(): void {
  fx.stopShow?.();
  fx.stopScan?.();
  fx.direct?.close();
  Object.assign(fx, { step: null, link: false, direct: null, mine: null, theirs: null, error: '', progress: 0, stopShow: null, stopScan: null, busy: false });
}

function close(): void {
  // A direct transfer that's under way keeps going in the background.
  const d = fx.direct;
  const running = d && (d.state === 'open' || d.state === 'connecting');
  fx.stopShow?.();
  fx.stopScan?.();
  if (!running) d?.close();
  fx.direct = running ? d : null;
  fx.step = null;
  layer().remove();
  A.changed();
}

async function act(a: string): Promise<void> {
  switch (a) {
    case 'close':
      return close();
    case 'show':
      return startShow(false);
    case 'scan':
      return startScan();
    case 'recovery':
      // The recovery code is created in the app's own dialog, which then comes back here.
      close();
      document.dispatchEvent(new CustomEvent('saymore-recovery'));
      return;
  }
}

// ---- showing a code ---------------------------------------------------------------------------

async function startShow(link: boolean): Promise<void> {
  fx.stopScan?.();
  fx.stopScan = null;
  fx.step = 'show';
  fx.link = link;
  fx.error = '';
  draw();
  try {
    const seed = link ? await A.createAdmit() : undefined;
    let offer: string | undefined;
    let answer: string | undefined;
    const d = fx.direct;
    if (d && d.pc.signalingState === 'stable' && d.pc.localDescription?.type === 'answer') answer = d.pc.localDescription.sdp;
    else if (!d || d.state === 'failed') {
      fx.direct = watch(new Direct());
      offer = await fx.direct.offer();
    }
    const data = await sealed({ full: false, seed, offer, answer, results: fx.mine ?? undefined });
    const enc = new FountainEncoder(data, capacity(FRAME_VERSION));
    const canvas = document.getElementById('fx-code') as HTMLCanvasElement | null;
    if (!canvas || fx.step !== 'show') return;
    const tick = (): void => paint(canvas, enc.frame());
    tick();
    const t = setInterval(tick, FRAME_MS);
    fx.stopShow = () => clearInterval(t);
  } catch (e) {
    fx.error = (e as Error).message === 'needs-recovery' ? 'needs-recovery' : (e as Error).message;
    draw();
  }
}

function paint(canvas: HTMLCanvasElement, frame: Uint8Array): void {
  const { modules, size } = encodeQrBytes(frame, FRAME_VERSION);
  const n = size + 8;
  const px = Math.floor(canvas.width / n);
  const off = Math.floor((canvas.width - px * n) / 2) + 4 * px;
  const g = canvas.getContext('2d')!;
  g.fillStyle = '#fff';
  g.fillRect(0, 0, canvas.width, canvas.height);
  g.fillStyle = '#000';
  for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) if (modules[r * size + c]) g.fillRect(off + c * px, off + r * px, px, px);
}

// ---- scanning ---------------------------------------------------------------------------------

async function startScan(): Promise<void> {
  fx.stopShow?.();
  fx.stopShow = null;
  fx.step = 'scan';
  fx.error = '';
  fx.progress = 0;
  draw();
  let stream: MediaStream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } }, audio: false });
  } catch {
    fx.error = 'saymore can’t use the camera. Allow camera access for saymore in your browser’s settings, then try again.';
    draw();
    return;
  }
  const video = document.getElementById('fx-video') as HTMLVideoElement | null;
  if (!video || fx.step !== 'scan') {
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
    const rgba = g.getImageData(0, 0, w, h).data;
    const gray = new Uint8Array(w * h);
    for (let i = 0, j = 0; i < gray.length; i++, j += 4) gray[i] = (rgba[j] * 77 + rgba[j + 1] * 150 + rgba[j + 2] * 29) >> 8;
    const bytes = decodeQr(gray, w, h);
    if (!bytes || !dec.add(bytes)) return;
    fx.progress = dec.progress;
    const bar = document.getElementById('fx-progress') as HTMLProgressElement | null;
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
      await fx.direct.answer(p.meta.offer);
    } else if (p.meta.answer && fx.direct && fx.direct.pc.signalingState === 'have-local-offer') {
      await fx.direct.accept(p.meta.answer);
    }
    fx.step = 'result';
  } catch (e) {
    fx.error = (e as Error).message;
    fx.step = 'scan';
  }
  fx.busy = false;
  draw();
}

function watch(d: Direct): Direct {
  d.onChange = () => {
    if (d.state === 'done') {
      fx.mine = d.mine;
      fx.theirs = d.theirs;
      fx.stopShow?.();
      fx.stopShow = null;
      if (fx.step) fx.step = 'result';
    }
    if (fx.step) {
      const bar = document.getElementById('fx-direct') as HTMLProgressElement | null;
      if (bar && d.state === 'open') bar.value = d.progress;
      else draw();
    }
    A.changed();
  };
  return d;
}

// ---- drawing ----------------------------------------------------------------------------------

function directLine(): string {
  const d = fx.direct;
  if (!d || d.state === 'new') return '';
  if (d.state === 'connecting') return '<p class="muted small">Connecting to your other device directly…</p>';
  if (d.state === 'open') return `<p class="muted small">Fetching everything over a direct connection…</p><progress id="fx-direct" max="1" value="${d.progress}"></progress>`;
  if (d.state === 'failed') return '';
  return '';
}

function table(): string {
  const cell = (r: Results | null, k: keyof Results): string => (r ? (r[k] ? '<span class="tick" aria-label="fetched">✓</span>' : '<span class="cross" aria-label="not fetched">✗</span>') : '<span class="muted">–</span>');
  const rows = RESULT_ITEMS.map(([k, label]) => `<tr><th scope="row">${label}</th><td>${cell(fx.mine, k)}</td><td>${cell(fx.theirs, k)}</td></tr>`).join('');
  return `<table class="results"><thead><tr><th></th><th scope="col">This device</th><th scope="col">Other device</th></tr></thead><tbody>${rows}</tbody></table>`;
}

function draw(): void {
  if (!fx.step) return;
  const el = layer();
  const closeBtn = '<button data-fx="close">Done</button>';
  let body = '';
  if (fx.step === 'choose') {
    body = `<h2>Fetch between your devices</h2>
      <div class="stack center-buttons"><button class="primary" data-fx="scan">Fetch from the other device</button><button data-fx="show">Let the other device fetch from this one</button></div>
      <div class="center-buttons">${closeBtn}</div>`;
  } else if (fx.step === 'show') {
    const side = Math.max(160, Math.min(window.innerWidth - 80, window.innerHeight - 260, 560));
    if (fx.error === 'needs-recovery') {
      body = `<h2>Link a new device</h2><p>Recovery code: <b>not set</b></p>
        <div class="center-buttons"><button class="primary" data-fx="recovery">Generate a recovery code</button>${closeBtn}</div>`;
    } else {
      body = `<h2>${fx.link ? 'Link a new device' : 'Let the other device fetch'}</h2>
        <p class="muted small">${fx.link ? 'On the new device, choose “I already use saymore on another device” and point its camera here.' : 'On the other device, choose Fetch from the other device and point its camera here.'}</p>
        ${fx.error ? `<p class="error">${esc(fx.error)}</p>` : ''}
        <canvas id="fx-code" class="fx-code" width="${Math.round(side * devicePixelRatio)}" height="${Math.round(side * devicePixelRatio)}" data-side="${side}"></canvas>
        ${directLine()}
        <div class="center-buttons">${fx.mine ? '' : '<button class="primary" data-fx="scan">Now fetch from the other device</button>'}${closeBtn}</div>`;
    }
  } else if (fx.step === 'scan') {
    body = `<h2>Fetch from the other device</h2>
      <div class="fx-cam"><video id="fx-video" playsinline muted></video><div class="fx-aim"></div></div>
      ${fx.busy ? '<p class="muted small">Taking in what was fetched…</p>' : `<progress id="fx-progress" max="1" value="${fx.progress}"></progress>`}
      ${fx.error ? `<p class="error">${esc(fx.error)}</p>` : ''}
      <div class="center-buttons">${app.identity?.pool ? closeBtn : ''}</div>`;
  } else {
    const d = fx.direct;
    // Until the direct connection is actually transferring, the other device may still need this one's code.
    const waiting = d && (d.state === 'open' || d.state === 'done');
    body = `<h2>Fetched</h2>${table()}${directLine()}
      <div class="center-buttons">${!fx.theirs && !waiting ? '<button class="primary" data-fx="show">Let the other device fetch from this one</button>' : ''}${closeBtn}</div>`;
  }
  const video = document.getElementById('fx-video');
  const canvas = document.getElementById('fx-code');
  el.innerHTML = `<div class="fx-card" role="dialog" aria-label="Fetch">${body}</div>`;
  // Keep a running camera preview or code animation across redraws.
  const v2 = document.getElementById('fx-video');
  if (video && v2) {
    v2.replaceWith(video);
    void (video as HTMLVideoElement).play().catch(() => undefined);
  }
  const c2 = document.getElementById('fx-code') as HTMLCanvasElement | null;
  if (canvas && c2) c2.replaceWith(canvas);
  else if (c2) {
    // The page's CSP allows no inline style attributes; size it through the DOM.
    c2.style.width = `${c2.dataset.side}px`;
    c2.style.height = `${c2.dataset.side}px`;
  }
}
