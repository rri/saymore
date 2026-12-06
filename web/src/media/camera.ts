// SPDX-License-Identifier: AGPL-3.0-only
// Module media/camera — the camera screen's viewfinder, opened from the camera button beside Options. It reads any saymore code it
// sees (an invite, a reply, a hub pairing code, or another device's animated sync code) and
// takes photos to send into a conversation.
//
// Like the sync screen, it lives in its own element, kept across the app's re-renders, so the
// video keeps running; ui.ts places it into the page.

import { decodeQr } from '../core/wasm.ts';
import { grayFrame } from './qr.ts';
import { parseLink } from '../domain/invites.ts';

export interface CameraHandlers {
  /// A static code carrying a saymore link.
  link(link: NonNullable<ReturnType<typeof parseLink>>): void;
  /// A frame of another device's animated sync code.
  syncCode(): void;
}

/// The first byte of an animated sync frame (fountain.ts).
const SYNC_MAGIC = 0x78;

let root: HTMLElement | null = null;
let stop: (() => void) | null = null;

export function cameraElement(): HTMLElement {
  if (!root) {
    root = document.createElement('div');
    root.className = 'camera';
    root.innerHTML = '<div class="viewfinder"><video playsinline muted aria-label="Camera"></video><div class="aim"></div></div><p class="say">Point the camera at a saymore code, or take a photo.</p><p class="error" hidden></p>';
  }
  return root;
}

/// After the app re-renders and re-inserts the element: a moved video pauses.
export function cameraAttached(): void {
  const v = root?.querySelector('video');
  if (v && v.srcObject) void v.play().catch(() => undefined);
}

function showError(text: string): void {
  const p = root?.querySelector<HTMLElement>('.error');
  if (p) {
    p.textContent = text;
    p.hidden = !text;
  }
}

export async function startCamera(h: CameraHandlers): Promise<void> {
  stopCamera();
  cameraElement();
  showError('');
  let stream: MediaStream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' }, width: { ideal: 1920 }, height: { ideal: 1080 } }, audio: false });
  } catch {
    showError('saymore can’t use the camera. Allow camera access for saymore in your browser’s settings, then open the camera again.');
    return;
  }
  const video = root!.querySelector('video')!;
  video.srcObject = stream;
  await video.play().catch(() => undefined);
  const canvas = document.createElement('canvas');
  const g = canvas.getContext('2d', { willReadFrequently: true })!;
  let running = true;
  let raf = 0;
  stop = () => {
    running = false;
    cancelAnimationFrame(raf);
    for (const t of stream.getTracks()) t.stop();
    video.srcObject = null;
  };
  let inverted = false;
  const loop = (): void => {
    if (!running) return;
    raf = requestAnimationFrame(loop);
    if (video.readyState < 2 || !video.videoWidth) return;
    const scale = Math.min(1, 960 / video.videoWidth);
    const w = Math.round(video.videoWidth * scale);
    const ht = Math.round(video.videoHeight * scale);
    if (canvas.width !== w) {
      canvas.width = w;
      canvas.height = ht;
    }
    g.drawImage(video, 0, 0, w, ht);
    // Every other frame inverted: a code shown light on dark (a terminal's) reads too.
    const gray = grayFrame(g.getImageData(0, 0, w, ht).data, (inverted = !inverted));
    const bytes = decodeQr(gray, w, ht);
    if (!bytes) return;
    const link = parseLink(new TextDecoder().decode(bytes));
    if (link) {
      stopCamera();
      h.link(link);
    } else if (bytes[0] === SYNC_MAGIC) {
      stopCamera();
      h.syncCode();
    }
  };
  loop();
}

/// Takes a photo from the running camera, at the camera's full resolution.
export async function takePhoto(): Promise<Blob | null> {
  const video = root?.querySelector('video');
  if (!video || !video.videoWidth) return null;
  const c = document.createElement('canvas');
  c.width = video.videoWidth;
  c.height = video.videoHeight;
  c.getContext('2d')!.drawImage(video, 0, 0);
  return new Promise((ok) => c.toBlob((b) => ok(b), 'image/jpeg', 0.9));
}

export function stopCamera(): void {
  stop?.();
  stop = null;
}
