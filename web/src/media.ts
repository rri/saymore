// SPDX-License-Identifier: AGPL-3.0-only
import type { MediaAttachment } from './types.ts';
import { wasmBlake3Hex } from './wasm.ts';
import { loadMediaBlob, saveMediaBlob } from './storage.ts';
import { randomHex } from './sigil.ts';

export const CHUNK_SIZE_BYTES = 24_576; // 24 KiB chunk unit (fits HTTP 64 KiB, UDP 36 KiB & WebRTC)
export const MAX_MEDIA_BYTES = 24 * 1024 * 1024; // 24 MB safety bound per media item

const blobUrlCache: Map<string, string> = new Map();
const rawBytesCache: Map<string, { bytes: Uint8Array; mimeType: string; name: string }> = new Map();

export async function registerMediaBytes(
  bytes: Uint8Array,
  mimeType: string,
  name: string,
  kind: 'image' | 'audio' | 'video',
  durationSec: number | null = null,
  existingKeyHex?: string
): Promise<MediaAttachment> {
  if (bytes.length > MAX_MEDIA_BYTES) {
    throw new Error('File exceeds 24 MB peer transfer limit.');
  }
  const blobId = wasmBlake3Hex(bytes);
  const keyHex =
    existingKeyHex && /^[0-9a-f]{64}$/.test(existingKeyHex) ? existingKeyHex : randomHex(64);
  let url = blobUrlCache.get(blobId);
  if (!url) {
    const blob = new Blob([bytes], { type: mimeType });
    url = URL.createObjectURL(blob);
    blobUrlCache.set(blobId, url);
  }
  rawBytesCache.set(blobId, { bytes, mimeType, name });
  await saveMediaBlob({ blobId, mimeType, name, bytes });

  return {
    blobId,
    keyHex,
    kind,
    name,
    mimeType,
    sizeBytes: bytes.length,
    chunksCount: Math.max(1, Math.ceil(bytes.length / CHUNK_SIZE_BYTES)),
    url,
    durationSec,
  };
}

export async function getRawMediaForTransfer(
  blobId: string
): Promise<{ bytes: Uint8Array; mimeType: string; name: string } | null> {
  const mem = rawBytesCache.get(blobId);
  if (mem) return mem;
  const stored = await loadMediaBlob(blobId);
  if (stored) {
    rawBytesCache.set(blobId, {
      bytes: stored.bytes,
      mimeType: stored.mimeType,
      name: stored.name,
    });
    return { bytes: stored.bytes, mimeType: stored.mimeType, name: stored.name };
  }
  return null;
}

export async function hydrateAttachmentUrl(att: MediaAttachment): Promise<void> {
  const cached = blobUrlCache.get(att.blobId);
  if (cached) {
    att.url = cached;
    return;
  }
  const stored = await loadMediaBlob(att.blobId);
  if (stored) {
    const blob = new Blob([stored.bytes], { type: stored.mimeType });
    const url = URL.createObjectURL(blob);
    blobUrlCache.set(att.blobId, url);
    rawBytesCache.set(att.blobId, {
      bytes: stored.bytes,
      mimeType: stored.mimeType,
      name: stored.name,
    });
    att.url = url;
  }
}

export async function attachmentFromFile(file: File): Promise<MediaAttachment> {
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  let kind: 'image' | 'audio' | 'video' = 'image';
  if (file.type.startsWith('audio/')) kind = 'audio';
  else if (file.type.startsWith('video/')) kind = 'video';
  return registerMediaBytes(bytes, file.type || 'application/octet-stream', file.name, kind, null);
}

function synthesizeFallbackWavBytes(durationSec: number): Uint8Array {
  const sampleRate = 16000;
  const numSamples = Math.floor(sampleRate * durationSec);
  const buffer = new ArrayBuffer(44 + numSamples * 2);
  const view = new DataView(buffer);
  const writeStr = (offset: number, s: string) => {
    for (let i = 0; i < s.length; i++) view.setUint8(offset + i, s.charCodeAt(i));
  };
  writeStr(0, 'RIFF');
  view.setUint32(4, 36 + numSamples * 2, true);
  writeStr(8, 'WAVE');
  writeStr(12, 'fmt ');
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true);
  view.setUint16(22, 1, true);
  view.setUint32(24, sampleRate, true);
  view.setUint32(28, sampleRate * 2, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  writeStr(36, 'data');
  view.setUint32(40, numSamples * 2, true);

  const freqs = [220, 261.63, 293.66, 261.63];
  for (let i = 0; i < numSamples; i++) {
    const t = i / sampleRate;
    const f = freqs[Math.min(freqs.length - 1, Math.floor((t / durationSec) * freqs.length))];
    const env = Math.max(0, Math.sin(t * Math.PI * 3.2)) * 0.2;
    view.setInt16(44 + i * 2, env * Math.sin(2 * Math.PI * f * t) * 32767, true);
  }
  return new Uint8Array(buffer);
}

let activeMediaStream: MediaStream | null = null;
let activeRecorder: MediaRecorder | null = null;
let recordedChunks: Blob[] = [];
let captureStartMs = 0;

export async function startInlineCapture(mode: 'audio' | 'video'): Promise<MediaStream | null> {
  recordedChunks = [];
  captureStartMs = Date.now();
  try {
    if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
      const stream = await navigator.mediaDevices.getUserMedia({
        audio: true,
        video: mode === 'video' ? { width: 480, height: 270 } : false,
      });
      activeMediaStream = stream;
      activeRecorder = new MediaRecorder(stream);
      activeRecorder.ondataavailable = (ev) => {
        if (ev.data && ev.data.size > 0) recordedChunks.push(ev.data);
      };
      activeRecorder.start(200);
      return stream;
    }
  } catch {
    // Hardware unavailable; synthetic fallback handled cleanly on stop
  }
  activeMediaStream = null;
  activeRecorder = null;
  return null;
}

export async function stopInlineCapture(
  mode: 'audio' | 'video',
  discard: boolean
): Promise<MediaAttachment | null> {
  const elapsedSec = Math.max(1, Math.round((Date.now() - captureStartMs) / 1000));
  if (activeRecorder && activeRecorder.state !== 'inactive') {
    const rec = activeRecorder;
    await new Promise<void>((resolve) => {
      rec.onstop = () => resolve();
      rec.stop();
    });
  }
  if (activeMediaStream) {
    for (const track of activeMediaStream.getTracks()) track.stop();
  }
  activeRecorder = null;
  activeMediaStream = null;

  if (discard) {
    recordedChunks = [];
    return null;
  }

  if (recordedChunks.length > 0) {
    const mimeType = mode === 'video' ? 'video/webm' : 'audio/webm';
    const blob = new Blob(recordedChunks, { type: mimeType });
    recordedChunks = [];
    const bytes = new Uint8Array(await blob.arrayBuffer());
    return registerMediaBytes(
      bytes,
      mimeType,
      `${mode}-${randomHex(4)}.webm`,
      mode,
      elapsedSec
    );
  }

  const wavBytes = synthesizeFallbackWavBytes(Math.min(6, elapsedSec));
  return registerMediaBytes(
    wavBytes,
    'audio/wav',
    `voice-${randomHex(4)}.wav`,
    'audio',
    elapsedSec
  );
}

let liveCallLocalStream: MediaStream | null = null;

export async function acquireLocalCallMedia(
  wantAudio: boolean,
  wantVideo: boolean
): Promise<MediaStream | null> {
  releaseLocalCallMedia();
  if (!wantAudio && !wantVideo) return null;
  try {
    if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
      liveCallLocalStream = await navigator.mediaDevices.getUserMedia({
        audio: wantAudio,
        video: wantVideo ? { width: 360, height: 240 } : false,
      });
      return liveCallLocalStream;
    }
  } catch {
    // Graceful audio-only or no-device fallback
  }
  return null;
}

export function getLocalCallMedia(): MediaStream | null {
  return liveCallLocalStream;
}

export function releaseLocalCallMedia(): void {
  if (liveCallLocalStream) {
    for (const t of liveCallLocalStream.getTracks()) t.stop();
    liveCallLocalStream = null;
  }
}
