// SPDX-License-Identifier: AGPL-3.0-only
// Module crypto/callworker — the call media worker (D46): runs the frame transform for RTCRtpScriptTransform, where the
// browser supports it (Firefox, Safari, recent Chrome). Keys arrive from the app by message.

import { type FrameKeys, type Stats, frameTransform } from './callframes.ts';

interface Transformer {
  readable: ReadableStream;
  writable: WritableStream;
  options: { dir: 'send' | 'recv'; kind: 'audio' | 'video' };
}

const scope = self as unknown as {
  onrtctransform: ((e: { transformer: Transformer }) => void) | null;
  onmessage: ((e: MessageEvent) => void) | null;
  postMessage(m: unknown): void;
};

let keys: FrameKeys = { send: null, recv: new Map() };
const stats: Stats = { sealed: 0, opened: 0, dropped: 0 };

scope.onmessage = (e) => {
  if (e.data?.t === 'keys') keys = e.data.keys as FrameKeys;
  if (e.data?.t === 'stats') scope.postMessage({ t: 'stats', stats });
};

scope.onrtctransform = (e) => {
  const t = e.transformer;
  t.readable.pipeThrough(frameTransform(t.options.dir, t.options.kind, () => keys, stats)).pipeTo(t.writable);
};
