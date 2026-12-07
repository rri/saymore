// SPDX-License-Identifier: AGPL-3.0-only
// Module media/sdp — call codecs and their settings (round 9).
//
// Spec:
// - Voice: Opus, mono, about 32 kbit/s, with in-band FEC (a lost packet is rebuilt from the next)
//   and DTX (silence sends almost nothing), 20 ms packets. Set in each side's session description
//   (`voiceSdp`), which asks the other side to send so.
// - Video: H.264 first (constrained baseline, packetization mode 1: what phone and computer
//   hardware encodes and decodes), then VP8, then the rest, in each side's session description
//   (`videoSdp`): the answering side takes the first it shares, so with VP8 everywhere, nothing
//   past it is chosen and the frame encryption (crypto/callframes) knows every format it sees.
//   (Reordering the description, not RTCRtpTransceiver.setCodecPreferences, which made Firefox
//   offers that Chromium refused to parse.) `videoCodecs` orders capability lists the same way.
// - H.264 goes first only between ends that take it: Firefox's is a software library (no hardware
//   to gain) whose encoded frames didn't survive the frame encryption in tests, so a pair with a
//   Firefox end uses VP8 both ways (`h264Here`; each end says so in its call signals).
// - Video bitrate per stream by the call's size (`videoBitrate`): each phone sends to everyone.
// Tests: tests/unit/sdp.test.mjs.

const VOICE = { stereo: '0', 'sprop-stereo': '0', useinbandfec: '1', usedtx: '1', maxaveragebitrate: '32000', minptime: '10', ptime: '20' };

/// The session description with Opus set for voice.
export function voiceSdp(sdp: string): string {
  const pt = sdp.match(/^a=rtpmap:(\d+) opus\/48000\/2\r?$/im)?.[1];
  if (!pt) return sdp;
  const eol = sdp.includes('\r\n') ? '\r\n' : '\n';
  const lines = sdp.split(eol);
  const at = lines.findIndex((l) => l.startsWith(`a=fmtp:${pt} `));
  const params = new Map<string, string>();
  if (at >= 0)
    for (const kv of lines[at].slice(`a=fmtp:${pt} `.length).split(';')) {
      const [k, v] = kv.split('=');
      if (k) params.set(k.trim(), (v ?? '').trim());
    }
  for (const [k, v] of Object.entries(VOICE)) params.set(k, v);
  const line = `a=fmtp:${pt} ${[...params].map(([k, v]) => `${k}=${v}`).join(';')}`;
  if (at >= 0) lines[at] = line;
  else lines.splice(lines.findIndex((l) => l.startsWith(`a=rtpmap:${pt} `)) + 1, 0, line);
  return lines.join(eol);
}

/// The session description with its video codecs in order: H.264 (baseline, mode 1 first), VP8,
/// then the rest as they were; with `h264` false (a Firefox end), VP8 first.
export function videoSdp(sdp: string, h264 = true): string {
  const eol = sdp.includes('\r\n') ? '\r\n' : '\n';
  const lines = sdp.split(eol);
  const name = new Map<string, string>();
  const fmtp = new Map<string, string>();
  for (const l of lines) {
    const r = l.match(/^a=rtpmap:(\d+) ([^/]+)\//);
    if (r) name.set(r[1], r[2].toLowerCase());
    const f = l.match(/^a=fmtp:(\d+) (.*)$/);
    if (f) fmtp.set(f[1], f[2]);
  }
  const rank = (pt: string): number => {
    const n = name.get(pt);
    if (n === 'h264') return (h264 ? 0 : 11) + (fmtp.get(pt)?.includes('packetization-mode=1') ? 0 : 2) + (/profile-level-id=42e0/i.test(fmtp.get(pt) ?? '') ? 0 : 1);
    if (n === 'vp8') return 10;
    return 20;
  };
  return lines
    .map((l) => {
      const m = l.match(/^(m=video \S+ \S+) (.+)$/);
      if (!m) return l;
      const pts = m[2].split(' ');
      return `${m[1]} ${pts.map((pt, i) => [pt, rank(pt), i] as const).sort((a, b) => a[1] - b[1] || a[2] - b[2]).map(([pt]) => pt).join(' ')}`;
    })
    .join(eol);
}

interface Codec {
  mimeType: string;
  sdpFmtpLine?: string;
}

/// Video codecs in order of preference: H.264 (baseline mode 1 first), then VP8, with their
/// retransmission and error-correction companions; nothing else.
export function videoCodecs<C extends Codec>(available: C[]): C[] {
  const mime = (c: C): string => c.mimeType.toLowerCase();
  const fmtp = (c: C): string => c.sdpFmtpLine ?? '';
  const rank = (c: C): number => {
    if (mime(c) === 'video/h264') return (fmtp(c).includes('packetization-mode=1') ? 0 : 2) + (/profile-level-id=42e0/i.test(fmtp(c)) ? 0 : 1);
    if (mime(c) === 'video/vp8') return 10;
    if (['video/rtx', 'video/red', 'video/ulpfec', 'video/flexfec-03'].includes(mime(c))) return 20;
    return -1;
  };
  return available.filter((c) => rank(c) >= 0).sort((a, b) => rank(a) - rank(b));
}

/// Bits per second each video stream may use, by how many others it goes to.
export const videoBitrate = (others: number): number => (others <= 1 ? 1_500_000 : others === 2 ? 900_000 : 600_000);

/// Whether this browser takes H.264 for calls (everything but Firefox).
export const h264Here = (): boolean => typeof navigator === 'undefined' || !/firefox/i.test(navigator.userAgent);
