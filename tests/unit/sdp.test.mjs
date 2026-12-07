// SPDX-License-Identifier: AGPL-3.0-only
// Call codecs and settings (web/src/media/sdp.ts, round 9).
import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as esbuild from 'esbuild';

const dir = mkdtempSync(join(tmpdir(), 'saymore-sdp-'));
after(() => rmSync(dir, { recursive: true, force: true }));
await esbuild.build({ entryPoints: ['web/src/media/sdp.ts'], bundle: true, format: 'esm', outdir: dir, logLevel: 'error' });
const S = await import(join(dir, 'sdp.js'));

const offer = ['v=0', 'm=audio 9 UDP/TLS/RTP/SAVPF 111 63', 'a=rtpmap:111 opus/48000/2', 'a=rtcp-fb:111 transport-cc', 'a=fmtp:111 minptime=10;useinbandfec=1', 'a=rtpmap:63 red/48000/2', ''].join('\r\n');

test('Opus is set for voice: mono, FEC, DTX, 32 kbit/s, keeping what was there', () => {
  const out = S.voiceSdp(offer);
  const fmtp = out.split('\r\n').find((l) => l.startsWith('a=fmtp:111 '));
  for (const p of ['stereo=0', 'sprop-stereo=0', 'useinbandfec=1', 'usedtx=1', 'maxaveragebitrate=32000', 'minptime=10', 'ptime=20']) assert.ok(fmtp.includes(p), p);
  assert.equal(out.split('\r\n').length, offer.split('\r\n').length, 'one line changed, none added');
  // Without an fmtp line, one is added after the rtpmap.
  const bare = S.voiceSdp(offer.replace('a=fmtp:111 minptime=10;useinbandfec=1\r\n', ''));
  const lines = bare.split('\r\n');
  assert.ok(lines[lines.indexOf('a=rtpmap:111 opus/48000/2') + 1].startsWith('a=fmtp:111 '));
  assert.equal(S.voiceSdp('v=0\r\n'), 'v=0\r\n', 'no Opus, nothing changed');
});

test('video prefers hardware-friendly H.264, then VP8, and offers nothing else', () => {
  const caps = [
    { mimeType: 'video/VP9', sdpFmtpLine: 'profile-id=0' },
    { mimeType: 'video/VP8' },
    { mimeType: 'video/rtx', sdpFmtpLine: 'apt=96' },
    { mimeType: 'video/H264', sdpFmtpLine: 'level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42e01f' },
    { mimeType: 'video/H264', sdpFmtpLine: 'level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640c1f' },
    { mimeType: 'video/H264', sdpFmtpLine: 'level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f' },
    { mimeType: 'video/AV1' },
  ];
  const out = S.videoCodecs(caps).map((c) => `${c.mimeType} ${c.sdpFmtpLine ?? ''}`.trim());
  assert.deepEqual(out, [
    'video/H264 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f',
    'video/H264 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640c1f',
    'video/H264 level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42e01f',
    'video/VP8',
    'video/rtx apt=96',
  ]);
  assert.deepEqual([S.videoBitrate(1), S.videoBitrate(2), S.videoBitrate(3)], [1_500_000, 900_000, 600_000]);
});

test('a description lists H.264 first, then VP8, then the rest as they were', () => {
  const sdp = [
    'v=0',
    'm=audio 9 UDP/TLS/RTP/SAVPF 111',
    'a=rtpmap:111 opus/48000/2',
    'm=video 9 UDP/TLS/RTP/SAVPF 96 97 98 99 102 103 45',
    'a=rtpmap:96 VP8/90000',
    'a=rtpmap:97 rtx/90000',
    'a=fmtp:97 apt=96',
    'a=rtpmap:98 VP9/90000',
    'a=rtpmap:99 H264/90000',
    'a=fmtp:99 level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42e01f',
    'a=rtpmap:102 H264/90000',
    'a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f',
    'a=rtpmap:103 rtx/90000',
    'a=rtpmap:45 AV1/90000',
    '',
  ].join('\r\n');
  const out = S.videoSdp(sdp);
  assert.ok(out.includes('m=video 9 UDP/TLS/RTP/SAVPF 102 99 96 97 98 103 45'), out.split('\r\n')[3]);
  assert.ok(out.includes('m=audio 9 UDP/TLS/RTP/SAVPF 111'), 'audio untouched');
  assert.equal(out.split('\r\n').length, sdp.split('\r\n').length);
  // With a Firefox end: VP8 first, H.264 after it.
  assert.ok(S.videoSdp(sdp, false).includes('m=video 9 UDP/TLS/RTP/SAVPF 96 102 99 97 98 103 45'));
});
