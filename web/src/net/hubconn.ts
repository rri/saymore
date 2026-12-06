// SPDX-License-Identifier: AGPL-3.0-only
// Module net/hubconn — a connection from this device to one hub, made from a ticket alone (docs/PLAN.md §6.4):
// the browser builds the hub's side of the WebRTC session from the ticket's address, ICE
// credentials and certificate fingerprint, so no signaling exchange is needed. The first frame
// is a signed attestation binding this DTLS session to the device key; the hub answers with
// its own, which is checked against the ticket.

import { checkAttest } from '../core/wasm.ts';
import { type Bytes, concat, eq, hex, random, unhex } from '../lib/bytes.ts';
import { TAG_ATTEST, attestBody, decodeAttest } from '../proto/attest.ts';
import { type Frame, decodeFrame, encodeFrame } from '../proto/frame.ts';
import * as F from '../proto/frames.ts';
import type { Ticket } from '../proto/link.ts';

export interface Me {
  pub: Bytes;
  pool: Bytes;
  log(): Bytes;
  sign(tag: string, body: Bytes): Promise<Bytes>;
}

export type ConnState = 'connecting' | 'open' | 'closed';

function fingerprintOf(sdp: string): Bytes {
  const m = sdp.match(/a=fingerprint:sha-256 ([0-9A-Fa-f:]+)/);
  if (!m) throw new Error('no sha-256 fingerprint');
  return unhex(m[1].replace(/:/g, '').toLowerCase());
}

const fpText = (fp: Bytes): string => Array.from(fp, (b) => b.toString(16).padStart(2, '0').toUpperCase()).join(':');

/// The hub's half of the session, built locally from the ticket.
export function answerFromTicket(offerSdp: string, t: Ticket): string {
  const mid = offerSdp.match(/a=mid:(\S+)/)?.[1] ?? '0';
  const lines = [
    'v=0',
    'o=- 1 1 IN IP4 0.0.0.0',
    's=-',
    't=0 0',
    `a=group:BUNDLE ${mid}`,
    'a=ice-lite',
    'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
    'c=IN IP4 0.0.0.0',
    `a=mid:${mid}`,
    `a=ice-ufrag:${t.rec.ufrag}`,
    `a=ice-pwd:${t.rec.pwd}`,
    `a=fingerprint:sha-256 ${fpText(t.rec.fp)}`,
    'a=setup:passive',
    'a=sctp-port:5000',
    'a=max-message-size:262144',
  ];
  let prio = 2130706431;
  t.rec.addrs.forEach((ip, i) => lines.push(`a=candidate:${i + 1} 1 udp ${prio--} ${ip} ${t.rec.port} typ host`));
  lines.push('a=end-of-candidates', '');
  return lines.join('\r\n');
}

export class HubConn {
  state: ConnState = 'connecting';
  member = false;
  hubPool: Bytes | null = null;
  private pc: RTCPeerConnection | null = null;
  private dc: RTCDataChannel | null = null;
  private localFp: Bytes = new Uint8Array(32);
  private lastRx = Date.now();
  private keepalive: ReturnType<typeof setInterval> | null = null;
  readonly key: string;

  constructor(
    public ticket: Ticket,
    private me: Me,
    private onFrame: (c: HubConn, f: Frame) => void,
    private onState: (c: HubConn) => void,
  ) {
    this.key = hex(ticket.hub);
  }

  async connect(timeoutMs = 15_000): Promise<void> {
    const pc = new RTCPeerConnection();
    this.pc = pc;
    const dc = pc.createDataChannel('saymore', { ordered: true });
    dc.binaryType = 'arraybuffer';
    this.dc = dc;
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    this.localFp = fingerprintOf(pc.localDescription!.sdp);
    await pc.setRemoteDescription({ type: 'answer', sdp: answerFromTicket(pc.localDescription!.sdp, this.ticket) });
    const timer = setTimeout(() => {
      if (this.state === 'connecting') this.close();
    }, timeoutMs);
    pc.onconnectionstatechange = () => {
      if (pc.connectionState === 'failed' || pc.connectionState === 'closed' || pc.connectionState === 'disconnected') this.close();
    };
    dc.onopen = async () => {
      clearTimeout(timer);
      const a = { key: this.me.pub, pool: this.me.pool, peer: this.ticket.hub, localFp: this.localFp, remoteFp: this.ticket.rec.fp, nonce: random(16), ts: Date.now() };
      const body = attestBody(a);
      const sig = await this.me.sign(TAG_ATTEST, body);
      this.send({ t: F.HELLO, vals: [concat(body, sig), this.me.log()] });
    };
    dc.onmessage = (e) => {
      this.lastRx = Date.now();
      let f: Frame;
      try {
        f = decodeFrame(new Uint8Array(e.data as ArrayBuffer));
      } catch {
        return;
      }
      if (f.t === F.WELCOME) {
        const att = f.vals[0] as Bytes;
        // The hub proves it holds the ticket's key and sits at the end of this DTLS session.
        const parsed = (() => {
          try {
            return decodeAttest(att);
          } catch {
            return null;
          }
        })();
        if (!parsed || !eq(parsed.key, this.ticket.hub) || !checkAttest(this.me.pub, this.localFp, this.ticket.rec.fp, att)) {
          this.close();
          return;
        }
        this.hubPool = eq(parsed.pool, new Uint8Array(32)) ? null : parsed.pool;
        this.member = f.vals[2] === 1;
        this.state = 'open';
        // ICE keeps answering even if the hub restarted and lost this session, so silence on
        // the data channel is the signal to reconnect.
        this.keepalive = setInterval(() => {
          if (Date.now() - this.lastRx > 25_000) this.close();
          else this.send({ t: F.PING, vals: [] });
        }, 8_000);
        this.onState(this);
      }
      this.onFrame(this, f);
    };
    dc.onclose = () => this.close();
  }

  send(f: Frame): boolean {
    if (!this.dc || this.dc.readyState !== 'open') return false;
    this.dc.send(encodeFrame(f) as Uint8Array<ArrayBuffer>);
    return true;
  }

  /// Waits until the send buffer drains below `limit` bytes (for uploads).
  async drain(limit = 1 << 20): Promise<void> {
    while (this.dc && this.dc.readyState === 'open' && this.dc.bufferedAmount > limit) {
      await new Promise((r) => setTimeout(r, 20));
    }
  }

  close(): void {
    if (this.state === 'closed') return;
    this.state = 'closed';
    if (this.keepalive) clearInterval(this.keepalive);
    try {
      this.dc?.close();
      this.pc?.close();
    } catch {
      /* already closed */
    }
    this.onState(this);
  }
}
