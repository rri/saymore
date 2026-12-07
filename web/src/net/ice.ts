// SPDX-License-Identifier: AGPL-3.0-only
// Module net/ice — how devices find a direct path to each other (D3, D4; round 9).
//
// Spec:
// - Devices reach each other over IPv6 host candidates, and, behind IPv4 routers, through the
//   addresses saymore's own STUN responder reports (saymore-probe, port 3478 at the host the app
//   was loaded from: the operator that already sees the address). No third party, no relay.
// - On this machine (tests, development) there is none.
// Tests: crates/saymore-probe (stun tests), tests/e2e (calls, linking).

export function iceServers(): RTCIceServer[] {
  const host = typeof location === 'undefined' ? '' : location.hostname;
  if (!host || host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]') return [];
  return [{ urls: `stun:${host}:3478` }];
}
