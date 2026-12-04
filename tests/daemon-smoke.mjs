// SPDX-License-Identifier: AGPL-3.0-only
// Standalone baked-in daemon smoke test: zero external files, direct peer-link app serving,
// guest mailbox auth, Host/Origin CSRF guard, and RFC 5389 STUN.
import { spawn } from 'node:child_process';
import { copyFileSync, mkdtempSync, rmSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import dgram from 'node:dgram';
import http from 'node:http';
import { randomBytes } from 'node:crypto';

const UI_PORT = 17441;
const PEER_PORT = 17440;
const STUN_PORT = 13478;
const UI = `http://127.0.0.1:${UI_PORT}`;
const PEER = `http://127.0.0.1:${PEER_PORT}`;
// Same headers the web client sends (web/src/webrtc.ts LOCAL_API_HEADERS); required since VULN-11.
const LOCAL_HEADERS = { 'Content-Type': 'application/json', 'X-Saymore-Local': '1' };

// Copy ONLY the saymore-daemon binary into an isolated empty directory to prove dist/index.html is baked in!
const isolatedDir = mkdtempSync(join(tmpdir(), 'saymore-standalone-'));
const isolatedBin = join(isolatedDir, 'saymore-daemon');
copyFileSync('./target/release/saymore-daemon', isolatedBin);
chmodSync(isolatedBin, 0o755);

const daemon = spawn(
  isolatedBin,
  [
    '--no-open',
    '--bind', '127.0.0.1',
    '--ui-port', String(UI_PORT),
    '--peer-port', String(PEER_PORT),
    '--stun-port', String(STUN_PORT),
  ],
  { cwd: isolatedDir, stdio: 'pipe' }
);

await new Promise((resolve) => {
  daemon.stdout.on('data', (chunk) => {
    if (String(chunk).includes('saymore-daemon active')) resolve();
  });
  setTimeout(resolve, 800);
});

function rawHttpGetWithHost(port, path, hostHeader) {
  return new Promise((resolve) => {
    const req = http.request(
      { host: '127.0.0.1', port, path, method: 'GET', headers: { Host: hostHeader } },
      (res) => resolve(res.statusCode)
    );
    req.on('error', () => resolve(0));
    req.end();
  });
}

let failures = 0;
const check = (name, cond, extra = '') => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`);
  if (!cond) failures++;
};

try {
  // 1. Standalone binary serves baked-in bundle on local UI with zero external files
  const r1 = await fetch(`${UI}/`);
  const html = await r1.text();
  check('standalone binary serves baked-in UI bundle', r1.status === 200 && html.includes('__SAYMORE_WASM_B64__'));
  check('UI sets CSP', (r1.headers.get('content-security-policy') || '').includes("default-src 'self'"));

  // 2. Peer distribution link (GET / on peer port) opens full saymore app directly!
  const peerRoot = await fetch(`${PEER}/`);
  const peerHtml = await peerRoot.text();
  check(
    'clicking peer link serves full saymore app directly',
    peerRoot.status === 200 && peerHtml.includes('__SAYMORE_WASM_B64__') && Boolean(peerRoot.headers.get('x-bundle-blake3'))
  );

  // 3. Local handoff ping endpoint sets CORS header
  const ping = await fetch(`${UI}/api/local/ping`);
  check('local ping endpoint supports CORS handoff check', ping.status === 200 && ping.headers.get('access-control-allow-origin') === '*');

  const info = await (await fetch(`${UI}/api/local/info`)).json();
  check('local info reports peer endpoint', info.peerEndpoint === `127.0.0.1:${PEER_PORT}`, info.peerEndpoint);

  // 4. DNS-rebinding & CSRF guards
  const rebindStatus = await rawHttpGetWithHost(UI_PORT, '/api/local/info', `evil.example:${UI_PORT}`);
  check('rejects foreign Host header (DNS rebinding guard)', rebindStatus === 403, String(rebindStatus));

  const csrf = await fetch(`${UI}/api/local/register`, {
    method: 'POST',
    headers: { ...LOCAL_HEADERS, Origin: 'http://evil.example' },
    body: '{"instanceId":"x"}',
  });
  check('rejects cross-origin POST (CSRF guard)', csrf.status === 403, String(csrf.status));

  // VULN-11: state-changing local calls without X-Saymore-Local (e.g. a cross-site
  // <form enctype="text/plain"> or <script src>) must be refused.
  const noHeaderPost = await fetch(`${UI}/api/local/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'text/plain' },
    body: '{"instanceId":"x"}',
  });
  check('rejects local POST without X-Saymore-Local (VULN-11)', noHeaderPost.status === 403, String(noHeaderPost.status));
  const noHeaderPoll = await fetch(`${UI}/api/local/signal/poll`);
  check('rejects mailbox poll without X-Saymore-Local (VULN-11)', noHeaderPoll.status === 403, String(noHeaderPoll.status));

  const ext = await fetch(`${PEER}/api/local/info`);
  check('local API not exposed on peer port', ext.status === 404, String(ext.status));

  // 5. Guest browser mailbox auth on peer port (for direct link visitors without local daemon)
  const regGuest = await (await fetch(`${PEER}/api/p2p/register`, {
    method: 'POST',
    body: JSON.stringify({ instanceId: 'inst_guest1', poolId: 'pool_g1', mailboxSecret: 'secret_guest_1234567890' }),
  })).json();
  check('guest browser registers signaling mailbox on peer', regGuest.ok === true);

  const hijackAttempt = await (await fetch(`${PEER}/api/p2p/register`, {
    method: 'POST',
    body: JSON.stringify({ instanceId: 'inst_guest1', poolId: 'pool_evil', mailboxSecret: 'wrong_secret_1234567890' }),
  })).json();
  check('blocks mailbox hijack with wrong secret', hijackAttempt.ok === false);

  await fetch(`${PEER}/api/p2p/signal`, {
    method: 'POST',
    body: JSON.stringify({ fromInstanceId: 'inst_peer', targetInstanceId: 'inst_guest1', sigType: 'sdp' }),
  });

  const wrongPoll = await (await fetch(`${PEER}/api/p2p/poll`, {
    method: 'POST',
    body: JSON.stringify({ instanceId: 'inst_guest1', mailboxSecret: 'wrong_secret_1234567890' }),
  })).json();
  check('wrong secret cannot drain guest mailbox', wrongPoll.length === 0);

  const rightPoll = await (await fetch(`${PEER}/api/p2p/poll`, {
    method: 'POST',
    body: JSON.stringify({ instanceId: 'inst_guest1', mailboxSecret: 'secret_guest_1234567890' }),
  })).json();
  check('valid secret drains guest signaling mailbox', rightPoll.length === 1 && rightPoll[0].fromInstanceId === 'inst_peer');

  // 6. Local recipient check (zero third-party relaying)
  await fetch(`${UI}/api/local/register`, {
    method: 'POST',
    headers: LOCAL_HEADERS,
    body: JSON.stringify({ instanceId: 'inst_local', poolId: 'pool_local' }),
  });
  await fetch(`${PEER}/api/p2p/signal`, {
    method: 'POST',
    body: JSON.stringify({ fromInstanceId: 'inst_x', targetInstanceId: 'inst_unknown_third_party', sigType: 'sdp' }),
  });
  await fetch(`${PEER}/api/p2p/signal`, {
    method: 'POST',
    body: JSON.stringify({ fromInstanceId: 'inst_y', targetInstanceId: 'inst_local', sigType: 'sdp' }),
  });
  const inbox = await (await fetch(`${UI}/api/local/signal/poll`, { headers: LOCAL_HEADERS })).json();
  check(
    'queues only signals addressed to local instance',
    inbox.length === 1 && inbox[0].fromInstanceId === 'inst_y',
    JSON.stringify(inbox.map((x) => x.fromInstanceId))
  );

  // 6b. Multi-window local mailboxes (Ramnath + Anu on same localhost:7441 UI server)
  await fetch(`${UI}/api/local/register`, {
    method: 'POST',
    headers: LOCAL_HEADERS,
    body: JSON.stringify({ instanceId: 'inst_ramnath', poolId: 'pool_ramnath' }),
  });
  await fetch(`${UI}/api/local/register`, {
    method: 'POST',
    headers: LOCAL_HEADERS,
    body: JSON.stringify({ instanceId: 'inst_anu', poolId: 'pool_anu' }),
  });
  await fetch(`${UI}/api/local/signal/send`, {
    method: 'POST',
    headers: LOCAL_HEADERS,
    body: JSON.stringify({
      envId: 'env_a2r',
      fromInstanceId: 'inst_anu',
      targetInstanceId: 'inst_ramnath',
      toEndpoint: `127.0.0.1:${PEER_PORT}`,
      sigType: 'sdp',
    }),
  });
  const anuPoll = await (await fetch(`${UI}/api/local/signal/poll?instanceId=inst_anu`, { headers: LOCAL_HEADERS })).json();
  const ramPoll = await (await fetch(`${UI}/api/local/signal/poll?instanceId=inst_ramnath`, { headers: LOCAL_HEADERS })).json();
  check(
    'multi-window local mailboxes isolate Anu and Ramnath queues without clobbering',
    anuPoll.length === 0 && ramPoll.length === 1 && ramPoll[0].fromInstanceId === 'inst_anu'
  );

  // 7. RFC 5389 STUN Binding
  const sock = dgram.createSocket('udp4');
  const tx = randomBytes(12);
  const req = Buffer.alloc(20);
  req.writeUInt16BE(0x0001, 0);
  req.writeUInt16BE(0, 2);
  req.writeUInt32BE(0x2112a442, 4);
  tx.copy(req, 8);
  const resp = await new Promise((resolve) => {
    const t = setTimeout(() => resolve(null), 1500);
    sock.on('message', (m) => { clearTimeout(t); resolve(m); });
    sock.bind(0, '127.0.0.1', () => sock.send(req, STUN_PORT, '127.0.0.1'));
  });
  if (resp) {
    const port = resp.readUInt16BE(26) ^ 0x2112;
    const ip = [0, 1, 2, 3].map((i) => resp[28 + i] ^ [0x21, 0x12, 0xa4, 0x42][i]).join('.');
    check('STUN binding success + matching tx id', resp.readUInt16BE(0) === 0x0101 && resp.subarray(8, 20).equals(tx));
    check('STUN XOR-MAPPED-ADDRESS reflects our socket', ip === '127.0.0.1' && port === sock.address().port, `${ip}:${port}`);
  } else {
    check('STUN response received', false);
  }
  sock.close();
} finally {
  daemon.kill('SIGTERM');
  rmSync(isolatedDir, { recursive: true, force: true });
}

console.log(failures === 0 ? '\nALL DAEMON CHECKS PASSED' : `\n${failures} FAILURE(S)`);
process.exit(failures ? 1 : 0);
