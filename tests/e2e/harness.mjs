// SPDX-License-Identifier: AGPL-3.0-only
// Test harness: serves dist/ on localhost (a secure context) and runs real hubs.
import { spawn, execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { networkInterfaces, tmpdir } from 'node:os';
import { extname, join, normalize } from 'node:path';

const ROOT = new URL('../../', import.meta.url).pathname;
const HUB = process.env.SAYMORE_HUB_BIN ?? join(ROOT, 'target/debug/saymore-hub');
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm', '.svg': 'image/svg+xml', '.png': 'image/png', '.webmanifest': 'application/manifest+json' };

export function serveDist(dist = join(ROOT, 'dist')) {
  const server = createServer((req, res) => {
    let p = decodeURIComponent(new URL(req.url, 'http://x').pathname);
    if (p.endsWith('/')) p += 'index.html';
    const file = normalize(join(dist, p));
    if (!file.startsWith(dist) || !existsSync(file)) {
      res.writeHead(404).end();
      return;
    }
    res.writeHead(200, { 'Content-Type': TYPES[extname(file)] ?? 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(readFileSync(file));
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ url: `http://localhost:${server.address().port}/`, close: () => server.close() })));
}

/// A non-loopback IPv4 address of this machine (Firefox won't use loopback candidates).
export function lanIp() {
  for (const list of Object.values(networkInterfaces())) for (const a of list ?? []) if (a.family === 'IPv4' && !a.internal && !a.address.startsWith('100.')) return a.address;
  for (const list of Object.values(networkInterfaces())) for (const a of list ?? []) if (a.family === 'IPv4' && !a.internal) return a.address;
  throw new Error('no LAN address');
}

/// This machine's global IPv6 addresses (hubs are IPv6-only, D3).
export function globalIpv6() {
  const out = [];
  for (const list of Object.values(networkInterfaces())) for (const a of list ?? []) if (a.family === 'IPv6' && /^[23]/.test(a.address)) out.push(a.address);
  return [...new Set(out)];
}

/// A temporary directory that is removed when the test process exits.
const temps = [];
process.once('exit', () => temps.forEach((d) => rmSync(d, { recursive: true, force: true })));
export function tempDir(prefix) {
  const dir = mkdtempSync(join(tmpdir(), `saymore-${prefix}-`));
  temps.push(dir);
  return dir;
}

export async function startHub(appUrl, name = 'hub', bind = lanIp()) {
  const dir = tempDir(name);
  const env = { ...process.env, SAYMORE_HUB_DIR: dir };
  const port = 30000 + Math.floor(Math.random() * 20000);
  execFileSync(HUB, ['init', '--port', String(port)], { env });
  execFileSync(HUB, ['set', 'app_url', appUrl], { env });
  const proc = spawn(HUB, ['run', '--bind', bind], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = '';
  proc.stdout.on('data', (d) => (log += d));
  proc.stderr.on('data', (d) => (log += d));
  await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`hub didn't start: ${log}`)), 10_000);
    proc.stdout.on('data', () => {
      if (log.includes('listening')) {
        clearTimeout(t);
        resolve();
      }
    });
  });
  let current = proc;
  return {
    dir,
    port,
    /// A pairing link; `again` unpairs a paired hub first (`pair --yes`).
    pair: (again = false) => execFileSync(HUB, ['pair', ...(again ? ['--yes'] : [])], { env }).toString().match(/(\S+#h=\S+)/)[1],
    pairRaw: () => execFileSync(HUB, ['pair'], { env, stdio: ['ignore', 'pipe', 'pipe'] }),
    status: () => execFileSync(HUB, ['status'], { env }).toString(),
    stop: () => current.kill('SIGTERM'),
    /// Stops the hub and starts it again from the same data: same key, port and tickets. With
    /// `bind`, on another address (the hub's address changes).
    restart: async (bind = lanIp()) => {
      current.kill('SIGTERM');
      await new Promise((r) => current.once('exit', r));
      current = await startExisting(dir, env, bind);
      current.stdout.on('data', (d) => (log += d));
      current.stderr.on('data', (d) => (log += d));
    },
    log: () => log,
  };
}

async function startExisting(dir, env, bind) {
  const proc = spawn(HUB, ['run', '--bind', bind], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  await new Promise((r) => proc.stdout.once('data', r));
  return proc;
}
