// SPDX-License-Identifier: AGPL-3.0-only
// Assembles a release: hub tarballs for each architecture, the web build with the signed
// release manifest listing everything, and dist/site.tar.gz for saymore-deploy.
//
//   node scripts/release.mjs HUB_BINARY_DIR
//
// HUB_BINARY_DIR holds static binaries named saymore-hub-x86_64 and/or saymore-hub-aarch64.

import { execFileSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, readdirSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const bins = process.argv[2];
if (!bins || !existsSync(bins)) {
  console.error('usage: node scripts/release.mjs HUB_BINARY_DIR');
  process.exit(2);
}
const stage = join(ROOT, 'target/release-hub');
rmSync(stage, { recursive: true, force: true });
mkdirSync(stage, { recursive: true });
for (const f of readdirSync(bins).filter((f) => /^saymore-hub-(x86_64|aarch64)$/.test(f))) {
  const arch = f.slice('saymore-hub-'.length);
  copyFileSync(join(bins, f), join(stage, f));
  chmodSync(join(stage, f), 0o755);
  // The tarball: saymore-hub/{saymore-hub, install.sh, uninstall.sh, units, README.md}.
  const pkg = join(ROOT, 'target/pkg', arch, 'saymore-hub');
  rmSync(dirname(pkg), { recursive: true, force: true });
  mkdirSync(pkg, { recursive: true });
  copyFileSync(join(bins, f), join(pkg, 'saymore-hub'));
  chmodSync(join(pkg, 'saymore-hub'), 0o755);
  for (const x of ['install.sh', 'uninstall.sh', 'saymore-hub.service', 'saymore-hub-update.service', 'saymore-hub-update.timer', 'README.md']) copyFileSync(join(ROOT, 'deploy/hub', x), join(pkg, x));
  chmodSync(join(pkg, 'install.sh'), 0o755);
  chmodSync(join(pkg, 'uninstall.sh'), 0o755);
  copyFileSync(join(ROOT, 'LICENSE'), join(pkg, 'LICENSE'));
  execFileSync('tar', ['--sort=name', '--owner=0', '--group=0', '--numeric-owner', '--mtime=@0', '-czf', join(stage, `saymore-hub-${arch}-linux.tar.gz`), '-C', dirname(pkg), 'saymore-hub'], { env: { ...process.env, GZIP: '-n' } });
}
execFileSync('node', [join(ROOT, 'scripts/build.mjs')], { stdio: 'inherit', env: { ...process.env, SAYMORE_HUB_DIR: stage } });
execFileSync('tar', ['--sort=name', '--owner=0', '--group=0', '--numeric-owner', '-czf', join(ROOT, 'target/site.tar.gz'), '-C', join(ROOT, 'dist'), '.'], { env: { ...process.env, GZIP: '-n' } });
copyFileSync(join(ROOT, 'target/site.tar.gz'), join(ROOT, 'dist/site.tar.gz'));
console.log('wrote dist/site.tar.gz');
