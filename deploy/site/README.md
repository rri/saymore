# Deploying saymore.fyi

saymore.fyi serves static files only: the web app, its service worker, the hub releases and the
signed release manifest (docs/PLAN.md §11). It runs no saymore service; Caddy serves the files.

Every push to `main` that passes CI is built, its release manifest signed, and the site installed
on the server. The workflow is `.github/workflows/ci.yml`.

| File | On the server |
|---|---|
| `saymore-deploy` | `/usr/local/sbin/saymore-deploy` (root, 755) |
| `sudoers` | `/etc/sudoers.d/saymore-deploy` (root, 440) |
| `authorized_keys` | one line appended to `~deploy/.ssh/authorized_keys` |
| `Caddyfile` | added to `/etc/caddy/Caddyfile` |

Releases live in `/mnt/data/saymore/www/releases/<date>-<commit>/`; `/mnt/data/saymore/www/current`
points at the one served.

## The probe service (D39)

`saymore-probe` (`crates/saymore-probe`) answers `https://saymore.fyi/probe` for hub installers, and
(round 9) STUN binding requests on UDP 3478, IPv4 and IPv6, so call devices behind IPv4 routers learn
their public address; it relays nothing and logs nothing. The host's firewall (and the cloud provider's)
must let UDP 3478 in. It runs
as `saymore-probe.service` (DynamicUser, sandboxed, no state), behind the `handle /probe` block in
the Caddyfile. Install or update it as root:
build the static binary (`cargo build --release -p saymore-probe` in Alpine, for the server's architecture:
`podman run --platform linux/amd64 …`), then
`install -m 755 saymore-probe /usr/local/bin/ && install -m 644 saymore-probe.service /etc/systemd/system/
&& systemctl daemon-reload && systemctl enable --now saymore-probe`. CI doesn't deploy it.

## How a deploy works

1. CI checks formatting, Clippy and every Rust test; type-checks the web app; runs the unit tests,
   the browser tests (Chromium, Firefox, WebKit) against a real hub and the visual checks of every
   screen in light and dark; audits Rust and npm dependencies; and builds static hubs for x86-64
   and ARM64 (each natively, in Alpine).
2. The deploy job checks that its commit is still the newest on `main`, builds the site with the
   hub releases, and signs the release manifest with the release key.
3. It joins the tailnet as a short-lived `tag:ci` node and sends the site tarball over SSH as the
   `deploy` user.
4. saymore's key can run only `saymore-deploy`. It checks the checksum, unpacks into a new release
   directory, checks the essential files and the manifest signature line, and switches `current`.

## GitHub settings (repository rri/saymore)

Create a `production` environment (deployments from `main` only) holding:

- `TS_OAUTH_CLIENT_ID`, `TS_OAUTH_SECRET`: the Tailscale OAuth client with the tag `tag:ci`
  (the same kind fluxo uses).
- `DEPLOY_SSH_KEY`: the private half of saymore's deploy key.
- `DEPLOY_KNOWN_HOSTS`: the server's SSH host key, as `100.82.93.4 ssh-ed25519 …`, taken from
  the server itself: `ssh root@SERVER 'cat /etc/ssh/ssh_host_ed25519_key.pub' | awk '{print "100.82.93.4", $1, $2}'`.
- `RELEASE_SIGNING_KEY`: the release key (PEM, PKCS#8 Ed25519) whose public half is `release.pub`.
  Devices and hubs only accept releases signed by it.

## Setting up the server (once)

As root, from a checkout of this directory:

```sh
install -d -m 755 /mnt/data/saymore/www/releases
sed "s|ssh-ed25519 REPLACE_WITH_PUBLIC_KEY saymore-deploy|$(cat saymore-deploy.pub)|" authorized_keys \
  | grep -v '^#' >> /var/lib/deploy/.ssh/authorized_keys
install -m 755 saymore-deploy /usr/local/sbin/saymore-deploy
install -m 440 sudoers /etc/sudoers.d/saymore-deploy && visudo -c
cat Caddyfile >> /etc/caddy/Caddyfile
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile && systemctl reload caddy
```

## By hand

- Roll back: `ln -sfn /mnt/data/saymore/www/releases/<previous> /mnt/data/saymore/www/current`.
- Deploy logs: `journalctl -t saymore-deploy`.
- Deploy from a workstation (with the deploy key): `npm run release` writes `dist/site.tar.gz`;
  then `ssh -i KEY deploy@SERVER "$(sha256sum dist/site.tar.gz | cut -d' ' -f1) $(git rev-parse HEAD)" < dist/site.tar.gz`.
