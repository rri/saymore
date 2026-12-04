# saymore hub

The hub is an always-on Linux daemon that makes your identity reachable, keeps your
conversations while your devices are offline, and carries calls (docs/PLAN.md §6).

## Install

Download the release for your machine from https://saymore.fyi (x86-64 or ARM64), check it, unpack,
and run the installer:

```sh
tar xzf saymore-hub-x86_64-linux.tar.gz
cd saymore-hub
sudo ./install.sh            # or: sudo ./install.sh --port 41641
sudo -u saymore-hub SAYMORE_HUB_DIR=/var/lib/saymore-hub saymore-hub pair
```

Open the printed link in saymore on one of your devices (Paste a link) and approve.

## Reachability

The hub listens on one UDP port, chosen at `init` and kept across restarts. At home it asks the
router to forward that port (PCP, NAT-PMP or UPnP-IGD). If that fails, forward the UDP port shown
by `saymore-hub status` to this machine. On a server with a public address nothing is needed. If the
port ever becomes unavailable, `saymore-hub init --new` creates a new hub (pair it again).

## Updates

`saymore-hub-update.timer` runs `saymore-hub update` daily: it installs a newer release only if its hash
matches the release manifest signed by the saymore release key built into the binary.
`saymore-hub set auto_update off` turns this off.

## Settings

`saymore-hub set KEY VALUE`, then `systemctl restart saymore-hub`:

| Key | Meaning |
|---|---|
| `addrs` | Extra public addresses to announce (comma-separated) |
| `retention_days` | Delete messages older than this (default: keep forever) |
| `max_attachment_mb` | Largest attachment this hub accepts (default 100) |
| `upload_mbps` | Upload bandwidth, which sets the call size cap (default 20) |
| `portmap` | `off` to stop asking the router for a port mapping |
| `auto_update` | `off` to stop automatic updates |
