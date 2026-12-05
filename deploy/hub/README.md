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

The hub listens on one UDP port, chosen at `init` and kept across restarts. The installer opens
that port in the firewall (firewalld's default and active zones, or ufw) and records what it
opened, so the uninstaller can close it again. At home the hub also asks the router to forward the
port (PCP, NAT-PMP or UPnP-IGD). If that fails, forward the UDP port shown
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

## Uninstall

1. In saymore, remove the hub from your identity (Settings → Hubs → Remove), so your devices stop
   looking for it. Conversations it carried continue through other participants' hubs.
2. On the hub machine: `sudo saymore-hub-uninstall` (or `sudo ./uninstall.sh` from the release).

It lists everything it will delete and asks you to type `delete` (`--yes` skips the question).
Then it stops the services, asks the router to delete the port mapping, closes the firewall port
the installer opened, and removes:

- the binary (`/usr/local/bin/saymore-hub`, and the updater's `.prev`/`.new` copies);
- the data in `/var/lib/saymore-hub`: the hub key, conversations and attachments (not recoverable);
- the services and timer, their enable links and any overrides (`systemctl edit`), and the timer's
  stamp;
- any other file owned by the `saymore-hub` account, then the account and its group. It looks only
  where the account can write (the service is sandboxed to its state and private temporary
  directories; the CLI can also write to the world-writable ones), which takes seconds;
- itself.

Finally it checks that none of this is left: it exits 0 only then, and otherwise lists what is
left and exits 1. It leaves the hub's lines in the system journal (they age out with the rest of
it) and the folder you unpacked the release into. If no router answers, delete the forwarding of
the hub's UDP port by hand if you set one up.
