# saymore hub

The hub is an always-on Linux daemon that makes your identity reachable, keeps your
conversations while your devices are offline, wakes them with notifications, and passes the
signals that let calls connect; calls themselves go device to device (docs/PLAN.md §6).

## What a hub needs

A computer that stays on, with:

- a stable public IPv6 address (from your internet provider and router);
- one UDP port from 5051–5060 free (the installer picks the first free one and keeps it);
- incoming UDP on that port allowed: in this computer's firewall (the installer opens it in
  firewalld or ufw) and in your router's IPv6 firewall, or your cloud provider's firewall. The
  installer names the port if it can't get through;
- for notifications (optional, per device), outgoing HTTPS (TCP 443) to the browsers' push
  services, such as web.push.apple.com, fcm.googleapis.com and updates.push.services.mozilla.com.

The installer checks all of this before it installs anything (D39). The last check asks
saymore.fyi's generic probe to send one test packet to this computer; the probe only sends to the
network the request came from and stores nothing. If a check fails, the installer says what's
missing, undoes what it changed, and exits.

## Install

Download the release for your machine from https://saymore.fyi (x86-64 or ARM64), unpack it, and
run the installer, then pair the hub:

```sh
tar xzf saymore-hub-x86_64-linux.tar.gz
cd saymore-hub
sudo ./install.sh
sudo -u saymore-hub SAYMORE_HUB_DIR=/var/lib/saymore-hub saymore-hub pair
```

Scan the printed code with saymore's camera button on one of your devices, or open the printed link
there.

To pair a hub that is paired with another identity (one you erased, or a hub you are taking
over), run the same command: it says which identity it is paired with and asks before unpairing
it (`pair --yes` confirms without asking). The other identity's encrypted data on the hub expires
with the retention period.

## Addresses

The hub listens on its UDP port (5051–5060) at this computer's stable public IPv6 addresses, and nowhere else (no
IPv4, no port mapping). It checks the addresses every minute. When they change (for example
when your provider renumbers), it publishes a new hub record, keeps answering on the old address
while the system still has it, and hands the updated record to each contact's hubs, which pass
it on to their devices (D40).

## Updates

`saymore-hub-update.timer` runs `saymore-hub update` daily: it installs a newer release only if its hash
matches the release manifest signed by the saymore release key built into the binary.
`saymore-hub set auto_update off` turns this off.

## Settings

`saymore-hub set KEY VALUE`, then `systemctl restart saymore-hub`:

| Key | Meaning |
|---|---|
| `retention_days` | Delete messages older than this (default: keep forever) |
| `max_attachment_mb` | Largest attachment this hub accepts (default 100) |
| `auto_update` | `off` to stop automatic updates |
| `guest_quota_mb` | Space each pool you share this hub with may use (default 1024) |
| `max_sessions` | Most connections at once (default 512) |
| `app_url` | The app's address, for pairing links and updates, if you use a mirror (default `https://saymore.fyi/`) |

Your own devices can also change the first four in saymore (Options → Hubs → Details).

## Uninstall

1. In saymore, remove the hub from your identity (Options → Hubs → Remove), so your devices stop
   looking for it. Conversations it carried continue through other participants' hubs.
2. On the hub machine: `sudo saymore-hub-uninstall` (or `sudo ./uninstall.sh` from the release).

It lists everything it will delete and asks you to type `delete` (`--yes` skips the question).
Then it stops the services, closes the firewall port the installer opened, and removes:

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
it), the folder you unpacked the release into, and any rule you added in your router's firewall.
