# saymore threat model

What saymore protects, from whom, and where its limits are. Decisions referenced as Dn are in
[PLAN.md](PLAN.md) §15.

## Assets

1. Message, attachment and call content.
2. Who talks to whom, and when (metadata).
3. Identity: a pool's keys, and who may change them.
4. The code people run.

## Parties and what each learns

| Party | Learns | Can't |
|---|---|---|
| saymore.fyi (or a mirror) | IPs that load the app or download a hub | See links (fragments aren't sent), conversations, or who talks to whom |
| A participant's hub (its owner) | Content of the conversations it carries, participants' device IPs and timing | Forge messages (authors sign), add keys to another pool, serve conversations its pool isn't in |
| Another participant | Your device's IP (direct calls, and their hub sees your devices) | Read conversations they aren't in |
| Side channel (email, messenger) | That an invite or reply was sent, the hub addresses in it; it can use an invite first | Forge an invite (signed) or a reply (MAC with the invite secret) |
| Network observer | That a device talks to a hub's IP and port, traffic volume and timing | Read content (DTLS end to end between participants' instances) |
| A VPS provider hosting a hub | Everything on that machine | — (the owner chose to trust it with their own hub) |

## Protections

- **Transport:** every hop is WebRTC DTLS between two participants' instances. Each side signs both
  DTLS fingerprints at the start of the session (attestation), so a man in the middle of the
  connection setup can't substitute a certificate. There is no app-layer encryption (decided):
  content is readable by the participant hubs that store it.
- **Integrity:** every message, roster, pool operation, invite and reply is Ed25519-signed and
  verified with strict verification in the same Rust code on devices (WASM) and hubs.
- **The hub rule (D1):** devices connect only to hubs of participant pools; hubs serve only their
  own pool's conversations to their participants. A pool's own devices may also exchange data
  directly, by camera or a local WebRTC connection, with no third party.
- **Device keys:** non-extractable WebCrypto keys, stored wrapped. With the device lock on (D37),
  the wrapping key comes from the device's own unlock through a passkey's PRF extension, and a
  stolen, locked device can't sign. Without it, the wrapping key is stored beside the key, so
  anyone who can use the browser profile can use the identity. The lock is offered only where
  the device's unlock supports PRF.
- **The setup probe (D39):** saymore.fyi learns, at hub setup, that some IPv6 address asked to be
  probed on some port, as any web server learns its visitors' addresses. The probe is generic,
  writes and stores nothing, probes only the requester's own /64, and never sees keys, pools,
  devices or contacts.
- **Hub-to-hub delivery (D40):** a hub connects only to the hubs of pools it shares a
  conversation with (participants), carrying its own pool log, which those hubs already hold.
- **Fetching by camera (D32, D33):** an animated code is readable by any camera that sees the
  screen, so whoever films it gets what it carries (identity, contacts, recent conversations).
  A link code's admit key lets one device join within 15 minutes; someone who captures it first
  joins instead, and then shows up in Devices, where it can be suspended. Fetched payloads are
  signed by the sending device and accepted only from the receiver's own pool.
- **Lost devices (D13):** any one device suspends another at once (hubs stop serving it; it stops
  voting); after 7 days it's removed and wipes itself if it connects again. A contested suspension
  is settled only by the offline recovery code (D14).
- **Hubs never vote (D5):** a compromised hub can't change who belongs to the pool.
- **Invites** are single-use (D9) and expire; private-chat invites are bound to one pool (D12), so
  the hub relaying them can't redeem them.
- **Code:** releases are reproducible from the repository; the service worker installs only files
  matching a manifest signed by the release key, and asks before activating an update; hubs
  install only signed binaries.
- **Hub host:** a hardened systemd sandbox, a single UDP port, no HTTP listener, no shell-outs except
  `curl` in the updater.

## Known limits

- **Service worker trust:** the browser fetches the service worker script itself from the server.
  A compromised saymore.fyi could eventually replace it and ship code that bypasses the signature
  check. Mirrors and reproducible builds make this detectable, not impossible.
- **Release key in CI:** automatic deploys sign the manifest in CI, so the release key is a CI
  secret, not an offline key (review item).
- **Self-asserted timestamps:** a suspended device that contests can put any time inside the
  window on its contest, even after the window passed, if no later operation was signed.
- **Fork choice** is an interim deterministic rule (longest log, then lowest hash), not an
  activity-based one; two quorums of a large pool could diverge.
- **IP exposure:** direct calls show each device's IP to the other; hubs see their participants'
  IPs. There is no anonymity layer.
- **Content at rest** on hubs and devices is protected only by the host (full-disk encryption
  recommended); there is no forward secrecy for stored history.
- **Availability:** a conversation is offline when none of its participants' hubs is online;
  two people without hubs can't talk at all (accepted).
- **Abuse:** anyone holding a valid ticket can open sessions at a hub until attestation fails; hubs
  cap sessions (512 by default) but have no rate limiting yet.
- **iOS:** behaviour of installed web apps in the background, and the camera inside them, still
  need testing on real devices (spike S5).
