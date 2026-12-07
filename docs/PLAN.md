# saymore — Design (hub model)

Status: **design agreed and implemented; decisions D1–D50 made (2026-12-06; see §16 for status and departures).** This replaces every earlier version of this document. Items marked **Dn** are decisions (§15). Items marked **Sn** are technical facts still to be confirmed by a spike (§13).

Decided:
- License: AGPL-3.0-only. Rust for the protocol core and the hub, BLAKE3 in WASM.
- ~~No app-layer encryption.~~ **Revised in round 4 (D41):** message content and attachments are encrypted end to end on devices; hubs store only ciphertext. Transport is still WebRTC DTLS, with DTLS fingerprints signed by instance keys.
- **Device instances run in the browser**, as a PWA served from `https://saymore.fyi`, the same on phones and desktops. There are no native mobile or desktop apps.
- **Hubs are a native static daemon** (`saymore-hub`) for **Linux only** (D3), on x86-64 and ARM64, built against musl and packaged as a systemd service. Hub-specific behaviour lives only in the hub. Everything else in the user experience is identical.
- Identity semantics are unchanged: instances are replaceable but not ephemeral, the identity pool is the persistent entity, and keys rotate underneath it.
- **The hub rule** (§6). Every conversation needs at least one hub belonging to a participant's pool. Nobody else's infrastructure is ever on the path.
- Its consequences are accepted:
  - two people without a hub cannot talk;
  - a conversation is offline when none of its participants' hubs is online.
- **D1: the rule is strict.** There are no hub-less exceptions, not even in person, and not for syncing your own devices.
- **D2: content goes through the hub, or directly when possible.** The baseline is through a participant hub. Devices switch to a direct path when one is possible without any third party.
- D3–D50: see §15. All are decided.

---

## 1. What we are building

A secure, private, minimal peer-to-peer app for text, images, audio and video, both real-time and asynchronous.

1. I send someone an **invite link** through any other channel: email, another messenger, a QR code.
2. They open it at `https://saymore.fyi` (or any mirror). The app installs on their phone or computer, creates their own identity and connects straight to my hub. We are now contacts on both sides.
3. Each person can link more devices into their **identity pool**, and can run a **hub**: a small always-on daemon on a home server, a spare computer or a rented VPS. The hub makes them reachable, holds messages while their devices are offline, and carries their conversations.
4. Contact information is entirely on the receiving side. Each person sees an identity (a sigil) and the name *they* chose for it.

## 2. Principles

- **P1. saymore.fyi only distributes.** It serves the web app and the hub binaries as static files, plus one generic, stateless reachability probe used at hub setup (D39), and knows nothing about who talks to whom. It never receives link fragments, connection data or messages. Any domain serving the same signed bundle works the same, and no domain is critical once the app is installed.
- **P2. Only participants carry a conversation.** All communication is peer-to-peer and end-to-end encrypted. Packets travel only between devices and hubs belonging to the conversation's participants. There are no third-party relays, STUN, TURN, DHT or DNS.
- **P3. The side channel carries the bootstrap.** Invites, plus replies when the invitee is the only one with a hub (§9), travel through channels people already use.
- **P4. Nothing stays fresh.** Instances, addresses and keys are transient. The pool is the durable thing, kept alive by key rotation and by removing lost devices (§5).
- **P5. Limits appear where they matter.** A limit (no hub, a hub offline, no notifications) is shown only where it stops what the user is doing, together with what they can do about it (§10.1).
- **P6. Small and self-contained.** Minimal dependencies, a small web bundle, a single static hub binary, and an auditable core.

## 3. Platform facts this design rests on

| # | Fact | Consequence |
|---|---|---|
| F1 | `https://saymore.fyi` is a secure context everywhere. | Camera and microphone, WebCrypto (Ed25519), persistent storage, service workers, the Clipboard API and Web Share all work on every device. |
| F2 | A browser can't listen for incoming connections, but it **can open a WebRTC connection to a server it knows**, using only the server's address, ICE credentials and certificate fingerprint. The browser builds the server's side of the connection setup itself, with no signaling (libp2p's "WebRTC-direct" does this, S1). | A device needs only a **ticket** to reach a hub. Browser-to-browser connections still need signaling, and the hub provides it. |
| F3 | A native WebRTC stack can run as a lightweight ICE server (ICE-lite) and serve many connections on **one UDP port**, telling them apart by ICE username. It can accept any client certificate and check who the client is after the handshake. | The hub has a single sticky port, and devices it has never seen can connect, so invites only need to travel one way. |
| F4 | ~~A native process can talk to the home router (PCP, NAT-PMP, UPnP-IGD) and map a port.~~ **Revised (D3/D4, round 3):** at the scale of thousands of hubs, home routers often have mapping switched off, sit behind shared IPv4 (CGNAT) or double NAT, change IPv4 addresses, and block inbound IPv6 by default; a hub can't learn its own reachability from the inside. | Hubs are IPv6-only on one UDP port (D45), and setup proves reachability before installing (D39). |
| F5 | Home routers and mobile carriers drop unsolicited inbound packets. Outbound connections are let through and replies come back. | Browser devices always connect *out* to a hub. A hub must be reachable inbound: a mapped port, public IPv6, or a VPS. |
| F6 | iOS suspends web apps in the background. Home-screen web apps keep storage separate from Safari's, and Safari tabs lose their storage after 7 days without use. | On iOS the app must be added to the Home Screen before an identity is created (D15). Links opened in Safari need a paste step into the installed app. |
| F7 | Web Push needs Apple's, Google's or Mozilla's push servers. | There are no push notifications. Notifications only happen while the app is open. |

## 4. Architecture

[ARCHITECTURE.md](ARCHITECTURE.md) has the full picture, with diagrams of the system, the code and
how the parts work together. In brief:

```
            https://saymore.fyi  (static: web app, hub binaries, signed releases; never on the path)
                   │ install, verified updates                │
                   ▼                                          ▼
  Alice's pool                                     Bob's pool
  ┌──────────────────────────────────────┐         ┌────────────────────┐
  │ saymore-hub (daemon, systemd)        │◀─ DTLS ─│ Phone (web app)    │
  │  one UDP port, ICE-lite, push,       │         └────────────────────┘
  │  store and forward (ciphertext only) │
  │ Phone (web app) ── DTLS ──▶ hub      │   Side channel: invite ──▶ (a reply ◀── only
  │ Laptop (web app) ─ DTLS ──▶ hub      │   when the invitee alone has a hub)
  └──────────────────────────────────────┘
```

The components:
- **Device instance:** the PWA on one device and origin. It holds one key in its pool, which it keeps as a non-extractable WebCrypto key.
- **Hub instance:** `saymore-hub` on an always-on Linux machine. It holds one key in its pool, stored in a file only the service can read (mode 0600). It is reachable on a sticky UDP port.
- **Pool:** the identity. It holds a quorum-signed manifest of its instances' keys, which never expire. A hub's key also carries a signed hub record.
- **Conversation:** a 1:1 thread or a channel. It is served by the hubs of its participants' pools, and only those.

## 5. Identity

Unchanged in substance from the prototype. The details now live in the Rust core, which is shared by the WASM build and the hub.
- **Pool ID** = BLAKE3(genesis key). Manifests are epoch-numbered and quorum-signed. Quorum is `min(floor(N/2)+1, 3)` over **voting keys that are not suspended**. Proof of possession is required for added keys. Fork choice: the most active key wins. Retired keys get a 1-hour grace window, then are forgotten.
- **Keys never expire (D13).** Lost or stolen devices are handled by three mechanisms instead:
  - **Device lock (optional, per device, D37).** With it on, a device's signing key is wrapped under a secret from the device's own unlock (a passkey's PRF output), so a stolen device is inert. Without it, the key is wrapped with a random key kept in the browser's storage. Either way the key is non-extractable once unwrapped.
  - **Suspend from any one device.** Any unlocked device of the pool can, on its own, sign a suspension of another key. It takes effect at once: hubs stop serving that key, and it stops counting toward quorum, so a two-device pool can still act. After a **7-day contest window** the suspension becomes a removal. If the suspended key signs an objection within the window, the pool is **in dispute**: neither side's suspensions take effect until the **recovery key** signs a resolution.
  - **Remote wipe.** A suspended or removed device that connects to any of the pool's hubs receives a signed order to erase its local data.
- **Box keys (D41).** Each device publishes an X25519 box key in the log; the pool has a box key of its own, wrapped in the log for each device and carried by device fetches, and replaced after a suspension. Conversations are encrypted to pool box keys (§8).
- **Hub records.** A hub key also carries a signed **hub record**: its global IPv6 addresses (one UDP port from 5051–5060, D39) and DTLS certificate fingerprint. Every participant checks hubs against it (§6.5). Hub keys are **restricted** (D5): they serve conversations and update their own hub record, but never vote and are not counted in quorum. Any one device can add a hub (with the hub's own signature) or remove it (round 4, D44).
- **Manifest chain sync.** A contact that was away fetches the chain of quorum-signed transitions since its last verified manifest, and checks each step.
- **Recovery key (D14).** An offline key, shown once as words or a QR code and never stored on a device. It is used **only** to settle disputes, never as a normal vote. It is **mandatory before a second voting device can be linked**; a single-device pool can't have disputes.

## 6. Hubs

### 6.1 The rule
A conversation may use a hub only if that hub's key is in the current manifest of a pool that participates in the conversation.
- For 1:1 between Alice and Bob: Alice's hubs or Bob's hubs.
- For a channel: the hubs of any member's pool, according to the current signed roster (§8.2).

A device never sends anything for a conversation to any other hub, and a hub refuses traffic for any conversation its pool isn't in. Both sides enforce the rule.

### 6.2 The daemon
- **`saymore-hub`** is a single static Rust binary.
  - Targets: Linux x86-64 and ARM64 only (D3), built against musl, so it has no dependencies. Users of macOS or BSD run their hub on a Pi or a VPS.
  - It ships with a hardened systemd unit (a `StateDirectory` for its data, sandboxing options, restart on failure).
  - Packaging (D28): a signed tarball with the binary, a hardened systemd unit and an install script.
  - Updates (D29): **automatic**. A systemd timer checks daily and installs only releases verified against the signed release manifest (D19).
- **WebRTC stack:** D22 (recommended: `str0m`, a Rust WebRTC library that does no I/O of its own, is SFU-oriented, and supports ICE-lite). It handles data channels and forwards media without re-encoding it.
- **Storage:** D27 (recommended: SQLite, statically linked) for messages, receipts, rosters and manifests. Attachments are kept as files named by their BLAKE3 hash.
- **No web UI and no HTTP listener.** Setup is a few CLI commands. Day-to-day management happens in the normal app, from any of the owner's devices, over an attested connection.

### 6.3 Address, port and setup (D3, D4, D39, D40)
- **One endpoint:** the hub listens on **one UDP port from 5051–5060** (the first free one at setup, then kept; D45) at the computer's stable public **IPv6** addresses (global unicast, not temporary privacy addresses). No IPv4, no port mapping, no other port, no DNS names, no STUN.
- **Setup proves it works, or fails and names the gap** (D39). The installer checks, in order:
  1. a stable public IPv6 address and a default IPv6 route;
  2. a UDP port from 5051–5060 free;
  3. the machine's own firewall: it opens that port in firewalld or ufw and records what it opened;
  4. packets from the internet arrive: saymore.fyi's generic probe sends one datagram with a random nonce to the address (see below).

  If a check fails, it says what's missing ("Allow incoming UDP port 5051 to this computer in your router's IPv6 firewall"), undoes what it changed and installs nothing. After setup there is no verification during use.
- **The probe** (`saymore-probe` at `https://saymore.fyi/probe`) is generic: given an IPv6 address, port and nonce, it sends `saymore-probe/1 NONCE` three times. It only probes the /64 the request comes from, keeps an in-memory per-network rate limit cleared every minute, and writes and stores nothing: it can't tell hub installs apart from anything else, and learns nothing about devices, links or contacts.
- **Addresses change** (a provider renumbers): the hub checks every minute, listens on new addresses, keeps answering on old ones while the system still holds them, and publishes a new hub record. Contacts learn it automatically (D40):
  1. everyone connected gets the new log at once;
  2. the hub connects out to each contact's hubs (participants' hubs, so the hub rule holds) and hands over its log, which they store and pass to their devices;
  3. a device that connects to any hub states which log versions it holds, and the hub returns newer ones, so updates spread through every hub two parties share;
  4. a device whose hub stops answering learns the new address from any other hub it reaches, and reconnects at once.

  What remains: a contact with no hub, whose only path was your one hub, offline during the change, has no way left to reach you; their app says so ("ask for a new invite").
- 1:1 conversations are registered at both people's hubs by their own devices (`DM` frame), so both hubs carry them (D8) and take each other's address updates.
- **If the port becomes unavailable**, the hub can't start, and the installer's checks say why.

### 6.4 Tickets and connecting
- A **ticket** contains:
  - the hub's IPv6 addresses;
  - the port (5051–5060);
  - the DTLS fingerprint;
  - ICE credentials;
  - an access secret: the invite secret for a new contact, or the per-pool secret for known devices.
- The browser builds the hub's side of the connection setup from the ticket and connects, with no signaling (F2, S1). The hub accepts any DTLS client.
- **The first message on the data channel is an attestation:**
  - the device signs both DTLS fingerprints, nonces and a timestamp with its instance key, and attaches its pool manifest;
  - the hub checks it against its participant pools, or against an unused invite secret;
  - if the check fails, the hub closes the connection.

### 6.5 What a hub does
A hub serves its owner's pool and, as a **shared hub (D42)**, each pool its owner lets use it: the owner turns on "Let <name> use my hub" on a contact's page; that contact's devices add the hub to their pool automatically (unless they switched it off), and it serves them as their own. It stores only ciphertext (D41). When the owner turns sharing off, the hub takes nothing new from that pool, lets its devices read for 7 days, then erases what it held only for them; their devices take the hub out of their pool. A device uses **one of its own hubs at a time**: the first that works, in the order they were added, kept while it keeps working.

For the conversations its pools are in, a hub:
- **Stores and forwards** messages and attachments, keeping the full history of its pool's conversations. Each hub sets its own retention, and the default is no expiry (D7).
- **Fans out channel messages** to members' devices that are connected to it.
- ~~Forwards call media as an SFU~~ (removed in round 8: calls are direct between devices).
- **Syncs** with the other participant hubs of the same conversation (D8).
- **Signals direct paths (D2).** It passes along sealed connection setup between its participants' devices, so two devices can try a direct connection over their IPv6 addresses (no STUN, D4). When a direct path fails, the call goes through its SFU instead, still end-to-end encrypted frame by frame (D46; the relay of D30 was not built, §16).
- **Enforces the rule:** it accepts and forwards only for conversations its pool is in, and only to and from their participants.

## 7. Transport and security

- **Attested DTLS:**
  - **Device → hub:** the device checks the hub's fingerprint against the ticket, and the hub record against the pool manifest. The hub checks the device's in-band attestation (§6.4).
  - **Device → device** (direct path): connection setup goes through a participant hub. Each side signs its fingerprint, bound to both instance IDs, nonces and a timestamp.
- **Signed messages.** Every message is signed by its author's instance key, so integrity holds end to end even when a hub forwards it.
- **Confidentiality.**
  - Every hop is DTLS between two participants' instances.
  - Content is end-to-end encrypted on devices (D41): messages and attachments under conversation keys, call frames under per-sender keys (D46), call and presence signals sealed. A hub stores and forwards only ciphertext, and refuses anything readable.
  - Hubs still see metadata: which pools talk in which conversations (as IDs), when, how much, and from which IP addresses.
- **What each party learns:**

  | Party | Learns |
  |---|---|
  | saymore.fyi | IPs that download the app or a hub binary; nothing about conversations |
  | Hub owner | Participants' device IPs, timing and sizes, and which pools share conversations; not content |
  | Side-channel provider | That an invite was sent, and the hub address in it |
  | Network observers | That a device talks to a hub's IP and port |
  | VPS provider (if the hub runs on one) | What the hub owner sees: ciphertext at rest, IPs and timing. It can also take over the hub's key and act as the hub. |

- **Keys.**
  - On devices: non-extractable WebCrypto Ed25519 keys for signing; `ed25519-dalek` `verify_strict` in WASM for verification (D17).
  - On the hub: `ed25519-dalek` natively, using the same core code.
  - BLAKE3 everywhere for IDs, content addressing and verified streaming.

## 8. Conversations

### 8.1 1:1
- The participants are two pools, served by either pool's hubs.
- Message status: *Sending…* → *✓ Sent* (stored on a participant hub) → *✓✓ Delivered* (a signed receipt from a device in the recipient's pool) → optionally *✓✓ Read* (D11).
- The conversation shows whether the other person is online (presence, D50) and which hub carries it; when no participant hub is online it shows **"No hub online"**, and new messages wait on the device.

### 8.2 Channels
- **Roster (D6):** fixed when the channel is created; it can never grow. There are no admins and no roles. Each member may only leave, by signing a leave record for their own pool; nobody can remove anyone else. The channel is dissolved when every member has left.
- Every member pool's hubs may serve the channel. If the only hub-running member leaves, the channel goes offline unless another member runs a hub.
- **Creating a channel (D6):** the creator names it and picks at least one member from her own contacts, and the roster is signed at creation. Each member's app shows the new channel, where they can participate or leave; leaving removes it from their list. The name is shared: any member can change it, and the latest change wins.
- **Private chat between channel members** (D12): a member taps "Start private chat", which sends a single-use invite and ticket *as a channel message* addressed to one member. The invite is **bound to that member's pool ID**, so the hub that relays it can't redeem it. The resulting 1:1 uses only the two members' own hubs.

### 8.3 Attachments
- Encrypted on the sending device with a random file key, which travels in the sealed message (D41). Photos over 1.5 MB are scaled to at most 2560 px first.
- Content-addressed with BLAKE3 (of the ciphertext), and checked when complete.
- Uploaded to every participant hub in parallel, and announced once one hub has all of it; recipients download, decrypt and verify on tap. The size limit is D20.

### 8.4 Calls
- Media goes device ↔ device directly (D2); since round 8 there is no hub path for media: 1:1, or a channel mesh of up to 4. **Every frame is end-to-end encrypted** (D46). Hubs pass the sealed call signals only.

## 9. Onboarding, invites and device linking

### 9.1 Formats
- **Invite:** `https://saymore.fyi/#i=<base64url>`. It also works pasted into any domain's app, or on its own.

  Payload, signed by the inviter's instance:
  - type (contact, device or hub pairing); the record's version is in its signing tag (`saymore/invite/1`);
  - pool ID, manifest hash, invite secret, expiry;
  - the inviter's hub tickets, **or** a "please reply with your hub" flag if the inviter has no hub.

  It is about 200–400 bytes, which fits in a QR code.
- **Reply** (only when the inviter has no hub): `https://saymore.fyi/#r=<base64url>`, carrying the invitee's pool ID, manifest hash, hub ticket and a MAC with the invite secret.
- **Hub pairing code**, printed by `saymore-hub pair` as text and as a terminal QR code: `https://saymore.fyi/#h=<base64url>`, carrying the hub's ticket and a one-time pairing secret.

### 9.2 Inviting a contact
1. **Alice:** Invite → optional private note ("Mom") → **Share** (share sheet), Copy, or QR code.
2. **Bob** opens the link.
   - First time: install the app. On iOS: Add to Home Screen, then paste the invite into the installed app.
   - Then: create an identity, and name Alice. The name is Bob's own; it is never suggested by Alice (D10).
3. **If Alice has a hub:** Bob's app connects to it straight away using the ticket. Manifests are verified against the hashes in the invite. Both sides add each other as contacts, and Alice's contact is named from her note. **That's the whole exchange.**
4. **If only Bob has a hub:** Bob's app shows "Send this reply to Alice". Alice opens it, and her device connects to Bob's hub.
5. **If neither has a hub:** both apps say so and offer to set one up.

**Invites are single-use** (D9). A second use shows "This invite was already used — ask for a new one."

### 9.3 Linking your own browser device and fetching between devices (D32, D33)
- **With a hub,** your devices keep each other current through it, automatically: conversations, contacts, your display name, the names you gave contacts, and contacts you deleted (D49).
- **Without one, a device fetches from another by camera.** Fetching is one-way: the device that points its camera *pulls* from the one showing a code.
  1. The showing device displays an animated QR code (fountain-coded, D35) carrying: the identity's log, contacts (with their logs, so their hubs are known), display name and names, conversations from the recent window (1, 2 or 4 weeks, or everything; default 2 weeks), optionally their attachments (default off), and a WebRTC offer.
  2. The fetching device reads it with its camera (the back camera on a phone) and takes in what it got.
  3. Optionally, the other device then fetches the same way in the other direction. That second fetch also carries the answer to the offer, so the two devices then try a **direct connection** (WebRTC on the local network, no third party) and fetch everything else both ways: older conversations and all attachments.
  4. The result shows, on the device that fetched, Identity, Contacts, Recent conversations, Older conversations and Attachments, each fetched (✓), failed (✗), or skipped (–) because the sync preferences leave it for a hub or the direct connection.
- **On screen** it is one guided process on both devices, around a card: its front shows this device's animated code, its back is this device's camera. Step 1: one device shows its code and the other scans it. Step 2: both flip their cards and it goes the other way (the device that just fetched flips by itself). Step 3: done. A new device that chose "I already use saymore on another device" asks nothing and starts at its camera; its display name and everything else arrive with the code.
- **Linking a new device is a single fetch.** The existing device adds a one-time *admit* key to the identity (quorum-signed, expiring) and puts its private half in the code. The new device signs a *join* with it and its own new key, and adds itself. A join doesn't depend on the log's head, so when two copies of the log meet, whoever has both moves the join onto the preferred one (`pool::merge`). Until the new device's join reaches the old device or a hub, contacts' hubs learn of the new device from the new device itself.
- A device may stay one-sided for good: it then works with what it fetched, and fetches again when the user wants.

### 9.4 Adding a hub
1. On the server, run `saymore-hub init` once to create the key, certificate, port and mapping. The systemd service then runs it.
2. Run `saymore-hub pair`, which prints a pairing link and a QR code.
3. Open it in the app on any of your devices. The app connects to the hub and adds the hub key and hub record to the pool, which needs quorum. The hub then syncs your conversations from your devices and from other participant hubs.

### 9.5 Stale tickets
- Devices keep every address and ticket they have seen, and hubs push updated records to every device that connects.
- If a hub becomes unreachable for good while a contact was away, a fresh invite restores the link without creating a new contact.

## 10. User experience

1. **Install first.**
   - Opening saymore.fyi on iOS shows "Add to Home Screen" before anything else (D15).
   - Desktop and Android offer install, and request persistent storage.
2. **Conversation status is always visible:**
   - whether the other person is online (D50), or how many members of a channel are;
   - which hub carries it ("via your hub", "via their hub");
   - "No hub online" when none is.
3. **No push notifications.**
   - In the app: an unread badge, the title and favicon, and a sound while open.
4. **Camera button** beside Options (round 4, D43): it reads any saymore code (invite, reply, hub pairing, another device's sync code) and takes photos to send to a conversation. "Paste a link" lives on the camera screen.
5. **Hubs** appear in Options → Hubs (own and shared, in the order added, with the one in use marked), showing:
   - status, reachability and when it was last confirmed;
   - address and port;
   - storage used;
   - version, and whether an update is available;
   - "Add a hub", with a guide to download the binary for your architecture from saymore.fyi, install it and pair it (shown only while you have no hub of your own);
   - "Remove", which any one device may do (D44).
6. **Recovery:**
   - a lost device: suspend it from any other device; it is wiped if it reconnects;
   - a lost hub means `init --new` or a new machine plus pairing, and contacts need a fresh invite only if they hold no other ticket;
   - a disputed suspension: settled with the recovery key (D14);
   - signing out: a device removes itself from the identity and erases its data (D48).

### 10.1 Interface principles

From the first round of feedback on the running app:

1. **Show, don't tell.** Don't describe how the app works; give people the way to get their job done. No explanatory paragraphs on screens where nothing is blocked.
2. **Raise a limit only where it blocks the task**, with the action that removes it. "You need a hub" appears when someone tries to reach a person and neither side has one, not as a standing notice. Router ports come up when a hub turns out unreachable, not in its download instructions.
3. **Only actionable text.** Remove notes nobody can act on (that the app can't notify while closed; the version number).
4. **Name the user's job, in their terms.** "Set up this device", "Fetch from another device"; one-way transfers are *fetching*, not syncing.
5. **Consistent controls.** Actions are buttons, not links, and buttons are centred. Every sub-page (Devices, Hubs) has a Back button to Options.
6. **Exact, plain data.** ISO dates (`2026-12-04`), the full identity hash, state as a bold value ("Recovery code: **not set**").
7. **Optional where it's safe.** The device lock is optional (D37); settings have defaults and live in Options.
8. **Identity first.** The brand (icon and wordmark) opens the app; who you are (picture, full hash, display name) opens the menu, now called Options (D48).

From the second round:

9. **One screen at a time, phone-sized.** A single column, even on a wide screen. Every screen has a bar (Back, title, actions), a body and a footer of large buttons (48 px touch targets).
10. **Navigation never surprises.** Back returns to the screen above, never further; finishing a task closes only that task's screen; a sub-setting never throws you out of Options. Options are grouped by topic: Profile, Security, Devices, Sync preferences, Hubs, then Sign out.
11. **Guide multi-device tasks step by step,** showing where you are on both devices (the sync card: front, this device's code; back, its camera).
12. **Spacing from one scale.** Every space and size comes from a 4 px grid, one touch size, two radii and one column width (`web/src/styles.css`); identifiers are shown so the first and last four characters stand out.
13. **Status icons mean one thing each:** fetched (✓), failed (✗), skipped by your preferences (–).

## 11. Distribution and code trust

- saymore.fyi serves the web bundle, the service worker and the hub release files, from a **self-hosted static server** (D26), with access logs disabled. No analytics.
- Code trust (D19): reproducible builds of the web bundle and the hub binaries. A release manifest of their hashes is signed by the release key.
  - The service worker installs a web update only if the signed manifest verifies and every file matches it; the new version then waits until the user taps Update.
  - `saymore-hub` checks downloaded updates against the same manifest.
  - Mirrors serve the same signed files.
- Known limit: the browser fetches the service worker script itself from the server, so a malicious server can eventually replace it. Mirrors and reproducible builds make that detectable, not impossible.
- Every signed record's domain-separation tag carries its version (`saymore/msg/1`, …). There is no version negotiation yet: a change to a record means a new tag, and old and new apps then refuse each other's records.

## 12. Codebase changes

The plan as of 2026-12-04, kept for the record; [MODULES.md](MODULES.md) describes the code as it is.

| Component | Fate |
|---|---|
| `saymore-core` | **Kept, and it takes over the protocol:** `wire`, `manifest` (hub records, voting rights, suspension/contest/dispute, recovery key, chain sync), `message`, `link` (invite, reply and pairing), `attest` and `roster` modules, plus golden vectors and fuzzing. **Removed:** X25519, ChaCha20-Poly1305, the hand-rolled curve code (replaced by `ed25519-dalek`, D17), and the STUN client. |
| `saymore-wasm` | **Kept:** BLAKE3, `verify_strict` and protocol validation. Built directly for `wasm32-unknown-unknown` with an `alloc`/`free` API. Served as a separate `.wasm` file. |
| `saymore-daemon` | **Replaced by `saymore-hub`:** the str0m ICE-lite server, sticky port, PCP/NAT-PMP/UPnP, store and forward, SFU, STUN responses for participants, SQLite, CLI (`init`, `pair`, `status`, `update`), systemd unit. The current HTTP UI and signaling server are removed. |
| `web/` | Reworked: PWA manifest and service worker; WebCrypto keystore; connecting with tickets; the invite, reply and pairing flows; hub management screens; status UX. Storage overwrite bug fixed (§13). |
| Tests | Rust unit tests and vectors; hub integration tests; multi-browser Playwright tests against a real hub (D25); a manual real-device matrix including iOS. |

## 13. Risks, spikes and known bugs

| Spike | Question | If it fails |
|---|---|---|
| S1 | Can Chrome, Firefox, desktop Safari and **iOS Safari** connect to a str0m ICE-lite hub using only a ticket (connection setup built locally, no signaling)? | Fatal to one-way tickets. Fallback: a signaling step through the side channel. |
| S2 | Does a single UDP port reliably handle many devices, including after a hub restart? | Sessions are tracked differently |
| S3 | ~~How well do PCP, NAT-PMP and UPnP work on home routers?~~ Dropped: no port mapping (D4, round 3). | — |
| S4 | Do direct device-to-device calls work over IPv6 host candidates alone (no STUN)? | Media goes through the hub (SFU) only |
| S5 | iOS home-screen app: does storage persist? Do connections recover after backgrounding? How does it handle links? | UX adjustments |
| S6 | Are non-extractable WebCrypto Ed25519 keys available on all targets? | A WASM keystore |
| S7 | Can a str0m SFU forward media to Safari (H.264 versus VP8 codec choice)? | Pick one codec per call |
| S8 | How big is the static musl hub? Which DTLS backend does str0m need (OpenSSL vendored statically, or pure Rust)? Does the systemd sandbox work as intended? | Tuning |
| S9 | ~~Is the WebAuthn PRF extension (passkey-derived key wrapping) available everywhere?~~ Dropped: passkeys were removed (D37). | — |

Known bug, fixed in phase 0: a slow IndexedDB open (350 ms timeout) created a new identity that **overwrote the existing one**. `store/db` now tells an empty store from an unreadable one (W5).

## 14. Phases

All done (§16); kept for the record.

0. **Spikes S1–S9.** S1 decides whether one-way tickets work. Fix the storage overwrite bug.
1. **Core:** the protocol modules in Rust, golden vectors, fuzzing; the new WASM build and API; the WebCrypto keystore; crypto removal; esbuild with `tsc --noEmit` (D23); GitHub Actions CI (D24) running build, tests, size budget (120 KB gzip, D18), hub builds for both architectures, and Playwright.
2. **Hub skeleton:** `saymore-hub init` and `pair`, sticky port, port mapping, ICE-lite data channels, attestation, systemd unit, static builds for the D3 targets.
3. **PWA shell:** manifest, service worker with signed-update checks, install-first UX, persistent storage, connecting with tickets, hub pairing UI.
4. **Invites and contacts:** invite and reply formats, the handshake, share sheet, QR, paste, device linking, app lock, suspension and recovery key, chain sync.
5. **Messaging:** store and forward on hubs, receipts, status UX, attachments with verified streaming, hub-to-hub sync.
6. **Channels:** roster, fan-out, private-chat invites.
7. **Calls:** hub SFU, the direct path (STUN from the hub, D30 relay), the cap.
8. **Release:** reproducible builds, signed release manifest, packages (D28), hub updates (D29), saymore.fyi hosting and mirrors, an external audit, rewritten SPECIFICATION and THREAT_MODEL, an accessibility pass, the device matrix.

## 15. Decision register

| ID | Decision | Recommendation | Status |
|---|---|---|---|
| D1 | Strict hub rule, even for in-person contact and own-device sync | Strict | **decided: strict between identities; revised 2026-12-05:** a pool's own devices may exchange data directly (camera fetch, local WebRTC), without any hub (D32). Hubs are needed only to talk to other identities, and one participant's hub is enough |
| D2 | How content travels | Through hubs; direct when possible without a third party | **decided** |
| D3 | Hub OS and architecture targets | Linux x86-64 and ARM64 (static musl, systemd) first; macOS (launchd) and FreeBSD later | **decided: Linux only, permanently** (x86-64 and ARM64, static musl, systemd). **Round 3:** hubs are IPv6-only (the port: D45) |
| D4 | Hub reachability | Automatic PCP/NAT-PMP/UPnP plus IPv6 pinholes, with a manual fallback; no STUN | **revised in round 3:** no port mapping and no fallbacks; IPv6 only, one UDP port (D45), and setup proves reachability (D39) |
| D5 | Hub key rights | Restricted: cannot vote on pool changes, can be removed by quorum | **decided: restricted** |
| D6 | Channel roster changes | Admins sign changes; the creator is the first admin; anyone may leave | **decided: the roster is fixed at creation and can never grow; members may only leave themselves, and nobody can remove others; the channel is dissolved when everyone has left** |
| D7 | Hub retention and history | Full history of own conversations; undelivered messages kept 30 days; new members get history from when they join | **decided: full history; each hub sets its own retention; the default is no expiry** |
| D8 | Several hubs in one conversation | Fully replicate the conversation between participant hubs | **decided: full replication** |
| D9 | Invite reuse | Single-use | **decided: single-use** |
| D10 | Inviter-suggested name | No | **decided: no** |
| D11 | Read receipts | Off by default, opt-in per contact | **decided** |
| D12 | Private chat between channel members | Via a single-use invite sent in the channel | **decided**; the invite can be redeemed only by the named recipient's pool, so a channel hub that relays it can't use it |
| D13 | Protecting against lost or stolen devices | (originally: leases) | **decided: no key expiry; app lock + suspend from any one device with a 7-day contest window + remote wipe.** App lock revised by D37 |
| D14 | Recovery key | Optional, offered after the first device link | **decided: used only to settle disputes; mandatory before a second voting device is linked.** It can also be generated or regenerated any time in Options → Security (it is confirmed by ticking "I have saved the recovery code", and regenerating invalidates the old one) Revised in round 7: a change with other devices needs X = quorum − 1 of them to approve it within an hour (votes signed on their own, not on the log's head); as many rejections, or the hour passing, drop it; the old code works until then. |
| D15 | iOS install before identity | Required | **decided: required** |
| D16 | Wire encoding | Custom length-prefixed records | **decided** |
| D17 | Signing and verification | Devices: non-extractable WebCrypto Ed25519 keys, `verify_strict` in WASM. Hub: `ed25519-dalek`. | **decided** |
| D18 | Web bundle budget | No single-file requirement; 80 KB gzip for the first load | **decided: 120 KB gzip, multi-file** |
| D19 | Code trust | Reproducible builds, signed release manifest, service worker update prompt, hub verifies updates, mirrors | **decided: full set** |
| D20 | Attachment limit | 100 MB per file, after verified streaming lands | **decided** |
| D21 | Group call cap | 4 for home hubs, configurable per hub | **decided: adaptive** (the hub measures its upload and sets the cap, lowering quality as people join) **Superseded in round 8:** no hub carries call media; calls are direct, capped at 4 in a mesh. |
| D22 | Hub WebRTC stack | `str0m` | **decided: str0m** |
| D23 | Web bundler | esbuild | **decided** |
| D24 | Hosted CI | Local script now, hosted later | **decided: GitHub Actions now** |
| D25 | Browser test harness | Playwright | **decided: Playwright** |
| D26 | saymore.fyi hosting | Your call | **decided: self-hosted static server** |
| D27 | Hub storage | SQLite (statically linked `rusqlite`) plus content-addressed attachment files | **decided** |
| D28 | Hub packaging | A tarball with the binary, systemd unit and install script; `.deb`/`.rpm` later | **decided** |
| D29 | Hub updates | `saymore-hub update` on demand, verified against the signed manifest; no automatic updates | **decided: automatic, verified** (a systemd timer) |
| D30 | Hub relays encrypted call traffic between participants' devices when a direct path fails (like TURN, but only for its participants) | Yes | **decided: yes** **Superseded in round 8:** no hub carries call media; calls are direct, capped at 4 in a mesh. |
| D31 | Hub install mode | Root install (dedicated system account, system services), or also a rootless per-user install | **decided: root (sudo) only.** It works unchanged on atomic Fedora (checked on Kinoite 45); a rootless hub would run as the user and is not offered |
| D32 | Keeping a pool's own devices current without a hub | Fetch by animated QR code, plus a direct local WebRTC connection when a second fetch completes it | **decided:** through own hubs automatically when there are any; otherwise *Fetch from another device* (§9.3). Recent window: 1, 2, 4 weeks or everything (default 2 weeks). Attachments over the code: setting, default off; over the direct connection: always. The result lists Identity, Contacts, Recent conversations, Older conversations and Attachments with a tick or cross per device |
| D33 | Linking a device with a single fetch | Admit key in the code; the new device adds itself | **decided:** `Admit` (quorum, expiring, needs a recovery key) and `Join` (no op signatures; two head-independent statements) operations, and `pool::merge`, which moves joins onto the preferred branch. Known limit: someone who captures the admit key from the screen before it's used can join instead; they then appear in Devices and can be suspended |
| D34 | QR decoder for the camera | Own, in the Rust WASM core | **decided: own, no dependencies** |
| D35 | Fountain code for animated QR codes | Own LT code | **decided: own LT code. Implemented differently, for review:** a systematic random linear fountain code (one pass of plain blocks, then repair frames that each XOR a random half of the blocks, solved by Gaussian elimination). In tests, LT's sparse frames wasted about 26% of frames after a missed-frame first pass; this wastes under 5% |
| D36 | Display name | Shown on your own devices only | **decided:** set at device setup and in Options → Profile, shared between your own devices (through own hubs or a fetch), never sent to contacts (D10 stands) |
| D37 | App lock | Passkey or PIN | **decided: optional PIN only (round 1); revised in round 2: no PIN at all.** Each device may turn on its own device lock (Face ID, fingerprint, screen lock) through a passkey with the PRF extension, which encrypts the key. The switch is per device and shown only where the device has a built-in unlock that supports PRF; it's off by default. Older PIN-locked devices are converted at their next unlock Revised in round 7: with the lock on, saymore also locks when it comes back after a minute or more in the background (not during a call). |
| D38 | Hub firewall | Open the port or print the command | **decided: the installer opens the hub's UDP port** in firewalld (default and active zones) or ufw, records what it opened, and the uninstaller closes exactly that |
| D39 | Hub setup | Check the environment; fail with the gap named | **decided:** checks 1–4 (§6.3), the last by saymore.fyi's generic, stateless probe; installation rolls back on any failure |
| D40 | Address updates for contacts | Push, hub-to-hub delivery, newer-log replies, rediscovery | **decided:** the four paths in §6.3; 1:1 conversations registered at both people's hubs |
| D41 | Hubs reading content | Encrypt only on shared hubs, or everywhere | **decided (round 4): end-to-end encryption of all conversation content on every hub.** Device and pool box keys (X25519) in the pool log; 1:1 keys agreed from pool box keys, channel keys sent wrapped; AES-256-GCM. Hubs still see metadata (who talks with whom as IDs, timing, sizes, IPs): accepted and shown on the sharing switch. A new pool box key after each suspension. Call media: end-to-end too (D46) |
| D42 | Using a contact's hub | — | **decided (round 4):** a per-contact switch grants use of your hubs; the contact's devices add them automatically, in order of first appearance, one in use at a time and kept while it works; a hub switched off stays off; on revocation the hub keeps the data 7 days, then erases it. A person can have a hub (own or shared) and add contacts, or have none and add contacts who have one |
| D43 | Reading codes | Ask people to point their phone's camera | **decided (round 4): a camera button in the app** beside Options, for codes and photos; "Paste a link" on its screen |
| D44 | Admitting devices and changing hubs | Quorum | **decided (round 4): any one device** may admit a new device and add or remove a hub; other key changes keep quorum |
| D45 | Hub port | UDP 443 | **revised (round 4): one UDP port from 5051–5060**, the first free one at setup, kept after that; no capability needed |
| D46 | Calls through a hub | Frame encryption, or refuse | **decided (round 5): every call frame sealed per sender** (AES-GCM, key from the conversation key and the sender's device key, codec header left readable, replay window); call signals sealed and authenticated; browsers without encoded transforms refuse to call |
| D47 | Rewrite | Web app only, or everything | **decided (round 5): web app, core and hub rewritten as specified, tested modules** (docs/MODULES.md), wire protocol unchanged; plain TypeScript, no framework, no runtime dependencies |
| D48 | Signing out | Sign out only, or remove and erase | **decided (round 6):** the menu is called Options and ends with Sign out, which, after confirming, removes this device from the identity (it may do so alone) and erases its data; it can't be undone |
| D49 | Deleting a contact | Hide, or erase | **decided (round 6): erase** the contact, the 1:1 conversation and its attachments on all of your own devices (synced as a tombstone); shared channels stay |
| D50 | "Online" | Hub connected, or real presence | **decided (round 6): real presence.** While the app is open, devices send contacts a sealed `here` signal about every minute; a contact is online for 2.5 minutes after one arrives. Hubs see the timing (T25) Revised in round 8: when not online, "Last seen …" (heard from or wrote), kept across restarts, so leaving the app reads as normal rather than flaky. |
| D51 | Notifications when saymore isn't open | none, while-open only, Web Push | **decided (round 7): Web Push, opt-in per device, showing sender and text.** Own hubs push a flagged message (or a call, or an approval) to the identity's devices that aren't on screen, through the browser maker's push service; the payload is the sealed message, which the service worker opens. Generic text with the device lock on. A call start is a sealed `call` message, so it rings devices that aren't open and stays in the conversation |
| D52 | Call codecs and NAT traversal | defaults; public STUN; self-hosted STUN | **decided (round 9): H.264 first between ends that take it (hardware on phones and most computers; Firefox's is software and pairs with it use VP8), Opus tuned for voice, video capped by call size; saymore.fyi's own STUN responder (saymore-probe, UDP 3478) for devices behind IPv4 routers. No TURN, no third-party STUN.** |

## 16. Implementation status (2026-12-06)

Every phase has been implemented once, end to end; this section records what exists, where the
implementation departs from the plan, and what still needs review or real-world testing.

**Built and tested** (Rust tests, golden vectors shared with the web app, and browser tests in
Chromium, Firefox and WebKit against a real hub):
hub pairing; contact invites (single-use) and the reply flow for an inviter without a hub;
device linking (by hub at first; by camera since 2026-12-05, below) with the mandatory recovery code; suspension (immediate) and the
contest/dispute/resolve path in the core; messages with signed delivery receipts and opt-in read
receipts; channels with fixed rosters, leaving, and private-chat invites bound to one member;
attachments up to the hub's limit, checked against BLAKE3; direct 1:1 calls (STUN answered by
the hub) with fallback to the hub's SFU, and channel calls through the SFU; replication of
conversations across participant hubs; tickets that survive a hub restart; the service worker
that installs only signed releases and works offline; the static Linux hub, systemd units,
installer and verified daily updates; CI and the saymore.fyi deployment.

**Spikes:** S1 passed for Chromium, Firefox and WebKit (Firefox needs a non-loopback address, so
hubs never announce loopback). S2 (many devices on one port, restarts) passed in the browser
tests. S8: the static x86-64 hub is 5.3 MB; str0m's pure-Rust DTLS still pulls in `aws-lc` for
certificate generation, which builds in Alpine. Still open, needing real devices or networks:
S3 (router port mapping), S5 (iOS installed-app behaviour), S7 on Safari. (S9 was dropped with
passkeys, D37.)

**Departures from the plan, for review:**

1. **D30 is not implemented.** A TURN-style relay needs a separate relayed port per allocation,
   which conflicts with the hub's single sticky port. When a direct 1:1 path fails, calls fall
   back to the SFU; since round 5 the frames are end-to-end encrypted there (D46), so the hub
   can't see the media.
2. **D21 adaptive cap** uses the configured `upload_mbps` (default 20 Mbit/s → 4 people), not a
   measurement of the hub's upload.
3. **D8 replication** is carried by devices: each device hands messages to the conversation's
   other participant hubs. Hubs don't connect to each other directly, so a hub only catches up
   when some participant device is online with both. Attachments are uploaded to every
   participant hub online at send time and fetched from whichever has them.
4. **D19 release key:** CI signs the release manifest on every deploy, so the release key is a
   GitHub secret rather than an offline key.
5. **Own-device name sync:** contact and channel names (still receiver-side) and the display name
   (D36) sync between a pool's own devices through a `Sync` message kind in the pool's own
   conversation, carried only by its own hubs; without one, devices fetch them (D32).
6. **D13 remote wipe** happens on *removal*; a *suspended* device keeps its data so its owner can
   contest, but shows only the contest banner.
7. **Hub settings** are changed with `saymore-hub set` on the machine (deploy/hub/README.md); the
   owner's devices see hub status and change retention, attachment size, upload bandwidth and
   automatic updates through `ADMIN`.
8. The prototype's `DESIGN_DECISIONS.md` and `SECURITY_AUDIT.md` were removed (they described the
   prototype); SPECIFICATION and THREAT_MODEL were rewritten for this design.

**Added 2026-12-05 (first feedback round):** the interface principles (§10.1); the icon and
wordmark (`web/brand/`); an optional PIN with set, change and remove (D37; passkeys removed);
the display name (D36); recovery codes generated or regenerated from Devices; hubs offered only
where needed. Hubless own devices (D1 revised): linking by a single camera fetch (`Admit`/`Join`
and `pool::merge`, D33), fetching both ways by animated QR code (D32), the QR reader in the WASM
core (D34) and the fountain code (D35, implemented differently, see the register). The hub
still redeems device invites; the app no longer makes them. Not yet tested on real phones: camera focus and frame rates for the animated code, and
the direct connection across real home networks (mDNS host candidates).

**Round 3 (2026-12-05):** hubs are IPv6-only on UDP 443 (since round 4, D45: one port from 5051–5060) with no port mapping or STUN; the
installer proves reachability before installing, using saymore.fyi's generic probe
(`crates/saymore-probe`, D39); address changes reach contacts through four paths, including
hub-to-hub delivery (D40). This also fixed a gap in D8: a 1:1 conversation was never registered
at the second person's hub, which therefore didn't carry it; devices now register it (`DM`).

**Round 4 (2026-12-05):** hubs use one UDP port from 5051–5060 (D45); any one device admits a
device or changes hubs (D44); end-to-end encryption of content and attachments (D41; now `web/src/crypto/box.ts`
and `web/src/domain/keyring.ts`), with hubs refusing anything readable; shared hubs (D42, `GRANT`, a hub
serving several pools); the camera button (D43); the update banner on every screen (an older
version could stay stuck behind its lock screen). Departure noted: when a 1:1 call's direct path
fails, the implementation joins the hub's SFU rather than relaying encrypted traffic (D30), so
that media is readable at the hub until call encryption is done. Channel keys change at the
next message after a member leaves or changes its box key, not at once.

**Round 5 (2026-12-05):** call media and call signals end-to-end encrypted (D46). The interaction
spec (docs/UX_SPEC.md) and a structured threat model (docs/THREAT_MODEL.md) were written from a
static analysis and a visual inspection of every screen in light and dark
(`tests/visual/states.spec.mjs`); conformance tests (`tests/e2e/spec.spec.mjs`) cite their IDs.
Bugs the previous implementation had, now fixed: a hovered primary button lost its colour (text
contrast 1.3:1); banner buttons below touch size; a lone "New channel" at half width; conversation
titles cut off with room to spare; small files shown as "0.0 MB"; a 1:1 call announced as "calling
in" itself; nothing saying calls are encrypted; no way back from "Link this device"; channel
members unordered; the dark-mode error notice at 2.5:1; a file picked while the page re-rendered
was lost; reply waiters that outlived their timeout swallowed later errors; read receipts sent from
inside rendering; mismatched glyph icons. Threats closed: hub-side SDP tampering (sealed signals),
frame replay, session and frame floods (rate limits), disk exhaustion by guests (quotas), oversized
logs (caps). The web app, core and hub were then rewritten as the modules in docs/MODULES.md
(D47).

**Round 6 (2026-12-06):** the build and tests were profiled (browser suites from about 5 minutes
to 1, run four at a time). The project was renamed from its working name to saymore at
saymore.fyi, protocol tags included, with a new icon (three bodies on one orbit) and a Young Serif
wordmark. From the owner's notes on the running app: the menu became Options with Sign out (D48);
contacts can be deleted (D49); "Online" is real presence (D50); channels need one other member and
share their name; leaving removes a channel; attachments show progress and upload to every hub in
parallel; message status reads Sending…, Sent, Delivered, Read; a slow action disables only its own
button; spacing follows written rules. Fixed: a removed hub could never be added back (switching a
shared hub off and on failed); an invite made right after pairing a hub could leave the hub out;
a renamed channel kept its old name on the device that renamed it; the home-screen icon was blank.
The site's temporary password was removed, and CI deploys every green push to `main`.

**Round 7 (2026-12-06):** no accidental zoom (text fields at 16px, no double-tap zoom, safe
areas); a loader in the page itself, and iOS launch images, instead of a white screen at launch;
the system Back and Forward move between screens; notices are one card in one place (errors
marked red and kept until dismissed, questions instead of browser dialogs, hub refusals in the
app's words); the device lock closes the app after a minute in the background (D37 revised);
recovery code changes are approved by the other devices within an hour, or rejected (D14
revised: votes signed on their own, `ChangeRecovery` and `RejectRecovery`); link and sync have
four steps that follow the card, and one scan suffices with an own hub online; a hub can be
paired with another identity once confirmed, and its QR code scans on dark terminals; Devices
shows its states as tags; notifications through Web Push (D51). Known limit: an operation
appended on a stale head forks the log, and fork choice keeps one branch (a change made within a
second or two of another device's can be lost; it isn't merged).

**Round 8 (2026-12-07), after a trial with family:** hubs install a new build of the same
version (the updater compared version numbers only); the hub's call relay is gone: calls are
direct, 1:1 or a mesh of up to 4, with every step signalled (ring, accept, decline, cancel,
leave), missed calls, voice calls without a video area, portrait video and sound checked both
ways; invites opened in Safari on an iPhone hand the link to the Home Screen app (the page had
lost the link), with "I have an invite link" on the welcome screen and a Paste a link button on
the list; invites share the inviter's hub by default; setup turns notifications on by default;
presence shows "Last seen …" instead of "Offline". Known limit: with no relay, a call needs both
devices to reach each other over IPv6 (no STUN, D3/D4); on an IPv4-only network it ends with
"The call couldn't connect."

**Round 9 (2026-12-07):** calls prefer H.264 (the frame encryption now handles H.264's NAL
structure and escaping; checked end to end with two Chromium browsers), VP8 with a Firefox end;
Opus is set for voice (mono, FEC, DTX, 32 kbit/s) and the microphone marked as speech; video is
capped by call size and keeps its frame rate; saymore.fyi answers STUN on UDP 3478 (saymore-probe)
for devices behind IPv4 routers, and the link-by-camera connection uses it too (D52, T40).

