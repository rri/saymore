# saymore threat model

What saymore protects, from whom, how, and where its limits are. Decisions (Dn) are in
[PLAN.md](PLAN.md) §15, behaviour in [UX_SPEC.md](UX_SPEC.md), wire formats in
[SPECIFICATION.md](SPECIFICATION.md). Every threat has an ID, a status and, where it is
mitigated in code, the test that checks it.

Status: **M** mitigated (test cited), **A** accepted (by design, documented to users where it
matters), **O** open (tracked in PLAN §16).

## 1. Assets

| ID | Asset | Where it lives |
|---|---|---|
| AS1 | Message and attachment content | devices (plaintext, IndexedDB); hubs (ciphertext) |
| AS2 | Call media | in transit only; sealed frames through hubs |
| AS3 | Identity: device signing keys, pool log, recovery key | devices (wrapped keys), pool logs on hubs and devices; recovery key offline |
| AS4 | Encryption keys: device and pool box keys, conversation keys | devices; wrapped in pool logs and `keys` messages; fetch payloads |
| AS5 | Metadata: who talks to whom, when, how much, from where | hubs, network |
| AS6 | The code people run | saymore.fyi, the service worker cache, hub binaries |
| AS7 | Availability of conversations | hubs |

## 2. Actors

| ID | Actor | Capabilities assumed |
|---|---|---|
| AC1 | Network observer or active attacker on the path | sees, drops, delays, injects packets |
| AC2 | A hub and its owner (a participant, a shared hub's owner, a VPS provider) | full control of the hub process and its disk |
| AC3 | Another participant (contact, channel member) | a valid identity in the conversation |
| AC4 | A stranger holding a ticket or invite | can open hub sessions |
| AC5 | Someone with a device (lost, stolen, briefly borrowed) | the browser profile, maybe unlocked |
| AC6 | Whoever films a screen | an animated or static code |
| AC7 | saymore.fyi (or whoever controls it or the release key) | serves the app, the probe, releases |
| AC8 | A malicious web page or link | runs in another origin; can make the user open a link |

## 3. Trust boundaries

1. Device ↔ hub: WebRTC DTLS; the first frame binds the session to a device key (attestation).
2. Hub ↔ hub: the same, hub keys attesting (address-update couriers, D40).
3. Device ↔ device: camera codes (signed payloads) and direct WebRTC (D32); calls (D2).
4. Browser ↔ saymore.fyi: HTTPS; service worker verifying a signed release manifest (D19).
5. Hub host ↔ internet: one UDP port, hardened systemd unit; saymore.fyi's probe at setup (D39).
6. CI ↔ the site's server: a short-lived Tailscale node (`tag:ci`, SSH to the server only) using a
   deploy key that can run nothing but `saymore-deploy` (deploy/site/README.md).

## 4. Threats and mitigations

### 4.1 Content and keys

| ID | Threat | Status | Mitigation | Test |
|---|---|---|---|---|
| T1 | A hub or its disk reads messages or attachments (AC2) | M | Content and attachments sealed on devices (AES-256-GCM, D41); hubs refuse plaintext content | core `hubs_accept_only_sealed_content`; e2e flow/share |
| T2 | Someone on the path reads call media (AC2) | M | Calls are direct between devices only (round 8: no hub relays media); every frame is still sealed per sender (D46), and browsers that can't encrypt frames don't call | unit `callcrypt`; e2e flow (frames sealed and opened, sound and video both ways) |
| T3 | A hub changes call signalling (swaps the DTLS fingerprint of a "direct" call) to intercept it (AC2) | M | Call signals sealed and authenticated under the conversation key, bound to sender and recipient devices | e2e flow (direct call through sealed signals) |
| T4 | A hub replays sealed call frames (AC2) | M | Per-sender replay window on frame counters | unit `callcrypt` (replay) |
| T5 | A suspended or stolen device reads what's sent afterwards (AC5) | M | Hubs stop serving it at once; the identity takes a new pool box key it never gets; channels re-key at the next message | e2e fetch (message after suspension) |
| T6 | A former channel member reads later messages (AC3) | M | The next sender makes a new channel key without them | unit `domain` (T6) |
| T7 | Whoever films a fetch code reads the identity's conversations (AC6) | A | The code is shown only during a sync the user started; documented | — |
| T8 | Forward secrecy: a leaked pool box key opens that identity's stored 1:1 history | A | Box key changes on suspension; no ratchet (D41) | — |
| T9 | Plaintext at rest on devices (AC5) | A | The device's own protection; the device lock protects the signing key only | — |

### 4.2 Identity and authority

| ID | Threat | Status | Mitigation | Test |
|---|---|---|---|---|
| T10 | Forged messages, ops, rosters, invites | M | Ed25519 strict verification in the same Rust code on devices (WASM) and hubs | core tests; `wire` vectors |
| T11 | A hub adds keys or changes membership (AC2) | M | Hubs never vote (D5); a hub can only publish its own record | core `hubs_do_not_vote_and_publish_records` |
| T12 | One stolen unlocked device links another device or adds a hub (AC5) | A | Allowed by design (D44); visible in Devices and Hubs; suspend at once; recovery code settles disputes | core `one_device_admits_and_changes_hubs_alone` |
| T13 | A stolen device suspends the owner's devices (AC5) | M | The target contests; the recovery key resolves (D14) | core suspension tests |
| T38 | A stolen device replaces the recovery code, to win a later dispute (AC5) | M | A change needs X = quorum − 1 of the other devices to approve it within an hour; each device is asked by name (“<device>”) and may reject; as many rejections burn the new key, and the old code stands until approval. Residual: the device that appends the approved change sets the op's time, so one holding enough approvals could append after the hour if no later op exists (the log orders ops, it can't prove time) | core pool tests (recovery change), e2e `recovery` |
| T39 | Notifications leak to the push service (Apple, Google, Mozilla) and widen what hubs hold (AC2) | A | Opt-in per device. The push service sees when a device is woken and the payload's size, never content: the payload is the sealed message, encrypted again for the subscription (RFC 8291). Own hubs hold the subscription and the device's VAPID key (which can only push to that endpoint) and learn which messages are worth a notification (a flag the sender sets) and when the device is on screen. With the device lock on, notifications show neither sender nor text | e2e `push`, `push::tests` |
| T40 | saymore.fyi's STUN responder learns who sets up calls (AC2) | A | It sees a device's public address and when it asks (a call being set up), as the site already sees addresses; it relays nothing, sees no media and logs nothing; no third party's STUN server is used; a mirror serves its own | `stun` tests (RFC 5769) |
| T14 | A link code is captured and used first (AC6) | A | One use, 15 minutes; the intruder appears in Devices and can be suspended | core admit/join tests |
| T15 | An invite is used by someone else first (AC4) | A | Single use (D9), 7 days; the inviter sees who accepted | e2e flow (second use refused) |
| T16 | A reply is forged | M | MAC under the invite secret, signed | core `invite_reply_roundtrip_and_tamper` |
| T17 | Impersonation in the UI | M | Contacts are named locally; sigils and hash rows derive from the pool ID | UX C3 |

### 4.3 Hubs and the network

| ID | Threat | Status | Mitigation | Test |
|---|---|---|---|---|
| T18 | Man in the middle of a device–hub session (AC1) | M | DTLS with fingerprints from the signed ticket; attestation binds both fingerprints to keys | core `attestation_binds_fingerprints` |
| T19 | A stranger floods a hub with sessions or frames (AC4) | M | Session cap; per-address rate limit on new sessions; per-session frame rate limit | hub `limits` tests |
| T20 | Someone using a shared hub fills its disk (AC3) | M | Per-pool storage quota for shared pools (`guest_quota_mb`); attachment size cap | none yet (review item) |
| T21 | Oversized or endless pool logs | M | Log length and frame size caps | core/hub tests |
| T22 | A hub serves conversations to non-participants | M | Hub rule enforced on every frame; sessions of suspended keys dropped | e2e share/fetch |
| T23 | A contact publishes a hub record that makes other hubs send packets elsewhere (reflection) | A | Couriers send one DTLS handshake per record change, at most every 10 minutes, for 7 days | — |
| T24 | Network observers learn who uses which hub and when (AC1) | A | No anonymity layer; documented | — |
| T25 | A hub or its owner learns metadata (AC2): who talks with whom, when, sizes, and when someone has the app open (presence signals, about once a minute) | A | Shown on the sharing switch (D42); content and presence signals sealed | UX C3, HB1 |

### 4.4 Code and the web

| ID | Threat | Status | Mitigation | Test |
|---|---|---|---|---|
| T26 | saymore.fyi serves tampered app files (AC7) | M | Service worker installs only files matching the signed manifest; updates wait for the user | e2e sw |
| T27 | saymore.fyi replaces the service worker itself (AC7) | A | Detectable by reproducible builds and mirrors, not preventable | — |
| T28 | Release key compromise (in CI) | O | Review item: offline signing | — |
| T29 | Script injection through names, messages, file names, hub data (AC3, AC2) | M | All dynamic text escaped; strict CSP (`script-src 'self'`); attachments via blob URLs, downloads forced | e2e spec (hostile names rendered as text) |
| T30 | Links carrying secrets leak via the server or referrer (AC8) | M | Secrets in the URL fragment, cleared on load; `no-referrer` | e2e spec (fragment cleared) |
| T31 | A page in another origin frames or drives saymore | M | `frame-ancestors 'none'`, COOP same-origin | deploy/site/Caddyfile |
| T32 | A stale app version stays in use | M | The service worker changes with every release; the update offer on every screen | e2e sw |
| T33 | Supply chain (npm, crates) | M | No runtime npm dependencies; dev tools and CI actions pinned; `cargo audit` and `npm audit` in CI | CI |
| T37 | Whoever controls the GitHub repository, its CI or its secrets deploys site files (AC7) | A | Deploys only from `main` after every check, in a protected environment; the deploy key runs only `saymore-deploy`, which checks the tarball's checksum; devices still install only releases whose manifest the release key signed (T26), which CI also holds (T28) | — |

### 4.5 Hub host and setup

| ID | Threat | Status | Mitigation | Test |
|---|---|---|---|---|
| T34 | Compromise of the hub process spreads on the host | M | Dedicated user, systemd sandbox, no capabilities, one UDP port | `systemd-analyze security` |
| T35 | The setup probe is abused or tracks hubs (AC7) | M | Probes only the requester's /64, rate-limited, stores nothing | probe tests |
| T36 | A tampered hub update | M | Updates verified against the signed manifest | hub `update` tests |

## 5. Known limits (for users)

- Calls and messages are end-to-end encrypted; metadata is not hidden from hubs or the network.
- A device without the device lock can be used by anyone who can open its browser.
- Two people without hubs can't talk; a conversation is offline while none of its hubs is.
- iOS: background behaviour and the camera in installed web apps need real-device testing (S5).
