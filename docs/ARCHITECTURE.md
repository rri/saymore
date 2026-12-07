# saymore architecture

A bird's-eye view of the system, then each part and how the parts come together. The detail
lives elsewhere: the wire format in [SPECIFICATION.md](SPECIFICATION.md), every module's
promise and tests in [MODULES.md](MODULES.md), how each screen behaves in
[UX_SPEC.md](UX_SPEC.md), what it defends against in [THREAT_MODEL.md](THREAT_MODEL.md), and
why each choice was made (Dn) in [PLAN.md](PLAN.md).

## 1. The system

There are three kinds of thing. **Devices** run the web app. **Hubs** are small always-on
daemons that belong to a person. **saymore.fyi** only hands out files. A person's devices and
hubs form their **identity pool**, and a conversation travels only through the hubs of the pools
taking part in it (**the hub rule**).

```mermaid
flowchart LR
  site["saymore.fyi<br/>static files: web app, hub binaries,<br/>signed release manifest; reachability probe"]

  subgraph A["Alice's identity pool"]
    direction TB
    ap["Phone<br/>(web app)"]
    al["Laptop<br/>(web app)"]
    ah[("Alice's hub<br/>saymore-hub")]
  end

  subgraph B["Bob's identity pool"]
    direction TB
    bp["Phone<br/>(web app)"]
    bh[("Bob's hub<br/>saymore-hub")]
  end

  ap -- "WebRTC data channel (DTLS)<br/>attested, sealed messages" --> ah
  al -- "WebRTC (DTLS)" --> ah
  bp -- "WebRTC (DTLS)" --> ah
  bp -- "WebRTC (DTLS)" --> bh
  ah <-. "hub to hub: address updates,<br/>replication of shared conversations" .-> bh
  ap <-. "direct call or fetch,<br/>when a path works" .-> bp

  site -. "install and verified updates<br/>(never on a conversation's path)" .-> ap
  site -. "signed updates" .-> ah
  ap == "invite link, through any messenger<br/>(the side channel)" ==> bp
```

What each part knows and does:

| Part | Runs | Holds | Never |
|---|---|---|---|
| **Device** | The web app (TypeScript and a Rust core in WebAssembly), installed from saymore.fyi or any mirror of the signed release | One non-extractable signing key in its pool, box keys, conversations, contacts | Talks to a hub outside the conversation's pools |
| **Hub** | `saymore-hub`, one static Linux binary under systemd, one UDP port (5051–5060) on public IPv6 | One restricted key in its owner's pool; ciphertext of its pools' conversations and attachments | Reads content (it stores only sealed messages), votes in its pool, listens on HTTP |
| **saymore.fyi** | Caddy serving static files, and `saymore-probe` (reachability probe, STUN responder on UDP 3478) | Nothing about people | Sees conversations, links, contacts or call media (its STUN responder learns an address and when a call is set up) |
| **Side channel** | Whatever people already use: email, another messenger, a QR code | An invite (and sometimes a reply) | Carries anything after the first contact |

There are no relays, TURN servers or DHTs on any path, and no third party's STUN server: calls
ask only saymore.fyi's own STUN responder (round 9) for the address a device's packets come from. A browser can open
a WebRTC connection to a server whose address, ICE credentials and certificate fingerprint it
already has (a **ticket**), so devices always connect *out* to hubs; hubs are reachable inbound
because setup proves it before installing (D39).

## 2. The code

```mermaid
flowchart TB
  subgraph rust["Rust"]
    core["saymore-core (no_std)<br/>wire · crypto · pool · msg · link · attest · frame"]
    wasm["saymore-wasm<br/>the core for browsers"]
    hub["saymore-hub<br/>event loop · store · push · checks · updates"]
    probe["saymore-probe"]
    core --> wasm
    core --> hub
  end

  subgraph web["web/src (TypeScript, no framework)"]
    direction TB
    ui["Layer 2: interface<br/>ui/app · ui/screens/* · ui/frame · ui/dom · styles.css"]
    domain["Layer 1: domain<br/>domain/* (through domain/api) · net/hubs · net/hubconn · net/router"]
    pure["Layer 0: pure<br/>lib · proto · crypto · media · store · core/wasm"]
    ui --> domain --> pure
  end

  wasm --> pure
  sw["sw.ts: service worker<br/>verifies releases"]
  sw --> pure
```

Layers depend only downwards. The same Rust core decides every consensus-critical question
(signatures, pool rules, message validity) on both sides: natively in the hub, and in the
browser through WebAssembly. The web app re-implements only the wire encoding, and golden
vectors (`tests/vectors.json`) prove it matches the core byte for byte.

### 2.1 The protocol core (`crates/saymore-core`)

A `no_std` library with no I/O, shared by the hub and the browser.

- **`wire`**: the canonical encoding. Big-endian integers, length-prefixed bytes and strings,
  bounded counts. Everything signed is signed over this encoding.
- **`crypto`**: BLAKE3 (plain, keyed and tagged), strict Ed25519 verification, signing input.
- **`pool`**: the identity. `op` defines the twelve operation kinds, `state` the rules each must
  meet (quorum of non-suspended voting keys, suspension and disputes, admits and joins, hub
  changes), and `log` replays a log from genesis, chooses between forks and merges joins across
  branches.
- **`msg`**: messages, channel rosters and content kinds, including the sealed and key
  envelopes, and what a hub may accept.
- **`link`**: hub records, tickets, invites, replies and pairing codes.
- **`attest`**: the session attestation that binds a device's key to both DTLS fingerprints.
- **`frame`**: data-channel frame types, from which `scripts/gen-frames.py` generates the web's
  constants.

### 2.2 The hub (`crates/saymore-hub`)

One process, one UDP port, every connection told apart by its ICE username. The WebRTC stack
(`str0m`) does no I/O itself; the hub's event loop owns the sockets and timers and drives it.

```mermaid
flowchart LR
  udp["UDP socket(s)<br/>port 5051–5060, every global IPv6"] --> loop["hub/mod<br/>event loop: ICE-lite sessions,<br/>frame dispatch"]
  loop --> limits["hub/limits<br/>sessions per /64, frames per second,<br/>guest quotas, log caps"]
  loop --> members["hub/members<br/>attestation at HELLO:<br/>member, guest or invitee"]
  loop --> handlers
  subgraph handlers["frame handlers"]
    direction TB
    pools["hub/pools<br/>logs, proposals,<br/>pairing, adoption"]
    convs["hub/convs<br/>subscriptions, sealed messages,<br/>rosters, signals"]
    blobs["hub/blobs<br/>ciphertext attachments"]
    invites["hub/invites<br/>issue, redeem, pair"]
    serving["hub/serving<br/>owner and shared pools,<br/>grants, purge"]
    admin["hub/admin<br/>owner's status and settings"]
    notify["hub/notify + push<br/>Web Push to devices not open"]
  end
  handlers --> store[("store<br/>SQLite + blob files")]
  addresses["hub/addresses<br/>watches addresses,<br/>republishes hub record"] --> couriers["hub/couriers<br/>connects out to contacts' hubs<br/>with address updates"]
  loop --> addresses
  update["update<br/>daily, signed releases only"]
  check["check<br/>setup: IPv6, port, firewall, probe"]
```

- **Setup** (`check`, `net`, `identity`): `saymore-hub init` checks for a stable public IPv6
  address and route, takes the first free port from 5051–5060, opens it in the local firewall,
  and asks saymore.fyi's probe to send it a datagram. If any check fails, it says what's missing
  and installs nothing. `saymore-hub pair` prints a pairing link and QR code.
- **Who may talk** (`hub/members`): the first frame on every connection is an attestation. The
  hub checks it against the pools it serves (its owner's, and those it is shared with) or
  against an unused invite secret, and closes the connection otherwise.
- **What it keeps** (`store`): pool logs, conversations it serves, sealed messages with
  per-conversation cursors, rosters, invites, grants, usage, and attachments as files named by
  their BLAKE3 hash. Everything content-bearing arrives sealed; the hub can't read it.
- **Addresses** (`hub/addresses`, `hub/couriers`): when the provider renumbers, the hub listens
  on the new addresses, signs a new hub record, and carries it to its contacts' hubs, so their
  devices learn it without anyone doing anything.
- **Calls** carry no media through the hub (round 8): devices connect directly, and the hub only
  passes their sealed call signals like any other signal.

### 2.3 The web app (`web/src`)

**Layer 0, pure.** Code with no app state:
- `lib` (bytes, the wire codec, IPv6 text, formatting) and `proto` (the records);
- `core/wasm` (the Rust core: every consensus-critical check);
- `crypto` (device keys and the optional device lock, X25519 and AES-GCM sealing, call frame
  encryption and its worker);
- `media` (QR codes, the fountain code for animated QR, sigils, the camera);
- `store/db` (IndexedDB).

**Layer 1, domain.** The app's behaviour, with no DOM:

```mermaid
flowchart TB
  api["domain/api<br/>the facade the interface calls"]
  state["domain/state<br/>app data, change notification,<br/>events: on / emit"]
  subgraph mods["domain modules"]
    direction LR
    identity["identity<br/>create, join, unlock, wipe"]
    pool["pool<br/>log, operations, suspension,<br/>recovery, linking, sign out"]
    keyring["keyring<br/>box keys, conversation keys,<br/>sealing, call keys"]
    convs["convs<br/>contacts, messages, receipts,<br/>channels, own-device sync"]
    invites["invites<br/>invites, replies, pairing"]
    files["files<br/>encrypted attachments"]
    sharing["sharing<br/>shared hubs"]
    calls["calls<br/>direct only: 1:1 or a mesh of 4"]
    signals["signals<br/>sealed device-to-device signals"]
    presence["presence<br/>'here' signals"]
    fetch["fetch<br/>device-to-device by camera"]
  end
  rules["domain/rules<br/>pure decisions"]
  subgraph net["net"]
    hubs["net/hubs<br/>which hubs, reconnecting"]
    hubconn["net/hubconn<br/>one attested connection"]
    router["net/router<br/>frame type → handler"]
  end
  api --> mods
  mods --> state
  mods --> rules
  mods --> hubs
  hubs --> hubconn
  hubs -- "incoming frames" --> router
  router -. "registered handlers" .-> mods
  calls --> signals
  presence --> signals
```

Modules don't import each other in cycles at load time. They meet in two places instead:
- **`domain/state`** holds the data and an event hub (`on`/`emit`): `load`, `unlocked`,
  `hub-open`, `hub-closed`, `hubs-tick` (every 5 seconds), `pool`, `own-pool`, `own-data` and
  `keys-arrived`. A module reacts to what happened
  without the module that caused it knowing.
- **`net/router`** is a leaf registry from frame type to handler. Each module registers its
  own frames (`convs` takes `MSG_AT`, `CONV` and `SYNCED`, `pool` takes `OPS_AT` and
  `PROPOSAL`, `signals` takes `SIGNAL_FROM`, `calls` takes its call signals, and so
  on), and `net/hubs` dispatches every incoming frame through it.

**Layer 2, interface.** `ui/app` decides which screen to show and handles actions (elements
with `data-action` and `data-go`). Screens (`ui/screens/*`) are functions from state to HTML,
and `ui/dom` renders them without losing input, focus, scroll position or the element being
pressed. `ui/frame` draws the bar, the notices (one card style for results, errors, questions and the states that need the user), icons and brand. The interface calls the
domain only through `domain/api`, and re-renders when `domain/state` reports a change.

**The service worker** (`sw.ts`) installs a release only if the release manifest's Ed25519
signature verifies and every file's hash matches, and then serves the app offline.

## 3. How the parts come together

### 3.1 Becoming contacts

```mermaid
sequenceDiagram
  autonumber
  participant A as Alice's device
  participant AH as Alice's hub
  participant B as Bob's device
  A->>AH: ISSUE (a one-time invite secret)
  A-->>B: invite link through any messenger: pool ID, log hash, secret, hub ticket
  Note over B: opens saymore.fyi/#i=…, creates an identity,<br/>names Alice in his own words
  B->>AH: connect with the ticket, HELLO + attestation, REDEEM
  AH-->>A: REDEEMED: Bob's pool
  Note over A,B: both register the 1:1 conversation (DM)<br/>at every hub of both pools
```

If only Bob has a hub, Bob's app makes a reply link for Alice to open instead; if neither has
one, both apps say so. Invites are single-use and expire after 7 days.

### 3.2 Sending a message

```mermaid
sequenceDiagram
  autonumber
  participant A as Alice's device
  participant AH as Alice's hub
  participant BH as Bob's hub
  participant B as Bob's device
  Note over A: seal: AES-256-GCM under the conversation key<br/>(X25519 of the two pools' box keys), then sign
  A->>AH: MSG (Sealed)
  A->>BH: MSG (to every participant hub without it)
  AH-->>A: stored ("✓ Sent")
  BH-->>B: MSG_AT
  Note over B: verify with the core, open, show
  B->>BH: MSG (Delivered receipt, sealed)
  B->>AH: MSG (the same, to every participant hub)
  AH-->>A: MSG_AT ("✓✓ Delivered")
```

Channels work the same way with a random channel key, sent wrapped for each member pool in a
`Keys` message, under a roster signed at creation that never grows. Attachments are encrypted
with a random file key, uploaded in 64 KiB chunks to every participant hub in parallel, and
announced once one hub has all of it; the file key travels in the sealed message.

### 3.3 Calls

1. The caller posts a sealed `call` record in the conversation (which also rings devices that
   aren't open, through a push) and sends a sealed `ring` signal to the other members' devices
   through the conversation's hubs.
2. A device that answers sends its WebRTC offer back (`accept`); the caller answers. In a channel
   the caller then tells the newcomer who else is in, and it connects to each of them: a mesh
   of up to 4. Hubs never carry media (round 8).
3. Hanging up, not answering within 45 s, or declining is signalled too, so a ring never
   outlives its call; one never taken stays in the conversation as a missed call.
4. Every audio and video frame is encrypted in the browser before it leaves
   (`crypto/callworker`, using encoded transforms), with a per-sender key derived from the
   conversation key; a browser that can't encrypt frames doesn't call.

### 3.4 One person, several devices

- **With a hub,** a person's devices keep each other current through it: their own
  conversation carries names and settings, and the pool log carries keys.
- **Without one,** a device fetches from another by camera: an animated, fountain-coded QR code
  carries the log, contacts, recent conversations and a WebRTC offer. A second fetch the other
  way carries the answer, and the two devices then connect directly to exchange the rest.
- **Linking a new device** is one such fetch carrying a one-time admit key. The new device
  joins with it.
- **Presence:** while the app is open, each device sends contacts a sealed `here` signal about
  every minute. A contact is online for 2.5 minutes after one arrives.

### 3.5 Losing a device

Any unlocked device can suspend another at once: hubs stop serving it, and it stops counting
toward quorum. After 7 days the suspension becomes a removal unless the suspended device
objects, in which case the recovery code settles it. A suspended device that reaches a hub
receives a signed order to erase itself. **Sign out** is a device removing itself and erasing
its data.

## 4. Releases and trust in the code

```mermaid
flowchart LR
  push["push to main"] --> ci["GitHub Actions:<br/>Rust, web, static hubs (x86_64, aarch64),<br/>browsers, audit"]
  ci --> sign["build the release,<br/>sign its manifest"]
  sign --> ts["join the tailnet as tag:ci<br/>(SSH to the server only)"]
  ts --> deploy["saymore-deploy:<br/>checksum, unpack, switch"]
  deploy --> site["saymore.fyi"]
  site --> swv["devices: service worker<br/>installs only a verified release"]
  site --> hubu["hubs: daily timer<br/>installs only a verified binary"]
```

The release manifest lists every file's hash and is signed with a key that never leaves the
maintainer and CI. Devices and hubs check that signature themselves, so a mirror, or a
compromised web server, can't serve them code that wasn't signed.

## 5. Where it's tested

| Level | What | Where |
|---|---|---|
| Core | Every pool rule, message and record; golden vectors | `crates/saymore-core/src/tests` |
| Hub | Store, limits, updates | `cargo test -p saymore-hub` |
| Web modules | Encoding against the vectors, crypto, call frames, QR and fountain codes, rules | `tests/unit` (`npm test`) |
| End to end | Real browsers (Chromium, Firefox, WebKit) against a real hub: the whole flow (calls with sound and video both ways, ringing, declined and missed calls, a channel mesh), linking and fetching by camera, shared hubs (and sharing at invite), recovery code changes across two devices, notifications through a stand-in push service, the device lock, Back and Forward, re-pairing a hub, address changes, verified releases, and a walk citing every UX and threat-model rule | `tests/e2e` |
| Visual | Every screen in light and dark: layout, touch sizes, contrast | `tests/visual` |
