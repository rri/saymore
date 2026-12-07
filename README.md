<p align="center">
  <a href="https://saymore.fyi">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/readme-banner-dark.svg">
      <img src="docs/readme-banner-light.svg" width="540" alt="saymore: stay connected with family and friends">
    </picture>
  </a>
</p>

<p align="center"><a href="https://saymore.fyi">saymore.fyi</a></p>

Private, peer-to-peer conversations with family and friends: text, photos and files, voice
and video calls, real-time and asynchronous. No company's server sits in the middle.

- **Devices** run saymore in the browser, as an installable web app from https://saymore.fyi (or
  any mirror serving the same signed release), the same on phones and computers.
- **Hubs** are a small static Linux daemon (`saymore-hub`) on an always-on machine. A hub makes
  its owner reachable, keeps their conversations while their devices are offline, wakes their
  phones with notifications, and helps calls connect; the calls themselves go device to device.
  It stores only what it can't read: every message, file and call frame is end-to-end encrypted.
  Inviting someone can share your hub with them, so they need no hub of their own.
- **The hub rule:** a conversation travels only through hubs belonging to its participants.
  Nobody else's server is ever on the path: no relays and no third-party STUN or TURN servers.
  Calls go device to device; saymore.fyi's own STUN responder helps devices behind IPv4 routers
  find each other, and sees no more than the site already does (an address).
- **Identity** is a pool of device keys with quorum-signed changes. Keys never expire, a lost
  device can be suspended from any other device, and a recovery code settles disputes.

## On a phone

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/mobile-welcome-dark.png">
    <img src="docs/screenshots/mobile-welcome-light.png" width="200" alt="Welcome screen: the saymore icon and wordmark, with buttons to set up a new identity or link to an existing one">
  </picture>&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/mobile-home-dark.png">
    <img src="docs/screenshots/mobile-home-light.png" width="200" alt="Home: a channel and two contacts, each with a dot showing they are online; Paste a link, camera and options at the top">
  </picture>&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/mobile-conversation-dark.png">
    <img src="docs/screenshots/mobile-conversation-light.png" width="200" alt="A conversation with Bob: messages with delivery ticks and a shared photo">
  </picture>&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/mobile-channel-dark.png">
    <img src="docs/screenshots/mobile-channel-light.png" width="200" alt="A channel, Saturday hike: messages from three people, each named">
  </picture>
  <br>
  <sub>Getting started, your conversations at a glance (with who's online), a conversation, and a channel.</sub>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/mobile-call-dark.png">
    <img src="docs/screenshots/mobile-call-light.png" width="200" alt="A video call: the other person full screen, your own camera in the corner, the time and encrypted at the top, Mute and Hang up below">
  </picture>&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/mobile-invite-dark.png">
    <img src="docs/screenshots/mobile-invite-light.png" width="200" alt="An invite: a link and its QR code, to send through any messenger">
  </picture>&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/mobile-options-dark.png">
    <img src="docs/screenshots/mobile-options-light.png" width="200" alt="Options: profile, security, devices, notifications, sync preferences, hubs, and sign out">
  </picture>
  <br>
  <sub>A video call (end-to-end encrypted, direct when it can be), an invite to send through any messenger, and Options.</sub>
</p>

## Documents

| Document | What it covers |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | A bird's-eye view: the parts, the code's layers and modules, and how they come together, with diagrams |
| [Design and decisions](docs/PLAN.md) | What saymore is, the principles behind it, and every decision (D1, D2, …) with its reasons |
| [Protocol specification](docs/SPECIFICATION.md) | The wire format: identity pools, messages, encryption, hubs, invites, frames, releases |
| [UX specification](docs/UX_SPEC.md) | How every screen and interaction behaves, with the rule IDs the tests cite |
| [Threat model](docs/THREAT_MODEL.md) | What saymore defends against, how, and the risks it accepts |
| [Modules](docs/MODULES.md) | Every module, bottom-up: what it promises, its tests, and the rules it carries |
| [Running saymore.fyi](deploy/site/README.md) | How the site is served and deployed |

## Layout

| Path | What |
|---|---|
| `crates/saymore-core` | The protocol: wire encoding, identity pools, messages, rosters, invites, attestation, frames (`no_std`) |
| `crates/saymore-wasm` | The core for browsers: BLAKE3, strict Ed25519 verification, validation |
| `crates/saymore-hub` | The hub daemon: WebRTC (str0m, ICE-lite on one UDP port), SQLite, Web Push, setup checks, signed updates |
| `web/` | The web app (TypeScript, no framework) and its service worker |
| `deploy/hub` | systemd units and installer shipped with the hub |
| `deploy/site` | How saymore.fyi is served and deployed |
| `tests/` | Golden vectors, unit tests, browser tests against a real hub, and visual checks of every screen |

## Building and testing

Needs Rust (with the `wasm32-unknown-unknown` target), Node 22 and Python 3.

```sh
npm ci
npm run build                 # dist/: the web app, signed if ~/.config/saymore/release-key.pem exists
cargo test --workspace        # Rust tests (and the golden vectors are current)
npm test                      # the web encoder matches the Rust core byte for byte
cargo build -p saymore-hub && npx playwright test -c tests/e2e   # browsers against a real hub
npx playwright test -c tests/visual                               # every screen, light and dark
```

After changing the icon (`web/public/icon-app.svg`), `node scripts/gen-icons.mjs` remakes the
home-screen PNGs and the iOS launch images (and their links in `index.html`); add a new screen
size to its list when Apple ships one. The phone screenshots above come from
`README_SHOTS=1 npx playwright test -c tests/visual readme.spec.mjs` (see the file for the
optional camera video and photo).

A static hub for release builds in Alpine: `cargo build --release -p saymore-hub` inside
`rust:alpine` (see `.github/workflows/ci.yml`).

## License

AGPL-3.0-only. See [LICENSE](LICENSE).
