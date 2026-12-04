# saymore

Secure, private, minimal peer-to-peer communication: text, images, audio and video, real-time and
asynchronous.

- **Devices** run saymore in the browser, as an installable web app from https://saymore.fyi (or any
  mirror serving the same signed release), the same on phones and computers.
- **Hubs** are a small static Linux daemon (`saymore-hub`) on an always-on machine. A hub makes its
  owner reachable, keeps their conversations while their devices are offline, and carries calls.
- **The hub rule:** a conversation travels only through hubs belonging to its participants.
  Nobody else's server is ever on the path: no relays, no STUN/TURN servers, no DNS.
- **Identity** is a pool of device keys with quorum-signed changes; keys never expire, lost
  devices are suspended from any other device, and a recovery code settles disputes.

The design and every decision behind it are in [docs/PLAN.md](docs/PLAN.md); the protocol is in
[docs/SPECIFICATION.md](docs/SPECIFICATION.md) and the threat model in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Layout

| Path | What |
|---|---|
| `crates/saymore-core` | The protocol: wire encoding, identity pools, messages, rosters, invites, attestation, frames (`no_std`) |
| `crates/saymore-wasm` | The core for browsers: BLAKE3, strict Ed25519 verification, validation |
| `crates/saymore-hub` | The hub daemon: WebRTC (str0m, ICE-lite on one UDP port), SQLite, SFU, port mapping, updates |
| `web/` | The web app (TypeScript, no framework) and its service worker |
| `deploy/hub` | systemd units and installer shipped with the hub |
| `deploy/site` | How saymore.fyi is served and deployed |
| `tests/` | Golden vectors, unit tests, and browser tests against a real hub |

## Building and testing

Needs Rust (with the `wasm32-unknown-unknown` target), Node 22 and Python 3.

```sh
npm ci
npm run build                 # dist/: the web app, signed if ~/.config/saymore/release-key.pem exists
cargo test --workspace        # Rust tests (and the golden vectors are current)
npm test                      # the web encoder matches the Rust core byte for byte
cargo build -p saymore-hub && npx playwright test -c tests/e2e   # browsers against a real hub
```

A static hub for release builds in Alpine: `cargo build --release -p saymore-hub` inside
`rust:alpine` (see `.github/workflows/ci.yml`).

## License

AGPL-3.0-only. See [LICENSE](LICENSE).
