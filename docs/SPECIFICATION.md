# saymore — Complete Behavioral & Protocol Specification

This specification documents the exact runtime behavior, cryptographic wire formats, state transitions, networking protocols, persistence rules, and visual/interactive user experience of `saymore`, derived directly from the implementation (`saymore-core`, `saymore-wasm`, `saymore-daemon`, `saymore-web`) and verified via headless browser visual inspection.

---

## 1. System Topology & Binaries

`saymore` consists of four tightly integrated packages:

1. **`saymore-core`** (`crates/saymore-core`, `#![no_std]` Rust):
   - Cryptographic primitives: **BLAKE3** (256-bit unkeyed & keyed hashing), **FIPS 180-4 SHA-512**, **RFC 8439 ChaCha20-Poly1305** AEAD, **RFC 7748 X25519** key agreement, and **RFC 8032 Ed25519** signatures (strict canonical $S < \ell$ & canonical point encoding checks).
   - Protocol rules: `PoolManifest` quorum calculation, 1-hour grace window evaluation, most-active-key fork priority ordering, domain-separated X25519 key derivation, and RFC 5389 STUN packet parsing/encoding.
2. **`saymore-wasm`** (`crates/saymore-wasm`, `#![no_std]` Core WebAssembly):
   - Exposes `saymore-core` over a bounded `73,728`-byte (`72 KiB`) linear-memory scratch buffer (`wasm_scratch_ptr`, `wasm_blake3`, `wasm_ed25519_pubkey`, `wasm_ed25519_sign`, `wasm_ed25519_verify`, `wasm_x25519_pubkey`, `wasm_ecdh_derive`, `wasm_aead_seal`, `wasm_aead_open`, `wasm_quorum_required`, `wasm_is_key_accepted`).
   - Compiled into a **20.39 KB raw (`8.91 KB` gzip)** Core WASM module embedded inline in `dist/index.html`.
3. **`saymore-daemon`** (`crates/saymore-daemon`, native Rust single binary — **621 KB** with web bundle baked in via `include_bytes!`):
   - **Self-Contained Execution**: Embeds `dist/index.html` directly inside the executable (requiring zero external files on disk) and automatically opens `http://127.0.0.1:<ui-port>/` in the user's default browser unless `--no-open` is passed.
   - **Local Widget Server (`127.0.0.1:<ui-port>`, default `7441`)**: Serves the baked-in web app in a native browser Secure Context with strict `Content-Security-Policy`, DNS-rebinding `Host` header enforcement, cross-origin `Origin` CSRF rejection, and a read-only `GET /api/local/ping` (`Access-Control-Allow-Origin: *`) endpoint for seamless peer-link handoff.
   - **External Peer Server (`<bind>:<peer-port>`, default `7440`)**: Serves the **full baked-in `saymore` web app directly** on `GET /` (with `X-Bundle-Blake3`), self-replicating peer binary download (`GET /download/saymore-daemon`), `PeerRecord` metadata gossip (`GET/POST /api/p2p/gossip`), 1-hop direct WebRTC signaling (`POST /api/p2p/signal`), and `BLAKE3(mailboxSecret)`-authenticated guest browser signaling mailboxes (`POST /api/p2p/register`, `POST /api/p2p/poll`).
   - **Embedded UDP Server (`<bind>:<stun-port>`, default `3478`)**: Answers **RFC 5389 STUN Binding Requests** (`0x0001` $\to$ `0x0101` with `XOR-MAPPED-ADDRESS` for IPv4 & IPv6), **UDP hole-punch probes** (`SAYMORE_PUNCH\0` $\to$ `SAYMORE_PUNCH_ACK\0`), and **direct 1-hop UDP signaling datagrams** (`SAYMORE_SIG\0<json>`).
4. **`saymore-web`** (`web/src/*` $\to$ `dist/index.html`, Vanilla TypeScript + CSS + embedded WASM):
   - Single-file self-contained bundle (**`≤ 50 KB` gzip**, inside the `55 KB` budget) managing `IndexedDB` persistence, ISO/IEC 18004 QR generation, `RTCPeerConnection` / `RTCDataChannel` / `MediaStream` orchestration, and the accessible widget interface.

---

## 2. Boot, Identity Generation & Persistence Behavior

### 2.1 Zero-Flash Synchronous Startup
1. On script execution (`main.ts`), `initWasmSync()` synchronously instantiates the inline `saymore-wasm` module and `initDefaultMemoryStateSync()` prepares an initial signed identity in memory so the widget renders immediately before `window.onload` with zero blank-screen flash.
2. `initializeAppState()` then queries `IndexedDB` (`saymore_store_v1_<profile>`, with a `350 ms` open timeout so restricted or private-browsing environments never hang):
   - **Existing Snapshot**: Hydrates `keyring`, `pools`, `localPetnames`, `threads`, `messagesByThread`, `theme`, and reconstructs `blob:` URLs for stored media attachments from the `blobs` object store.
   - **First Launch**: Persists the newly generated `LocalKeyring`:
     - `ed25519SeedHex` (32 CSPRNG bytes) $\to$ `ed25519PubHex` (32 bytes)
     - `x25519SecHex` (32 CSPRNG bytes) $\to$ `x25519PubHex` (32 bytes)
     - `selfPoolId = BLAKE3(ed25519Pub)` (64-char lowercase hex)
     - `instanceId = "inst_" + ed25519PubHex.slice(0, 16)`
     - Genesis `PoolManifest` at `epoch = 1` signed over canonical preimage:
       `saymore-v1-manifest|<poolId>|<epoch>|<sorted keyId:x25519Pub>|<.sorted mergedFrom>`

---

## 3. Identity Pools, Quorum Transitions & 1-Hour Key Forgetting

### 3.1 Bilateral Pool Linking
1. **Initiator (Device A)**: Opens **My Account $\to$ `+ Link Another Device`**.
   - Generates a signed URI: `saymore://link-pool?pool=<poolId>&peer=<peerEndpoint>&tok=<nonce>&sig=<sigPrefix>`.
   - Attempts clipboard copy (`navigator.clipboard.writeText` with `execCommand('copy')` fallback), displays copy status badge, and renders a camera-scannable **ISO/IEC 18004 SVG QR Code** (EC Level L, optimal mask penalty selection, 4-module white quiet zone).
2. **Joiner (Device B)**: Pastes/scans the URI into *Have a link from your other device?* and clicks **`Connect`**.
   - Device B establishes a direct WebRTC session with Device A's `peerEndpoint` and transmits `POOL_LINK_REQ` carrying its signed `joinerManifest`.
   - Device A merges `activeKeys` and `mergedFrom`, increments `epoch`, signs the merged manifest, replies with `POOL_LINK_COMMIT` (including `threads`, `messagesByThread`, and `localPetnames`), and broadcasts `POOL_MANIFEST` to connected peers.
   - Device B co-signs the merged manifest, adopts the canonical `selfPoolId`, merges threads/messages/petnames, persists to `IndexedDB`, and broadcasts `POOL_MANIFEST`.

### 3.2 Key Rotation & Device Removal Quorum
- Removing a device key (`prune`) or rotating a key (`rotate`) from a pool with $N$ active keys requires signatures from:
  $$Q(N) = \min\left(\left\lfloor \frac{N}{2} \right\rfloor + 1,\; 3\right)$$
  currently active keys in epoch $v$.
- When $N = 1$ ($Q(1) = 1$), transition to epoch $v + 1$ commits immediately.
- When $N \ge 2$ ($Q(N) \ge 2$), `pendingProposal` is recorded with the initiator's signature (`1 of Q(N)`) and broadcast to linked devices, which display a **"Confirm device change"** card with an **`Approve`** button until $Q(N)$ distinct active-key signatures are collected.

### 3.3 1-Hour Grace Window & Permanent Forgetting
- When key $K_{\text{old}}$ is omitted in epoch $v + 1$, recipients move $K_{\text{old}}$ into `retiringKeys` with `omittedAtMs = now` and `forgottenAtMs = now + 3_600_000` (`1 hour`).
- `tickClock()` runs every `1,000 ms`:
  - While `nowMs - omittedAtMs < 3_600_000`, `wasmIsKeyAccepted` returns `true` so in-flight messages signed moments before rotation still verify.
  - Once `nowMs - omittedAtMs >= 3_600_000`, `K_old` is removed from `retiringKeys` and recorded as forgotten. Any newly arriving message signed by `K_old` fails `verifyMessageSignatureForPool` and is **dropped** with a rejection notice. Messages verified and stored *prior* to forgetting remain readable in local history.

### 3.4 Competing Manifest Fork Tie-Breaker
- If two valid manifests arrive at the same `epoch`, `applyIncomingPoolManifest` resolves the tie in favor of the manifest signed by the **most active key** from the prior active set (highest `verifiedEvents`, then latest `lastActiveTs`, then lexicographically lowest `BLAKE3(keyId)`).

---

## 4. Peer Networking, Gossip, STUN & WebRTC Transport

### 4.1 Zero-Intermediary Signaling & NAT Traversal
- **Metadata Gossip**: Connected peers exchange `PeerRecord` lists (`instanceId`, `poolId`, `signalingEndpoint`, `stunEndpoint`) in `HELLO` packets and via `/api/p2p/gossip`.
- **1-Hop Recipient Filtering**: `saymore-daemon` inspects `targetInstanceId` / `targetPoolId` on incoming `/api/p2p/signal` and UDP `SAYMORE_SIG` packets, dropping any packet addressed to a third-party identity rather than forwarding it.
- **Transport Fallback**: Outbound signaling attempts a `900 ms` TCP HTTP `POST /api/p2p/signal` directly to the peer's `signalingEndpoint`, and automatically falls back to sending a `SAYMORE_PUNCH\0` UDP hole-punch probe followed by a direct `SAYMORE_SIG\0` UDP datagram.
- **Glare-Free Perfect Negotiation**: `webrtc.ts` assigns `polite = myInstanceId > remoteInstanceId` per RFC 8829 so simultaneous `RTCPeerConnection` offers resolve cleanly without collision deadlocks.
- **Peer-Run STUN**: `RTCPeerConnection` configures `iceServers` exclusively with up to 3 `stun:<host>:<port>` URLs discovered from the local daemon and gossip peers.

---

## 5. Messaging, Channels, Invites & Media Behavior

### 5.1 End-to-End Encrypted Messaging
- **1:1 Direct Threads**: Deterministically keyed as `dm_<minPool16>_<maxPool16>`. Payload JSON is encrypted via `ChaCha20-Poly1305` (`wasmAeadSeal` with random 96-bit nonce and AAD `saymore-msg:<threadId>`) under a 256-bit key derived via `X25519` + `BLAKE3` (`saymore-v1-ecdh-kdf` over context `saymore-thread:<threadId>`), and signed inside the envelope with `Ed25519` over `saymore-v1-msg|<id>|<threadId>|<authorPoolId>|<ts>|<text>|<blobId>`.
- **Invite-Only Channels**: Encrypted with the channel's 256-bit symmetric `channelKeyHex` (`ChaCha20-Poly1305`) and signed per message by the author's active `Ed25519` instance key.

### 5.2 Single-Use, Expirable, Any-Member-Revokable Channel Invites
1. **Create**: Any member selects an expiration (`15 min`, `1 hour`, `1 day`, `7 days`) and clicks **`Create & Copy Invite Link`**. An ephemeral Ed25519 keypair `(invitePubHex, invitePrivHex)` is generated; `invitePubHex` is synced to channel members (`invitePrivHex` stripped from wire sync!) and `invitePrivHex` is placed only into the copied out-of-band link.
2. **Cancel / Revoke**: **Any** channel member can click **`Cancel Invite`** on any open invite, setting `status = 'revoked'` and broadcasting `CHAN_SYNC` to members.
3. **Redeem & 1-Member Validation**: A newcomer pastes the invite link; their client signs `saymore-v1-redeem|<chanId>|<invId>|<newcomerPoolId>` using `invitePrivHex` (never transmitting `invitePrivHex` over the network) and sends `CHAN_REDEEM`. Any **1 online channel member** verifies `status === 'active'`, `now < expiresAtMs`, and `wasmEd25519Verify(invitePubHex, ...)`, marks the invite `'used'`, admits the newcomer pool, and sends `CHAN_ADMIT` containing the channel metadata, `channelKeyHex`, member manifests, and message history.

### 5.3 Chunked Asynchronous Media & Live Full-Mesh Calls
- **Attachments (Images, Voice Notes, Video Clips)**:
  - Attached via file picker, drag-and-drop onto `#msg-stream`, clipboard paste, or recorded inline via `MediaRecorder` (`Voice Note` / `Video Clip` buttons, with synthesized WAV fallback when audio hardware is absent).
  - Hashed with `BLAKE3` (`blobId`), persisted to `IndexedDB`, and transmitted in `64 KiB` (`65,536`-byte) `BLOB_CHUNK` frames (bounded at `24 MB`). Recipients reassemble chunks and verify `BLAKE3(full) === blobId` before rendering.
- **Full-Mesh Live Voice & Video Calls**:
  - Clicking **`Voice`**, **`Video`**, or **`Call`** acquires local `getUserMedia` tracks, attaches them to `RTCPeerConnection`s for thread member pools, docks the collapsible **Call Strip** at the top of the thread (`Mute/Unmute`, `Camera On/Off`, `Hide/Show Video`, `Larger/Smaller`, `End Call`), and sends `CALL_SIG: RING`.
  - Answering on one instance sends `CALL_SIG: ANSWERED_SIBLING` to sibling instances in the same Identity Pool, immediately dismissing their incoming call banner.

---

## 6. Visual & Accessibility Specification (Verified by Inspection)

1. **Widget Geometry**: Bounded inside a centered `396px × 704px` rounded card (`16px` radius, `1px` border) on desktop viewports, expanding seamlessly to `100vw × 100dvh` on mobile screens (`≤ 430px` wide or `≤ 710px` tall). All modals, QR sheets, lightboxes, and notifications render strictly *inside* `.widget-frame`.
2. **Typography & Touch Accessibility**:
   - `16px` base prose and input font size (`1.5` line-height), `17px–18px` section/dialog titles, `38px–46px` button heights with explicit full-word labels, and `3px` high-visibility `:focus-visible` outlines.
3. **System Theme Adaptation**: Honors OS `prefers-color-scheme: light` (warm cream-white `#ffffff` / `#f7f6f2` with `#181c20` text) and `prefers-color-scheme: dark` (warm charcoal `#1e2127` / `#262a32` with `#f5f6f8` text) automatically, with optional manual cycling in **My Account**.
4. **Modal Dismissal & Keyboard Ergonomics**: Every modal sheet closes reliably via its **`Done`** button, clicking the `.js-backdrop` scrim outside the dialog, or pressing `Escape`. `Enter` in the message composer sends; `Shift+Enter` inserts a newline.
5. **Progressive Disclosure**: Everyday views show human-friendly nicknames (`Contact B81E` when unaliased) and plain-English controls, while cryptographic IDs, epochs, quorum counts, retiring key timers, and CLI flags live inside collapsed `<details class="adv-box">` sections.
