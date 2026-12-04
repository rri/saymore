# saymore — Core Principles & Design Decisions

This document records the foundational principles, architectural trade-offs, protocol rules, and user-experience decisions driving `saymore`.

---

## 1. Core Principles

1. **True Peer-to-Peer Autonomy (Zero Central Infrastructure)**
   - No central servers exist for app hosting, user accounts, identity directories, WebRTC signaling relays, or STUN NAT discovery. Every capability is provided symmetrically by participating peers.
2. **Equivalence-Class Identity Pools ("Many Instances, One Person")**
   - Each app instance generates its own cryptographic identity on first run. Linking any member of Pool A with any member of Pool B unites both pools into a single logical identity across all conversations, devices, and calls.
3. **Organic Key Lifecycle Without Revocation Infrastructure**
   - Rather than relying on global revocation lists or certificate authorities, identity pools publish monotonically versioned active-key manifests. Any key omitted from the current pool manifest enters a bounded **1-hour grace window** for in-flight messages and is then permanently **forgotten** by recipients, causing future signatures from retired keys to be rejected naturally.
4. **Human-First, Non-Intimidating Accessibility**
   - Cryptographic strength must never look "hacker-oriented" to everyday users. Primary interfaces use warm, high-contrast colors, comfortable typography (`16px+` body text, `38px–44px` touch targets) suitable for older and vision-impaired users, plain-English actions, and scannable QR codes — while keeping full cryptographic inspection and power controls tucked cleanly inside expandable *Advanced & Security Details* sections.
5. **Compact, Self-Contained Widget Footprint**
   - Both on mobile screens and desktop browsers, the entire application lives inside a bounded phone-sized widget frame (`≤ 55 KB` compressed web bundle) with zero external runtime dependencies.

---

## 2. Architectural & Protocol Decisions

### 2.1 Local Peer Daemon + Browser Widget UI
- **Decision**: Each full peer runs a lightweight single-binary Rust daemon (`saymore-daemon`) alongside the browser UI served locally on `http://127.0.0.1:<port>`.
- **Rationale**:
  - Browsers restrict `navigator.mediaDevices.getUserMedia` (camera/microphone for live calls) and persistent storage to **Secure Contexts** (`https://` or `http://127.0.0.1`). Serving the UI locally from `127.0.0.1` guarantees a native Secure Context without central TLS Certificate Authorities.
  - Pure browser tabs cannot bind listening UDP/TCP sockets to serve newcomers clicking distribution links or respond to STUN requests; `saymore-daemon` provides both.

### 2.2 Peer-Sourced Link Distribution & Instant-Open Onboarding
- **Decision**:
  - The complete single-file web bundle (`dist/index.html`) is **baked directly into `saymore-daemon`** via `include_bytes!`, making `saymore-daemon` a 100% standalone `~621 KB` executable requiring zero external files on disk (and auto-opening the user's browser on interactive launch).
  - Every shareable link (**Share App**, **My Contact Link**, **Link Another Device**, and **Channel Invites**) is a clickable `http://<random-peer>:<port>/#...` web URL served directly by a randomly chosen peer.
  - Clicking any link **opens the `saymore` web app immediately in the browser, signed in as this device** (restoring its persisted identity and any linked Identity Pool if returning, or generating one on first visit) with zero download wall. If the user already has a local `saymore-daemon` running on `127.0.0.1:7441`, a fast `250 ms` check to `/api/local/ping` seamlessly hands off to their local `127.0.0.1:7441` instance while preserving the `#...` action fragment.
- **Rationale**: Delivers true "just click the link" usability across phones and desktops while preserving peer-only distribution and optional standalone daemon hosting (available anytime under *My Account → Advanced*).

### 2.3 Metadata-Only Gossip, Direct 1-Hop Signaling & Peer-Run STUN
- **Decision**:
  - Peers gossip signed `PeerRecord` reachability metadata (`instance_id`, `pool_id`, `signaling_endpoint`, `stun_endpoint`, `seq`, `expires_at`, `sig`) over `RTCDataChannel` — **never** routing signaling or media packets on behalf of third-party peers.
  - WebRTC SDP/ICE handshakes occur **1-hop directly** between peers (using UPnP/open ports or coordinated **UDP hole-punching** between `saymore-daemon` instances when both peers sit behind NATs).
  - Publicly reachable `saymore-daemon` nodes run an embedded stateless **RFC 5389 STUN** responder on UDP; browsers populate `RTCPeerConnection` `iceServers` exclusively with random peer-run STUN endpoints.
- **Rationale**: Prevents intermediary metadata leakage, relay bottlenecks, and dependency on Google/Cloudflare STUN infrastructure.

### 2.4 Active-Set `PoolManifest`, Quorum & 1-Hour Forgetting
- **Decision**:
  - **Quorum for Key Rotation / Pruning**: Publishing epoch $v$ from an active pool of size $N$ requires `min(floor(N / 2) + 1, 3)` active-key signatures from epoch $v-1$ ("majority quorum or 3 identities, whichever is smaller"), plus possession signatures from any newly added keys.
  - **Bilateral Pool Linking**: Any active member key from Pool A and Pool B can co-sign a bilateral link handshake (shared via QR code + clipboard link) to merge `active_keys` into one unified pool.
  - **1-Hour Grace Window (`3,600s`)**: Omitted keys remain accepted for in-flight messages for `1 hour` after manifest observation, then are purged ("forgotten") so subsequent signatures from them are rejected. Already-verified historical messages remain locally attributed to the pool.
  - **Competing Fork Tie-Breaker**: Conflicting valid manifests at the same epoch resolve deterministically in favor of the manifest signed by the **most active key** (highest verified prior DAG event count, with latest timestamp and lexicographically lowest `BLAKE3(pubkey)` as deterministic sub-tie-breakers).

### 2.5 Invite-Only Channels (Single-Use, Expirable, Any-Member Revokable)
- **Decision**:
  - Any active channel member can create a single-use, time-limited invite (`InviteCreated` commits `InvitePub` to the channel DAG; `InvitePriv` is shared out-of-band in the link).
  - **Any** active channel member can cancel/revoke an unused invite (`InviteRevoked`).
  - **1 online channel member's validation** co-signature (`MemberAccepted`) is sufficient to admit a newcomer pool presenting a valid `InvitePriv` proof, maximizing availability when other members are offline.

### 2.6 Messaging, Chunked Media & Full-Mesh Real-Time A/V
- **Decision**:
  - **End-to-End Encryption**: `ChaCha20-Poly1305` authenticated encryption using `X25519` ECDH key agreement (pairwise pool keys for 1:1 threads; rotated SenderKeys for channels).
  - **Asynchronous Media**: Text, images, voice notes, and video clips are encrypted and split into `64 KiB` `BLAKE3`-verified chunks transferred over `RTCDataChannel`.
  - **Real-Time Audio & Video**: Direct **full-mesh P2P** `RTCPeerConnection` `MediaStreamTrack`s, with pool-wide incoming call ringing and automatic ring-cancellation across sibling devices when one device answers.

### 2.7 Tech Stack & Efficiency Budget
- **Decision**: Shared `#![no_std]` Rust core (`saymore-core`) compiled into both `saymore-daemon` (native binary) and `saymore-wasm` (Core WebAssembly), paired with framework-free Vanilla TypeScript + CSS (`saymore-web`) within a strict **`≤ 55 KB` compressed** single-file web bundle budget.

---

## 3. User Experience (UX) Decisions

1. **Bounded Phone-Screen / Browser-Widget Geometry**:
   - The entire app (directory, threads, docked calls, bottom sheets, QR modals, notifications, and welcome page) is bounded inside a compact widget container (`396px × 704px` max on desktop; native full-bleed on mobile screens) with single-column drill-down navigation.
2. **Strictly Local Petnames (Zero Global Usernames)**:
   - Identity pools carry no self-asserted global usernames in manifests. Unaliased pools display a soft deterministic geometric avatar and friendly short label (`Contact B81E`) until the user saves a private local nickname on their own device(s).
3. **System Light/Dark Mode Fidelity**:
   - Automatically honors OS `prefers-color-scheme` (`light` and `dark`) with warm, high-contrast surfaces and `<meta name="color-scheme" content="light dark">`.
4. **Accessible Typography & Plain Language**:
   - `16px` base message/input text, `17px–18px` titles, `38px–44px` clearly worded buttons (`← Back`, `Voice`, `Video`, `Invite`, `Share App`, `+ New Chat`), and progressive disclosure (`<details>`) hiding raw hashes, epochs, quorums, and CLI flags from casual users.
5. **Split Directory & Docked Calls**:
   - Home directory separates **People** (1:1 pools) and **Channels** (groups).
   - Live voice/video calls dock at the top of the active conversation (collapsible or expandable) so text and media sharing remain usable mid-call.
   - Composer supports both file attachments (picker, drag-and-drop, clipboard paste) and inline voice-note / video-clip recording.
6. **Simultaneous QR + Clipboard Sharing**:
   - Both **Share App** and **Link Another Device** immediately copy the generated URI to the clipboard while rendering a standards-compliant, camera-scannable SVG QR code.
