# saymore — Architecture-Driven Threat Model

This threat model analyzes the security posture, trust boundaries, cryptographic assets, adversary capabilities, attack surfaces, and defense-in-depth mitigations of `saymore` (`saymore-core`, `saymore-wasm`, `saymore-daemon`, and `saymore-web`).

---

## 1. Architecture & Data-Flow Overview

```mermaid
flowchart TB
  subgraph TrustedLocal["Trust Zone A: Local User Device & Secure Context"]
    UI["Browser Widget UI\n(http://127.0.0.1:7441)\nDOM + IndexedDB"]
    WASM["Embedded saymore-wasm\n(72 KiB Isolated Scratch)\nEd25519 / X25519 / ChaCha20-Poly1305 / BLAKE3"]
    DaemonUI["saymore-daemon Local Control\n(127.0.0.1:7441)\nHost + Origin + Sec-Fetch-Site + X-Saymore-Local"]
    UI <--> WASM
    UI <-->|"X-Saymore-Local: 1 + mailboxSecret"| DaemonUI
  end

  subgraph UntrustedBrowser["Trust Zone B: Co-Resident Browser Tabs"]
    EvilSite["Arbitrary External Webpage\n(https://evil.example)"]
  end

  subgraph UntrustedNetwork["Trust Zone C: Untrusted Internet / LAN / NAT"]
    DaemonPeer["saymore-daemon Peer HTTP\n(0.0.0.0:7440)\nBundle + Gossip + 1-Hop Signal + Guest Mailboxes"]
    DaemonUDP["saymore-daemon Peer UDP\n(0.0.0.0:3478)\nRFC 5389 STUN + Hole-Punch + SAYMORE_SIG"]
    RemotePeer["Remote Peer Instance\n(Honest, Curious, or Malicious)"]
    GuestTab["Peer-Link Visitor Browser\n(http://<peer>:7440/#...)"]
  end

  EvilSite -.->|"Blocked by Host/Origin/Sec-Fetch-Site/Preflight"| DaemonUI
  DaemonUI <-->|"Shared Mutex (Bounded Mailboxes)"| DaemonPeer
  DaemonUI <--> DaemonUDP
  DaemonPeer <-->|"1-Hop Direct HTTP Signaling & Gossip"| RemotePeer
  DaemonUDP <-->|"STUN / Hole-Punch / 1-Hop UDP"| RemotePeer
  GuestTab <-->|"BLAKE3(mailboxSecret) Poll"| DaemonPeer
  UI <-->|"E2EE CHAT_SEALED + AEAD BLOB_CHUNK\n(WebRTC DTLS/SCTP or 1-Hop Direct)"| RemotePeer
```

---

## 2. Protected Assets

| Asset ID | Asset | Security Property | Storage / Lifetime |
| :--- | :--- | :--- | :--- |
| **A-01** | **Instance Private Keys** (`ed25519SeedHex`, `x25519SecHex`, `pendingRotationKeyring`) | Confidentiality, Integrity | `IndexedDB` (`saymore_store_v1_<profile>`); copied transiently into WASM scratch and zeroized immediately after each operation |
| **A-02** | **Identity Pool Equivalence Class** (`PoolManifest`, `activeKeys`, `epoch`, `retiringKeys`, `forgottenKeyIds`) | Authenticity, Monotonicity, Quorum Integrity, 1-Hour Key Forgetting | Signed with `Ed25519` over length-prefixed canonical preimages; persisted in `IndexedDB` |
| **A-03** | **Direct & Channel Messages + Media Attachments** (`Message`, `MediaAttachment`, `channelKeyHex`, `mediaKeyHex`) | End-to-End Confidentiality, Sender Authenticity, Tamper Detection | Sealed with `ChaCha20-Poly1305` (random 96-bit nonce, context-bound AAD) + `Ed25519` inner signature + `BLAKE3` whole-blob verification |
| **A-04** | **Out-of-Band Capability Secrets** (`link-pool` single-use `tok`, channel invite `invitePrivHex`) | Single-Use Non-Replayability, Expiration Enforcement, Zero Secret Wire Exposure | Held in URL `#fragment` (never sent in HTTP request path) and local state; redeemed via cryptographic proof or single-use token consumption |
| **A-05** | **Local Petnames & Contact Graph** (`localPetnames`, thread membership) | Local Privacy, Anti-Spoofing | Stored locally (shared only across linked sibling devices in the same Identity Pool; never broadcast globally) |
| **A-06** | **Local Daemon Control Plane & Host Network** (`127.0.0.1:7441`, OS sockets/threads) | Isolation from Web Attackers, SSRF Prevention, Resource Boundedness | Loopback-bound listener with header authentication, concurrency caps, and port/address allowlists |

---

## 3. Trust Boundaries & Adversary Model

1. **TB-1 — Co-Resident Malicious Websites vs. Local Loopback Daemon (`127.0.0.1:7441`)**:
   - **Adversary**: A user running `saymore-daemon` visits `https://evil.example` in the same browser. `evil.example` attempts DNS rebinding, cross-site `<form enctype="text/plain">` POSTs with suppressed `Origin`, or `<script>`/`<img>` GET requests to drain signaling queues or trigger SSRF.
2. **TB-2 — Network / LAN / Malicious Peer vs. External Daemon Ports (`:7440` TCP, `:3478` UDP)**:
   - **Adversary**: Active MITM or malicious mesh peer sending malformed HTTP headers/bodies, JSON key-shadowing payloads, SSRF gossip endpoints (`127.0.0.1:22`, `127.0.0.1:7441`), connection floods, guest mailbox hijacking attempts, or spoofed STUN packets.
3. **TB-3 — Connected Mesh Peer vs. Cryptographic State Machine (`webrtc.ts` / `state.ts` / `saymore-wasm`)**:
   - **Adversary**: Authenticated or unauthenticated remote peer sending forged `PoolManifest`s, quorum-downgrade attacks, malleable `Ed25519` signatures ($S \ge \ell$), delimiter-colliding preimages, unsolicited `POOL_LINK_COMMIT` or `CHAN_ADMIT` packets, replayed/revoked channel invites, retired-key messages after the 1-hour grace window, or oversized/stalled `BLOB_CHUNK` streams.
4. **TB-4 — Compromised / Lost Device Key Within a Multi-Device Identity Pool**:
   - **Adversary**: Attacker obtains one device from an $N$-device pool ($N \ge 3 \implies Q = \min(\lfloor N/2 \rfloor + 1, 3)$) and attempts to unilaterally evict honest keys, or continues signing messages with a pruned key more than `1 hour` (`3,600,000 ms`) after removal.
5. **TB-5 — Peer-Hosted Link Distribution Host vs. Guest Visitor Browser (`http://<peer>:7440/#...`)**:
   - **Adversary**: A curious peer serving the app bundle observes HTTP `/api/p2p/*` signaling envelopes. Note: URL `#fragment` secrets (`tok`, `sec`) are never sent in HTTP `GET /` requests, and all chat/media payloads (`CHAT_SEALED` + `BLOB_CHUNK`) are end-to-end encrypted in WASM, though a malicious peer serving modified HTML to a guest without a local daemon could alter client JS (mitigated when local daemon handoff to `127.0.0.1:7441` occurs or via `X-Bundle-Blake3` verification).

---

## 4. STRIDE Threat Matrix & Verified Controls

| Threat ID | STRIDE | Boundary | Threat Description | Implemented Mitigation & Code Reference |
| :--- | :--- | :--- | :--- | :--- |
| **T-01** | Spoofing / Elevation | TB-1 | Cross-origin webpage submits `<form method="POST" enctype="text/plain">` (empty `Origin`) or `<script src=".../poll">` to hijack or drain local daemon state | `validate_local_request` in `crates/saymore-daemon/src/main.rs` enforces `Host`, `Origin`, `Sec-Fetch-Site` (`same-origin`/`none`), and requires custom header `X-Saymore-Local: 1` (forcing CORS preflight rejection) plus `BLAKE3(mailboxSecret)` mailbox auth (**VULN-11**). |
| **T-02** | Spoofing | TB-1 | DNS rebinding (`evil.example` resolving to `127.0.0.1`) reads `/api/local/info` or sends signals | `validate_local_request` strictly rejects any `Host` header other than `127.0.0.1:<ui_port>` or `localhost:<ui_port>`. |
| **T-03** | Tampering / Elevation | TB-2 | Malicious peer embeds nested `"targetInstanceId"` or `"toEndpoint"` inside SDP/ICE JSON strings to confuse routing | `extract_json_str` in `crates/saymore-daemon/src/main.rs` uses a quote-, escape-, and brace-depth-aware scanner matching strictly at top-level `depth == 1` (**VULN-15**). |
| **T-04** | Elevation (SSRF) | TB-2 | Gossip or signal endpoint points to privileged ports (`< 1024`), local UI port, or loopback from remote IP | `is_valid_peer_port` blocks ports `< 1024` and `ui_port`; `upsert_peer` rejects loopback endpoints from non-loopback peers (**VULN-04**). |
| **T-05** | Denial of Service | TB-1, TB-2 | Connection flood, slowloris headers, oversized bodies, or mailbox spam exhausts memory or OS threads | `MAX_CONCURRENT_CONNS = 64` (`AtomicUsize`) on both `peer_listener` and `ui_listener`; `4s` read timeout; `8 KiB` header & `64 KiB` body caps; bounded `MAX_GUEST_MAILBOXES = 64` & `120s` TTL (**VULN-04**, **VULN-15**). |
| **T-06** | Spoofing | TB-2 | Attacker polls or overwrites another browser's local or guest signaling mailbox | Both `GuestMailbox` and `LocalMailbox` bind `instanceId` to `BLAKE3(mailboxSecret)` verified via `constant_time_eq_32` (**VULN-11**). |
| **T-07** | Spoofing / Tampering | TB-3 | Attacker sends unsolicited `POOL_LINK_REQ`, `POOL_LINK_COMMIT`, or `CHAN_ADMIT` to hijack pool or active UI screen | Single-use 15-min `issuedPoolLinkTokens`, `pendingOutboundPoolLinkTarget` pinning (**VULN-01**), and `consumePendingChannelRedeem` + member manifest verification (**VULN-12**). |
| **T-08** | Elevation | TB-3, TB-4 | Compromised single key in a $\ge 2$-key pool spoofs `mergedFrom` to bypass `min(majority, 3)` quorum and prune honest keys | `applyIncomingPoolManifest` in `web/src/state.ts` grants `reqQ = 1` *only* when 100% of existing active keys are retained; any key omission requires full `wasmQuorumRequired`, genesis `BLAKE3(keyId) == poolId`, and new-key proof-of-possession (**VULN-02**). |
| **T-09** | Repudiation / Tampering | TB-3 | Preimage field collision via `\|` injection or non-canonical Ed25519 signature malleability ($S \ge \ell$) | Length-prefixed framing `lp(s)` in `canonicalManifestPreimage` & `canonicalMessagePreimage` (**VULN-03**); strict RFC 8032 $S < \ell$ & canonical point checks in `crates/saymore-core/src/curve.rs`. |
| **T-10** | Repudiation / Spoofing | TB-4 | Revoked/rotated device key signs messages after the 1-hour grace window (including when recipient tab was background-throttled) | `wasmIsKeyAccepted` rejects signatures at $\Delta t \ge 3,600,000\text{ ms}$; `tickClock()` anchors to monotonic wall-clock `Date.now()` so background-tab timer throttling cannot extend the 1-hour window (**VULN-18**). |
| **T-11** | Information Disclosure | TB-3, TB-5 | Plaintext message or media attachment leaked over fallback signaling, guest mailbox, or WASM linear memory | `CHAT_SEALED` uses `ChaCha20-Poly1305` under domain-separated `X25519` ECDH; every `BLOB_CHUNK` is encrypted with per-attachment 256-bit `ChaCha20-Poly1305` (`saymore-chunk:<blobId>:<idx>`) before `BLAKE3` verification (**VULN-22**); WASM scratch memory is unconditionally zeroized in `finally` blocks (**VULN-07**). |
| **T-12** | Tampering / XSS | TB-3 | Malicious peer injects HTML/JS in text, petnames, channel names, or `javascript:`/`http:` URLs in `attachment.url` | Strict `esc()` HTML escaping across all templates, `Content-Security-Policy` (`default-src 'self'`), network `attachment.url` stripping, and `isSafeMediaUrl` scheme allowlist (**VULN-05**). |
| **T-13** | Tampering | TB-3 | Peer replays a used channel invite, rolls back a revoked invite via `CHAN_SYNC`, or truncates long QR URIs | Invite redemption signs `newcomerPoolId` without exposing `invitePrivHex`; `CHAN_SYNC` enforces irreversible terminal invite states (**VULN-05**); `qr.ts` supports ISO/IEC 18004 up to Version 14-L (`458 bytes`) with explicit bounds checking (**VULN-10**). |

---

## 5. Residual Risks & Explicit Design Trade-Offs

1. **Zero-Download Guest Link Trust-On-First-Use (TOFU)**: When a user without a local `saymore-daemon` opens `http://<peer>:7440/#...` directly in a browser, that serving peer delivers the HTML/JS bundle. Users desiring local root-of-trust run the standalone `saymore-daemon` binary (`127.0.0.1:7441`), to which any clicked peer link automatically hands off within `250 ms` without exposing URL `#fragment` secrets over HTTP.
2. **Traffic Analysis on 1-Hop Direct Connections**: Because `saymore` deliberately eschews onion routing and third-party relays in favor of low-latency 1-hop P2P WebRTC/UDP/HTTP connections, two communicating peers naturally observe each other's IP/STUN reflexive endpoints, while third-party gossip peers see only active endpoint metadata (`PeerRecord`) and never message traffic.
