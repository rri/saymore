# saymore — Deep Security & Bug Analysis Report

This document details the vulnerabilities and functional bugs identified during a line-by-line review of `saymore-core`, `saymore-wasm`, `saymore-daemon`, and `saymore-web`, together with the root causes and verified fixes implemented across the codebase.

---

## Summary of Findings & Remediations

| ID | Severity | Component | Summary | Status |
| :--- | :--- | :--- | :--- | :--- |
| **VULN-01** | Critical | `webrtc.ts` / `state.ts` | Unauthenticated `POOL_LINK_REQ` & unsolicited `POOL_LINK_COMMIT` allowed Identity Pool hijacking | **Fixed & Tested** |
| **VULN-02** | High | `state.ts` | `PoolManifest` quorum downgrade via `mergedFrom` spoofing & missing proof-of-possession on new keys | **Fixed & Tested** |
| **VULN-03** | High | `state.ts` | Delimiter injection (`\|`) in canonical signing preimages allowed field-boundary collisions | **Fixed & Tested** |
| **VULN-04** | High | `saymore-daemon` | SSRF to privileged / local UI ports via gossip poisoning & unbounded TCP worker threads | **Fixed & Tested** |
| **VULN-05** | High | `webrtc.ts` / `ui.ts` | Unsanitized remote `attachment.url` schemes & non-monotonic `CHAN_SYNC` invite state rollback | **Fixed & Tested** |
| **VULN-06** | Medium | `webrtc.ts` | Unbounded `incomingBlobs` memory accumulation via incomplete chunk streams | **Fixed & Tested** |
| **VULN-07** | Medium | `wasm.ts` | Residual decrypted plaintext in WASM linear scratch memory after `wasmAeadSeal` / `wasmAeadOpen` | **Fixed & Tested** |
| **BUG-08** | High (Bug) | `webrtc.ts` | Multi-device 1:1 ECDH encryption used `activeKeys[0]` rather than each session's verified `x25519PubHex` | **Fixed & Tested** |
| **BUG-09** | Medium (Bug) | `ui.ts` / `storage.ts` | Modal `stopPropagation()` swallowed `Done` clicks; unguarded `indexedDB.open()` hung restricted profiles | **Fixed & Tested** |

---

## Detailed Vulnerability & Bug Analysis

### VULN-01 (Critical): Unauthenticated Identity Pool Merge (`POOL_LINK_REQ` / `POOL_LINK_COMMIT`)
- **Root Cause**: `generatePoolLinkUri()` created a random link token in the URI without recording issued tokens locally, and `handleDataChannelPacket` processed `POOL_LINK_REQ` from any connected WebRTC peer without validating a locally issued single-use token or verifying `joinerManifest` signatures. Conversely, `POOL_LINK_COMMIT` accepted incoming merged manifests even if the local user had never initiated a device-link request.
- **Fix**:
  - Added `issuedPoolLinkTokens` (`15-minute` TTL, single-use `consumeIssuedPoolLinkToken` deletion on first use) and verified every active key signature on `joinerManifest` before accepting `POOL_LINK_REQ`.
  - Added `pendingOutboundPoolLinkTarget` pinning so `POOL_LINK_COMMIT` is accepted *only* for the exact target `poolId` initiated by the user, after verifying both local key inclusion and a valid Ed25519 signature from an existing peer pool key.

### VULN-02 (High): `PoolManifest` Quorum Bypass & Missing Proof-of-Possession
- **Root Cause**: `applyIncomingPoolManifest` set `reqQ = 1` whenever `incoming.mergedFrom.length > existing.mergedFrom.length`. A single compromised key in a 3-device pool (`quorum = 2`) could append a dummy hash to `mergedFrom` while omitting the other 2 keys, bypassing the `min(majority, 3)` quorum. Additionally, newly added keys in `activeKeys` were not required to self-sign the manifest, and genesis (`epoch = 1`) manifests were not checked for `poolId == BLAKE3(ed25519Pub)`.
- **Fix**:
  - Enforced `poolId == BLAKE3(activeKeys[0].keyId)` on unmerged genesis manifests.
  - Required every newly added key in `incoming.activeKeys` to supply a valid `Ed25519` signature over `canonicalManifestPreimage` (proof of private-key possession).
  - Restricted `reqQ = 1` strictly to pure additive merges where **100% of `existing.activeKeys` remain retained**; any manifest omitting even one key requires the full `wasmQuorumRequired(existing.activeKeys.length)` quorum.

### VULN-03 (High): Canonical Preimage Delimiter Collision
- **Root Cause**: `canonicalMessagePreimage` concatenated variable-length fields (`text`, `blobId`) with raw `|` separators, allowing crafted `|` characters in `text` to collide across distinct `(text, blobId)` pairs.
- **Fix**: Wrapped all variable-length string components in injective length-prefixed framing (`lp(s) = "${s.length}:${s}"`) in both `canonicalManifestPreimage` and `canonicalMessagePreimage`.

### VULN-04 (High): Daemon SSRF & Unbounded Thread Spawning
- **Root Cause**: External `/api/p2p/gossip` accepted arbitrary host:port strings (including `127.0.0.1:<ui_port>` or privileged ports `< 1024`), enabling SSRF when the daemon later dialed peers. Furthermore, `peer_listener.incoming()` spawned an OS thread per connection with no concurrency cap.
- **Fix**:
  - Added `is_valid_peer_port` (blocking ports `< 1024` and `ui_port`) and `is_loopback_endpoint` (blocking non-loopback external peers from injecting `127.*` / `localhost` / `[::1]` into gossip).
  - Added an `AtomicUsize` concurrency gate (`MAX_CONCURRENT_CONNS = 64`) on `peer_listener` to shed excess connections without unbounded thread creation.

### VULN-05 (High): Remote Media URL Injection & Non-Monotonic `CHAN_SYNC`
- **Root Cause**: Historical messages synced via `POOL_LINK_COMMIT` and `CHAN_ADMIT` retained network-supplied `attachment.url` strings, and `CHAN_SYNC` replaced `localTh.invites` wholesale (allowing a peer to revert a `'used'` or `'revoked'` single-use invite back to `'active'`).
- **Fix**:
  - Stripped `attachment.url` on all network-received messages, verified Ed25519 signatures on synced channel history, and added `isSafeMediaUrl` (`blob:` or `data:image|audio|video/`) in `ui.ts`.
  - Made `CHAN_SYNC` strictly monotonic: `memberPoolIds` only grows by union, and terminal invite states (`used`, `revoked`, `expired`) can never transition back to `active`.

### VULN-06 (Medium): Unbounded Chunk Reassembly Memory (`incomingBlobs`)
- **Root Cause**: Stalled or malicious multi-chunk transfers remained in `incomingBlobs` indefinitely without a concurrency cap or chunk-count consistency check.
- **Fix**: Verified `chunksCount === ceil(sizeBytes / 65536)`, enforced `sizeBytes <= 24 MB`, evicted stale assemblies older than `60 seconds`, and capped `incomingBlobs` at `MAX_INFLIGHT_BLOBS = 8`.

### VULN-07 (Medium): Residual Plaintext in WASM Scratch Linear Memory
- **Root Cause**: `wasmAeadSeal` and `wasmAeadOpen` zeroed bytes `0..60` (key, nonce, tag) of the WASM scratch buffer, leaving plaintext/ciphertext bytes at `320..320+len` in linear memory.
- **Fix**: Wrapped both operations in `try { ... } finally { mem.fill(0, 0, endOff); }` so keys, nonces, tags, AAD, and plaintexts are unconditionally zeroed even on error paths.

### BUG-08 (High): Multi-Device 1:1 ECDH Decryption Mismatch
- **Root Cause**: `broadcastChatMessageToRecipients` derived 1:1 ECDH keys using `remPool.activeKeys[0].x25519PubHex` regardless of which device instance (`sess`) was on the other end of the WebRTC session, causing secondary linked devices in the recipient pool to fail AEAD decryption.
- **Fix**: Authenticated each session's `remoteX25519PubHex` in `HELLO` against the peer's verified `PoolManifest.activeKeys` and derived per-session ECDH keys so every linked device in both pools decrypts 1:1 messages seamlessly.

### BUG-09 (Medium): Modal `stopPropagation` & Sandboxed `IndexedDB` Startup Hang
- **Root Cause**: Inline `onclick="event.stopPropagation()"` on `.modal` prevented button clicks (`Done`, `Save`, `Copy`) inside modals from reaching the delegated click listener on `#app`. Separately, `indexedDB.open()` without a timeout hung startup in restricted sandboxed browser profiles.
- **Fix**: Removed `stopPropagation()`, handled backdrop dismissal via `.js-backdrop` target matching + `Escape` key listener, instantiated `saymore-wasm` synchronously for instant first paint, and added a `350 ms` timeout + `onblocked` handler on `indexedDB.open()`.
