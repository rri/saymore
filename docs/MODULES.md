# saymore modules

How the code is put together, bottom-up. Every module opens with its spec (what it promises)
and names its tests. This index ties each module to the overall specs: the interaction spec
([UX_SPEC.md](UX_SPEC.md), rule IDs), the threat model ([THREAT_MODEL.md](THREAT_MODEL.md),
T-IDs), the wire spec ([SPECIFICATION.md](SPECIFICATION.md)) and decisions (Dn, [PLAN.md](PLAN.md)).

Layers depend only downwards. Within the web domain layer, modules talk through events
(`domain/state.ts`) and the frame router (`net/router.ts`) rather than importing each other in
cycles at load time.

## Rust: the protocol core (`crates/saymore-core`, no_std)

| Module | Spec in brief | Tests | Carries |
|---|---|---|---|
| `wire` | Canonical encoding: big-endian ints, length-prefixed bytes and strings, bounded counts | `tests/frame_tests`, vectors | SPEC §1 |
| `crypto` | BLAKE3 (plain, keyed, tagged), strict Ed25519 verification, signing input | `tests/crypto_tests` | T10 |
| `pool/op` | Operation kinds 0–11, bodies, signatures, log encoding | `tests/pool_tests` | SPEC §2 |
| `pool/state` | The rules each operation must meet; quorum; suspension; box keys; one-device admits and hub changes | `tests/pool_tests` | T11–T14, D5, D13, D14, D41, D44 |
| `pool/log` | Replay from genesis; fork choice; merging joins across branches | `tests/pool_tests` | D33 |
| `msg` | Messages, rosters, content kinds incl. sealed and keys; what hubs accept | `tests/msg_tests` | T1, D41 |
| `link` | Hub records, tickets, invites, replies | `tests/link_tests` | T15, T16 |
| `attest` | Session attestation binding both DTLS fingerprints | `tests/attest_tests` | T18 |
| `frame` | Data-channel frames and type numbers | `tests/frame_tests` | SPEC §6 |
| (vectors) | Golden vectors the web encoder must reproduce | `tests/vectors_tests`, `tests/unit/wire.test.mjs` | — |

## Rust: the hub (`crates/saymore-hub`)

| Module | Spec in brief | Tests | Carries |
|---|---|---|---|
| `net` | Stable global IPv6 addresses; ports 5051–5060 | unit tests | D3, D39, D45 |
| `check` | Setup checks naming the gap; the probe | installer | D39 |
| `identity` | Hub key, certificate, port, ICE credentials | — | — |
| `store` | SQLite: pools, conversations, messages, invites, grants, usage, purge | `store::tests` | T20, D42 |
| `hub` (mod) | Event loop: UDP sockets, ICE-lite sessions, frame dispatch | e2e | the hub rule |
| `hub/limits` | Session and frame rate limits, guest quotas, log caps | `hub::limits::tests` | T19–T21 |
| `hub/addresses` | Following addresses; hub records in every served pool | e2e `hubaddr` | D40 |
| `hub/serving` | Owner and shared pools; grants; 7-day purge; quota checks | `store::tests`, e2e `share` | D42, T20 |
| `hub/couriers` | Address updates delivered to contacts' hubs | e2e `hubaddr` | D40, T23 |
| `hub/pools` | Merging, appending, proposals, pairing and adoption | e2e | D44 |
| `hub/members` | Attestation at HELLO: member or guest; what members are told | e2e | T18, T22 |
| `hub/invites` | Issuing, redeeming, pairing | e2e `flow` | T15 |
| `hub/notify`, `push` | Push subscriptions; what wakes whom; RFC 8291 encryption, RFC 8292 VAPID, HTTPS from a worker thread | `push::tests` (RFC 8291 vector), e2e `push` | D51, T39 |
| `hub/convs` | 1:1 registration, subscriptions, sealed messages only, rosters, call signals | e2e | T1, T3 |
| `hub/blobs` | Ciphertext attachments by hash | e2e | T1, T20 |
| `hub/admin` | The owner's status and settings | e2e | — |
| `update` | Signed updates: any other build of the release (same version or newer), never an older version | `update::tests` | T36 |
| `saymore-probe` | Generic reachability probe, /64 only, stateless; STUN binding responder on UDP 3478 (round 9) | probe tests, `stun` tests (RFC 5769) | T35, T40 |

## Web: layer 0 — pure (`web/src/lib`, `proto`, `crypto`, `media`, `core`, `store`)

| Module | Spec in brief | Tests | Carries |
|---|---|---|---|
| `lib/bytes` | Hex, base64url, concat, constant-shape `eq`, compare, random | `tests/unit/lib.test.mjs` | — |
| `lib/codec` | The wire encoding (mirrors `wire`) | `wire.test.mjs` | SPEC §1 |
| `lib/ip` | RFC 5952 IPv6 text ⇄ bytes | `lib.test.mjs` | — |
| `lib/format` | Dates (P6), "Last seen …", file sizes (C2), plurals, HTML escaping | `lib.test.mjs`, `format.test.mjs` | T29, H1 |
| `proto/*` | Records: link, pool, msg, attest, frame; generated frame numbers | `wire.test.mjs` (vectors) | SPEC |
| `core/wasm` | The Rust core in WASM: every consensus-critical check | `wire.test.mjs`, `qr.test.mjs` | T10, D17 |
| `crypto/keys` | Device keys, device lock (PRF), recovery codes | `crypto.test.mjs` | D37, D14 |
| `crypto/box` | X25519, HKDF, AES-GCM: pair keys, wraps, sealing, files | `crypto.test.mjs` | D41, T1 |
| `crypto/callframes` | Per-sender frame keys, sealed frames (VP8, Opus, and H.264 with its NAL structure kept and escaped), replay window | `callcrypt.test.mjs` | D46, T2, T4 |
| `crypto/callworker` | The frame transform in a worker | e2e `flow` | D46 |
| `media/sdp` | Call codecs and settings: H.264 first (VP8 with Firefox), Opus for voice, video bitrate by call size | `sdp.test.mjs`, e2e `flow` (H.264 negotiated) | D52 |
| `net/ice` | ICE servers: saymore's own STUN at the app's host, none on localhost | probe `stun` tests | D52, T40 |
| `media/qr`, `media/fountain` | QR encoder; fountain code | `qr.test.mjs`, `fountain.test.mjs` | D34, D35 |
| `media/sigil` | Identity pictures | `lib.test.mjs` | T17 |
| `media/camera` | Viewfinder, code reading, photos | e2e `spec`, visual | K1 |
| `store/db` | IndexedDB, distinguishing empty from unreadable | browser tests | W5 |

## Web: layer 1 — domain (`web/src/domain`, `net`)

| Module | Spec in brief | Tests | Carries |
|---|---|---|---|
| `domain/state` | The app's data, change notification, notices, events | `domain.test.mjs` (via rules) | F4 |
| `domain/rules` | Pure decisions: links, status order, primary hub, stale channel keys, member order, code comparison | `domain.test.mjs` | K3, D42, T6, C4, RC1 |
| `domain/identity` | Load, create, join (and cancel), unlock, the lock after a minute away, names, preferences, wipe | e2e, e2e `lock` | W1–W5, J1, L1 |
| `domain/pool` | Logs, operations, proposals, suspension, recovery, linking, tickets, signing out | core tests, e2e `fetch` | R5, R6, D44 |
| `domain/recovery` | Recovery code changes: proposing, votes, quorum, outcomes, expiry | core pool tests, e2e `recovery` | RC1, D14 |
| `domain/keyring` | Box keys, conversation keys, sealing and opening, call keys | `crypto.test.mjs`, e2e | D41, T5, T6, R8 |
| `domain/convs` | Contacts (and deleting them), conversations, messages, receipts, channels and their shared names, own-device sync | e2e `flow`, `spec` | C1–C4, N1, R9 |
| `domain/invites` | Invites, replies, links, pairing | e2e `flow`, `share` | I1–I4, PA1, R2, R3 |
| `domain/files` | Encrypted attachments: photo scaling, parallel upload to every hub, progress | e2e `flow`, `spec` | C2, T1 |
| `domain/sharing` | Shared hubs: grants, adoption, switching off | e2e `share` | D42, R4 |
| `domain/signals` | Sealed device-to-device signals through a hub, dispatched by kind | e2e `flow`, `spec` | D46, T3 |
| `domain/push` | Notifications on this device: permission, VAPID key, subscription to own hubs, on-screen state | e2e `push` | ST6, N1, D51 |
| `domain/presence` | "here" signals about every minute; online for 2.5 minutes after one, else last seen (kept) | e2e `spec`, `format.test.mjs` | H1, C1, T25 |
| `domain/calls` | Calls: direct only (1:1, or a mesh of up to 4); ring, cancel, decline, missed calls; sealed signals and frames | e2e `flow`, `spec` | CA1–CA4, T2, T3 |
| `domain/api` | The domain as one namespace for the interface; loads every module so its handlers register | — | — |
| `domain/fetch` | Device-to-device payloads and the direct connection | e2e `fetch` | D32, D33 |
| `net/hubconn` | One hub connection from a ticket; attestation | e2e | T18 |
| `net/hubs` | Which hubs, reconnecting, replies, frame routing | `domain.test.mjs` (primary), e2e | D1, D40, D42 |
| `net/router` | Frame handler registry (a leaf) | `domain.test.mjs` | — |

## Web: layer 2 — interface (`web/src/ui`)

| Module | Spec in brief | Tests | Carries |
|---|---|---|---|
| `ui/dom` | Rendering without losing input, focus, scroll or the pressed element; kept elements | e2e `spec` (P8), visual | P8 |
| `ui/nav` | The screen stack | `domain.test.mjs` | P4 |
| `ui/history` | The system Back and Forward (browser, Android, iOS swipes): Back presses the screen's Back, Forward reopens what it left | e2e `back` | P4 |
| `ui/frame` | Bar, notices (results, errors, questions, states), icons, brand | e2e `spec`, visual | F1–F5, CA2 |
| `ui/parts` | Hash rows, QR, share, guarded actions | visual | C3, P10 |
| `ui/screens/start` | Opening, storage, reset, iOS gate (handing a link to the Home Screen app), welcome (pasting an invite), setup (notifications), join, lock | e2e `spec`, `back`, visual | W1–W5, J1, L0, L1 |
| `ui/screens/convs` | List, conversation, details, new channel, call screen | e2e, visual | H1, C1–C4, N1, CA3 |
| `ui/screens/links` | Invites, replies, camera, photos, paste, pairing | e2e, visual | I1–I4, K1–K3, PA1 |
| `ui/screens/settings` | Options (with Sign out), profile, security, recovery, devices, preferences, hubs, settle | e2e, visual | ST1–ST5, RC1, HB1, RS1 |
| `ui/screens/sync` | The guided sync card: steps that follow the card, one scan with an own hub | e2e `fetch`, `recovery`, visual | SY1 |
| `ui/app` | Which screen, actions, after-render work, the persistent file input | e2e | — |
| `styles.css` | The look | visual (layout, touch sizes, contrast light and dark) | P1, P2, P9, F5 |
| `web/public` | The page with its loader, the install manifest, home-screen icons and iOS launch images (`scripts/gen-icons.mjs`) | unit `icons` | — |
| `main`, `sw`, `sw-push` | Boot (link out of the address bar, a notification's conversation); verified updates; pushes opened and shown, taps | e2e `sw`, `spec` | T26, T30, T32, R7 |

## Equivalence with the previous implementation

The rewrite keeps the wire protocol byte for byte (golden vectors) and every behaviour the
previous browser tests checked (`flow`, `fetch`, `share`, `sw`, `hubaddr`, `webkit`), and passes
the new conformance (`spec`) and visual (`states`) suites that the previous implementation
failed (see PLAN §16, round 5).
