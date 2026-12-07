# saymore protocol specification

Version 1 (wire tags end in `/1`). The reference implementation is `crates/saymore-core`; where this
document and the code disagree, the code wins and this document is a bug.

## 1. Encoding

All signed records use one canonical binary encoding:

- integers: big-endian, fixed width (`u8`, `u16`, `u32`, `u64`);
- fixed byte arrays (keys, hashes, signatures): raw;
- byte strings and UTF-8 strings: `u32` length, then the bytes;
- lists: `u32` count, then the items.

A decoder rejects trailing bytes, lengths over 16 MiB, and counts larger than the remaining input.

**Hashes** are BLAKE3 (32 bytes). `tagged(tag, parts…)` hashes `str(tag)` followed by `bytes(part)`
for each part.

**Signatures** are Ed25519 over `str(tag) ‖ body`, verified with `verify_strict` (canonical `S`,
no small-order keys). Tags: `saymore/op/1`, `saymore/msg/1`, `saymore/roster/1`, `saymore/invite/1`,
`saymore/reply/1`, `saymore/attest/1`, `saymore/release/1`.

## 2. Identity pools

A pool is a hash-chained log of operations. `pool_id = BLAKE3(genesis key)`.

```
OpBody = pool[32] prev[32] seq:u64 ts:u64 kind:u8 payload
Op     = bytes(OpBody) count (key[32] sig[64])*
op hash = BLAKE3(OpBody)          (signatures excluded, so co-signing doesn't change it)
```

| kind | payload | Signed by |
|---|---|---|
| 0 Genesis | key | the key (first op only; `prev` zero, `seq` 0) |
| 1 AddKey | key, role (0 device, 1 hub) | device: quorum + the new key; hub: one voting device + the hub key (a removed hub may be added again; no other key is reused) |
| 2 RemoveKey | key | device: quorum (the target excluded), or the device alone (signing out); hub: one voting device |
| 3 Suspend | target | exactly one active, undisputed device |
| 4 Contest | suspension op hash | exactly the suspension's target, before the window ends |
| 5 Resolve | list of keys | exactly the recovery key, while a dispute exists |
| 6 SetRecovery | key | quorum + the recovery key (made before round 7; replayed, still accepted) |
| 7 HubRecord | hub record (§4) | exactly the hub key itself |
| 8 Admit | key, expiry:u64 | one voting device + the admit key; needs a recovery key |
| 9 Join | key, admit key, t:u64, sig by admit[64], sig by key[64] | no op signatures (see below) |
| 10 DeviceBox | X25519 key[32] | exactly one active device: its own box key (D41) |
| 11 PoolBox | X25519 key[32], eph[32], count (device[32] wrap[48])* | exactly one active device; at most 64 wraps (D41) |
| 12 ChangeRecovery | key, by[32], proposed:u64, count (voter[32] vote[64])* | voting devices only; the votes decide (see below) |
| 13 RejectRecovery | key, by[32], proposed:u64, count (voter[32] vote[64])* | voting devices only; the votes decide (see below) |

Rules:

- Each op has `prev` = the previous op's hash, `seq` + 1, and `ts` ≥ the previous `ts`.
- **Voting keys** are device keys not under a pending suspension. Hubs never vote; the recovery
  key only resolves disputes. **Quorum** = `min(floor(N/2)+1, 3)` over the N voting keys.
- Signers must be distinct voting keys (or the key being added); an unknown signer invalidates
  the op.
- A second voting device can't be added until a recovery key exists.
- **Suspension** takes effect at once (the target stops voting and stops being served). After
  7 days without a contest it becomes a removal. A contest turns it into a **dispute**: the target
  votes again, and no suspension by or of a disputed key is possible until `Resolve`.
- A removed key's messages are accepted if signed less than 1 hour before its removal.
- **Admit and join (D33).** `Admit` lets one device join later. A `Join` is valid if its admit
  key is admitted and unused, `t` lies between the admit's `ts` and its expiry, and both the admit
  key and the joining key sign `join statement = pool[32] admit[32] key[32] t:u64` under the tag
  `saymore/join/1`. It adds the key as a voting device and uses up the admit. It carries no op
  signatures, so it doesn't depend on the log's head.
- **Recovery changes (D14, round 7).** Device `by` proposes `key` at `proposed`. Each device
  votes on its own: it signs `recovery vote = pool[32] key[32] by[32] proposed:u64 approve:u8`
  under the tag `saymore/recovery-vote/1`, so a vote doesn't depend on the log's head and holds
  however the log moves on. `ChangeRecovery` is valid if `proposed` ≤ `ts` ≤ `proposed` + 1 hour,
  the key was never used in the pool, every vote verifies and comes from a voting device (or the
  key itself), the key's own vote is there (proof of possession), `by` approves, and at least a
  quorum of voting devices approve; the key then replaces the recovery key (the old one is
  removed). `RejectRecovery` is valid until `proposed` + 1 hour if as many voting devices other
  than `by` reject as approval needs of them (quorum − 1, at least 1); the key is then burnt
  (removed), so later approvals can't use it. Until either, the old recovery key stands. Votes
  travel as `PROPOSE` / `PROPOSAL` frames holding one of these ops (head fields unused, no op
  signatures); a hub checks and merges them per (key, by, proposed) and passes them to the pool's
  devices; the device whose vote completes either side appends the op.
- **Box keys (D41).** The pool's box keys are the distinct `PoolBox` keys in log order; the last
  is current. Each wrap is the pool box private key, AES-256-GCM-encrypted for one device under
  `HKDF-SHA-256(X25519(eph, device box key), salt = pool, info = "saymore/wrap/1" ‖ eph ‖ device box
  key)` (32 bytes of key, 12 of nonce, the pool id as associated data). Repeating the current key
  with new wraps hands it to devices that published their box key later. A device makes a new
  pool box key after it suspends another device.
- **Fork choice** between two valid logs: the longer wins; at equal length, the lower op hash at
  the first difference. (Interim rule.) **Merging** two logs keeps the winner and re-appends, in
  order, every `Join` of the other whose admit the winner hasn't used (`ts` = max(head ts, `t`)).
  Hubs and devices merge every log they receive with the one they hold.

## 3. Messages and conversations

```
Message = conv[32] pool[32] author[32] ts:u64 content sig[64]
id      = BLAKE3(Message without sig)
```

| content | kind | fields |
|---|---|---|
| Text | 1 | str |
| Attachment | 2 | BLAKE3 hash[32], size:u64, mime str, name str |
| Delivered | 3 | list of message ids |
| Read | 4 | list of message ids (opt-in) |
| Leave | 5 | (channel only) |
| PrivateInvite | 6 | bytes (an invite, §5) |
| Sync | 7 | bytes (own-device data; only in the pool's own conversation) |
| Sealed | 8 | key id[16], nonce[12], bytes (D41) |
| Keys | 9 | key id[16], eph[32], count (pool[32] box key[32] wrap[48])* (D41) |

Inside `Sealed` only: `10` Attachment with its file key (hash[32] size:u64 mime name key[32]),
`11` HubGrant (`on:u8`, 1:1 only, D42), and `12` ChannelName (`str`, channels only; any member,
the latest by `ts` wins).

**Encryption (D41).** Every content but `Leave` and `Keys` is sealed on the author's device:
`Sealed.bytes = AES-256-GCM(conversation key, nonce, content, associated data = conv ‖ pool ‖
author ‖ ts)`, and `key id = tagged("saymore/kid/1", key)[0..16]`. Hubs accept only `Sealed`,
`Keys` and `Leave`.

- **1:1 key:** `HKDF-SHA-256(X25519(own pool box key, peer's), salt = conv, info = "saymore/conv/1"
  ‖ lower box key ‖ higher box key)`, from the two pools' current box keys; the pool's own
  conversation uses its box key with itself. Receivers try their own and the peer's box keys
  until the key id matches.
- **Channel key:** random, sent in a `Keys` message, wrapped for each member pool's current box
  key as for `PoolBox` (salt = conv). A sender makes a new one when a member has left or changed
  its box key since the current key was sent.
- **Attachments:** `AES-256-GCM(file key, zero nonce, file, "saymore/file/1")` with a random file
  key per file; the BLAKE3 hash is of the ciphertext. The file key travels in the sealed content.
- The device fetch payload (§5.1) carries the pool box private keys and channel keys.

- **1:1 conversation:** `tagged("saymore/dm/1", min(a,b), max(a,b))` of the two pool IDs. A pool's own
  conversation is `dm(pool, pool)`, used for syncing names between its devices.
- **Channel:** `Roster = creator[32] count member[32]* ts:u64 nonce[16] signer[32] sig[64]`, members
  sorted ascending, unique, 2–64, including the creator; the signer is an active device of the
  creator's pool. `channel id = tagged("saymore/channel/1", roster body)`. The roster never changes;
  members leave with a `Leave` message.
- A message is valid if its signature verifies, its author is accepted by its pool's state at
  `ts`, and its pool is a current member of the conversation.

## 4. Hubs, tickets, connections

```
Addr      = 4 ipv4[4] | 6 ipv6[16]
HubRecord = count Addr* port:u16 str(ufrag) str(pwd) fp[32]     (fp = SHA-256 of the DTLS cert)
Ticket    = hub key[32] HubRecord
```

Hubs announce only stable global IPv6 addresses and one UDP port from 5051–5060, picked at setup
(D3, D4); the `ipv4` form remains for tests on machines without IPv6.

A hub listens on its UDP port as an **ICE-lite** WebRTC endpoint that accepts any DTLS
client certificate. A browser connects with a ticket alone: it creates an offer with one data
channel, then sets as the remote answer an SDP built from the ticket (`a=ice-lite`, the ticket's
ufrag/pwd, `a=fingerprint:sha-256 …`, `a=setup:passive`, one host candidate per address).

**Attestation.** The first frame binds the DTLS session to an identity:

```
Attest = key[32] pool[32] peer[32] local_fp[32] remote_fp[32] nonce[16] ts:u64 sig[64]
```

The device signs its own DTLS fingerprint (`local_fp`) and the hub's (`remote_fp`); the hub checks
both against the session and `|ts − now| ≤ 10 min`, and answers with its own attestation, which
the device checks against the ticket's key and fingerprint.

**The hub rule.** A hub serves a conversation only if a pool it serves is a current member, and
only to devices and hubs of member pools. A hub serves its owner's pool and, **shared hubs
(D42)**, each pool its owner granted it to (`GRANT`) that has added the hub's key (`AddKey`, the
hub co-signing). After a revocation it takes nothing new from that pool, lets its devices read for
7 days, then erases the conversations no other served pool is in, the attachments only that pool
uploaded, and the grant. A device connects only to active hubs (with a hub record) of
pools that share a conversation with it, or to the single hub named in an invite it is redeeming.

## 5. Invites, replies, pairing

```
Invite = kind:u8 pool[32] head[32] secret[16] expiry:u64 count Ticket* bound[32] needs_reply:u8 signer[32] sig[64]
kinds:  1 contact, 2 device, 3 hub pairing, 4 private chat
token = tagged("saymore/redeem/1", secret)      (what the hub stores and the redeemer presents)
Reply = pool[32] head[32] count Ticket* mac[32] signer[32] sig[64]
mac   = BLAKE3-keyed(tagged("saymore/reply-key/1", secret), pool ‖ head ‖ tickets)
```

Links: `https://saymore.fyi/#i=…` (invite), `#r=…` (reply), `#h=…` (hub pairing, printed by
`saymore-hub pair`), base64url without padding. The fragment never reaches the server.

- **Contact invite:** issued at the inviter's hubs (`ISSUE`), single-use. The invitee connects to a
  ticket's hub and sends `REDEEM(token, own pool log)`; the hub creates the 1:1 conversation and
  tells the inviter's devices. With no inviter hub, `needs_reply` is set: the invitee registers the
  same token at *its* hubs, bound to the inviter's pool, and sends a reply with its tickets.
- **Device invite:** the new device redeems, then proposes `AddKey(itself)`; the issuing device
  co-signs automatically, other devices approve when quorum needs them. (Hubs still redeem these;
  the app now links devices by fetching, §5.1.)
- **Hub pairing:** `saymore-hub pair` prints a kind-3 invite signed by the hub key. The device sends
  `PAIR(token)`, then proposes `AddKey(hub, role hub)`; the hub adds its own signature (proof of
  possession) and, once applied, publishes its `HubRecord`.
- **Private chat:** a kind-4 invite bound to one channel member's pool, sent in the channel.

### 5.1 Fetching between a pool's devices (D32)

A device shows an animated QR code; another reads it with its camera. Each QR code (version 15,
EC level L, byte mode) carries one fountain frame:

```
Frame   = 0x78 session:u32 length:u32 index:u32 block      (block: 504 bytes, zero-padded)
index < n : block = payload block `index`
index ≥ n : block = XOR of a random half of the blocks (at most 1500), chosen by mulberry32
            seeded with session ^ (index+1)·0x9e3779b1
```

The payload is `deflate-raw(body ‖ from key[32] ‖ sig[64])`, signed under `saymore/fetch/1`:

```
body = str("saymore-fetch/1") str(meta JSON) bytes(pool log) count bytes(log)* count bytes(message)*
       count (bytes(hash) str(mime) bytes(data))* bytes(admit seed, or empty)
```

`meta` holds the sender's pool and key, its devices' friendly names, the recent window (`since`), whether older messages or
attachments were left out, the display name, contacts, conversation records, each message's
status, proposals awaiting signatures, a WebRTC offer or answer, and (on a second fetch) what the
sender fetched before. A receiver takes a payload only from an active device of its own pool,
or, while joining, from a code with an admit seed. When a fetch's code carries an answer to the
receiver's offer, the two devices connect directly (WebRTC, no ICE servers) and each sends a
full payload over a data channel: `{"t":"payload","len":n}`, then 16 KB chunks, then
`{"t":"results",…}`.

### 5.2 Address updates (D40)

A hub whose addresses change publishes a new `HubRecord` op. It then connects, as a client, to
each active hub of each contact pool, sends `HELLO(attest by the hub key, own pool log)`, and
closes once the contact hub answers `WELCOME` (the contact hub merges the log, stores it as a
related pool's, and sends it to its connected devices). Retries every 10 minutes for a week.
A hub that receives `OPS` (or a member's `HELLO`) carrying an older log than the one it holds
answers `OPS_AT` with its own. Devices register each 1:1 conversation at their own hubs with
`DM(peer pool log)`.

### 5.3 Hub setup probe (D39)

`GET https://saymore.fyi/probe?addr=IPV6&port=N&nonce=HEX32` makes `saymore-probe` send the datagram
`saymore-probe/1 NONCE` three times to `[addr]:port`. Only addresses in the requester's own /64
are probed (403 otherwise); a few requests per /64 per minute (429). Nothing is logged or stored.

## 6. Frames

Data-channel frames are `type:u8 count (0 u64 | 1 bytes)*` (not signed; signed records travel
inside). Types and fields are listed in `crates/saymore-core/src/frame.rs`. Device → hub: `HELLO`,
`REDEEM`, `OPS`, `PROPOSE`, `SUB`, `MSG`, `BLOB_PUT`, `BLOB_GET`, `SIGNAL`, `ROSTER`, `ISSUE`,
`PAIR`, `ADMIN`, `PING`, `DM`, `GRANT`, `PUSH_SUB`,
`FOREGROUND`. Hub → device: `WELCOME`,
`ERROR`, `MSG_AT` (with a per-conversation cursor), `SYNCED`, `OPS_AT`, `PROPOSAL`, `BLOB_DATA`,
`SIGNAL_FROM`, `CONV`, `REDEEMED`, `ADMIN_STATE`, `PONG`.

- **Replication:** a device hands each message to the conversation's other participant hubs that
  don't have it; hubs dedupe by message id.
- **Notifications (round 7):** `MSG` carries a second value, what the message is worth to other
  members' devices that aren't open (the hub can't read it): 0 nothing (receipts, sync, keys),
  1 a message (text, attachment, private-chat offer), 2 a call (content kind 13 `call`, video:u8,
  sealed). A relayed message carries it only within 10 minutes of being written. Own devices give
  their own hubs a Web Push subscription (`PUSH_SUB`: endpoint, p256dh[65], auth[16], and the
  device's own VAPID private key[32], so any own hub can push; an empty endpoint drops it) and
  say whether they're on screen (`FOREGROUND`). A hub that accepts a new message worth 1 or 2
  pushes to the subscribed devices of every other member pool that aren't on screen: payload
  `1 kind conv[32] message` (kind 1 a message, 4 a call; kind 3 `conv[32]` alone when the
  message is longer than 3800 bytes), encrypted for the subscription (RFC 8291, aes128gcm),
  signed with the device's VAPID key (RFC 8292, `sub` = the hub's `app_url`), TTL 1 day (a call:
  60 s, Urgency high). A recovery change still waiting is pushed as `1 2 pool[32]` to devices
  that haven't voted. A push service answering 404 or 410 drops the subscription.
- **Attachments** are uploaded in 64 KiB chunks and checked against their BLAKE3 hash when
  complete; downloads are checked again by the device.
- **Calls (round 8):** direct device-to-device only, over IPv6 host candidates, or behind IPv4
  routers the address saymore's own STUN responder reports (round 9; no relay):
  1:1, or a mesh of up to 4 in a channel. A call's id is its record's message id (content 13
  `call`). Signals, sealed like presence (below) and sent through every hub of the conversation:
  `ring` {id, video} to the other members' devices; `accept` {id, sdp offer} from a device that
  answers; `answer` {id, sdp}; `peers` {id, devices} from the caller to a newcomer, who sends
  `offer` {id, sdp} to each; `decline`; `cancel` {id, answered} when the caller stops ringing
  (hang-up or 45 s; `answered` to the other devices of whoever took it); `leave` {id}. Frame
  numbers 14–16 and 112–113 (the former hub relay) are retired.
- **Presence:** a `SIGNAL` of kind `here` to each contact device about every minute while the
  app is open, sealed like call signals; a contact is online for 2.5 minutes after one arrives.
- **Call signals (D46):** a `SIGNAL` payload is conv[32] ‖ key id[16] ‖ nonce[12] ‖ AES-256-GCM
  ciphertext of `kind:JSON` under the conversation key, with associated data conv ‖ sender
  device ‖ recipient device. Recipients drop anything that doesn't open.
- **Call frames (D46):** each sender's frame key is HKDF-SHA-256(conversation key, salt = conv,
  info = "saymore/call/1" ‖ device key). A sealed frame is clear prefix (VP8: 10 bytes on key
  frames, 3 otherwise; Opus: 1) ‖ ciphertext and tag ‖ key id[0..8] ‖ device key[0..4] ‖
  counter:u64; nonce = device key[0..4] ‖ counter; associated data = prefix ‖ trailer. Counters
  start at a random value per call; receivers keep a 64-frame replay window per sender.
  **H.264 (round 9)** frames (Annex B: the frame's type says so, or it begins with a start code)
  keep clear everything through the first slice NAL (type 1 or 5) header and one byte more;
  the rest, the trailer and a final 0x01 are escaped as H.264 escapes its own data (0x03 inserted
  after two zero bytes before any byte ≤ 3, the count continuing from the prefix), so the
  packetizer finds no start code in them and the frame never ends in zeros; the receiver
  removes the escapes and the 0x01 before opening.
- **Call media (round 9):** video codecs are ordered H.264 (constrained baseline, packetization
  mode 1 first), then VP8, then the rest, in each side's description; between a pair where
  either end said it doesn't take H.264 (`h264` false in its `ring`, `accept` or `offer`; Firefox),
  VP8 comes first. Opus is set for voice in each description (mono, `useinbandfec=1`, `usedtx=1`,
  `maxaveragebitrate=32000`, 20 ms); senders cap voice at 32 kbit/s at high priority and video
  at 1.5, 0.9 or 0.6 Mbit/s for 1, 2 or 3 others, keeping the frame rate. ICE uses host candidates
  and one STUN server: `stun:<the app's host>:3478` (saymore-probe), none on localhost.
- **Limits (hub):** 20 new sessions a minute per /64; 300 frames a second per session (bursts of
  600); shared pools' storage capped at `guest_quota_mb` (default 1024); pool logs capped at
  10,000 operations and 4 MiB.

## 7. Releases

`releases/manifest` is text: `saymore-release 1`, `version V`, `commit C`, `sha256 NAME HEX` and
`file NAME BLAKE3 SIZE` lines, and finally `sig HEX`, an Ed25519 signature (tag `saymore/release/1`)
over every byte before it, by the key in `release.pub`. The service worker installs a web release
only if the signature and every `sha256 web/…` line match; the hub installs an update only if the
signature and its binary's `file hub/saymore-hub-ARCH` line match.
