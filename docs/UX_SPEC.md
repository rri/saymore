# saymore — Interaction and experience specification

This is the intended behaviour of the saymore app, screen by screen and flow by flow. Each rule has
an ID; tests cite them (`tests/e2e/spec.spec.mjs`, `tests/visual/states.spec.mjs`, and the module
tests). Where the code and this document disagree, the code has a bug. Protocol details live in
SPECIFICATION.md, threats in THREAT_MODEL.md, decisions (Dn) in PLAN.md.

## 1. Principles

- **P1 One screen, phone-sized.** One column, at most 30rem wide, centred. Nothing scrolls sideways.
- **P2 Large targets.** Every button and row is at least the touch size (`--tap`, 48px); icon
  buttons are 48px square.
- **P3 Actions at the bottom.** Each screen's actions sit in its footer, full width, the main one
  first and highlighted (primary). At most one primary action per screen.
- **P4 Navigation never surprises.** Screens form a stack. Back returns to the screen beneath,
  never further. An action changes its own screen (or replaces it with its next step); it never
  closes a screen the user has since opened. The conversation list is the bottom of the stack.
- **P5 Show, don't tell.** Limits and requirements are explained only where they block what the
  user is doing (a hub, a recovery code, a camera permission), in one sentence with the way out.
- **P6 ISO dates, local time.** Dates as `YYYY-MM-DD`, times as the locale's hours and minutes.
- **P7 Fetch, not sync, between own devices** is the mental model in words; the guided screen is
  called "Sync with another device" (D32).
- **P8 Nothing is lost on re-render.** Typed text, focus, selection, scroll, a running camera or
  an animated code survive the app re-rendering; a render never replaces the element under a
  pressed pointer.
- **P9 Every state readable in light and dark.** Text contrast ≥ 4.5:1 for body text and ≥ 3:1
  for large text and controls, in both schemes, in every state (hover, focus, disabled).
- **P10 Calm feedback.** Results appear as a toast (6 s, `role=status`); errors as a red toast
  with the message from the failing step. Busy actions disable the footer's buttons until done.

## 2. The frame

- **F1 Bar:** Back (except at the bottom of the stack and on one-off screens), the title (or a
  conversation's contact and status), then icon tools.
- **F2 Banners** under the bar, in this order: joining, suspended (with Contest), dispute (with
  Settle), each pending proposal (with Approve / Ignore), the update offer (with Update), incoming
  calls (with Join / Dismiss). Banner buttons are full touch size (P2).
- **F3 The update offer** appears on every screen, including welcome and lock, whenever a newer
  verified release is waiting; Update activates it and reloads.
- **F4 Toasts** stack above the footer and leave after 6 s.
- **F5 Hover, focus and disabled** never hide a button's text: a primary button stays the accent
  colour when hovered (slightly darker), focus shows a 2px accent outline, disabled is 50% opacity.

## 3. Screens

Each screen lists what it shows (S), what the user can do (A) and what follows (R).

### 3.1 Before an identity

- **W1 Welcome.** S: icon, wordmark, tagline; "You were invited. First, set up saymore on this
  device." when opened from an invite. A: "I'm new — set me up" (primary) → W2; "I already use
  saymore on another device" → J1.
- **W2 Set up this device.** S: Display name. A: Continue → the identity is created (genesis,
  device and pool box keys) → H1, then a pending link is processed (§4.2). Back → W1.
- **W3 iOS gate.** On iPhone/iPad outside the Home Screen app, only: how to add saymore to the Home
  Screen; with a link, "Copy the link".
- **W4 Reset.** After a remote wipe: the reason and OK → W1.
- **W5 Storage unavailable.** When IndexedDB can't open: why, and what to try.
- **J1 Link this device.** The sync screen (§3.6) in join mode, camera side first, no questions.
  A: Back → W1 (the device key is discarded). R: after the first fetch the device belongs to the
  identity and continues at step 2.
- **L1 Locked.** With the device lock on: the icon and Unlock (primary), which asks for the
  device's own unlock. Failure: "saymore stays locked." An older PIN-locked device shows a PIN field
  once and is converted.

### 3.2 Conversations

- **H1 Conversation list.** Bar: brand; Camera and Settings (own sigil) icons. S: one row per
  conversation, most recent first: sigil or `#`, title, "Online" / "Offline: no hub online" /
  "You left", unread badge, status dot. Empty: "Start by inviting someone". A: a row → C1;
  "Invite someone" (primary) → I1; "New channel" (full width; disabled with fewer than two
  contacts, with the reason as its title) → N1.
- **C1 Conversation.** Bar: sigil, title (ellipsis only when it doesn't fit), "Online via your
  hub / their hub" or "Offline: no hub online"; Voice call, Video call, Details icons (calls
  disabled when offline or left). S: messages grouped by day; mine on the right with status ○
  waiting for a hub, ✓ on a hub, ✓✓ delivered, ✓✓ (accent) read; others on the left (with the
  author's name in channels); attachments; "X left the channel."; private-chat offers. Empty: "No
  messages yet." A: compose (Enter sends, Shift+Enter is a new line), attach (+), Send.
  R: sending when no participant has a hub → HB1 (P5). Opening marks messages read (read receipts
  go out only where enabled).
- **C2 Attachment.** A file shows its name and size in B, KB or MB (one decimal); tapping
  downloads, decrypts and verifies it, then shows images, video and audio inline, other files as
  a download link.
- **C3 Contact details.** S: sigil and the identity hash in rows (first and last four characters
  highlighted); Name (only you see it); "Send read receipts here"; with an own hub, "Let <name>
  use my hub" and its one-line note (D42). A: Save name (primary).
- **C4 Channel details.** S: Name; Members (you first, then by name; "left" under those who
  left; "Private chat" beside members who aren't contacts); "Send read receipts here". A: Save
  name (primary); Leave channel (danger, until left).
- **N1 New channel.** S: the rule ("Members are fixed when you create it…"), contacts to tick,
  Name. A: Create channel (primary): needs two contacts; with no hub among the members → HB1.

### 3.3 Invites and links

- **I1 Invite someone.** S: "Who is this for?"; without any hub, the note "You don't have a hub,
  so this works only if they have one…". A: Create invite link → I2.
- **I2 Invite link.** S: "Works once and expires in 7 days", the link (read-only), its QR code.
  A: Share… (where the platform shares) and Copy.
- **I3 Invited.** Opening an invite: the inviter's sigil and "What do you want to call them?". A:
  Add contact (primary) → the contact and 1:1 appear, toast "Contact added."; or, when the
  inviter has no hub but this identity has one → I4. When neither has a hub: only the sentence
  "The person who invited you doesn't have a hub, and neither do you…" and Hubs (primary) → HB1.
- **I4 Send this reply back.** S: why, the reply link and QR code. A: Share…/Copy. When the
  inviter opens it, both are connected.
- **K1 Camera.** S: the viewfinder and "Point the camera at an saymore code, or take a photo." A:
  Take a photo (primary) → K2; Paste a link → K3. R: an invite, reply or pairing code opens it
  (the camera screen closes); another own device's sync code continues on the sync screen with
  the camera running. Without camera access: how to allow it.
- **K2 Send the photo to….** S: the photo, conversations (most recent first). A: a conversation →
  the photo is sent and C1 opens; Retake → K1.
- **K3 Paste a link.** A: Open: an saymore link is processed (and K1 closes too); anything else →
  "That doesn't look like an saymore link."
- **PA1 Add this hub?** S: the hub's address and port. A: Add hub → it joins the identity (one
  device suffices, D44); toast "Hub added…".

### 3.4 Settings

- **ST1 Settings.** Rows with current values: Profile (display name), Security (device lock,
  recovery code), Devices (count), Sync preferences (recent range), Hubs (count or "None").
- **ST2 Profile.** S: sigil and hash rows; Display name. A: Save.
- **ST3 Security.** S: "Lock with this device's unlock" (only where the device's unlock can
  protect the key, D37); "Recovery code: set/not set". A: Generate / Regenerate recovery code → RC1.
- **RC1 Recovery code.** S: why it matters, the 52-character code in groups of four, "Type it
  again to confirm"; when replacing, that the old one stops working. A: I've saved it: must match
  (ignoring case, spaces and dashes), else "That doesn't match…"; then the code is set (and, if
  reached from linking, the link screen follows).
- **ST4 Devices.** S: one row per device: date added (monospace), friendly name, and on the
  right "(this device)", "suspended" or Suspend; the suspension note when others exist. A: Link
  a new device (primary) → recovery code first if none (RC1) → SY1 (link); Sync with another
  device (with two or more devices) → SY1 (sync); Suspend → confirmation with the exact
  consequences → suspended at once; the identity's box key changes (D41).
- **ST5 Sync preferences.** "Sync recent conversations up to:" 1, 2 (default), 4 weeks or
  Everything; "Limit data transferred on low-bandwidth connections" (default on).
- **HB1 Hubs.** S: without any hub, the HUB_NEEDED paragraph; otherwise every hub in the order
  added: "Your hub" or "Shared by <name>", status "in use" / "connecting" / "standby" / "not
  used", address and port; own hubs: Details (version, reachability, storage, call cap, history
  days) and Remove; shared hubs: "Use this hub" switch with its note. Then "Install a hub" with
  the two commands. A: Download for x86-64 (primary) / ARM64.
- **RS1 Settle with your recovery code.** S: the disputed devices to remove, the recovery code
  field. A: Remove (danger).

### 3.5 Calls

- **CA1 Start.** Voice or Video in C1. A 1:1 call first tries a direct path; otherwise, and in
  channels, it goes through a hub. Frames are always end-to-end encrypted (D46); a browser that
  can't encrypt frames refuses: "This browser can't encrypt calls, so saymore doesn't make calls in
  it…".
- **CA2 Incoming.** Banner (F2): "<name> is calling" in a 1:1, "<name> is calling in <channel>" in
  a channel; Join (opens C1 and joins) / Dismiss.
- **CA3 In a call.** Full screen: remote videos, own video small at the bottom right; bar: "N in
  call · direct" or "· via hub", "· encrypted"; Hang up (danger).

### 3.6 Sync between own devices (D32, D33)

- **SY1** A guided three-step screen around a card: front, this device's animated code; back,
  this device's camera. Steps: 1 "Scan one device's code with saymore's camera on the other", 2
  "Flip both cards and scan the other way", 3 "Done". The current step is bold, past steps dimmed.
  Instructions under the card name the other side's action (link mode: open saymore.fyi on the new
  device, choose "I already use saymore on another device"). After both fetches, results list
  Identity, Contacts, Recent conversations, Older conversations, Attachments with ✓ fetched, ✗
  failed, – skipped, and a note on skipped items. A direct connection, when it comes up, carries
  the rest with a progress bar. A: Flip; Done. Needs a recovery code before linking (RC1).

## 4. Flows and rules

- **R1 Identity creation** publishes the device's box key and the pool's box key before any
  invite can be made.
- **R2 Pending links** (opened before setup or while locked) are processed once the identity is
  open: invite → I3, reply → connected, pairing → PA1, device invite → "Devices now link by
  camera…".
- **R3 Contacts need a hub on one side** (own or shared); the matrix of I3/I4 above.
- **R4 Shared hubs (D42):** turning on "Let <name> use my hub" makes the contact's devices add the
  hub automatically unless they switched it off; turning it off removes it there; the hub keeps
  their data 7 days. A device uses one own hub at a time, the first that works in order of
  addition, kept while it works.
- **R5 One device may** link a new device, add or remove a hub (D44); other key changes wait for
  the other devices' approval ("Waiting for approval on your other device…").
- **R6 Suspension** takes effect at once; the suspended device shows the suspended banner with
  Contest; after 7 days without a contest it is removed and wipes itself when it next connects
  (W4). A contest puts the identity in dispute: the dispute banner and RS1.
- **R7 Updates (D19):** each release changes the service worker; a verified new version waits
  until Update (F3); a tampered release never installs.
- **R8 Encryption (D41, D46):** hubs only ever receive sealed content, sealed call frames and
  sealed call signals; a message whose key hasn't arrived stays hidden and opens when it does.
- **R9 Offline:** messages sent without an online hub wait (○) and go out when one connects.

## 5. Copy

Exact strings that tests check are in the code beside each screen; the hub-needed paragraph
(HUB_NEEDED) is used verbatim on HB1 and wherever a hub is missing.
