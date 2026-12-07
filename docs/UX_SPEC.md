# saymore — Interaction and experience specification

This is the intended behaviour of the saymore app, screen by screen and flow by flow. Each rule has
an ID; tests cite them (`tests/e2e/spec.spec.mjs`, `tests/visual/states.spec.mjs`, and the module
tests). Where the code and this document disagree, the code has a bug. Protocol details live in
SPECIFICATION.md, threats in THREAT_MODEL.md, decisions (Dn) in PLAN.md.

## 1. Principles

- **P1 One screen, phone-sized.** One column, at most 30rem wide, centred. Nothing scrolls sideways.
  The page never zooms by itself: text fields are at least 16px (iOS zooms in on smaller ones and a
  home-screen app stays zoomed), a double tap doesn't zoom; pinch zoom stays. The column keeps
  clear of the notch and rounded corners (safe areas).
- **P2 Large targets.** Every button and row is at least the touch size (`--tap`, 48px); icon
  buttons are round, 44px across (P11).
- **P3 Actions at the bottom.** Each screen's actions sit in its footer, full width, the main one
  first and highlighted (primary). At most one primary action per screen.
- **P4 Navigation never surprises.** Screens form a stack. Back returns to the screen beneath,
  never further. An action changes its own screen (or replaces it with its next step); it never
  closes a screen the user has since opened. The conversation list is the bottom of the stack.
  The system Back (the browser's, Android's back button or gesture, iOS's edge swipe) does what
  the screen's Back does; where a screen has no Back, it does what it does outside the app.
  Forward reopens the screen the last Back left (not a photo preview or a recovery code); opening
  another screen forgets it, as a browser does.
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
- **P10 Calm feedback.** Every notice is the same card in the same place (F4): a result ("Saved.")
  leaves after 6 s; an error, with the message from the failing step, stays until dismissed. An action that takes time disables only its own
  button; everything else stays usable. Anything on its way out says so ("Sending…").
- **P11 Spacing has rules.** Space separates groups, never items of one group: icon buttons are
  one size (44 px, a 24 px glyph), sit 4 px apart and show their extent on hover and press; text
  starts 8 px after an icon; Back is an icon like the others, its title right after it.

## 2. The frame

- **F1 Bar:** Back (except at the bottom of the stack and on one-off screens), the title (or a
  conversation's contact and status), then icon tools.
- **F2 States that need the user** are notices (F4), first, in this order: joining, suspended
  (with Contest), dispute (with Settle), each pending proposal (with Approve / Ignore), incoming
  calls (with Join / Decline), the update offer (with Update). They stay while they apply.
- **F3 The update offer** appears on every screen, including welcome and lock, whenever a newer
  verified release is waiting; Update activates it and reloads.
- **F4 Notices: one card, one place.** Every notice is a card in one stack under the bar (over
  a call, at its top): its words, then its buttons on the right (full touch size, P2), wrapping
  under the words on a narrow screen. Kinds: a result leaves after 6 s; an error carries a red
  mark (an icon and a red left edge, never a red background) and stays until Dismiss; a question
  (before anything that can't be undone) leads with the question in bold, says what follows,
  and stays until its answer: the step's own name ("Suspend", "Sign out") or Cancel. A call
  ringing has a green edge. No other dialog, toast or alert exists. Wording: a result in the past
  tense ("Contact added."); an error says what happened, then the way out, in whole sentences; a
  wait says "Waiting for…". A hub's refusal is said in the app's words; one the user can't act
  on says "Your hub couldn't do that.", and one of something sent in the background isn't said.
- **F5 Hover, focus and disabled** never hide a button's text: a primary button stays the accent
  colour when hovered (slightly darker), focus shows a 2px accent outline, disabled is 50% opacity.

## 3. Screens

Each screen lists what it shows (S), what the user can do (A) and what follows (R).

### 3.1 Before an identity

- **L0 Opening.** Until the app can show a screen: the icon's constellation, 72px, centred on the
  canvas, turning once every 2.4 s (pulsing instead under reduced motion), appearing after
  0.25 s so a quick start shows nothing. It is in the page itself, so it shows before any script
  runs; the app keeps it in place while it opens storage and the device's key. On iOS, a launch
  image per screen size, orientation and scheme shows the canvas with the icon in the same place
  before the page loads; from the home screen the loader shows at once, without the delay.
- **W1 Welcome.** S: icon, wordmark, tagline; "You were invited. First, set up saymore on this
  device." when opened from an invite. A: "Set up a new identity on this device" (primary) → W2;
  "I have an invite link" (with the link icon; not shown once there is one) reads the clipboard
  (the system asks) or, failing that, shows a box to paste it into and "Use this link"; "Link to
  my existing identity on another device" → J1 (asking, during the tap, for the system's permission
  to notify, as setup does; notifications switch on once the device has joined).
- **W2 Set up this device.** S: Display name; "Turn on notifications" (ticked; where the browser
  can notify). A: Continue → if ticked, the system's permission is asked at once (not waited for)
  → the identity is created (genesis, device and pool box keys) → H1, then a pending link is
  processed (§4.2). Notifications switch on by themselves once permission is given and a hub of
  this identity (own or shared) connects; a refusal leaves them off (ST6). Back → W1.
- **W3 iOS gate.** On iPhone/iPad outside the Home Screen app (iOS opens every link in Safari; a
  Home Screen app can't take links over). With a link (an invite, a reply, a pairing link): "You've
  been invited to saymore", three steps (Copy the link; open saymore from the Home Screen, or add
  it first; tap "I have an invite link" or the link button to paste it) and "Copy the link"
  (primary). Without one: how to add saymore to the Home Screen. Elsewhere (Android, desktop), the
  install manifest asks the installed app to take its links (`launch_handler`, `handle_links`), and
  a link opened in a tab where saymore already runs is handled there.
- **W4 Reset.** After a remote wipe: the reason and OK → W1.
- **W5 Storage unavailable.** When IndexedDB can't open: why, and what to try.
- **J1 Link this device.** The sync screen (§3.6) in join mode, camera side first, no questions.
  A: Back → W1 (the device key is discarded). R: after the first fetch the device belongs to the
  identity and continues at step 2.
- **L1 Locked.** With the device lock on, when saymore opens and when it comes back after a
  minute or more out of view (not during a call): the icon and Unlock (primary), which asks for the
  device's own unlock and returns to the screen it was on (messages and calls kept arriving). Failure: "saymore stays locked." An older PIN-locked device shows a PIN field
  once and is converted.

### 3.2 Conversations

- **H1 Conversation list.** Bar: brand; Paste a link (link icon) → K3, Camera, and Options (own
  sigil) icons. S: one row per
  conversation, most recent first: sigil or `#`, title, presence (for a
  contact "Online" while their app is open, otherwise "Last seen just now / N min ago / 14:02 /
  yesterday 14:02 / 2026-11-30" from when they were last heard from or last wrote, nothing if
  never; "N online" for a channel, nothing when nobody else is; "No hub online" when no hub carries
  it), unread badge, a dot lit when someone is online. Presence: a contact is online when one of
  their devices was heard from in the last 2.5 minutes (sealed signals about every minute).
  Empty: "Start by inviting someone". A: a row → C1; "Invite someone" (primary) → I1; "New
  channel" (full width; disabled without a contact, with the reason as its title) → N1.
- **C1 Conversation.** Bar, two lines at most: sigil, title, and under it presence (or "No hub
  online"), each one line cut with … only when it doesn't fit, presence in its short form ("Seen
  14:02", "Seen yesterday", "Seen 5 min ago"); the route ("via your hub / their
  hub") is the status's title and label, not shown (it made the status wrap to a third line,
  pressing the name against the top edge on iPhones); Voice call, Video call, Details icons (calls
  disabled when no hub is online). S: messages grouped by day; mine on the right with "Sending…",
  "✓ Sent", "✓✓ Delivered", "✓✓ Read"; others on the left (with the author's name in channels);
  attachments; files on their way out with a progress bar; "X left the channel."; "X named the
  channel “…”."; private-chat offers. Empty: "No messages yet." A: compose (Enter sends,
  Shift+Enter is a new line), attach (+), Send.
  R: sending when no participant has a hub → HB1 (P5). Opening marks messages read (read receipts
  go out only where enabled).
- **C2 Attachment.** Sending: it shows at once as "Sending…" with progress; photos over 1.5 MB
  are scaled to at most 2560 px; it uploads to every hub of the conversation in parallel and is
  announced as soon as one hub has all of it. Received: name and size in B, KB or MB; tapping
  downloads, decrypts and verifies it, then shows images, video and audio inline, other files as
  a download link.
- **C3 Contact details.** S: sigil and the identity hash in rows (first and last four characters
  highlighted); Name (only you see it); "Send read receipts"; with an own hub, "Let <name> use my
  hub" and its one-line note (D42). Every change saves as it's made. A: Delete contact (danger)
  → confirmation → the contact, the 1:1 and its attachments are erased on all own devices (shared
  channels stay; sharing a hub with them stops); a new invite either way makes them a contact again.
- **C4 Channel details.** S: Name (the channel's, seen by every member; any member changes it,
  saved as typed); Members (you first, then by name; "left" under those who left; "Private chat"
  beside members who aren't contacts); "Send read receipts". A: Leave channel (danger) →
  confirmation → the channel is gone from the list on all own devices.
- **N1 New channel.** S: the rule ("Members are fixed when you create it…"), contacts to tick,
  Name. A: Create channel (primary): needs one contact; with no hub among the members → HB1.

### 3.3 Invites and links

- **I1 Invite someone.** S: "Who is this for?"; without any hub, the note "You don't have a hub,
  so this works only if they have one…"; with a hub of your own, "Share my hub with them"
  (ticked by default; "So they get notifications and messages while you're offline, without a
  hub of their own"). A: Create invite link → I2. R: once they accept, a shared hub is shared
  with them at once, and their identity adds it (D42).
- **I2 Invite link.** S: "Works once and expires in 7 days", the link (read-only), its QR code.
  A: Share… (where the platform shares) and Copy.
- **I3 Invited.** Opening an invite: the inviter's sigil and "What do you want to call them?". A:
  Add contact (primary) → the contact and 1:1 appear, notice "Contact added."; or, when the
  inviter has no hub but this identity has one → I4. When neither has a hub: only the sentence
  "The person who invited you doesn't have a hub, and neither do you…" and Hubs (primary) → HB1.
- **I4 Send this reply back.** S: why, the reply link and QR code. A: Share…/Copy. When the
  inviter opens it, both are connected.
- **K1 Camera.** S: the viewfinder and "Point the camera at a saymore code, or take a photo." A:
  Take a photo (primary) → K2; Paste a link → K3. R: an invite, reply or pairing code opens it
  (the camera screen closes); another own device's sync code continues on the sync screen with
  the camera running. Without camera access: how to allow it.
- **K2 Send the photo to….** S: the photo, conversations (most recent first). A: a conversation →
  the photo is sent and C1 opens; Retake → K1.
- **K3 Paste a link.** A: Open: a saymore link is processed (and K1 closes too); anything else →
  "That doesn't look like a saymore link."
- **PA1 Add this hub?** S: the hub's address and port. A: Add hub → it joins the identity (one
  device suffices, D44); notice "Your hub has been paired with your identity."

### 3.4 Options

- **ST1 Options** (the screen behind the own sigil). Rows with current values: Profile (display
  name), Security (device lock, recovery code), Devices (count), Notifications ("On for this
  device" / "Off"), Sync preferences (recent range), Hubs (count or "None"), and last, Sign out → confirmation → this device removes itself from
  the identity (a device may, alone) and is erased → W1. On the only device, the confirmation
  says the identity ends.
- **ST2 Profile.** S: sigil and hash rows; Display name. A: Save.
- **ST3 Security.** S: "Lock with this device's unlock" (only where the device's unlock can
  protect the key, D37); "Recovery code: set", "not set", or "pending N approvals" while this
  device's change waits. A: Generate / Regenerate recovery code → RC1.
- **RC1 Recovery code.** S: "Your recovery code allows you to prove your identity in case it is
  contested by any of your devices. Write it down somewhere safe (it will not be shown again).";
  the 52-character code in groups of four with a Copy icon beside it; "I have saved the recovery
  code" (a checkbox). A: Save (the only device: in effect at once; if reached from linking, the
  link screen follows) or Update (other devices exist: above it, "At least X of your other
  devices must approve this change within 1 hour. Until then, your current code still works."),
  enabled once the box is ticked; then "Recovery code updated. It's waiting for N approvals from
  your other devices." R: the other devices show a notice "A new recovery code was set on another
  device “<device>”, approve this change?" with Approve / Reject (each asks for the device's
  unlock when the lock is on). Approved by X others in time, it takes effect; rejected by X others,
  or after an hour, it's dropped and the old code stands. Every device is told how it ended:
  "Your new recovery code is now in effect…" / "The new recovery code from “<device>” is now in
  effect."; "…was rejected. The old code still works."; "…wasn't approved within an hour. The old
  code still works." (the last two as errors, kept until dismissed).
- **ST4 Devices.** S: one row per device: when it was added (date, time, UTC, monospace), then
  its friendly name, and on the right a label, "This device" or "Suspended" (a pill: smaller
  than a button, no fill, no pointer), or Suspend, all in one column; the suspension note when
  others exist ("…unless you contest the suspension with a recovery code within that period"). A: Link
  a new device (primary) → recovery code first if none (RC1) → SY1 (link); Sync with another
  device (with two or more devices) → SY1 (sync); Suspend → confirmation with the exact
  consequences → suspended at once; the identity's box key changes (D41).
- **ST6 Notifications** (round 7). "Notify me on this device" (a checkbox; "**Recommended.**
  Required for messages, calls and approvals."); turning it on asks the system's permission.
  Notes, where they apply: no notifications in this browser (on iPhone and iPad, from the home
  screen only), no hub of your own, and with the device lock on that a notification doesn't
  show who or what. R: "Notifications are
  on/off for this device."; a refusal (no permission, no hub) is an error notice and the box
  stays as it was.
- **N1 System notifications.** A message: the contact (or channel) as title, the text as body
  (in a channel, "<name>: <text>"; "Photo", "Video", "Attachment: <name>", "Offered a private
  chat"); with the device lock on, or no key yet, "saymore" / "New message". A call: "<name> is
  calling" (in “<channel>”), "Call" or "Video call", with Answer and Decline where the system
  offers buttons; it stays until handled. An approval: "Approval needed". Tapping opens saymore
  at the conversation (unlocking first); Answer also joins the call when its ring arrives.
  Nothing is pushed while saymore is on screen on that device. A call started is kept in the
  conversation: "<name> started a (video) call."
- **ST5 Sync preferences.** "Sync recent conversations up to:" 1, 2 (default), 4 weeks or
  Everything; "Limit data transferred on low-bandwidth connections" (default on).
- **HB1 Hubs.** S: every hub in the order added: "Your hub" or "Shared by <name>", status "in
  use" / "connecting" / "standby" / "not used", address and port; own hubs: Details (version,
  reachability, storage, history days) and Remove; shared hubs: "Use this hub" switch
  with its note (switching it on again works). Without a hub of one's own (shared ones or none):
  the HUB_NEEDED paragraph, "Install a hub" with the two commands, and Download for x86-64
  (primary) / ARM64; with one, none of that.
- **RS1 Settle with your recovery code.** S: the disputed devices to remove, the recovery code
  field. A: Remove (danger).

### 3.5 Calls

- **CA1 Start.** Voice or Video in C1. Calls are direct between devices only (round 8: no hub
  carries media): 1:1, or in a channel up to 4 people, each connected to each. Frames are always
  end-to-end encrypted (D46); a browser that can't encrypt frames refuses: "This browser can't
  encrypt calls, so saymore doesn't make calls in it…". The caller sees "Calling…" while it rings
  (45 s); a 1:1 nobody answers ends with "<name> didn't answer."; one declined, "<name> declined
  the call.".
- **CA2 Incoming.** A notice (F2): "<name> is calling" in a 1:1, "<name> is calling in <channel>" in
  a channel; Join (opens C1 and joins) / Decline. It disappears the moment the caller hangs up or
  stops ringing (and the system notification with it), and after 50 s in any case.
- **CA3 In a call.** A voice call: the other person's sigil, name, and "m:ss · encrypted"; no video
  area. A video call: the others fill the screen in portrait (two or three share it), this
  device's own picture small and mirrored at the top right, name and time at the top left. Both:
  Mute / Unmute and Hang up (danger) at the bottom. Hanging up ends a 1:1 on both sides; in a
  channel the others go on. An answered call that doesn't connect within 20 s ends: "The call
  couldn't connect.". Sound always plays (audio elements, not the videos').
- **CA4 Call records.** Starting a call adds a line to the conversation: "You started a (video)
  call."; for the others, "<name> started a (video) call." once taken, else "Missed (video) call
  from <name>." (red).

### 3.6 Sync between own devices (D32, D33)

- **SY1** A guided screen around a card: front, this device's animated code; back, this
  device's camera. Steps, in the order the card faces before any scan: "Scan this code using the
  other app's camera", "Flip the card", "Scan the other app's code using this camera", "Done"
  (camera first: the two scans swap). A flip before any scan reorders them; Flip reads "Flip to the
  camera" or "Flip to this device's code". The current step is bold, steps done are struck
  through. After the first scan the card flips by itself and Flip goes away: the device that
  scanned shows its code; the device whose code was read learns it through an own hub (if one is
  online) and turns to its camera. With an own hub online, the direct connection then syncs both
  ways and both devices skip to Done after one scan; otherwise the second scan completes it.
  Instructions under the card name the other side's action (link mode: open saymore.fyi on the new
  device, choose "Link to my existing identity on another device"). After both fetches, results list
  Identity, Contacts, Recent conversations, Older conversations, Attachments with ✓ fetched, ✗
  failed, – skipped, and a note on skipped items. A direct connection, when it comes up, carries
  the rest with a progress bar. Errors (a damaged code, no camera access) are notices (F4). A: Flip; Done. Needs a recovery code before linking (RC1).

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
- **R6 Suspension** takes effect at once; the suspended device shows the suspended notice with
  Contest; after 7 days without a contest it is removed and wipes itself when it next connects
  (W4). A contest puts the identity in dispute: the dispute notice and RS1.
- **R7 Updates (D19):** each release changes the service worker; a verified new version waits
  until Update (F3); a tampered release never installs.
- **R8 Encryption (D41, D46):** hubs only ever receive sealed content, sealed call frames and
  sealed call signals; a message whose key hasn't arrived stays hidden and opens when it does.
- **R9 Offline:** messages sent without an online hub wait as "Sending…" and go out when one connects.

## 5. Copy

Exact strings that tests check are in the code beside each screen; the hub-needed paragraph
(HUB_NEEDED) is used verbatim on HB1 and wherever a hub is missing.
