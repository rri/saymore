// SPDX-License-Identifier: AGPL-3.0-only
// Frame types and error codes. Generated from crates/saymore-core/src/frame.rs by
// scripts/gen-frames.py; keep the two in step (the build checks this).

export const MAX_FRAME = 256*1024;
export const CHUNK = 64*1024;
export const HELLO = 1;
export const REDEEM = 2;
export const OPS = 3;
export const PROPOSE = 4;
export const SUB = 5;
export const MSG = 6;
export const BLOB_PUT = 7;
export const BLOB_GET = 8;
export const SIGNAL = 9;
export const ROSTER = 10;
export const ISSUE = 11;
export const PAIR = 12;
export const ADMIN = 13;
export const CALL_JOIN = 14;
export const CALL_LEAVE = 15;
export const CALL_ANSWER = 16;
export const PING = 17;
export const DM = 18;
export const GRANT = 19;
export const PUSH_SUB = 20;
export const FOREGROUND = 21;
export const WELCOME = 101;
export const ERROR = 102;
export const MSG_AT = 103;
export const SYNCED = 104;
export const OPS_AT = 105;
export const PROPOSAL = 106;
export const BLOB_DATA = 107;
export const SIGNAL_FROM = 108;
export const CONV = 109;
export const REDEEMED = 110;
export const ADMIN_STATE = 111;
export const CALL_SDP = 112;
export const CALL_STATE = 113;
export const PONG = 114;
export const E_DENIED = 1;
export const E_INVALID = 2;
export const E_UNKNOWN = 3;
export const E_FULL = 4;
export const E_EXPIRED = 5;
