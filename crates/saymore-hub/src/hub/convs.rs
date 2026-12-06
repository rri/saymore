// SPDX-License-Identifier: AGPL-3.0-only
//! Conversations at the hub: 1:1 registration (DM), subscriptions, accepting messages (sealed
//! only, D41) and rosters, and relaying call signals.

use super::*;

impl Hub {
    /// Registers a 1:1 conversation between the owner pool and a contact, at an own device's
    /// request.
    pub(super) fn on_dm(
        &mut self,
        f: &Frame,
        pool: &Hash,
        role: Role,
    ) -> Result<(), (u64, &'static str)> {
        if !self.served().contains(pool) || role != Role::Device {
            return Err((
                frame::E_DENIED,
                "only your own devices can add conversations",
            ));
        }
        let owner = *pool;
        let log = f.get_bytes(0).map_err(|_| (frame::E_INVALID, "log"))?;
        let peer = decode_log(log)
            .and_then(|ops| replay(&ops, now_ms()))
            .map_err(|_| (frame::E_INVALID, "invalid pool log"))?
            .pool;
        if peer == owner {
            return Ok(());
        }
        let conv = Conv {
            id: saymore_core::msg::dm_id(&owner, &peer),
            kind: 1,
            data: vec![],
        };
        let _ = self.store.add_conv(&conv, &[owner, peer], now_ms());
        self.merge_log(&peer, log);
        Ok(())
    }

    pub(super) fn on_sub(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
        pool: &Hash,
    ) -> Result<(), (u64, &'static str)> {
        let readable = self.readable();
        if readable.is_empty() {
            return Err((frame::E_DENIED, "not serving"));
        }
        let mut i = 0;
        while i + 1 < f.vals.len() {
            let conv: Hash = f.get_fixed(i).map_err(|_| (frame::E_INVALID, "conv"))?;
            let since = f.get_int(i + 1).map_err(|_| (frame::E_INVALID, "cursor"))?;
            i += 2;
            // Members who left keep read access to what was sent before they left.
            let allowed = self.store.members(&conv, false).contains(pool)
                && readable.iter().any(|r| self.store.is_member(&conv, r));
            if !allowed {
                continue;
            }
            self.sessions.get_mut(&addr).unwrap().subs.insert(conv);
            let batch = self.store.msgs_since(&conv, since, 500);
            let last = batch.last().map(|(c, _)| *c).unwrap_or(since);
            for (cursor, bytes) in batch {
                self.send(
                    &addr,
                    &Frame::new(frame::MSG_AT)
                        .bytes(conv.to_vec())
                        .int(cursor)
                        .bytes(bytes),
                );
            }
            let head = self.store.head_cursor(&conv);
            self.send(
                &addr,
                &Frame::new(frame::SYNCED)
                    .bytes(conv.to_vec())
                    .int(last)
                    .int(head),
            );
        }
        Ok(())
    }

    /// Accepts a message into a conversation this hub serves; returns its cursor if new.
    pub fn accept_msg(
        &mut self,
        bytes: &[u8],
        from_pool: Option<&Hash>,
    ) -> Result<Option<(Hash, u64)>, (u64, &'static str)> {
        let served = self.served();
        if served.is_empty() {
            return Err((frame::E_DENIED, "not serving"));
        }
        let m = Message::decode(bytes).map_err(|_| (frame::E_INVALID, "message"))?;
        self.charge(&m.pool, bytes.len() as u64)?;
        if let Some(p) = from_pool
            && &m.pool != p
        {
            return Err((
                frame::E_DENIED,
                "devices send only their own pool's messages",
            ));
        }
        self.store
            .conv(&m.conv)
            .ok_or((frame::E_UNKNOWN, "unknown conversation"))?;
        if !served.iter().any(|p| self.store.is_member(&m.conv, p)) {
            return Err((frame::E_DENIED, "this hub doesn't serve that conversation"));
        }
        if !self.store.is_member(&m.conv, &m.pool) {
            return Err((frame::E_DENIED, "not a member"));
        }
        let st = self
            .pool_state(&m.pool)
            .ok_or((frame::E_UNKNOWN, "unknown pool; send its log first"))?;
        if !st.accepts_author(&m.author, m.ts) {
            return Err((frame::E_DENIED, "the author's key isn't in its pool"));
        }
        // Content is encrypted on devices (D41): a hub takes nothing it could read.
        if !m.content.hub_visible() {
            return Err((frame::E_INVALID, "content must be encrypted"));
        }
        let cursor = self
            .store
            .add_msg(&m.conv, &m.id(), m.ts, now_ms(), bytes)
            .map_err(|_| (frame::E_INVALID, "store"))?;
        let Some(cursor) = cursor else {
            return Ok(None);
        };
        self.store.add_usage(&m.pool, bytes.len() as u64);
        if m.content == Content::Leave {
            let _ = self.store.mark_left(&m.conv, &m.pool, m.ts);
        }
        let f = Frame::new(frame::MSG_AT)
            .bytes(m.conv.to_vec())
            .int(cursor)
            .bytes(bytes.to_vec());
        let targets: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.subs.contains(&m.conv) && matches!(&s.auth, Auth::Member { .. }))
            .map(|(a, _)| *a)
            .collect();
        for a in targets {
            self.send(&a, &f);
        }
        Ok(Some((m.conv, cursor)))
    }

    pub(super) fn on_msg(
        &mut self,
        _addr: SocketAddr,
        f: &Frame,
        _pool: &Hash,
        _role: Role,
    ) -> Result<(), (u64, &'static str)> {
        let bytes = f
            .get_bytes(0)
            .map_err(|_| (frame::E_INVALID, "message"))?
            .to_vec();
        // Any participant's device or hub may hand over any participant's message: signatures
        // prove authorship, and the hub dedups by ID. This is how conversations replicate
        // between participant hubs (D8).
        let new = self.accept_msg(&bytes, None)?;
        // A message worth a notification (the device says so; the hub can't read it) wakes the
        // other members' devices that aren't open (round 7).
        let level = f.get_int(1).unwrap_or(0);
        if new.is_some()
            && level > 0
            && let Ok(m) = Message::decode(&bytes)
        {
            self.notify_msg(&m, &bytes, level);
        }
        Ok(())
    }

    pub(super) fn on_roster(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
        pool: &Hash,
    ) -> Result<(), (u64, &'static str)> {
        let (owner, _) = self.serving().ok_or((frame::E_DENIED, "not serving"))?;
        let bytes = f
            .get_bytes(0)
            .map_err(|_| (frame::E_INVALID, "roster"))?
            .to_vec();
        let ro = Roster::decode(&bytes).map_err(|_| (frame::E_INVALID, "roster"))?;
        if !ro.members.contains(&owner) || !ro.members.contains(pool) {
            return Err((frame::E_DENIED, "this hub's pool isn't in the channel"));
        }
        let st = self
            .pool_state(&ro.creator)
            .ok_or((frame::E_UNKNOWN, "send the creator's pool log first"))?;
        if !st.is_active(&ro.signer, Role::Device) {
            return Err((frame::E_DENIED, "roster not signed by its creator"));
        }
        let conv = Conv {
            id: ro.id(),
            kind: 2,
            data: bytes,
        };
        let _ = self.store.add_conv(&conv, &ro.members, now_ms());
        let _ = addr;
        // Members learn the channel and every member's pool log (to check authors).
        let logs: Vec<Frame> = ro
            .members
            .iter()
            .filter_map(|m| self.store.pool_log(m))
            .map(|l| Frame::new(frame::OPS_AT).bytes(l))
            .collect();
        let members = ro.members.clone();
        for m in members {
            for a in self.member_sessions(&m) {
                let cf = self.conv_frame(&conv, &m);
                self.send(&a, &cf);
                for lf in &logs {
                    self.send(&a, lf);
                }
            }
        }
        Ok(())
    }

    pub(super) fn on_signal(
        &mut self,
        f: &Frame,
        key: &Key,
        pool: &Hash,
    ) -> Result<(), (u64, &'static str)> {
        let to: Key = f.get_fixed(0).map_err(|_| (frame::E_INVALID, "to"))?;
        let data = f
            .get_bytes(1)
            .map_err(|_| (frame::E_INVALID, "data"))?
            .to_vec();
        let shared = |a: &Hash, b: &Hash| a == b || self.store.related_pools(a).contains(b);
        let targets: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, s)| matches!(&s.auth, Auth::Member { key: k, pool: p, .. } if *k == to && shared(pool, p)))
            .map(|(a, _)| *a)
            .collect();
        let out = Frame::new(frame::SIGNAL_FROM)
            .bytes(key.to_vec())
            .bytes(pool.to_vec())
            .bytes(data);
        for a in targets {
            self.send(&a, &out);
        }
        Ok(())
    }
}
