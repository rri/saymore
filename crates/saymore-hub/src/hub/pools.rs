// SPDX-License-Identifier: AGPL-3.0-only
//! Pool logs at the hub: merging, appending, operations proposed by devices (pairing,
//! adoption, co-signing), and telling sessions about changes.

use super::*;

impl Hub {
    pub(super) fn sign_op(&self, st: &PoolState, kind: OpKind) -> Op {
        let body = OpBody {
            pool: st.pool,
            prev: st.head,
            seq: st.seq + 1,
            ts: now_ms().max(st.head_ts),
            kind,
        };
        let sig = sign(&self.id.seed, TAG_OP, &body.encode());
        Op {
            body,
            sigs: vec![(self.id.key, sig)],
        }
    }

    /// Appends a fully signed operation to a stored pool log and tells everyone concerned.
    pub(super) fn append_op(&mut self, pool: &Hash, op: Op) -> bool {
        let mut ops = self.pool_ops(pool);
        let Ok(st) = replay(&ops, now_ms()) else {
            return false;
        };
        if st.apply(&op).is_err()
            || !limits::log_ok(ops.len() + 1, encode_log(&ops).len() + op.encode().len())
        {
            return false;
        }
        ops.push(op);
        let log = encode_log(&ops);
        let _ = self.store.put_pool_log(pool, &log);
        self.after_pool_change(pool, &log);
        true
    }

    pub(super) fn after_pool_change(&mut self, pool: &Hash, log: &[u8]) {
        let f = Frame::new(frame::OPS_AT).bytes(log.to_vec());
        let related = self.store.related_pools(pool);
        let served = self.served();
        let targets: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, s)| match &s.auth {
                Auth::Member { pool: p, .. } => {
                    p == pool || related.contains(p) || served.contains(p)
                }
                Auth::Guest { pool: p, .. } => p == pool,
                Auth::None => false,
            })
            .map(|(a, _)| *a)
            .collect();
        for a in targets {
            self.send(&a, &f);
        }
        // Keys that were suspended or removed lose their sessions.
        let mut drop = vec![];
        for (addr, s) in &self.sessions {
            if let Auth::Member { key, pool: p, role } = &s.auth
                && p == pool
                && let Ok(st) = decode_log(log).and_then(|ops| replay(&ops, now_ms()))
                && !st.is_active(key, *role)
            {
                drop.push(*addr);
            }
        }
        for a in drop {
            self.send(
                &a,
                &Frame::new(frame::ERROR)
                    .int(frame::E_DENIED)
                    .bytes(b"this key was suspended or removed".to_vec()),
            );
            if let Some(s) = self.sessions.get_mut(&a) {
                s.auth = Auth::None;
            }
        }
    }

    /// Merges a log a client sent with the stored one (fork choice plus moved joins, D33) and
    /// stores the result.
    pub(super) fn merge_log(&mut self, pool: &Hash, incoming: &[u8]) -> Option<PoolState> {
        let now = now_ms();
        if incoming.len() > limits::MAX_LOG_BYTES {
            return None;
        }
        let theirs = decode_log(incoming)
            .ok()
            .filter(|ops| replay(ops, now).is_ok_and(|s| &s.pool == pool));
        let ours = self.pool_ops(pool);
        let ours = if ours.is_empty() || replay(&ours, now).is_err() {
            None
        } else {
            Some(ours)
        };
        let chosen: Vec<Op> = match (theirs, ours) {
            (Some(t), Some(o)) => merge(&o, &t, now).unwrap_or(o),
            (Some(t), None) => t,
            (None, Some(o)) => o,
            (None, None) => return None,
        };
        let log = encode_log(&chosen);
        if self.store.pool_log(pool).as_deref() != Some(&log[..]) {
            let known = self.store.pool_log(pool).is_some();
            if known || self.related(pool) {
                let _ = self.store.put_pool_log(pool, &log);
                self.after_pool_change(pool, &log);
            }
        }
        replay(&chosen, now).ok()
    }

    pub(super) fn on_ops(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
        _from: &Hash,
    ) -> Result<(), (u64, &'static str)> {
        let log = f
            .get_bytes(0)
            .map_err(|_| (frame::E_INVALID, "log"))?
            .to_vec();
        let ops = decode_log(&log).map_err(|_| (frame::E_INVALID, "log"))?;
        let pool = ops
            .first()
            .map(|o| o.body.pool)
            .ok_or((frame::E_INVALID, "log"))?;
        self.merge_log(&pool, &log)
            .ok_or((frame::E_INVALID, "invalid pool log"))?;
        self.send_if_newer(&addr, &pool, &log);
        Ok(())
    }

    /// If this hub holds a newer log of `pool` than the one a client sent, sends it back: an
    /// address update spreads through every hub two parties share (D40).
    pub(super) fn send_if_newer(&mut self, addr: &SocketAddr, pool: &Hash, theirs: &[u8]) {
        if let Some(ours) = self.store.pool_log(pool)
            && ours != theirs
        {
            self.send(addr, &Frame::new(frame::OPS_AT).bytes(ours));
        }
    }

    pub(super) fn on_propose(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
        auth: &Auth,
    ) -> Result<(), (u64, &'static str)> {
        let mut op = Op::decode(f.get_bytes(0).map_err(|_| (frame::E_INVALID, "op"))?)
            .map_err(|_| (frame::E_INVALID, "op"))?;
        let target = op.body.pool;
        let now = now_ms();
        // Which pool's state this proposal applies to, and whether the sender may propose it.
        let (state, pairing, token) = match auth {
            // A device of a pool this hub serves; or of a pool it's shared with, adding this hub.
            Auth::Member {
                pool,
                role: Role::Device,
                ..
            } if target == *pool
                && (self.served().contains(pool)
                    || (self.granted(pool)
                        && matches!(&op.body.kind, OpKind::AddKey { key, role: Role::Hub } if *key == self.id.key))) =>
            {
                (
                    self.pool_state(pool).ok_or((frame::E_INVALID, "pool"))?,
                    false,
                    None,
                )
            }
            Auth::Guest {
                key,
                pool,
                device_invite: Some(t),
                ..
            } if Some(*pool) == self.owner() && target == *pool => {
                let ok = matches!(&op.body.kind, OpKind::AddKey { key: k, role: Role::Device } if k == key);
                if !ok {
                    return Err((
                        frame::E_DENIED,
                        "a new device may only propose adding itself",
                    ));
                }
                (
                    self.pool_state(pool).ok_or((frame::E_INVALID, "pool"))?,
                    false,
                    Some(*t),
                )
            }
            Auth::Guest {
                pool,
                pairing: true,
                log,
                ..
            } if target == *pool => {
                let ok = matches!(&op.body.kind, OpKind::AddKey { key, role: Role::Hub } if *key == self.id.key);
                if !ok {
                    return Err((frame::E_DENIED, "pairing adds this hub to your pool"));
                }
                let st = decode_log(log)
                    .ok()
                    .and_then(|ops| replay(&ops, now).ok())
                    .ok_or((frame::E_INVALID, "pool log"))?;
                (st, true, None)
            }
            _ => return Err((frame::E_DENIED, "not allowed")),
        };
        // Merge with signatures collected so far.
        let h = op.hash();
        if let Some(prev) = self.store.proposal(&h).and_then(|b| Op::decode(&b).ok()) {
            for (k, s) in prev.sigs {
                if !op.sigs.iter().any(|(k2, _)| *k2 == k) {
                    op.sigs.push((k, s));
                }
            }
        }
        // Proof of possession when the hub is the key being added.
        if matches!(&op.body.kind, OpKind::AddKey { key, .. } if *key == self.id.key)
            && !op.sigs.iter().any(|(k, _)| *k == self.id.key)
        {
            op.sigs
                .push((self.id.key, sign(&self.id.seed, TAG_OP, &op.body.encode())));
        }
        match state.apply(&op) {
            Ok(_) => {
                self.store.drop_proposal(&h);
                let mut ops = if pairing {
                    decode_log(&match auth {
                        Auth::Guest { log, .. } => log.clone(),
                        _ => vec![],
                    })
                    .unwrap_or_default()
                } else {
                    self.pool_ops(&target)
                };
                let adds_this_hub = matches!(&op.body.kind, OpKind::AddKey { key, role: Role::Hub } if *key == self.id.key);
                ops.push(op);
                let log = encode_log(&ops);
                let _ = self.store.put_pool_log(&target, &log);
                if pairing {
                    let _ = self.store.set_setting("owner_pool", &hex(&target));
                    let own = Conv {
                        id: saymore_core::msg::dm_id(&target, &target),
                        kind: 1,
                        data: vec![],
                    };
                    let _ = self.store.add_conv(&own, &[target], now);
                    if let Some(s) = self.sessions.get_mut(&addr)
                        && let Auth::Guest { key, pool, .. } = s.auth.clone()
                    {
                        s.auth = Auth::Member {
                            key,
                            pool,
                            role: Role::Device,
                        };
                    }
                    self.publish_hub_record();
                    let log = self.store.pool_log(&target).unwrap_or_default();
                    self.send(&addr, &Frame::new(frame::OPS_AT).bytes(log));
                } else {
                    // Added to a pool it's shared with (D42): carry that pool's own
                    // conversation, and publish this hub's addresses there.
                    if adds_this_hub {
                        let own = Conv {
                            id: saymore_core::msg::dm_id(&target, &target),
                            kind: 1,
                            data: vec![],
                        };
                        let _ = self.store.add_conv(&own, &[target], now);
                        self.publish_hub_record();
                    }
                    let log = self.store.pool_log(&target).unwrap_or(log);
                    self.after_pool_change(&target, &log);
                    // A device that just joined becomes a member.
                    let joined: Vec<SocketAddr> = self
                        .sessions
                        .iter()
                        .filter(
                            |(_, s)| matches!(&s.auth, Auth::Guest { pool, .. } if *pool == target),
                        )
                        .map(|(a, _)| *a)
                        .collect();
                    if let Some(st) = self.pool_state(&target) {
                        for a in joined {
                            let auth = self.sessions.get(&a).map(|s| s.auth.clone());
                            if let Some(Auth::Guest { key, pool, .. }) = auth
                                && st.is_active(&key, Role::Device)
                            {
                                self.sessions.get_mut(&a).unwrap().auth = Auth::Member {
                                    key,
                                    pool,
                                    role: Role::Device,
                                };
                                self.send(&a, &Frame::new(frame::OPS_AT).bytes(log.clone()));
                                self.send_member_state(&a, &pool, Role::Device);
                            }
                        }
                    }
                }
                Ok(())
            }
            Err(saymore_core::Error::NoQuorum) => {
                let bytes = op.encode();
                let _ = self.store.put_proposal(&h, &bytes, now);
                let pf = Frame::new(frame::PROPOSAL)
                    .bytes(bytes)
                    .bytes(token.map(|t| t.to_vec()).unwrap_or_default());
                let targets = if pairing {
                    vec![addr]
                } else {
                    self.member_sessions(&target)
                };
                for a in targets {
                    self.send(&a, &pf);
                }
                Ok(())
            }
            Err(_) => Err((frame::E_INVALID, "this operation isn't valid for the pool")),
        }
    }
}
