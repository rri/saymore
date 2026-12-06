// SPDX-License-Identifier: AGPL-3.0-only
//! Invites at the hub: issuing (own and shared pools' devices), redeeming, and pairing.

use super::*;

impl Hub {
    pub(super) fn on_pair(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
        auth: &Auth,
    ) -> Result<(), (u64, &'static str)> {
        if self.serving().is_some() {
            return Err((
                frame::E_DENIED,
                "This hub is paired with another identity. To pair it with yours, run `saymore-hub pair` on the hub again and confirm.",
            ));
        }
        let Auth::Guest { key, pool, log, .. } = auth else {
            return Err((frame::E_DENIED, ""));
        };
        let token: Hash = f.get_fixed(0).map_err(|_| (frame::E_INVALID, "token"))?;
        let inv = self
            .store
            .invite(&token)
            .filter(|i| i.kind == 3)
            .ok_or((frame::E_DENIED, "unknown pairing code"))?;
        if inv.used || inv.expiry < now_ms() {
            return Err((
                frame::E_EXPIRED,
                "this pairing code was used or has expired; run `saymore-hub pair` again",
            ));
        }
        let st = decode_log(log)
            .ok()
            .and_then(|ops| replay(&ops, now_ms()).ok())
            .ok_or((frame::E_INVALID, "pool log"))?;
        if &st.pool != pool || !st.is_active(key, Role::Device) {
            return Err((frame::E_DENIED, "only a device of the pool can pair"));
        }
        self.store
            .use_invite(&token)
            .map_err(|_| (frame::E_INVALID, "store"))?;
        let _ = self.store.put_pool_log(pool, log);
        let _ = self.store.set_setting("pairing_pool", &hex(pool));
        if let Some(Session {
            auth: Auth::Guest { pairing, .. },
            ..
        }) = self.sessions.get_mut(&addr)
        {
            *pairing = true;
        }
        self.send(&addr, &Frame::new(frame::REDEEMED).bytes(vec![]));
        Ok(())
    }

    pub(super) fn on_redeem(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
        auth: &Auth,
    ) -> Result<(), (u64, &'static str)> {
        if self.serving().is_none() {
            return Err((frame::E_DENIED, "this hub isn't paired yet"));
        }
        let Auth::Guest { key, pool, log, .. } = auth.clone() else {
            return Err((frame::E_DENIED, ""));
        };
        let token: Hash = f.get_fixed(0).map_err(|_| (frame::E_INVALID, "token"))?;
        let inv = self
            .store
            .invite(&token)
            .ok_or((frame::E_DENIED, "unknown invite"))?;
        // The pool whose device issued it: the owner's, or one this hub is shared with (D42).
        let (owner, owner_st) = self
            .served()
            .into_iter()
            .filter_map(|p| self.pool_state(&p).map(|st| (p, st)))
            .find(|(_, st)| {
                <[u8; 32]>::try_from(inv.issued_by.as_slice()).is_ok_and(|k| st.key_known(&k))
            })
            .ok_or((frame::E_DENIED, "unknown invite"))?;
        if inv.used {
            return Err((
                frame::E_EXPIRED,
                "This invite was already used — ask for a new one.",
            ));
        }
        if inv.expiry < now_ms() {
            return Err((
                frame::E_EXPIRED,
                "This invite has expired — ask for a new one.",
            ));
        }
        if inv.bound != [0; 32] && inv.bound != pool {
            return Err((frame::E_DENIED, "This invite is for someone else."));
        }
        match inv.kind {
            1 | 4 => {
                let st = decode_log(&log)
                    .ok()
                    .and_then(|ops| replay(&ops, now_ms()).ok())
                    .ok_or((frame::E_INVALID, "pool log"))?;
                if st.pool != pool || !st.is_active(&key, Role::Device) || pool == owner {
                    return Err((frame::E_DENIED, "invalid identity"));
                }
                if !self.store.use_invite(&token).unwrap_or(false) {
                    return Err((
                        frame::E_EXPIRED,
                        "This invite was already used — ask for a new one.",
                    ));
                }
                let _ = self.store.put_pool_log(&pool, &log);
                let conv = Conv {
                    id: saymore_core::msg::dm_id(&owner, &pool),
                    kind: 1,
                    data: vec![],
                };
                let _ = self.store.add_conv(&conv, &[owner, pool], now_ms());
                self.sessions.get_mut(&addr).unwrap().auth = Auth::Member {
                    key,
                    pool,
                    role: Role::Device,
                };
                let owner_log = self.store.pool_log(&owner).unwrap_or_default();
                self.send(
                    &addr,
                    &Frame::new(frame::REDEEMED)
                        .bytes(owner_log)
                        .bytes(token.to_vec()),
                );
                self.send_member_state(&addr, &pool, Role::Device);
                // Tell the owner's devices about their new contact.
                let cf = self.conv_frame(&conv, &owner);
                let lf = Frame::new(frame::OPS_AT).bytes(log.clone());
                let nf = Frame::new(frame::REDEEMED)
                    .bytes(log.clone())
                    .bytes(token.to_vec());
                let owners: Vec<SocketAddr> = self.member_sessions(&owner);
                for a in owners {
                    self.send(&a, &cf);
                    self.send(&a, &lf);
                    self.send(&a, &nf);
                }
            }
            2 => {
                if pool != owner || owner_st.key_known(&key) {
                    return Err((
                        frame::E_DENIED,
                        "a device invite links a new device into this pool",
                    ));
                }
                if !self.store.use_invite(&token).unwrap_or(false) {
                    return Err((frame::E_EXPIRED, "This invite was already used."));
                }
                if let Some(Session {
                    auth: Auth::Guest { device_invite, .. },
                    ..
                }) = self.sessions.get_mut(&addr)
                {
                    *device_invite = Some(token);
                }
                let owner_log = self.store.pool_log(&owner).unwrap_or_default();
                self.send(
                    &addr,
                    &Frame::new(frame::REDEEMED)
                        .bytes(owner_log)
                        .bytes(token.to_vec()),
                );
            }
            _ => return Err((frame::E_DENIED, "not redeemable here")),
        }
        Ok(())
    }

    pub(super) fn on_issue(
        &mut self,
        f: &Frame,
        key: &Key,
        pool: &Hash,
        role: Role,
    ) -> Result<(), (u64, &'static str)> {
        if !self.served().contains(pool) || role != Role::Device {
            return Err((
                frame::E_DENIED,
                "only your own devices can issue invites here",
            ));
        }
        let token: Hash = f.get_fixed(0).map_err(|_| (frame::E_INVALID, "token"))?;
        let kind = f.get_int(1).map_err(|_| (frame::E_INVALID, "kind"))? as u8;
        let expiry = f.get_int(2).map_err(|_| (frame::E_INVALID, "expiry"))?;
        let bound: Hash = f.get_fixed(3).unwrap_or([0; 32]);
        if !matches!(kind, 1 | 2 | 4) {
            return Err((frame::E_INVALID, "kind"));
        }
        self.store
            .add_invite(&token, kind, expiry, &bound, key)
            .map_err(|_| (frame::E_INVALID, "store"))
    }
}
