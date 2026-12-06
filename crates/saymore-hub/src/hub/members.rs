// SPDX-License-Identifier: AGPL-3.0-only
//! Sessions: the attestation at HELLO decides who a session is (member or guest), and what
//! a new member is told.

use super::*;

impl Hub {
    pub(super) fn on_hello(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
    ) -> Result<(), (u64, &'static str)> {
        let client_fp = self.sessions[&addr]
            .client_fp
            .ok_or((frame::E_INVALID, "no DTLS fingerprint"))?;
        let a = Attest::decode(f.get_bytes(0).map_err(|_| (frame::E_INVALID, "attest"))?)
            .map_err(|_| (frame::E_INVALID, "attest"))?;
        a.check(&self.id.key, &self.id.fp, &client_fp, now_ms())
            .map_err(|_| (frame::E_DENIED, "attestation doesn't match this connection"))?;
        let log = f.get_bytes(1).unwrap_or(&[]).to_vec();
        let state = if log.is_empty() {
            self.pool_state(&a.pool)
        } else {
            self.merge_log(&a.pool, &log)
                .or_else(|| self.pool_state(&a.pool))
        };
        let serving = self.serving();
        let mut auth = Auth::Guest {
            key: a.key,
            pool: a.pool,
            log: log.clone(),
            device_invite: None,
            pairing: false,
        };
        if let (Some(_), Some(st)) = (&serving, &state)
            && self.related(&a.pool)
        {
            if st.is_active(&a.key, Role::Device) {
                auth = Auth::Member {
                    key: a.key,
                    pool: a.pool,
                    role: Role::Device,
                };
            } else if st.is_active(&a.key, Role::Hub) {
                auth = Auth::Member {
                    key: a.key,
                    pool: a.pool,
                    role: Role::Hub,
                };
            }
        }
        let owner_log = serving
            .as_ref()
            .map(|(o, _)| self.store.pool_log(o).unwrap_or_default())
            .unwrap_or_default();
        let welcome = Frame::new(frame::WELCOME)
            .bytes(self.hub_attest(&a.key, &client_fp))
            .bytes(owner_log)
            .int(matches!(auth, Auth::Member { .. }) as u64);
        self.sessions.get_mut(&addr).unwrap().auth = auth.clone();
        self.send(&addr, &welcome);
        // Members only: a device in the middle of pairing or redeeming handles its own log.
        if !log.is_empty() && matches!(auth, Auth::Member { .. }) {
            self.send_if_newer(&addr, &a.pool, &log);
        }
        if let Auth::Member { pool, role, .. } = auth {
            if net::is_public(&addr.ip()) {
                let _ = self
                    .store
                    .set_setting("last_external", &now_ms().to_string());
            }
            self.send_member_state(&addr, &pool, role);
        }
        Ok(())
    }

    /// Conversations, pool logs and pending proposals a new member should know about.
    pub(super) fn send_member_state(&mut self, addr: &SocketAddr, pool: &Hash, role: Role) {
        let Some((owner, _)) = self.serving() else {
            return;
        };
        let readable = self.readable();
        // A pool this hub carries is at home here; anyone else is the owner's contact.
        let home = if readable.contains(pool) {
            *pool
        } else {
            owner
        };
        let convs: Vec<Conv> = self
            .store
            .convs_of(pool)
            .into_iter()
            .filter(|c| readable.iter().any(|r| self.store.is_member(&c.id, r)))
            .collect();
        let mut pools: Vec<Hash> = vec![home];
        for c in &convs {
            for m in self.store.members(&c.id, false) {
                if !pools.contains(&m) {
                    pools.push(m);
                }
            }
            let f = self.conv_frame(c, pool);
            self.send(addr, &f);
        }
        for p in pools {
            if let Some(log) = self.store.pool_log(&p) {
                self.send(addr, &Frame::new(frame::OPS_AT).bytes(log));
            }
        }
        if pool == &home && role == Role::Device {
            // Proposals still waiting on devices; the rest (decided, expired, or overtaken by the
            // log) are dropped rather than offered again.
            let now = now_ms();
            for bytes in self.store.proposals() {
                let Ok(op) = Op::decode(&bytes) else { continue };
                if &op.body.pool != pool {
                    continue;
                }
                if self.proposal_alive(&op, now) {
                    self.send(
                        addr,
                        &Frame::new(frame::PROPOSAL).bytes(bytes).bytes(vec![]),
                    );
                } else {
                    self.store.drop_proposal(&super::pools::proposal_id(&op));
                }
            }
        }
    }

    pub(super) fn conv_frame(&self, c: &Conv, viewer: &Hash) -> Frame {
        if c.kind == 1 {
            let peer = self
                .store
                .members(&c.id, false)
                .into_iter()
                .find(|m| m != viewer)
                .unwrap_or(*viewer);
            Frame::new(frame::CONV)
                .bytes(c.id.to_vec())
                .int(1)
                .bytes(peer.to_vec())
        } else {
            let left: Vec<u8> = self
                .store
                .members(&c.id, false)
                .into_iter()
                .filter(|m| !self.store.is_member(&c.id, m))
                .flat_map(|m| m.to_vec())
                .collect();
            Frame::new(frame::CONV)
                .bytes(c.id.to_vec())
                .int(2)
                .bytes(c.data.clone())
                .bytes(left)
        }
    }

    pub fn member_sessions(&self, pool: &Hash) -> Vec<SocketAddr> {
        self.sessions
            .iter()
            .filter(|(_, s)| matches!(&s.auth, Auth::Member { pool: p, role: Role::Device, .. } if p == pool))
            .map(|(a, _)| *a)
            .collect()
    }
}
