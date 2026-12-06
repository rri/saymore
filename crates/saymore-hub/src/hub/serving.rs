// SPDX-License-Identifier: AGPL-3.0-only
//! Which pools this hub serves (D42): its owner's, and the pools its owner shares it with;
//! grants, revocation and the 7-day purge.

use super::*;

impl Hub {
    pub fn owner(&self) -> Option<Hash> {
        self.store
            .setting("owner_pool")
            .and_then(|s| parse_hash(&s))
    }

    pub fn pool_ops(&self, pool: &Hash) -> Vec<Op> {
        self.store
            .pool_log(pool)
            .and_then(|l| decode_log(&l).ok())
            .unwrap_or_default()
    }

    pub fn pool_state(&self, pool: &Hash) -> Option<PoolState> {
        let ops = self.pool_ops(pool);
        if ops.is_empty() {
            return None;
        }
        replay(&ops, now_ms()).ok()
    }

    /// The hub serves only while its key is an active hub of its owner pool.
    pub fn serving(&self) -> Option<(Hash, PoolState)> {
        let owner = self.owner()?;
        let st = self.pool_state(&owner)?;
        st.is_active(&self.id.key, Role::Hub).then_some((owner, st))
    }

    /// The pools this hub serves: its owner's, and each pool its owner shared it with that has
    /// added this hub (D42). Empty until paired.
    pub fn served(&self) -> Vec<Hash> {
        let Some((owner, _)) = self.serving() else {
            return vec![];
        };
        let mut v = vec![owner];
        for (p, revoked) in self.store.grants() {
            if revoked.is_none()
                && p != owner
                && self
                    .pool_state(&p)
                    .is_some_and(|s| s.is_active(&self.id.key, Role::Hub))
            {
                v.push(p);
            }
        }
        v
    }

    /// The served pools, and pools whose sharing was revoked less than 7 days ago: their
    /// devices can still read what's here, but send nothing new (D42).
    pub(super) fn readable(&self) -> Vec<Hash> {
        let mut v = self.served();
        if v.is_empty() {
            return v;
        }
        let now = now_ms();
        for (p, revoked) in self.store.grants() {
            if let Some(t) = revoked
                && now < t.saturating_add(REVOKED_KEEP_MS)
                && !v.contains(&p)
            {
                v.push(p);
            }
        }
        v
    }

    /// Whether the owner currently shares this hub with `pool`.
    pub(super) fn granted(&self, pool: &Hash) -> bool {
        self.store
            .grants()
            .iter()
            .any(|(p, r)| p == pool && r.is_none())
    }

    /// A pool this hub carries, one it's shared with, or a contact of either.
    pub(super) fn related(&self, pool: &Hash) -> bool {
        let r = self.readable();
        r.contains(pool)
            || self.granted(pool)
            || r.iter().any(|p| self.store.related_pools(p).contains(pool))
    }

    /// Whether `bytes` more fit a shared pool's storage quota (T20); the owner's pool has none.
    /// The caller records what it stored with `store.add_usage`.
    pub(super) fn charge(&mut self, pool: &Hash, bytes: u64) -> Result<(), (u64, &'static str)> {
        if Some(*pool) == self.owner() || !self.store.grants().iter().any(|(p, _)| p == pool) {
            return Ok(());
        }
        let quota = self
            .store
            .setting("guest_quota_mb")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(limits::DEFAULT_GUEST_QUOTA_MB)
            * 1024
            * 1024;
        if self.store.usage(pool) + bytes > quota {
            return Err((frame::E_FULL, "this hub’s space for you is full"));
        }
        Ok(())
    }

    /// Erases what this hub held for pools whose sharing was revoked 7 days ago (D42).
    pub(super) fn purge_revoked(&mut self) {
        let served = self.served();
        let now = now_ms();
        for (p, revoked) in self.store.grants() {
            if let Some(t) = revoked
                && now >= t.saturating_add(REVOKED_KEEP_MS)
            {
                let _ = self.store.purge_pool(&p, &served);
            }
        }
    }

    /// The owner's device shares this hub with a contact's pool, or stops (D42).
    pub(super) fn on_grant(
        &mut self,
        f: &Frame,
        pool: &Hash,
        role: Role,
    ) -> Result<(), (u64, &'static str)> {
        if Some(*pool) != self.owner() || role != Role::Device {
            return Err((frame::E_DENIED, "only the owner's devices share this hub"));
        }
        let target: Hash = f.get_fixed(0).map_err(|_| (frame::E_INVALID, "pool"))?;
        let on = f.get_int(1).map_err(|_| (frame::E_INVALID, "on"))? != 0;
        if target == *pool {
            return Err((frame::E_INVALID, "pool"));
        }
        self.store
            .set_grant(&target, on, now_ms())
            .map_err(|_| (frame::E_INVALID, "store"))
    }
}
