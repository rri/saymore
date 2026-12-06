// SPDX-License-Identifier: AGPL-3.0-only
//! The hub's storage (D27): SQLite in WAL mode for records, files named by BLAKE3 hash for
//! attachments. History is kept in full; each hub sets its own retention, by default none (D7).

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension, params};
use saymore_core::crypto::{Hash, Key};

pub struct Store {
    pub db: Connection,
    pub blobs: PathBuf,
}

pub type Res<T> = Result<T, String>;

fn e(err: rusqlite::Error) -> String {
    format!("database: {err}")
}

#[derive(Clone, Debug)]
pub struct Conv {
    pub id: Hash,
    /// 1 = direct (1:1), 2 = channel.
    pub kind: u8,
    /// For a 1:1: the other pool. For a channel: the encoded roster.
    pub data: Vec<u8>,
}

pub struct InviteRow {
    pub kind: u8,
    pub expiry: u64,
    pub bound: Hash,
    pub used: bool,
    /// The device key that issued it (empty for a hub pairing code).
    pub issued_by: Vec<u8>,
}

impl Store {
    pub fn open(dir: &Path) -> Res<Store> {
        let db = Connection::open(dir.join("hub.db")).map_err(e)?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             PRAGMA busy_timeout=5000;
             CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS pools (pool BLOB PRIMARY KEY, log BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS convs (conv BLOB PRIMARY KEY, kind INTEGER NOT NULL, data BLOB NOT NULL, created INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS members (conv BLOB NOT NULL, pool BLOB NOT NULL, left_ts INTEGER, PRIMARY KEY (conv, pool));
             CREATE TABLE IF NOT EXISTS msgs (conv BLOB NOT NULL, cursor INTEGER NOT NULL, id BLOB NOT NULL UNIQUE, ts INTEGER NOT NULL, received INTEGER NOT NULL, bytes BLOB NOT NULL, PRIMARY KEY (conv, cursor));
             CREATE TABLE IF NOT EXISTS invites (token BLOB PRIMARY KEY, kind INTEGER NOT NULL, expiry INTEGER NOT NULL, bound BLOB NOT NULL, used INTEGER NOT NULL DEFAULT 0, issued_by BLOB);
             CREATE TABLE IF NOT EXISTS proposals (hash BLOB PRIMARY KEY, op BLOB NOT NULL, created INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS remote_cursors (hub BLOB NOT NULL, conv BLOB NOT NULL, cursor INTEGER NOT NULL, PRIMARY KEY (hub, conv));
             CREATE TABLE IF NOT EXISTS grants (pool BLOB PRIMARY KEY, granted INTEGER NOT NULL, revoked INTEGER);
             CREATE TABLE IF NOT EXISTS blob_pools (hash BLOB NOT NULL, pool BLOB NOT NULL, PRIMARY KEY (hash, pool));
             CREATE TABLE IF NOT EXISTS usage (pool BLOB PRIMARY KEY, bytes INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS push_subs (device BLOB PRIMARY KEY, pool BLOB NOT NULL, endpoint TEXT NOT NULL, p256dh BLOB NOT NULL, auth BLOB NOT NULL, vapid BLOB NOT NULL, created INTEGER NOT NULL);",
        )
        .map_err(e)?;
        let blobs = dir.join("blobs");
        std::fs::create_dir_all(&blobs).map_err(|x| format!("blobs directory: {x}"))?;
        Ok(Store { db, blobs })
    }

    pub fn setting(&self, k: &str) -> Option<String> {
        self.db
            .query_row("SELECT v FROM settings WHERE k=?1", [k], |r| r.get(0))
            .optional()
            .ok()
            .flatten()
    }

    pub fn set_setting(&self, k: &str, v: &str) -> Res<()> {
        self.db
            .execute("INSERT INTO settings (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v", [k, v])
            .map(|_| ())
            .map_err(e)
    }

    pub fn pool_log(&self, pool: &Hash) -> Option<Vec<u8>> {
        self.db
            .query_row("SELECT log FROM pools WHERE pool=?1", [&pool[..]], |r| {
                r.get(0)
            })
            .optional()
            .ok()
            .flatten()
    }

    pub fn put_pool_log(&self, pool: &Hash, log: &[u8]) -> Res<()> {
        self.db
            .execute(
                "INSERT INTO pools (pool, log) VALUES (?1, ?2) ON CONFLICT(pool) DO UPDATE SET log=excluded.log",
                params![&pool[..], log],
            )
            .map(|_| ())
            .map_err(e)
    }

    pub fn add_conv(&self, c: &Conv, members: &[Hash], now: u64) -> Res<bool> {
        let n = self
            .db
            .execute(
                "INSERT OR IGNORE INTO convs (conv, kind, data, created) VALUES (?1, ?2, ?3, ?4)",
                params![&c.id[..], c.kind, &c.data, now as i64],
            )
            .map_err(e)?;
        for m in members {
            self.db
                .execute(
                    "INSERT OR IGNORE INTO members (conv, pool) VALUES (?1, ?2)",
                    params![&c.id[..], &m[..]],
                )
                .map_err(e)?;
        }
        Ok(n > 0)
    }

    pub fn conv(&self, id: &Hash) -> Option<Conv> {
        self.db
            .query_row(
                "SELECT kind, data FROM convs WHERE conv=?1",
                [&id[..]],
                |r| {
                    Ok(Conv {
                        id: *id,
                        kind: r.get(0)?,
                        data: r.get(1)?,
                    })
                },
            )
            .optional()
            .ok()
            .flatten()
    }

    /// Conversations in which `pool` is a current (not departed) member.
    pub fn convs_of(&self, pool: &Hash) -> Vec<Conv> {
        let mut st = self
            .db
            .prepare("SELECT c.conv, c.kind, c.data FROM convs c JOIN members m ON m.conv=c.conv WHERE m.pool=?1 AND m.left_ts IS NULL")
            .unwrap();
        st.query_map([&pool[..]], |r| {
            let id: Vec<u8> = r.get(0)?;
            Ok(Conv {
                id: id.try_into().unwrap_or([0; 32]),
                kind: r.get(1)?,
                data: r.get(2)?,
            })
        })
        .unwrap()
        .filter_map(Result::ok)
        .collect()
    }

    pub fn members(&self, conv: &Hash, current_only: bool) -> Vec<Hash> {
        let q = if current_only {
            "SELECT pool FROM members WHERE conv=?1 AND left_ts IS NULL"
        } else {
            "SELECT pool FROM members WHERE conv=?1"
        };
        let mut st = self.db.prepare(q).unwrap();
        st.query_map([&conv[..]], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
            .filter_map(|x| x.ok().and_then(|v| v.try_into().ok()))
            .collect()
    }

    pub fn is_member(&self, conv: &Hash, pool: &Hash) -> bool {
        self.db
            .query_row(
                "SELECT 1 FROM members WHERE conv=?1 AND pool=?2 AND left_ts IS NULL",
                [&conv[..], &pool[..]],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some()
    }

    pub fn mark_left(&self, conv: &Hash, pool: &Hash, ts: u64) -> Res<()> {
        self.db
            .execute(
                "UPDATE members SET left_ts=?3 WHERE conv=?1 AND pool=?2 AND left_ts IS NULL",
                params![&conv[..], &pool[..], ts as i64],
            )
            .map(|_| ())
            .map_err(e)
    }

    /// Every pool sharing at least one conversation with `pool` (including itself).
    pub fn related_pools(&self, pool: &Hash) -> Vec<Hash> {
        let mut st = self
            .db
            .prepare("SELECT DISTINCT m2.pool FROM members m1 JOIN members m2 ON m1.conv=m2.conv WHERE m1.pool=?1")
            .unwrap();
        st.query_map([&pool[..]], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
            .filter_map(|x| x.ok().and_then(|v| v.try_into().ok()))
            .collect()
    }

    /// Stores a message unless already present; returns its cursor if new.
    pub fn add_msg(
        &self,
        conv: &Hash,
        id: &Hash,
        ts: u64,
        now: u64,
        bytes: &[u8],
    ) -> Res<Option<u64>> {
        let exists = self
            .db
            .query_row("SELECT 1 FROM msgs WHERE id=?1", [&id[..]], |_| Ok(()))
            .optional()
            .map_err(e)?
            .is_some();
        if exists {
            return Ok(None);
        }
        let cursor: i64 = self
            .db
            .query_row(
                "SELECT COALESCE(MAX(cursor), 0) + 1 FROM msgs WHERE conv=?1",
                [&conv[..]],
                |r| r.get(0),
            )
            .map_err(e)?;
        self.db
            .execute(
                "INSERT INTO msgs (conv, cursor, id, ts, received, bytes) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![&conv[..], cursor, &id[..], ts as i64, now as i64, bytes],
            )
            .map_err(e)?;
        Ok(Some(cursor as u64))
    }

    pub fn msgs_since(&self, conv: &Hash, since: u64, limit: usize) -> Vec<(u64, Vec<u8>)> {
        let mut st = self
            .db
            .prepare("SELECT cursor, bytes FROM msgs WHERE conv=?1 AND cursor>?2 ORDER BY cursor LIMIT ?3")
            .unwrap();
        st.query_map(params![&conv[..], since as i64, limit as i64], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get(1)?))
        })
        .unwrap()
        .filter_map(Result::ok)
        .collect()
    }

    pub fn head_cursor(&self, conv: &Hash) -> u64 {
        self.db
            .query_row(
                "SELECT COALESCE(MAX(cursor), 0) FROM msgs WHERE conv=?1",
                [&conv[..]],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0) as u64
    }

    /// Deletes messages received more than `days` ago (only if the owner set a retention).
    pub fn apply_retention(&self, days: u64, now: u64) -> Res<usize> {
        let cutoff = now.saturating_sub(days * 86_400_000) as i64;
        self.db
            .execute("DELETE FROM msgs WHERE received < ?1", [cutoff])
            .map_err(e)
    }

    pub fn add_invite(
        &self,
        token: &Hash,
        kind: u8,
        expiry: u64,
        bound: &Hash,
        issued_by: &[u8],
    ) -> Res<()> {
        self.db
            .execute(
                "INSERT OR REPLACE INTO invites (token, kind, expiry, bound, used, issued_by) VALUES (?1, ?2, ?3, ?4, 0, ?5)",
                params![&token[..], kind, expiry as i64, &bound[..], issued_by],
            )
            .map(|_| ())
            .map_err(e)
    }

    pub fn invite(&self, token: &Hash) -> Option<InviteRow> {
        self.db
            .query_row(
                "SELECT kind, expiry, bound, used, issued_by FROM invites WHERE token=?1",
                [&token[..]],
                |r| {
                    let bound: Vec<u8> = r.get(2)?;
                    Ok(InviteRow {
                        kind: r.get(0)?,
                        expiry: r.get::<_, i64>(1)? as u64,
                        bound: bound.try_into().unwrap_or([0; 32]),
                        used: r.get::<_, i64>(3)? != 0,
                        issued_by: r.get::<_, Option<Vec<u8>>>(4)?.unwrap_or_default(),
                    })
                },
            )
            .optional()
            .ok()
            .flatten()
    }

    /// Marks an invite used; false if it was already used (single-use, D9).
    pub fn use_invite(&self, token: &Hash) -> Res<bool> {
        let n = self
            .db
            .execute(
                "UPDATE invites SET used=1 WHERE token=?1 AND used=0",
                [&token[..]],
            )
            .map_err(e)?;
        Ok(n == 1)
    }

    pub fn put_proposal(&self, hash: &Hash, op: &[u8], now: u64) -> Res<()> {
        self.db
            .execute(
                "INSERT INTO proposals (hash, op, created) VALUES (?1, ?2, ?3) ON CONFLICT(hash) DO UPDATE SET op=excluded.op",
                params![&hash[..], op, now as i64],
            )
            .map(|_| ())
            .map_err(e)
    }

    pub fn proposals(&self) -> Vec<Vec<u8>> {
        let mut st = self
            .db
            .prepare("SELECT op FROM proposals ORDER BY created")
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .filter_map(Result::ok)
            .collect()
    }

    pub fn proposal(&self, hash: &Hash) -> Option<Vec<u8>> {
        self.db
            .query_row("SELECT op FROM proposals WHERE hash=?1", [&hash[..]], |r| {
                r.get(0)
            })
            .optional()
            .ok()
            .flatten()
    }

    /// A device's push subscription (round 7), replacing its earlier one.
    pub fn put_push_sub(&self, pool: &Hash, sub: &crate::push::Sub, now: u64) -> Res<()> {
        self.db
            .execute(
                "INSERT INTO push_subs (device, pool, endpoint, p256dh, auth, vapid, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(device) DO UPDATE SET pool=excluded.pool, endpoint=excluded.endpoint, p256dh=excluded.p256dh, auth=excluded.auth, vapid=excluded.vapid",
                params![&sub.device[..], &pool[..], sub.endpoint, sub.p256dh, sub.auth, sub.vapid, now as i64],
            )
            .map(|_| ())
            .map_err(e)
    }

    pub fn drop_push_sub(&self, device: &Key) -> Res<()> {
        self.db
            .execute("DELETE FROM push_subs WHERE device=?1", [&device[..]])
            .map(|_| ())
            .map_err(e)
    }

    /// The push subscriptions of a pool's devices.
    pub fn push_subs(&self, pool: &Hash) -> Vec<crate::push::Sub> {
        let mut st = self
            .db
            .prepare("SELECT device, endpoint, p256dh, auth, vapid FROM push_subs WHERE pool=?1")
            .unwrap();
        st.query_map([&pool[..]], |r| {
            let device: Vec<u8> = r.get(0)?;
            Ok(crate::push::Sub {
                device: device.try_into().unwrap_or([0; 32]),
                endpoint: r.get(1)?,
                p256dh: r.get(2)?,
                auth: r.get(3)?,
                vapid: r.get(4)?,
            })
        })
        .unwrap()
        .filter_map(Result::ok)
        .collect()
    }

    pub fn drop_proposal(&self, hash: &Hash) {
        let _ = self
            .db
            .execute("DELETE FROM proposals WHERE hash=?1", [&hash[..]]);
    }

    pub fn remote_cursor(&self, hub: &Hash, conv: &Hash) -> u64 {
        self.db
            .query_row(
                "SELECT cursor FROM remote_cursors WHERE hub=?1 AND conv=?2",
                [&hub[..], &conv[..]],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0) as u64
    }

    pub fn set_remote_cursor(&self, hub: &Hash, conv: &Hash, cursor: u64) {
        let _ = self.db.execute(
            "INSERT INTO remote_cursors (hub, conv, cursor) VALUES (?1, ?2, ?3) ON CONFLICT(hub, conv) DO UPDATE SET cursor=MAX(cursor, excluded.cursor)",
            params![&hub[..], &conv[..], cursor as i64],
        );
    }

    // ---- shared hubs: pools this hub carries for its owner's contacts ------------------------

    /// Grants (`on`) or revokes the use of this hub to a pool. A revoked pool's data is kept
    /// for `REVOKED_KEEP_MS`, then purged.
    pub fn set_grant(&self, pool: &Hash, on: bool, now: u64) -> Res<()> {
        if on {
            self.db
                .execute(
                    "INSERT INTO grants (pool, granted, revoked) VALUES (?1, ?2, NULL) ON CONFLICT(pool) DO UPDATE SET revoked=NULL",
                    params![&pool[..], now as i64],
                )
                .map_err(e)?;
        } else {
            self.db
                .execute(
                    "UPDATE grants SET revoked=?2 WHERE pool=?1 AND revoked IS NULL",
                    params![&pool[..], now as i64],
                )
                .map_err(e)?;
        }
        Ok(())
    }

    /// Every grant: the pool and, if revoked, when.
    pub fn grants(&self) -> Vec<(Hash, Option<u64>)> {
        let mut st = match self.db.prepare("SELECT pool, revoked FROM grants") {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        st.query_map([], |r| {
            let p: Vec<u8> = r.get(0)?;
            Ok((p, r.get::<_, Option<i64>>(1)?))
        })
        .map(|rows| {
            rows.flatten()
                .filter_map(|(p, rv)| Some((p.try_into().ok()?, rv.map(|x| x as u64))))
                .collect()
        })
        .unwrap_or_default()
    }

    /// Bytes a shared pool has stored here (messages and attachments, T20).
    pub fn usage(&self, pool: &Hash) -> u64 {
        self.db
            .query_row("SELECT bytes FROM usage WHERE pool=?1", [&pool[..]], |r| {
                r.get::<_, i64>(0)
            })
            .map(|b| b as u64)
            .unwrap_or(0)
    }
    pub fn add_usage(&self, pool: &Hash, bytes: u64) {
        let _ = self.db.execute(
            "INSERT INTO usage (pool, bytes) VALUES (?1, ?2) ON CONFLICT(pool) DO UPDATE SET bytes=bytes+excluded.bytes",
            params![&pool[..], bytes as i64],
        );
    }

    /// Records which pool uploaded an attachment, so a purge knows whose it is.
    pub fn add_blob_pool(&self, hash: &Hash, pool: &Hash) {
        let _ = self.db.execute(
            "INSERT OR IGNORE INTO blob_pools (hash, pool) VALUES (?1, ?2)",
            params![&hash[..], &pool[..]],
        );
    }

    /// Erases what this hub held only for a revoked pool: conversations none of `keep` is in,
    /// with their messages, the attachments only it uploaded, its log and its grant.
    pub fn purge_pool(&self, pool: &Hash, keep: &[Hash]) -> Res<()> {
        for c in self.convs_of(pool) {
            if keep.iter().any(|k| self.members(&c.id, false).contains(k)) {
                continue;
            }
            for t in ["msgs", "members", "convs"] {
                self.db
                    .execute(&format!("DELETE FROM {t} WHERE conv=?1"), [&c.id[..]])
                    .map_err(e)?;
            }
        }
        let hashes: Vec<Vec<u8>> = {
            let mut st = self
                .db
                .prepare("SELECT hash FROM blob_pools WHERE pool=?1 AND hash NOT IN (SELECT hash FROM blob_pools WHERE pool<>?1)")
                .map_err(e)?;
            st.query_map([&pool[..]], |r| r.get(0))
                .map_err(e)?
                .flatten()
                .collect()
        };
        for h in hashes {
            if let Ok(h) = <[u8; 32]>::try_from(h.as_slice()) {
                let _ = std::fs::remove_file(self.blob_path(&h));
            }
        }
        self.db
            .execute("DELETE FROM blob_pools WHERE pool=?1", [&pool[..]])
            .map_err(e)?;
        if !keep.iter().any(|k| self.related_pools(k).contains(pool)) {
            self.db
                .execute("DELETE FROM pools WHERE pool=?1", [&pool[..]])
                .map_err(e)?;
        }
        for t in ["grants", "usage"] {
            self.db
                .execute(&format!("DELETE FROM {t} WHERE pool=?1"), [&pool[..]])
                .map_err(e)?;
        }
        Ok(())
    }

    pub fn blob_path(&self, hash: &Hash) -> PathBuf {
        self.blobs.join(hex(hash))
    }

    pub fn usage_bytes(&self) -> u64 {
        let db: i64 = self
            .db
            .query_row(
                "SELECT COALESCE(SUM(LENGTH(bytes)), 0) FROM msgs",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let files: u64 = std::fs::read_dir(&self.blobs)
            .map(|d| {
                d.filter_map(Result::ok)
                    .filter_map(|f| f.metadata().ok())
                    .map(|m| m.len())
                    .sum()
            })
            .unwrap_or(0);
        db as u64 + files
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> (PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!(
            "saymore-store-{}",
            hex(&crate::identity::random::<8>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Store::open(&dir).unwrap();
        (dir, s)
    }

    #[test]
    fn grants_and_purge_after_revocation() {
        let (dir, s) = temp();
        let (owner, guest, other) = ([1; 32], [2; 32], [3; 32]);
        s.set_grant(&guest, true, 10).unwrap();
        assert_eq!(s.grants(), vec![(guest, None)]);
        s.set_grant(&guest, false, 20).unwrap();
        assert_eq!(s.grants(), vec![(guest, Some(20))]);
        // Granting again clears the revocation.
        s.set_grant(&guest, true, 30).unwrap();
        assert_eq!(s.grants(), vec![(guest, None)]);
        s.set_grant(&guest, false, 40).unwrap();

        // The guest talks with `other` (only through this hub) and with the owner.
        let c1 = Conv {
            id: [7; 32],
            kind: 1,
            data: vec![],
        };
        let c2 = Conv {
            id: [8; 32],
            kind: 1,
            data: vec![],
        };
        s.add_conv(&c1, &[guest, other], 1).unwrap();
        s.add_conv(&c2, &[guest, owner], 1).unwrap();
        s.add_msg(&c1.id, &[9; 32], 1, 1, b"sealed").unwrap();
        s.put_pool_log(&guest, b"log").unwrap();
        let blob = [5; 32];
        std::fs::write(s.blob_path(&blob), b"ciphertext").unwrap();
        s.add_blob_pool(&blob, &guest);

        s.purge_pool(&guest, &[owner]).unwrap();
        assert!(
            s.conv(&c1.id).is_none(),
            "the guest-only conversation is erased"
        );
        assert!(s.msgs_since(&c1.id, 0, 10).is_empty());
        assert!(s.conv(&c2.id).is_some(), "the owner's conversation stays");
        assert!(!s.blob_path(&blob).exists());
        assert!(s.grants().is_empty());
        // The guest is still the owner's contact, so its log stays.
        assert!(s.pool_log(&guest).is_some());
        let _ = std::fs::remove_dir_all(dir);
    }
}
