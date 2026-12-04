// SPDX-License-Identifier: AGPL-3.0-only
//! The hub's storage (D27): SQLite in WAL mode for records, files named by BLAKE3 hash for
//! attachments. History is kept in full; each hub sets its own retention, by default none (D7).

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension, params};
use saymore_core::crypto::Hash;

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
             CREATE TABLE IF NOT EXISTS remote_cursors (hub BLOB NOT NULL, conv BLOB NOT NULL, cursor INTEGER NOT NULL, PRIMARY KEY (hub, conv));",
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
                "SELECT kind, expiry, bound, used FROM invites WHERE token=?1",
                [&token[..]],
                |r| {
                    let bound: Vec<u8> = r.get(2)?;
                    Ok(InviteRow {
                        kind: r.get(0)?,
                        expiry: r.get::<_, i64>(1)? as u64,
                        bound: bound.try_into().unwrap_or([0; 32]),
                        used: r.get::<_, i64>(3)? != 0,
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
