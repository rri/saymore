// SPDX-License-Identifier: AGPL-3.0-only
//! Attachments at the hub: ciphertext files addressed by BLAKE3, uploaded in chunks.

use super::*;

impl Hub {
    pub(super) fn on_blob_put(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
        pool: &Hash,
    ) -> Result<(), (u64, &'static str)> {
        let hash: Hash = f.get_fixed(0).map_err(|_| (frame::E_INVALID, "hash"))?;
        // Whose it is, so ending a shared hub's use erases it (D42).
        self.store.add_blob_pool(&hash, pool);
        let offset = f.get_int(1).map_err(|_| (frame::E_INVALID, "offset"))?;
        let total = f.get_int(2).map_err(|_| (frame::E_INVALID, "total"))?;
        let data = f.get_bytes(3).map_err(|_| (frame::E_INVALID, "data"))?;
        let max = self
            .store
            .setting("max_attachment_mb")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(100)
            * 1024
            * 1024;
        if total > max || offset + data.len() as u64 > total {
            return Err((frame::E_FULL, "attachment too large for this hub"));
        }
        if offset == 0 && !self.store.blob_path(&hash).exists() {
            self.charge(pool, total)?;
            self.store.add_usage(pool, total);
        }
        let path = self.store.blob_path(&hash);
        if path.exists() {
            self.send(
                &addr,
                &Frame::new(frame::BLOB_DATA)
                    .bytes(hash.to_vec())
                    .int(total)
                    .int(total)
                    .bytes(vec![]),
            );
            return Ok(());
        }
        let part = path.with_extension("part");
        use std::io::{Seek, SeekFrom, Write};
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&part)
            .map_err(|_| (frame::E_INVALID, "disk"))?;
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        if offset > len {
            // Resume from where the hub actually is.
            self.send(
                &addr,
                &Frame::new(frame::BLOB_DATA)
                    .bytes(hash.to_vec())
                    .int(len)
                    .int(total)
                    .bytes(vec![]),
            );
            return Ok(());
        }
        file.seek(SeekFrom::Start(offset))
            .and_then(|_| file.write_all(data))
            .map_err(|_| (frame::E_INVALID, "disk"))?;
        let have = offset + data.len() as u64;
        if have == total {
            drop(file);
            let content = std::fs::read(&part).map_err(|_| (frame::E_INVALID, "disk"))?;
            if saymore_core::crypto::blake3(&content) != hash {
                let _ = std::fs::remove_file(&part);
                return Err((frame::E_INVALID, "attachment doesn't match its hash"));
            }
            std::fs::rename(&part, &path).map_err(|_| (frame::E_INVALID, "disk"))?;
        }
        self.send(
            &addr,
            &Frame::new(frame::BLOB_DATA)
                .bytes(hash.to_vec())
                .int(have)
                .int(total)
                .bytes(vec![]),
        );
        Ok(())
    }

    pub(super) fn on_blob_get(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
    ) -> Result<(), (u64, &'static str)> {
        let hash: Hash = f.get_fixed(0).map_err(|_| (frame::E_INVALID, "hash"))?;
        let offset = f.get_int(1).map_err(|_| (frame::E_INVALID, "offset"))?;
        let path = self.store.blob_path(&hash);
        use std::io::{Read, Seek, SeekFrom};
        let mut file = std::fs::File::open(&path)
            .map_err(|_| (frame::E_UNKNOWN, "no such attachment on this hub"))?;
        let total = file.metadata().map(|m| m.len()).unwrap_or(0);
        let mut chunk = vec![0u8; frame::CHUNK];
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| (frame::E_INVALID, "offset"))?;
        let n = file
            .read(&mut chunk)
            .map_err(|_| (frame::E_INVALID, "disk"))?;
        chunk.truncate(n);
        self.send(
            &addr,
            &Frame::new(frame::BLOB_DATA)
                .bytes(hash.to_vec())
                .int(offset)
                .int(total)
                .bytes(chunk),
        );
        Ok(())
    }
}
