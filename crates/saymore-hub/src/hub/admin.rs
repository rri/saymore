// SPDX-License-Identifier: AGPL-3.0-only
//! The owner's administration: status and settings over an attested session.

use super::*;

impl Hub {
    pub(super) fn on_admin(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
        pool: &Hash,
        role: Role,
    ) -> Result<(), (u64, &'static str)> {
        if Some(*pool) != self.owner() || role != Role::Device {
            return Err((frame::E_DENIED, "only your own devices can manage this hub"));
        }
        const WRITABLE: &[&str] = &[
            "retention_days",
            "max_attachment_mb",
            "upload_mbps",
            "auto_update",
        ];
        let mut i = 0;
        while i + 1 < f.vals.len() {
            let k = String::from_utf8_lossy(f.get_bytes(i).unwrap_or(b"")).to_string();
            let v = String::from_utf8_lossy(f.get_bytes(i + 1).unwrap_or(b"")).to_string();
            i += 2;
            if WRITABLE.contains(&k.as_str()) {
                let _ = self.store.set_setting(&k, &v);
                crate::update::write_conf(&crate::identity::data_dir(), &self.store);
            }
        }
        let mut out = Frame::new(frame::ADMIN_STATE);
        let mut put = |k: &str, v: String| {
            out.vals
                .push(saymore_core::frame::Val::Bytes(k.as_bytes().to_vec()));
            out.vals
                .push(saymore_core::frame::Val::Bytes(v.into_bytes()));
        };
        put("version", env!("CARGO_PKG_VERSION").into());
        put("port", self.id.port.to_string());
        for k in [
            "addrs_current",
            "last_external",
            "retention_days",
            "max_attachment_mb",
            "upload_mbps",
            "auto_update",
        ] {
            put(k, self.store.setting(k).unwrap_or_default());
        }
        put(
            "last_update",
            crate::update::last(&crate::identity::data_dir()),
        );
        put("usage_bytes", self.store.usage_bytes().to_string());
        put("sessions", self.sessions.len().to_string());
        put("call_cap", self.calls.cap(&self.store).to_string());
        self.send(&addr, &out);
        Ok(())
    }
}
