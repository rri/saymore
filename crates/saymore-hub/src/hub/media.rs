// SPDX-License-Identifier: AGPL-3.0-only
//! Calls through the hub's SFU (calls.rs): joining and draining its output.

use super::*;

impl Hub {
    /// Packets that belong to no data session: call connections. (Hubs answer no address
    /// discovery: IPv6 host addresses need none, D4.)
    pub(super) fn calls_or_stun(&mut self, local: SocketAddr, source: SocketAddr, data: &[u8]) {
        self.calls.on_packet(local, source, data);
    }

    pub(super) fn on_call_join(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
        key: &Key,
        pool: &Hash,
    ) -> Result<(), (u64, &'static str)> {
        let (owner, _) = self.serving().ok_or((frame::E_DENIED, "not serving"))?;
        let conv: Hash = f.get_fixed(0).map_err(|_| (frame::E_INVALID, "conv"))?;
        if !self.store.is_member(&conv, pool) || !self.store.is_member(&conv, &owner) {
            return Err((frame::E_DENIED, "not a member"));
        }
        let sdp = String::from_utf8_lossy(f.get_bytes(1).map_err(|_| (frame::E_INVALID, "sdp"))?)
            .to_string();
        let locals = self.local_addrs();
        let cert = self.id.cert.clone();
        let provider = self.provider.clone();
        let cap = self.calls.cap(&self.store);
        self.calls
            .join(addr, conv, *key, &sdp, &locals, cert, provider, cap)
            .map_err(|e| (frame::E_FULL, e))
    }

    /// Sends call SDP and state produced by the call engine to the right sessions, and
    /// transmits its packets.
    pub(super) fn drain_calls(&mut self) {
        let (frames, packets) = self.calls.poll();
        for (addr, f) in frames {
            self.send(&addr, &f);
        }
        for (from, to, data) in packets {
            if let Some(s) = self.socket_for(&from) {
                let _ = s.send_to(&data, to);
            }
        }
    }
}
