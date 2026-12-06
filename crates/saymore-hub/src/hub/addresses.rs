// SPDX-License-Identifier: AGPL-3.0-only
//! This hub's addresses and its hub record (D3, D39, D40): following the system's global IPv6
//! addresses and publishing a new record in every served pool when they change.

use super::*;

impl Hub {
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.sockets
            .iter()
            .filter_map(|s| s.local_addr().ok())
            .collect()
    }

    /// Follows the system's IPv6 addresses: listens on new ones, keeps listening on deprecated
    /// ones while the system still has them (so devices with older tickets still reach the hub
    /// and learn the new record), and stops on ones that are gone.
    pub(super) fn follow_addresses(&mut self) {
        let want: Vec<IpAddr> = net::global_ipv6()
            .iter()
            .map(|v| IpAddr::V6(v.addr))
            .collect();
        let have: Vec<IpAddr> = self.local_addrs().iter().map(|a| a.ip()).collect();
        let before = self.sockets.len();
        self.sockets
            .retain(|s| s.local_addr().is_ok_and(|a| want.contains(&a.ip())));
        let mut changed = before != self.sockets.len();
        for ip in want.iter().filter(|ip| !have.contains(ip)) {
            match bind_udp(*ip, self.id.port) {
                Ok(s) => {
                    println!("listening on {}", SocketAddr::new(*ip, self.id.port));
                    self.sockets.push(s);
                    changed = true;
                }
                Err(e) => eprintln!("{e}"),
            }
        }
        if changed {
            self.refresh_addresses();
        }
    }

    /// Recomputes the announced addresses and publishes a new hub record if they changed.
    pub(super) fn refresh_addresses(&mut self) {
        let addrs: Vec<IpAddr> = if self.explicit_bind {
            // Tests bind to given addresses (loopback included) and announce exactly those.
            self.local_addrs()
                .iter()
                .map(|s| s.ip())
                .filter(|ip| !ip.is_unspecified())
                .collect()
        } else {
            net::announce().into_iter().map(IpAddr::V6).collect()
        };
        let text = addrs
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let _ = self.store.set_setting("addrs_current", &text);
        if self.publish_hub_record() {
            self.owe_contacts();
        }
    }

    pub fn hub_record(&self) -> HubRecord {
        let addrs = self
            .store
            .setting("addrs_current")
            .map(|s| {
                s.split(',')
                    .filter_map(|a| a.parse::<IpAddr>().ok())
                    .map(|ip| addr_of(&ip))
                    .collect()
            })
            .unwrap_or_default();
        HubRecord {
            addrs,
            port: self.id.port,
            ufrag: self.id.ufrag.clone(),
            pwd: self.id.pwd.clone(),
            fp: self.id.fp,
        }
    }

    /// Appends a hub record operation (signed by the hub key) to each served pool whose
    /// published one is stale. Returns whether one replaced an earlier record.
    pub(super) fn publish_hub_record(&mut self) -> bool {
        let rec = self.hub_record();
        let mut moved = false;
        for pool in self.served() {
            let Some(st) = self.pool_state(&pool) else {
                continue;
            };
            let earlier = st.hub_record(&self.id.key).cloned();
            if earlier.as_ref() == Some(&rec) {
                continue;
            }
            let op = self.sign_op(&st, OpKind::HubRecord(rec.clone()));
            moved |= self.append_op(&pool, op) && earlier.is_some();
        }
        moved
    }
}
