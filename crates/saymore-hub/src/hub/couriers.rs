// SPDX-License-Identifier: AGPL-3.0-only
//! Address updates for contacts (D40): couriers that connect out to contacts' hubs and hand
//! over the served pool's log.

use super::*;

impl Hub {
    /// Owes the current log to every hub of every contact pool: they store it and pass it on
    /// to their devices, so contacts learn this hub's new address even if they were offline.
    pub(super) fn owe_contacts(&mut self) {
        let served = self.served();
        let now = Instant::now();
        for home in &served {
            for pool in self.store.related_pools(home) {
                if served.contains(&pool) {
                    continue;
                }
                let Some(st) = self.pool_state(&pool) else {
                    continue;
                };
                for (key, rec) in &st.hubs {
                    if st.is_active(key, Role::Hub) && key != &self.id.key {
                        self.owed.insert(
                            *key,
                            Owed {
                                rec: rec.clone(),
                                pool: *home,
                                next: now,
                                until: now + Duration::from_secs(7 * 86_400),
                            },
                        );
                    }
                }
            }
        }
    }

    /// Starts deliveries that are due, one courier per owed hub at a time.
    pub(super) fn dispatch_couriers(&mut self) {
        let now = Instant::now();
        self.owed.retain(|_, o| o.until > now);
        let due: Vec<(Key, HubRecord, Hash)> = self
            .owed
            .iter()
            .filter(|(k, o)| o.next <= now && !self.couriers.iter().any(|c| &c.hub == *k))
            .map(|(k, o)| (*k, o.rec.clone(), o.pool))
            .collect();
        for (key, rec, pool) in due {
            if let Some(o) = self.owed.get_mut(&key) {
                o.next = now + Duration::from_secs(600);
            }
            // Contact hubs are IPv6 (D3); tests may use other addresses on the same family.
            let Some((local, target)) = rec.addrs.iter().find_map(|a| {
                let ip = ip_of(a);
                let sock = self
                    .local_addrs()
                    .into_iter()
                    .find(|l| l.is_ipv6() == ip.is_ipv6())?;
                Some((sock, SocketAddr::new(ip, rec.port)))
            }) else {
                continue;
            };
            self.couriers
                .push(self.new_courier(local, target, key, pool, &rec));
        }
    }

    pub(super) fn new_courier(
        &self,
        local: SocketAddr,
        target: SocketAddr,
        hub: Key,
        pool: Hash,
        rec: &HubRecord,
    ) -> Courier {
        let mut rtc = Rtc::builder()
            .set_dtls_cert(self.id.cert.clone())
            .set_crypto_provider(self.provider.clone())
            .set_local_ice_credentials(IceCreds {
                ufrag: crate::identity::random_ice(16),
                pass: crate::identity::random_ice(32),
            })
            .build(Instant::now());
        rtc.add_local_candidate(Candidate::host(local, "udp").unwrap());
        rtc.add_remote_candidate(Candidate::host(target, "udp").unwrap());
        let mut api = rtc.direct_api();
        api.set_remote_ice_credentials(IceCreds {
            ufrag: rec.ufrag.clone(),
            pass: rec.pwd.clone(),
        });
        api.set_ice_controlling(true);
        api.set_remote_fingerprint(Fingerprint {
            hash_func: "sha-256".into(),
            bytes: rec.fp.to_vec(),
        });
        let _ = api.start_dtls(true);
        api.start_sctp(true);
        api.create_data_channel(ChannelConfig {
            label: "saymore".into(),
            ..Default::default()
        });
        Courier {
            rtc,
            hub,
            pool,
            target,
            fp: rec.fp,
            chan: None,
            sent: false,
            created: Instant::now(),
        }
    }

    /// Drives the couriers: on an open channel, a hello carrying this pool's log (the contact
    /// hub merges it and tells its devices); then the delivery is done.
    pub(super) fn poll_couriers(&mut self) -> bool {
        let now = Instant::now();
        let mut busy = false;
        let mut delivered = vec![];
        for i in 0..self.couriers.len() {
            let pool = self.couriers[i].pool;
            let owner_log = self.store.pool_log(&pool);
            let c = &mut self.couriers[i];
            let _ = c.rtc.handle_input(Input::Timeout(now));
            loop {
                match c.rtc.poll_output() {
                    Ok(Output::Timeout(_)) => break,
                    Ok(Output::Transmit(t)) => {
                        busy = true;
                        if let Some(sock) = self
                            .sockets
                            .iter()
                            .find(|x| x.local_addr().ok() == Some(t.source))
                        {
                            let _ = sock.send_to(&t.contents, t.destination);
                        }
                    }
                    Ok(Output::Event(Event::ChannelOpen(id, _))) => {
                        busy = true;
                        c.chan = Some(id);
                    }
                    Ok(Output::Event(Event::ChannelData(d))) => {
                        // The contact hub's welcome: it has merged the log.
                        if Frame::decode(&d.data).is_ok_and(|f| f.t == frame::WELCOME) {
                            delivered.push(c.hub);
                        }
                    }
                    Ok(Output::Event(_)) => {}
                    Err(_) => {
                        c.rtc.disconnect();
                        break;
                    }
                }
            }
            if let (Some(id), false, Some(log)) = (c.chan, c.sent, owner_log.as_ref()) {
                let mut a = Attest {
                    key: self.id.key,
                    pool,
                    peer: c.hub,
                    local_fp: self.id.fp,
                    remote_fp: c.fp,
                    nonce: random(),
                    ts: now_ms(),
                    sig: [0; 64],
                };
                a.sig = sign(&self.id.seed, TAG_ATTEST, &a.body());
                let hello = Frame::new(frame::HELLO)
                    .bytes(a.encode())
                    .bytes(log.clone());
                if let Some(mut ch) = c.rtc.channel(id)
                    && ch.write(true, &hello.encode()).is_ok()
                {
                    c.sent = true;
                }
            }
        }
        for k in &delivered {
            self.owed.remove(k);
        }
        self.couriers.retain(|c| {
            !delivered.contains(&c.hub)
                && c.rtc.is_alive()
                && c.created.elapsed() < Duration::from_secs(30)
        });
        busy
    }
}
