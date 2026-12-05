// SPDX-License-Identifier: AGPL-3.0-only
//! The hub's event loop: one sticky UDP port (on each local address), ICE-lite WebRTC sessions
//! keyed by remote address, and the frame protocol on each session's data channel.
//!
//! The hub rule (docs/PLAN.md §6.1) is enforced here: the hub only serves conversations its own
//! pool takes part in, only to devices and hubs of pools taking part in them.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use str0m::channel::{ChannelData, ChannelId};
use str0m::config::Fingerprint;
use str0m::ice::StunMessage;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceCreds, Input, Output, Rtc};
use saymore_core::attest::{Attest, TAG_ATTEST};
use saymore_core::crypto::{Hash, Key, sign};
use saymore_core::frame::{self, Frame};
use saymore_core::link::{Addr, HubRecord};
use saymore_core::msg::{Content, Message, Roster};
use saymore_core::pool::{
    Op, OpBody, OpKind, PoolState, Role, TAG_OP, decode_log, encode_log, merge, replay,
};

use crate::calls::Calls;
use crate::identity::{Identity, random};
use crate::portmap::{self, Mapping};
use crate::store::{Conv, Store, hex};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone, Debug, PartialEq)]
pub enum Auth {
    /// Connected, not yet attested.
    None,
    /// Attested, but not (yet) a member of a pool this hub serves. May only redeem or pair.
    Guest {
        key: Key,
        pool: Hash,
        log: Vec<u8>,
        device_invite: Option<Hash>,
        pairing: bool,
    },
    /// A device or hub of a pool that shares a conversation with this hub's pool.
    Member { key: Key, pool: Hash, role: Role },
}

pub struct Session {
    pub rtc: Rtc,
    pub chan: Option<ChannelId>,
    pub auth: Auth,
    pub subs: HashSet<Hash>,
    pub client_fp: Option<[u8; 32]>,
    pub out: VecDeque<Vec<u8>>,
    pub created: Instant,
}

pub struct Hub {
    pub id: Identity,
    pub store: Store,
    sockets: Vec<UdpSocket>,
    provider: Arc<str0m::config::CryptoProvider>,
    pub sessions: HashMap<SocketAddr, Session>,
    mapping: Option<Mapping>,
    portmap_rx: Option<Receiver<Option<Mapping>>>,
    next_portmap: Instant,
    next_daily: Instant,
    pub calls: Calls,
    /// Bound to addresses given on the command line: announce exactly those.
    explicit_bind: bool,
}

fn ip_of(a: &Addr) -> IpAddr {
    match a {
        Addr::V4(b) => IpAddr::from(*b),
        Addr::V6(b) => IpAddr::from(*b),
    }
}

fn addr_of(ip: &IpAddr) -> Addr {
    match ip {
        IpAddr::V4(a) => Addr::V4(a.octets()),
        IpAddr::V6(a) => Addr::V6(a.octets()),
    }
}

pub fn parse_hash(s: &str) -> Option<Hash> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

impl Hub {
    pub fn new(id: Identity, store: Store, bind: &[IpAddr]) -> Result<Hub, String> {
        let mut ips: Vec<IpAddr> = bind.to_vec();
        if ips.is_empty() {
            if let Some(gw) = portmap::gateway()
                && let Some(lan) = portmap::local_addr_towards(gw.into())
            {
                ips.push(lan);
            }
            for a in portmap::global_ipv6() {
                ips.push(a.into());
            }
        }
        if ips.is_empty() {
            return Err("no network address to listen on (pass --bind)".into());
        }
        let mut sockets = vec![];
        for ip in &ips {
            let s = UdpSocket::bind(SocketAddr::new(*ip, id.port))
                .map_err(|e| format!("UDP port {} on {ip} is unavailable: {e}. Free it, or create a new hub with `saymore-hub init --new`.", id.port))?;
            s.set_nonblocking(true).map_err(|e| e.to_string())?;
            sockets.push(s);
        }
        let provider = Arc::new(str0m::crypto::from_feature_flags());
        let calls = Calls::new();
        let mut hub = Hub {
            id,
            store,
            sockets,
            provider,
            sessions: HashMap::new(),
            mapping: None,
            portmap_rx: None,
            next_portmap: Instant::now(),
            next_daily: Instant::now(),
            calls,
            explicit_bind: !bind.is_empty(),
        };
        if bind.is_empty() && hub.store.setting("portmap").as_deref() != Some("off") {
            hub.start_portmap();
        } else {
            hub.next_portmap = Instant::now() + Duration::from_secs(3600 * 24 * 365);
            hub.refresh_addresses();
        }
        Ok(hub)
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.sockets
            .iter()
            .filter_map(|s| s.local_addr().ok())
            .collect()
    }

    fn start_portmap(&mut self) {
        let (tx, rx) = channel();
        let port = self.id.port;
        let nonce = portmap::pcp_nonce(&self.id.key);
        std::thread::spawn(move || {
            let _ = tx.send(portmap::map_port(port, &nonce));
        });
        self.portmap_rx = Some(rx);
        self.next_portmap = Instant::now() + Duration::from_secs(portmap::LIFETIME_S as u64 / 2);
    }

    /// Recomputes the hub's addresses and publishes a new hub record if they changed.
    fn refresh_addresses(&mut self) {
        let manual: Vec<IpAddr> = self
            .store
            .setting("addrs")
            .map(|s| s.split(',').filter_map(|a| a.trim().parse().ok()).collect())
            .unwrap_or_default();
        let mut addrs = if self.explicit_bind {
            manual.clone()
        } else {
            portmap::addresses(self.mapping.as_ref(), &manual)
        };
        for s in self.local_addrs() {
            let ip = s.ip();
            if !ip.is_loopback() && !ip.is_unspecified() && !addrs.contains(&ip) {
                addrs.push(ip);
            }
        }
        // Tests bind to loopback only; record it last so a ticket is still usable locally.
        if addrs.is_empty() {
            addrs = self.local_addrs().iter().map(|s| s.ip()).collect();
        }
        let text = addrs
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let _ = self.store.set_setting("addrs_current", &text);
        let _ = self.store.set_setting(
            "portmap_method",
            self.mapping.as_ref().map(|m| m.method).unwrap_or("none"),
        );
        self.publish_hub_record();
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

    /// Appends a hub record operation (signed by the hub key) if the published one is stale.
    fn publish_hub_record(&mut self) {
        let Some((owner, st)) = self.serving() else {
            return;
        };
        let rec = self.hub_record();
        if st.hub_record(&self.id.key) == Some(&rec) {
            return;
        }
        let op = self.sign_op(&st, OpKind::HubRecord(rec));
        self.append_op(&owner, op);
    }

    fn sign_op(&self, st: &PoolState, kind: OpKind) -> Op {
        let body = OpBody {
            pool: st.pool,
            prev: st.head,
            seq: st.seq + 1,
            ts: now_ms().max(st.head_ts),
            kind,
        };
        let sig = sign(&self.id.seed, TAG_OP, &body.encode());
        Op {
            body,
            sigs: vec![(self.id.key, sig)],
        }
    }

    /// Appends a fully signed operation to a stored pool log and tells everyone concerned.
    fn append_op(&mut self, pool: &Hash, op: Op) -> bool {
        let mut ops = self.pool_ops(pool);
        let Ok(st) = replay(&ops, now_ms()) else {
            return false;
        };
        if st.apply(&op).is_err() {
            return false;
        }
        ops.push(op);
        let log = encode_log(&ops);
        let _ = self.store.put_pool_log(pool, &log);
        self.after_pool_change(pool, &log);
        true
    }

    fn after_pool_change(&mut self, pool: &Hash, log: &[u8]) {
        let f = Frame::new(frame::OPS_AT).bytes(log.to_vec());
        let related = self.store.related_pools(pool);
        let targets: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, s)| match &s.auth {
                Auth::Member { pool: p, .. } => {
                    p == pool || related.contains(p) || Some(*p) == self.owner()
                }
                Auth::Guest { pool: p, .. } => p == pool,
                Auth::None => false,
            })
            .map(|(a, _)| *a)
            .collect();
        for a in targets {
            self.send(&a, &f);
        }
        // Keys that were suspended or removed lose their sessions.
        let mut drop = vec![];
        for (addr, s) in &self.sessions {
            if let Auth::Member { key, pool: p, role } = &s.auth
                && p == pool
                && let Ok(st) = decode_log(log).and_then(|ops| replay(&ops, now_ms()))
                && !st.is_active(key, *role)
            {
                drop.push(*addr);
            }
        }
        for a in drop {
            self.send(
                &a,
                &Frame::new(frame::ERROR)
                    .int(frame::E_DENIED)
                    .bytes(b"this key was suspended or removed".to_vec()),
            );
            if let Some(s) = self.sessions.get_mut(&a) {
                s.auth = Auth::None;
            }
        }
    }

    pub fn send(&mut self, addr: &SocketAddr, f: &Frame) {
        if let Some(s) = self.sessions.get_mut(addr) {
            s.out.push_back(f.encode());
        }
    }

    fn error(&mut self, addr: &SocketAddr, code: u64, text: &str) {
        self.send(
            addr,
            &Frame::new(frame::ERROR)
                .int(code)
                .bytes(text.as_bytes().to_vec()),
        );
    }

    /// Runs forever.
    pub fn run(&mut self) -> ! {
        let mut buf = vec![0u8; 2048];
        loop {
            let mut busy = false;
            for i in 0..self.sockets.len() {
                for _ in 0..256 {
                    match self.sockets[i].recv_from(&mut buf) {
                        Ok((n, source)) => {
                            busy = true;
                            let local = self.sockets[i].local_addr().unwrap();
                            let data = buf[..n].to_vec();
                            self.on_packet(local, source, &data);
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
            }
            busy |= self.poll_sessions();
            self.flush();
            self.periodic();
            if !busy {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    fn socket_for(&self, local: &SocketAddr) -> Option<&UdpSocket> {
        self.sockets
            .iter()
            .find(|s| s.local_addr().ok().as_ref() == Some(local))
    }

    fn on_packet(&mut self, local: SocketAddr, source: SocketAddr, data: &[u8]) {
        if !self.sessions.contains_key(&source) {
            let Ok(msg) = StunMessage::parse(data) else {
                self.calls_or_stun(local, source, data);
                return;
            };
            match msg.split_username() {
                Some((l, r)) if l == self.id.ufrag => {
                    if self.sessions.len() >= self.max_sessions() {
                        return;
                    }
                    let rtc = self.new_rtc(local, r);
                    self.sessions.insert(
                        source,
                        Session {
                            rtc,
                            chan: None,
                            auth: Auth::None,
                            subs: HashSet::new(),
                            client_fp: None,
                            out: VecDeque::new(),
                            created: Instant::now(),
                        },
                    );
                }
                _ => {
                    self.calls_or_stun(local, source, data);
                    return;
                }
            }
        }
        let Some(s) = self.sessions.get_mut(&source) else {
            return;
        };
        let Ok(contents) = data.try_into() else {
            return;
        };
        let input = Input::Receive(
            Instant::now(),
            Receive {
                proto: Protocol::Udp,
                source,
                destination: local,
                contents,
            },
        );
        if s.rtc.accepts(&input) {
            let _ = s.rtc.handle_input(input);
        }
    }

    /// Packets that belong to no data session: call connections, or address discovery (STUN
    /// binding without credentials) from participants' devices for direct paths (D2).
    fn calls_or_stun(&mut self, local: SocketAddr, source: SocketAddr, data: &[u8]) {
        if self.calls.on_packet(local, source, data) {
            return;
        }
        let known = self
            .sessions
            .keys()
            .any(|a| a.ip() == source.ip() && matches!(self.sessions[a].auth, Auth::Member { .. }));
        if known
            && let Some(resp) = crate::stun::binding_response(data, source)
            && let Some(s) = self.socket_for(&local)
        {
            let _ = s.send_to(&resp, source);
        }
    }

    fn max_sessions(&self) -> usize {
        self.store
            .setting("max_sessions")
            .and_then(|v| v.parse().ok())
            .unwrap_or(512)
    }

    fn new_rtc(&self, local: SocketAddr, remote_ufrag: &str) -> Rtc {
        let mut rtc = Rtc::builder()
            .set_ice_lite(true)
            .set_dtls_cert(self.id.cert.clone())
            .set_crypto_provider(self.provider.clone())
            .set_fingerprint_verification(false)
            .set_local_ice_credentials(IceCreds {
                ufrag: self.id.ufrag.clone(),
                pass: self.id.pwd.clone(),
            })
            .build(Instant::now());
        rtc.add_local_candidate(Candidate::host(local, "udp").unwrap())
            .unwrap();
        let mut api = rtc.direct_api();
        // The browser's own password is never needed: an ICE-lite agent only answers checks.
        api.set_remote_ice_credentials(IceCreds {
            ufrag: remote_ufrag.into(),
            pass: "unused-by-an-ice-lite-agent".into(),
        });
        api.set_ice_controlling(false);
        // Any client certificate is accepted here; the attestation binds it to an identity.
        api.set_remote_fingerprint(Fingerprint {
            hash_func: "sha-256".into(),
            bytes: vec![0; 32],
        });
        let _ = api.start_dtls(false);
        api.start_sctp(false);
        rtc
    }

    /// Drives every session; returns whether anything happened.
    fn poll_sessions(&mut self) -> bool {
        let now = Instant::now();
        let mut events: Vec<(SocketAddr, Vec<u8>)> = vec![];
        let mut busy = false;
        let addrs: Vec<SocketAddr> = self.sessions.keys().copied().collect();
        for addr in addrs {
            let s = self.sessions.get_mut(&addr).unwrap();
            let _ = s.rtc.handle_input(Input::Timeout(now));
            loop {
                match s.rtc.poll_output() {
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
                    Ok(Output::Event(ev)) => {
                        busy = true;
                        match ev {
                            Event::Connected => {
                                s.client_fp = s
                                    .rtc
                                    .direct_api()
                                    .remote_dtls_fingerprint()
                                    .and_then(|f| f.bytes.as_slice().try_into().ok());
                            }
                            Event::ChannelOpen(id, _) => s.chan = Some(id),
                            Event::ChannelData(ChannelData { data, .. }) => {
                                events.push((addr, data))
                            }
                            _ => {}
                        }
                    }
                    Err(_) => {
                        s.rtc.disconnect();
                        break;
                    }
                }
            }
        }
        let dead: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                !s.rtc.is_alive()
                    || (s.chan.is_none() && s.created.elapsed() > Duration::from_secs(30))
            })
            .map(|(a, _)| *a)
            .collect();
        for a in dead {
            self.sessions.remove(&a);
            self.calls.leave_all(&a);
        }
        for (addr, data) in events {
            match Frame::decode(&data) {
                Ok(f) => self.on_frame(addr, f),
                Err(_) => self.error(&addr, frame::E_INVALID, "malformed frame"),
            }
        }
        self.drain_calls();
        busy
    }

    fn flush(&mut self) {
        for s in self.sessions.values_mut() {
            let Some(id) = s.chan else { continue };
            while let Some(f) = s.out.front() {
                let Some(mut ch) = s.rtc.channel(id) else {
                    break;
                };
                // Keep the SCTP send buffer bounded; the rest waits for the next loop.
                if ch.buffered_amount() > 1024 * 1024 {
                    break;
                }
                match ch.write(true, f) {
                    Ok(true) => {
                        s.out.pop_front();
                    }
                    _ => break,
                }
            }
        }
    }

    fn periodic(&mut self) {
        if let Some(rx) = &self.portmap_rx
            && let Ok(m) = rx.try_recv()
        {
            self.portmap_rx = None;
            self.mapping = m;
            self.refresh_addresses();
        }
        if Instant::now() >= self.next_portmap && self.portmap_rx.is_none() {
            self.start_portmap();
        }
        if Instant::now() >= self.next_daily {
            self.next_daily = Instant::now() + Duration::from_secs(86_400);
            if let Some(days) = self
                .store
                .setting("retention_days")
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|d| *d > 0)
            {
                let _ = self.store.apply_retention(days, now_ms());
            }
        }
    }

    // ---- Frames -----------------------------------------------------------------------

    fn on_frame(&mut self, addr: SocketAddr, f: Frame) {
        let auth = match self.sessions.get(&addr) {
            Some(s) => s.auth.clone(),
            None => return,
        };
        let r = match (f.t, &auth) {
            (frame::PING, _) => {
                self.send(&addr, &Frame::new(frame::PONG));
                Ok(())
            }
            (frame::HELLO, Auth::None) => self.on_hello(addr, &f),
            (frame::PAIR, Auth::Guest { .. }) => self.on_pair(addr, &f, &auth),
            // A suspended device can still contest its suspension (D13).
            (frame::OPS, Auth::Guest { pool, .. }) => {
                let pool = *pool;
                self.on_ops(addr, &f, &pool)
            }
            (frame::REDEEM, Auth::Guest { .. }) => self.on_redeem(addr, &f, &auth),
            (frame::PROPOSE, Auth::Guest { .. } | Auth::Member { .. }) => {
                self.on_propose(addr, &f, &auth)
            }
            (_, Auth::Member { key, pool, role }) => {
                let (key, pool, role) = (*key, *pool, *role);
                match f.t {
                    frame::OPS => self.on_ops(addr, &f, &pool),
                    frame::SUB => self.on_sub(addr, &f, &pool),
                    frame::MSG => self.on_msg(addr, &f, &pool, role),
                    frame::ROSTER => self.on_roster(addr, &f, &pool),
                    frame::ISSUE => self.on_issue(&f, &key, &pool, role),
                    frame::BLOB_PUT => self.on_blob_put(addr, &f),
                    frame::BLOB_GET => self.on_blob_get(addr, &f),
                    frame::SIGNAL => self.on_signal(&f, &key, &pool),
                    frame::ADMIN => self.on_admin(addr, &f, &pool, role),
                    frame::CALL_JOIN => self.on_call_join(addr, &f, &key, &pool),
                    frame::CALL_ANSWER => {
                        let conv: Hash = f
                            .get_fixed(0)
                            .map_err(|_| (frame::E_INVALID, "conv"))
                            .unwrap_or([0; 32]);
                        let sdp =
                            String::from_utf8_lossy(f.get_bytes(1).unwrap_or(b"")).to_string();
                        self.calls.answer(addr, conv, &sdp);
                        Ok(())
                    }
                    frame::CALL_LEAVE => {
                        self.calls.leave_all(&addr);
                        Ok(())
                    }
                    _ => Err((frame::E_INVALID, "unexpected frame")),
                }
            }
            _ => Err((frame::E_DENIED, "not allowed before joining")),
        };
        if let Err((code, text)) = r {
            self.error(&addr, code, text);
        }
    }

    fn hub_attest(&self, peer: &Key, client_fp: &[u8; 32]) -> Vec<u8> {
        let mut a = Attest {
            key: self.id.key,
            pool: self.owner().unwrap_or([0; 32]),
            peer: *peer,
            local_fp: self.id.fp,
            remote_fp: *client_fp,
            nonce: random(),
            ts: now_ms(),
            sig: [0; 64],
        };
        a.sig = sign(&self.id.seed, TAG_ATTEST, &a.body());
        a.encode()
    }

    /// Merges a log a client sent with the stored one (fork choice plus moved joins, D33) and
    /// stores the result.
    fn merge_log(&mut self, pool: &Hash, incoming: &[u8]) -> Option<PoolState> {
        let now = now_ms();
        let theirs = decode_log(incoming)
            .ok()
            .filter(|ops| replay(ops, now).is_ok_and(|s| &s.pool == pool));
        let ours = self.pool_ops(pool);
        let ours = if ours.is_empty() || replay(&ours, now).is_err() {
            None
        } else {
            Some(ours)
        };
        let chosen: Vec<Op> = match (theirs, ours) {
            (Some(t), Some(o)) => merge(&o, &t, now).unwrap_or(o),
            (Some(t), None) => t,
            (None, Some(o)) => o,
            (None, None) => return None,
        };
        let log = encode_log(&chosen);
        if self.store.pool_log(pool).as_deref() != Some(&log[..]) {
            let known = self.store.pool_log(pool).is_some();
            let related = self.owner() == Some(*pool)
                || self
                    .owner()
                    .is_some_and(|o| self.store.related_pools(&o).contains(pool));
            if known || related {
                let _ = self.store.put_pool_log(pool, &log);
                self.after_pool_change(pool, &log);
            }
        }
        replay(&chosen, now).ok()
    }

    fn on_hello(&mut self, addr: SocketAddr, f: &Frame) -> Result<(), (u64, &'static str)> {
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
        if let (Some((owner, _)), Some(st)) = (&serving, &state) {
            let related = a.pool == *owner || self.store.related_pools(owner).contains(&a.pool);
            if related {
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
        if let Auth::Member { pool, role, .. } = auth {
            if portmap::is_public(&addr.ip()) {
                let _ = self
                    .store
                    .set_setting("last_external", &now_ms().to_string());
            }
            self.send_member_state(&addr, &pool, role);
        }
        Ok(())
    }

    /// Conversations, pool logs and pending proposals a new member should know about.
    fn send_member_state(&mut self, addr: &SocketAddr, pool: &Hash, role: Role) {
        let Some((owner, _)) = self.serving() else {
            return;
        };
        let convs: Vec<Conv> = self
            .store
            .convs_of(pool)
            .into_iter()
            .filter(|c| self.store.is_member(&c.id, &owner))
            .collect();
        let mut pools: Vec<Hash> = vec![owner];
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
        if pool == &owner && role == Role::Device {
            for op in self.store.proposals() {
                self.send(addr, &Frame::new(frame::PROPOSAL).bytes(op).bytes(vec![]));
            }
        }
    }

    fn conv_frame(&self, c: &Conv, viewer: &Hash) -> Frame {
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

    fn on_pair(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
        auth: &Auth,
    ) -> Result<(), (u64, &'static str)> {
        if self.serving().is_some() {
            return Err((frame::E_DENIED, "this hub already belongs to a pool"));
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

    fn on_redeem(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
        auth: &Auth,
    ) -> Result<(), (u64, &'static str)> {
        let (owner, owner_st) = self
            .serving()
            .ok_or((frame::E_DENIED, "this hub isn't paired yet"))?;
        let Auth::Guest { key, pool, log, .. } = auth.clone() else {
            return Err((frame::E_DENIED, ""));
        };
        let token: Hash = f.get_fixed(0).map_err(|_| (frame::E_INVALID, "token"))?;
        let inv = self
            .store
            .invite(&token)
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

    pub fn member_sessions(&self, pool: &Hash) -> Vec<SocketAddr> {
        self.sessions
            .iter()
            .filter(|(_, s)| matches!(&s.auth, Auth::Member { pool: p, role: Role::Device, .. } if p == pool))
            .map(|(a, _)| *a)
            .collect()
    }

    fn on_propose(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
        auth: &Auth,
    ) -> Result<(), (u64, &'static str)> {
        let mut op = Op::decode(f.get_bytes(0).map_err(|_| (frame::E_INVALID, "op"))?)
            .map_err(|_| (frame::E_INVALID, "op"))?;
        let target = op.body.pool;
        let now = now_ms();
        // Which pool's state this proposal applies to, and whether the sender may propose it.
        let (state, pairing, token) = match auth {
            Auth::Member {
                pool,
                role: Role::Device,
                ..
            } if Some(*pool) == self.owner() && target == *pool => (
                self.pool_state(pool).ok_or((frame::E_INVALID, "pool"))?,
                false,
                None,
            ),
            Auth::Guest {
                key,
                pool,
                device_invite: Some(t),
                ..
            } if Some(*pool) == self.owner() && target == *pool => {
                let ok = matches!(&op.body.kind, OpKind::AddKey { key: k, role: Role::Device } if k == key);
                if !ok {
                    return Err((
                        frame::E_DENIED,
                        "a new device may only propose adding itself",
                    ));
                }
                (
                    self.pool_state(pool).ok_or((frame::E_INVALID, "pool"))?,
                    false,
                    Some(*t),
                )
            }
            Auth::Guest {
                pool,
                pairing: true,
                log,
                ..
            } if target == *pool => {
                let ok = matches!(&op.body.kind, OpKind::AddKey { key, role: Role::Hub } if *key == self.id.key);
                if !ok {
                    return Err((frame::E_DENIED, "pairing adds this hub to your pool"));
                }
                let st = decode_log(log)
                    .ok()
                    .and_then(|ops| replay(&ops, now).ok())
                    .ok_or((frame::E_INVALID, "pool log"))?;
                (st, true, None)
            }
            _ => return Err((frame::E_DENIED, "not allowed")),
        };
        // Merge with signatures collected so far.
        let h = op.hash();
        if let Some(prev) = self.store.proposal(&h).and_then(|b| Op::decode(&b).ok()) {
            for (k, s) in prev.sigs {
                if !op.sigs.iter().any(|(k2, _)| *k2 == k) {
                    op.sigs.push((k, s));
                }
            }
        }
        // Proof of possession when the hub is the key being added.
        if matches!(&op.body.kind, OpKind::AddKey { key, .. } if *key == self.id.key)
            && !op.sigs.iter().any(|(k, _)| *k == self.id.key)
        {
            op.sigs
                .push((self.id.key, sign(&self.id.seed, TAG_OP, &op.body.encode())));
        }
        match state.apply(&op) {
            Ok(_) => {
                self.store.drop_proposal(&h);
                let mut ops = if pairing {
                    decode_log(&match auth {
                        Auth::Guest { log, .. } => log.clone(),
                        _ => vec![],
                    })
                    .unwrap_or_default()
                } else {
                    self.pool_ops(&target)
                };
                ops.push(op);
                let log = encode_log(&ops);
                let _ = self.store.put_pool_log(&target, &log);
                if pairing {
                    let _ = self.store.set_setting("owner_pool", &hex(&target));
                    let own = Conv {
                        id: saymore_core::msg::dm_id(&target, &target),
                        kind: 1,
                        data: vec![],
                    };
                    let _ = self.store.add_conv(&own, &[target], now);
                    if let Some(s) = self.sessions.get_mut(&addr)
                        && let Auth::Guest { key, pool, .. } = s.auth.clone()
                    {
                        s.auth = Auth::Member {
                            key,
                            pool,
                            role: Role::Device,
                        };
                    }
                    self.publish_hub_record();
                    let log = self.store.pool_log(&target).unwrap_or_default();
                    self.send(&addr, &Frame::new(frame::OPS_AT).bytes(log));
                } else {
                    self.after_pool_change(&target, &log);
                    // A device that just joined becomes a member.
                    let joined: Vec<SocketAddr> = self
                        .sessions
                        .iter()
                        .filter(
                            |(_, s)| matches!(&s.auth, Auth::Guest { pool, .. } if *pool == target),
                        )
                        .map(|(a, _)| *a)
                        .collect();
                    if let Some(st) = self.pool_state(&target) {
                        for a in joined {
                            let auth = self.sessions.get(&a).map(|s| s.auth.clone());
                            if let Some(Auth::Guest { key, pool, .. }) = auth
                                && st.is_active(&key, Role::Device)
                            {
                                self.sessions.get_mut(&a).unwrap().auth = Auth::Member {
                                    key,
                                    pool,
                                    role: Role::Device,
                                };
                                self.send(&a, &Frame::new(frame::OPS_AT).bytes(log.clone()));
                                self.send_member_state(&a, &pool, Role::Device);
                            }
                        }
                    }
                }
                Ok(())
            }
            Err(saymore_core::Error::NoQuorum) => {
                let bytes = op.encode();
                let _ = self.store.put_proposal(&h, &bytes, now);
                let pf = Frame::new(frame::PROPOSAL)
                    .bytes(bytes)
                    .bytes(token.map(|t| t.to_vec()).unwrap_or_default());
                let targets = if pairing {
                    vec![addr]
                } else {
                    self.member_sessions(&target)
                };
                for a in targets {
                    self.send(&a, &pf);
                }
                Ok(())
            }
            Err(_) => Err((frame::E_INVALID, "this operation isn't valid for the pool")),
        }
    }

    fn on_ops(
        &mut self,
        _addr: SocketAddr,
        f: &Frame,
        _from: &Hash,
    ) -> Result<(), (u64, &'static str)> {
        let log = f
            .get_bytes(0)
            .map_err(|_| (frame::E_INVALID, "log"))?
            .to_vec();
        let ops = decode_log(&log).map_err(|_| (frame::E_INVALID, "log"))?;
        let pool = ops
            .first()
            .map(|o| o.body.pool)
            .ok_or((frame::E_INVALID, "log"))?;
        self.merge_log(&pool, &log)
            .ok_or((frame::E_INVALID, "invalid pool log"))?;
        Ok(())
    }

    fn on_sub(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
        pool: &Hash,
    ) -> Result<(), (u64, &'static str)> {
        let (owner, _) = self.serving().ok_or((frame::E_DENIED, "not serving"))?;
        let mut i = 0;
        while i + 1 < f.vals.len() {
            let conv: Hash = f.get_fixed(i).map_err(|_| (frame::E_INVALID, "conv"))?;
            let since = f.get_int(i + 1).map_err(|_| (frame::E_INVALID, "cursor"))?;
            i += 2;
            // Members who left keep read access to what was sent before they left.
            let allowed = self.store.members(&conv, false).contains(pool)
                && self.store.is_member(&conv, &owner);
            if !allowed {
                continue;
            }
            self.sessions.get_mut(&addr).unwrap().subs.insert(conv);
            let batch = self.store.msgs_since(&conv, since, 500);
            let last = batch.last().map(|(c, _)| *c).unwrap_or(since);
            for (cursor, bytes) in batch {
                self.send(
                    &addr,
                    &Frame::new(frame::MSG_AT)
                        .bytes(conv.to_vec())
                        .int(cursor)
                        .bytes(bytes),
                );
            }
            let head = self.store.head_cursor(&conv);
            self.send(
                &addr,
                &Frame::new(frame::SYNCED)
                    .bytes(conv.to_vec())
                    .int(last)
                    .int(head),
            );
        }
        Ok(())
    }

    /// Accepts a message into a conversation this hub serves; returns its cursor if new.
    pub fn accept_msg(
        &mut self,
        bytes: &[u8],
        from_pool: Option<&Hash>,
    ) -> Result<Option<(Hash, u64)>, (u64, &'static str)> {
        let (owner, _) = self.serving().ok_or((frame::E_DENIED, "not serving"))?;
        let m = Message::decode(bytes).map_err(|_| (frame::E_INVALID, "message"))?;
        if let Some(p) = from_pool
            && &m.pool != p
        {
            return Err((
                frame::E_DENIED,
                "devices send only their own pool's messages",
            ));
        }
        self.store
            .conv(&m.conv)
            .ok_or((frame::E_UNKNOWN, "unknown conversation"))?;
        if !self.store.is_member(&m.conv, &owner) {
            return Err((frame::E_DENIED, "this hub doesn't serve that conversation"));
        }
        if !self.store.is_member(&m.conv, &m.pool) {
            return Err((frame::E_DENIED, "not a member"));
        }
        let st = self
            .pool_state(&m.pool)
            .ok_or((frame::E_UNKNOWN, "unknown pool; send its log first"))?;
        if !st.accepts_author(&m.author, m.ts) {
            return Err((frame::E_DENIED, "the author's key isn't in its pool"));
        }
        let max = self
            .store
            .setting("max_attachment_mb")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(100)
            * 1024
            * 1024;
        if let Content::Attachment { size, .. } = &m.content
            && *size > max
        {
            return Err((frame::E_FULL, "attachment too large for this hub"));
        }
        let cursor = self
            .store
            .add_msg(&m.conv, &m.id(), m.ts, now_ms(), bytes)
            .map_err(|_| (frame::E_INVALID, "store"))?;
        let Some(cursor) = cursor else {
            return Ok(None);
        };
        if matches!(m.content, Content::Sync(_))
            && m.conv != saymore_core::msg::dm_id(&m.pool, &m.pool)
        {
            return Err((
                frame::E_DENIED,
                "sync data belongs in the pool's own conversation",
            ));
        }
        if m.content == Content::Leave {
            let _ = self.store.mark_left(&m.conv, &m.pool, m.ts);
        }
        let f = Frame::new(frame::MSG_AT)
            .bytes(m.conv.to_vec())
            .int(cursor)
            .bytes(bytes.to_vec());
        let targets: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.subs.contains(&m.conv) && matches!(&s.auth, Auth::Member { .. }))
            .map(|(a, _)| *a)
            .collect();
        for a in targets {
            self.send(&a, &f);
        }
        Ok(Some((m.conv, cursor)))
    }

    fn on_msg(
        &mut self,
        _addr: SocketAddr,
        f: &Frame,
        _pool: &Hash,
        _role: Role,
    ) -> Result<(), (u64, &'static str)> {
        let bytes = f
            .get_bytes(0)
            .map_err(|_| (frame::E_INVALID, "message"))?
            .to_vec();
        // Any participant's device or hub may hand over any participant's message: signatures
        // prove authorship, and the hub dedups by ID. This is how conversations replicate
        // between participant hubs (D8).
        self.accept_msg(&bytes, None).map(|_| ())
    }

    fn on_roster(
        &mut self,
        addr: SocketAddr,
        f: &Frame,
        pool: &Hash,
    ) -> Result<(), (u64, &'static str)> {
        let (owner, _) = self.serving().ok_or((frame::E_DENIED, "not serving"))?;
        let bytes = f
            .get_bytes(0)
            .map_err(|_| (frame::E_INVALID, "roster"))?
            .to_vec();
        let ro = Roster::decode(&bytes).map_err(|_| (frame::E_INVALID, "roster"))?;
        if !ro.members.contains(&owner) || !ro.members.contains(pool) {
            return Err((frame::E_DENIED, "this hub's pool isn't in the channel"));
        }
        let st = self
            .pool_state(&ro.creator)
            .ok_or((frame::E_UNKNOWN, "send the creator's pool log first"))?;
        if !st.is_active(&ro.signer, Role::Device) {
            return Err((frame::E_DENIED, "roster not signed by its creator"));
        }
        let conv = Conv {
            id: ro.id(),
            kind: 2,
            data: bytes,
        };
        let _ = self.store.add_conv(&conv, &ro.members, now_ms());
        let _ = addr;
        // Members learn the channel and every member's pool log (to check authors).
        let logs: Vec<Frame> = ro
            .members
            .iter()
            .filter_map(|m| self.store.pool_log(m))
            .map(|l| Frame::new(frame::OPS_AT).bytes(l))
            .collect();
        let members = ro.members.clone();
        for m in members {
            for a in self.member_sessions(&m) {
                let cf = self.conv_frame(&conv, &m);
                self.send(&a, &cf);
                for lf in &logs {
                    self.send(&a, lf);
                }
            }
        }
        Ok(())
    }

    fn on_issue(
        &mut self,
        f: &Frame,
        key: &Key,
        pool: &Hash,
        role: Role,
    ) -> Result<(), (u64, &'static str)> {
        if Some(*pool) != self.owner() || role != Role::Device {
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

    fn on_blob_put(&mut self, addr: SocketAddr, f: &Frame) -> Result<(), (u64, &'static str)> {
        let hash: Hash = f.get_fixed(0).map_err(|_| (frame::E_INVALID, "hash"))?;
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

    fn on_blob_get(&mut self, addr: SocketAddr, f: &Frame) -> Result<(), (u64, &'static str)> {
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

    fn on_signal(&mut self, f: &Frame, key: &Key, pool: &Hash) -> Result<(), (u64, &'static str)> {
        let to: Key = f.get_fixed(0).map_err(|_| (frame::E_INVALID, "to"))?;
        let data = f
            .get_bytes(1)
            .map_err(|_| (frame::E_INVALID, "data"))?
            .to_vec();
        let shared = |a: &Hash, b: &Hash| a == b || self.store.related_pools(a).contains(b);
        let targets: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, s)| matches!(&s.auth, Auth::Member { key: k, pool: p, .. } if *k == to && shared(pool, p)))
            .map(|(a, _)| *a)
            .collect();
        let out = Frame::new(frame::SIGNAL_FROM)
            .bytes(key.to_vec())
            .bytes(pool.to_vec())
            .bytes(data);
        for a in targets {
            self.send(&a, &out);
        }
        Ok(())
    }

    fn on_admin(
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
            "addrs",
            "auto_update",
        ];
        let mut i = 0;
        while i + 1 < f.vals.len() {
            let k = String::from_utf8_lossy(f.get_bytes(i).unwrap_or(b"")).to_string();
            let v = String::from_utf8_lossy(f.get_bytes(i + 1).unwrap_or(b"")).to_string();
            i += 2;
            if WRITABLE.contains(&k.as_str()) {
                let _ = self.store.set_setting(&k, &v);
                if k == "addrs" {
                    self.refresh_addresses();
                }
                crate::update::write_conf(&crate::identity::data_dir(), &self.store);
            }
        }
        let mut out = Frame::new(frame::ADMIN_STATE);
        let mut put = |k: &str, v: String| {
            out.vals
                .push(saymore_core::frame::Val::Bytes(k.as_bytes().to_vec()));
            out.vals.push(saymore_core::frame::Val::Bytes(v.into_bytes()));
        };
        put("version", env!("CARGO_PKG_VERSION").into());
        put("port", self.id.port.to_string());
        for k in [
            "addrs_current",
            "portmap_method",
            "last_external",
            "retention_days",
            "max_attachment_mb",
            "upload_mbps",
            "addrs",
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

    fn on_call_join(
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
    fn drain_calls(&mut self) {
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

trait KeyKnown {
    fn key_known(&self, k: &Key) -> bool;
}
impl KeyKnown for PoolState {
    fn key_known(&self, k: &Key) -> bool {
        self.keys.iter().any(|i| &i.key == k) || self.removed.iter().any(|r| &r.key == k)
    }
}

#[allow(dead_code)]
fn ip_list(rec: &HubRecord) -> Vec<IpAddr> {
    rec.addrs.iter().map(ip_of).collect()
}
