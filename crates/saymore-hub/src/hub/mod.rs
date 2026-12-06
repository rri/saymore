// SPDX-License-Identifier: AGPL-3.0-only
//! The hub's event loop: one sticky UDP port (on each local address), ICE-lite WebRTC sessions
//! keyed by remote address, and the frame protocol on each session's data channel.
//!
//! The hub rule (docs/PLAN.md §6.1) is enforced on every frame: the hub serves only
//! conversations a pool it serves takes part in, only to devices and hubs of pools taking part.
//!
//! Submodules, one concern each (their own module docs give the spec):
//! addresses, serving, couriers, pools, members, invites, convs, blobs, admin, media, limits.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use saymore_core::attest::{Attest, TAG_ATTEST};
use saymore_core::crypto::{Hash, Key, sign};
use saymore_core::frame::{self, Frame};
use saymore_core::link::{Addr, HubRecord};
use saymore_core::msg::{Content, Message, Roster};
use saymore_core::pool::{
    Op, OpBody, OpKind, PoolState, Role, TAG_OP, decode_log, encode_log, merge, replay,
};
use str0m::channel::{ChannelConfig, ChannelData, ChannelId};
use str0m::config::Fingerprint;
use str0m::ice::StunMessage;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceCreds, Input, Output, Rtc};

mod addresses;
mod admin;
mod blobs;
mod convs;
mod couriers;
mod invites;
pub mod limits;
mod media;
mod members;
mod notify;
mod pools;
mod serving;

use crate::calls::Calls;
use crate::identity::{Identity, random};
use crate::net;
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
    /// Frame rate limit (T19), and when the session was last told to slow down.
    pub frames: limits::Bucket,
    pub throttled: Option<Instant>,
    /// The device says it's on screen (FOREGROUND): no pushes to it while it is.
    pub visible: bool,
}

pub struct Hub {
    pub id: Identity,
    pub store: Store,
    sockets: Vec<UdpSocket>,
    provider: Arc<str0m::config::CryptoProvider>,
    pub sessions: HashMap<SocketAddr, Session>,
    next_daily: Instant,
    next_addr_check: Instant,
    /// Outbound connections that hand this pool's updated log to contacts' hubs (D40).
    couriers: Vec<Courier>,
    /// Contact hubs still owed the current log: hub key → (addresses, port, fingerprint, ICE
    /// credentials, next attempt, give up at).
    owed: HashMap<Key, Owed>,
    pub calls: Calls,
    /// Bound to addresses given on the command line: announce exactly those.
    explicit_bind: bool,
    /// New sessions per network (T19).
    session_limit: limits::SessionLimit,
    /// Web Push to own devices that aren't open (round 7).
    pub pusher: crate::push::Pusher,
}

/// A delivery of this pool's log to one contact hub.
struct Courier {
    rtc: Rtc,
    hub: Key,
    /// The served pool whose log it delivers.
    pool: Hash,
    target: SocketAddr,
    fp: [u8; 32],
    chan: Option<ChannelId>,
    sent: bool,
    created: Instant,
}

#[derive(Clone)]
struct Owed {
    rec: HubRecord,
    pool: Hash,
    next: Instant,
    until: Instant,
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

/// Binds the hub's UDP socket on one address (IPv6-only for IPv6, so a v6 socket never also
/// takes v4 traffic).
/// How long a hub keeps a pool's data after its owner stops sharing the hub with it (D42).
pub const REVOKED_KEEP_MS: u64 = 7 * 24 * 3600 * 1000;

pub fn bind_udp(ip: IpAddr, port: u16) -> Result<UdpSocket, String> {
    let s = UdpSocket::bind(SocketAddr::new(ip, port)).map_err(|e| {
        if e.kind() == ErrorKind::AddrInUse {
            format!(
                "UDP port {port} on {ip} is in use by another program; a hub needs it to itself."
            )
        } else if e.kind() == ErrorKind::PermissionDenied {
            format!("not allowed to use UDP port {port} on {ip}")
        } else {
            format!("UDP port {port} on {ip} is unavailable: {e}")
        }
    })?;
    s.set_nonblocking(true).map_err(|e| e.to_string())?;
    Ok(s)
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
    pub fn new(
        id: Identity,
        store: Store,
        bind: &[IpAddr],
        dir: &std::path::Path,
    ) -> Result<Hub, String> {
        let ips: Vec<IpAddr> = if bind.is_empty() {
            net::global_ipv6()
                .iter()
                .map(|v| IpAddr::V6(v.addr))
                .collect()
        } else {
            bind.to_vec()
        };
        if ips.is_empty() {
            return Err("this computer has no public IPv6 address, and a hub needs one. `saymore-hub check` explains what's missing.".into());
        }
        let mut sockets = vec![];
        for ip in &ips {
            sockets.push(bind_udp(*ip, id.port)?);
        }
        let provider = Arc::new(str0m::crypto::from_feature_flags());
        let calls = Calls::new();
        // VAPID's contact: the app's address (RFC 8292 asks for a URL or mailto).
        let subject = store
            .setting("app_url")
            .unwrap_or_else(|| "https://saymore.fyi/".into());
        let mut hub = Hub {
            id,
            store,
            sockets,
            provider,
            sessions: HashMap::new(),
            next_daily: Instant::now(),
            next_addr_check: Instant::now() + Duration::from_secs(60),
            couriers: vec![],
            owed: HashMap::new(),
            calls,
            explicit_bind: !bind.is_empty(),
            session_limit: limits::SessionLimit::default(),
            pusher: crate::push::Pusher::start(dir.to_path_buf(), subject),
        };
        hub.refresh_addresses();
        Ok(hub)
    }

    pub fn send(&mut self, addr: &SocketAddr, f: &Frame) {
        if let Some(s) = self.sessions.get_mut(addr) {
            s.out.push_back(f.encode());
        }
    }

    pub(super) fn error(&mut self, addr: &SocketAddr, code: u64, text: &str) {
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
            busy |= self.poll_couriers();
            self.flush();
            self.periodic();
            if !busy {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    pub(super) fn socket_for(&self, local: &SocketAddr) -> Option<&UdpSocket> {
        self.sockets
            .iter()
            .find(|s| s.local_addr().ok().as_ref() == Some(local))
    }

    pub(super) fn on_packet(&mut self, local: SocketAddr, source: SocketAddr, data: &[u8]) {
        if let Some(c) = self.couriers.iter_mut().find(|c| c.target == source) {
            if let Ok(contents) = data.try_into() {
                let input = Input::Receive(
                    Instant::now(),
                    Receive {
                        proto: Protocol::Udp,
                        source,
                        destination: local,
                        contents,
                    },
                );
                if c.rtc.accepts(&input) {
                    let _ = c.rtc.handle_input(input);
                }
            }
            return;
        }
        if !self.sessions.contains_key(&source) {
            let Ok(msg) = StunMessage::parse(data) else {
                self.calls_or_stun(local, source, data);
                return;
            };
            match msg.split_username() {
                Some((l, r)) if l == self.id.ufrag => {
                    if self.sessions.len() >= self.max_sessions()
                        || !self.session_limit.allow(source.ip(), Instant::now())
                    {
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
                            frames: limits::Bucket::new(
                                limits::FRAMES_PER_SEC,
                                limits::FRAME_BURST,
                                Instant::now(),
                            ),
                            throttled: None,
                            visible: true,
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

    pub(super) fn max_sessions(&self) -> usize {
        self.store
            .setting("max_sessions")
            .and_then(|v| v.parse().ok())
            .unwrap_or(512)
    }

    pub(super) fn new_rtc(&self, local: SocketAddr, remote_ufrag: &str) -> Rtc {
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
    pub(super) fn poll_sessions(&mut self) -> bool {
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

    pub(super) fn flush(&mut self) {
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

    pub(super) fn periodic(&mut self) {
        if !self.explicit_bind && Instant::now() >= self.next_addr_check {
            self.next_addr_check = Instant::now() + Duration::from_secs(60);
            self.follow_addresses();
        }
        self.dispatch_couriers();
        if Instant::now() >= self.next_daily {
            self.next_daily = Instant::now() + Duration::from_secs(86_400);
            self.purge_revoked();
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

    pub(super) fn on_frame(&mut self, addr: SocketAddr, f: Frame) {
        let now = Instant::now();
        let auth = match self.sessions.get_mut(&addr) {
            Some(s) => {
                // Too many frames (T19): dropped, and the sender told at most once a second.
                if !s.frames.take(now) {
                    let tell = s
                        .throttled
                        .is_none_or(|t| now.duration_since(t).as_secs() >= 1);
                    if tell {
                        s.throttled = Some(now);
                        self.error(&addr, frame::E_FULL, "too many requests; slow down");
                    }
                    return;
                }
                s.auth.clone()
            }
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
                    frame::DM => self.on_dm(&f, &pool, role),
                    frame::GRANT => self.on_grant(&f, &pool, role),
                    frame::MSG => self.on_msg(addr, &f, &pool, role),
                    frame::PUSH_SUB => self.on_push_sub(&f, &key, &pool, role),
                    frame::FOREGROUND => {
                        let on = f.get_int(0).unwrap_or(1) != 0;
                        if let Some(s) = self.sessions.get_mut(&addr) {
                            s.visible = on;
                        }
                        Ok(())
                    }
                    frame::ROSTER => self.on_roster(addr, &f, &pool),
                    frame::ISSUE => self.on_issue(&f, &key, &pool, role),
                    frame::BLOB_PUT => self.on_blob_put(addr, &f, &pool),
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

    pub(super) fn hub_attest(&self, peer: &Key, client_fp: &[u8; 32]) -> Vec<u8> {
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
