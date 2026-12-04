// SPDX-License-Identifier: AGPL-3.0-only
//! Calls through the hub (docs/PLAN.md §8.4): a small SFU that forwards each participant's
//! audio and video to the others without re-encoding.
//!
//! Each participant's browser opens a separate peer connection for the call. Its SDP offer and
//! the hub's renegotiation offers travel over the participant's data session (`CALL_JOIN`,
//! `CALL_SDP`, `CALL_ANSWER`), and the media shares the hub's sticky UDP port: packets are told
//! apart by ICE username and source address.
//!
//! The participant cap is adaptive (D21): forwarding to N participants needs about
//! N×(N−1) streams of upload, so the cap is the largest N that fits the hub's upload bandwidth.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::config::{CryptoProvider, DtlsCert};
use str0m::media::{Direction, KeyframeRequestKind, MediaData, MediaKind, Mid};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc};
use saymore_core::crypto::{Hash, Key};
use saymore_core::frame::{self, Frame};

use crate::store::Store;

/// Upload one forwarded stream (video plus audio) needs, in kbit/s.
const STREAM_KBPS: u64 = 1500;

struct TrackIn {
    origin: u64,
    mid: Mid,
    kind: MediaKind,
}

#[derive(Clone, Copy, PartialEq)]
enum Out {
    ToOpen,
    Negotiating(Mid),
    Open(Mid),
}

struct TrackOut {
    track: Weak<TrackIn>,
    state: Out,
}

struct Part {
    id: u64,
    session: SocketAddr,
    conv: Hash,
    key: Key,
    rtc: Rtc,
    tracks_in: Vec<(Arc<TrackIn>, Option<Instant>)>,
    tracks_out: Vec<TrackOut>,
    pending: Option<SdpPendingOffer>,
}

/// A UDP packet to send: (from local address, to, data).
pub type Packet = (SocketAddr, SocketAddr, Vec<u8>);

pub struct Calls {
    parts: Vec<Part>,
    next: u64,
    by_source: HashMap<SocketAddr, u64>,
    frames: Vec<(SocketAddr, Frame)>,
    packets: Vec<Packet>,
}

impl Calls {
    pub fn new() -> Calls {
        Calls {
            parts: vec![],
            next: 1,
            by_source: HashMap::new(),
            frames: vec![],
            packets: vec![],
        }
    }

    /// The most participants this hub can carry in one call.
    pub fn cap(&self, store: &Store) -> usize {
        let up_kbps = store
            .setting("upload_mbps")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(20)
            * 1000;
        let mut n = 2;
        while ((n + 1) * n) as u64 * STREAM_KBPS <= up_kbps {
            n += 1;
        }
        n
    }

    fn state_frame(&self, conv: &Hash) -> Frame {
        let mut f = Frame::new(frame::CALL_STATE).bytes(conv.to_vec());
        for p in self.parts.iter().filter(|p| &p.conv == conv) {
            f = f.bytes(p.key.to_vec());
        }
        f
    }

    fn announce(&mut self, conv: &Hash) {
        let f = self.state_frame(conv);
        let sessions: Vec<SocketAddr> = self
            .parts
            .iter()
            .filter(|p| &p.conv == conv)
            .map(|p| p.session)
            .collect();
        for s in sessions {
            self.frames.push((s, f.clone()));
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn join(
        &mut self,
        session: SocketAddr,
        conv: Hash,
        key: Key,
        sdp: &str,
        locals: &[SocketAddr],
        cert: DtlsCert,
        provider: Arc<CryptoProvider>,
        cap: usize,
    ) -> Result<(), &'static str> {
        let offer = SdpOffer::from_sdp_string(sdp).map_err(|_| "invalid call offer")?;
        // A second offer from the same participant is a renegotiation (e.g. camera turned on).
        if let Some(p) = self
            .parts
            .iter_mut()
            .find(|p| p.session == session && p.conv == conv)
        {
            let answer = p
                .rtc
                .sdp_api()
                .accept_offer(offer)
                .map_err(|_| "offer not accepted")?;
            for t in &mut p.tracks_out {
                if let Out::Negotiating(_) = t.state {
                    t.state = Out::ToOpen;
                }
            }
            p.pending = None;
            self.frames.push((
                session,
                Frame::new(frame::CALL_SDP)
                    .bytes(conv.to_vec())
                    .bytes(answer.to_sdp_string().into_bytes()),
            ));
            return Ok(());
        }
        if self.parts.iter().filter(|p| p.conv == conv).count() >= cap {
            return Err("this call is full for the hub's upload bandwidth");
        }
        let mut rtc = Rtc::builder()
            .set_ice_lite(true)
            .set_dtls_cert(cert)
            .set_crypto_provider(provider)
            .build(Instant::now());
        for l in locals {
            if let Ok(c) = Candidate::host(*l, "udp") {
                let _ = rtc.add_local_candidate(c);
            }
        }
        let answer = rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|_| "offer not accepted")?;
        let id = self.next;
        self.next += 1;
        let mut part = Part {
            id,
            session,
            conv,
            key,
            rtc,
            tracks_in: vec![],
            tracks_out: vec![],
            pending: None,
        };
        for other in self.parts.iter().filter(|p| p.conv == conv) {
            for (t, _) in &other.tracks_in {
                part.tracks_out.push(TrackOut {
                    track: Arc::downgrade(t),
                    state: Out::ToOpen,
                });
            }
        }
        self.parts.push(part);
        self.frames.push((
            session,
            Frame::new(frame::CALL_SDP)
                .bytes(conv.to_vec())
                .bytes(answer.to_sdp_string().into_bytes()),
        ));
        self.announce(&conv);
        Ok(())
    }

    pub fn answer(&mut self, session: SocketAddr, conv: Hash, sdp: &str) {
        let Some(p) = self
            .parts
            .iter_mut()
            .find(|p| p.session == session && p.conv == conv)
        else {
            return;
        };
        let (Some(pending), Ok(answer)) = (p.pending.take(), SdpAnswer::from_sdp_string(sdp))
        else {
            return;
        };
        if p.rtc.sdp_api().accept_answer(pending, answer).is_ok() {
            for t in &mut p.tracks_out {
                if let Out::Negotiating(m) = t.state {
                    t.state = Out::Open(m);
                }
            }
        }
    }

    pub fn leave_all(&mut self, session: &SocketAddr) {
        let convs: Vec<Hash> = self
            .parts
            .iter()
            .filter(|p| &p.session == session)
            .map(|p| p.conv)
            .collect();
        self.parts.retain(|p| &p.session != session);
        self.by_source
            .retain(|_, id| self.parts.iter().any(|p| p.id == *id));
        for c in convs {
            self.announce(&c);
        }
    }

    /// Takes a packet if it belongs to a call connection.
    pub fn on_packet(&mut self, local: SocketAddr, source: SocketAddr, data: &[u8]) -> bool {
        let Ok(contents) = data.try_into() else {
            return false;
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
        let idx = match self
            .by_source
            .get(&source)
            .and_then(|id| self.parts.iter().position(|p| p.id == *id))
        {
            Some(i) => Some(i),
            None => self.parts.iter().position(|p| p.rtc.accepts(&input)),
        };
        let Some(i) = idx else { return false };
        self.by_source.insert(source, self.parts[i].id);
        if self.parts[i].rtc.handle_input(input).is_err() {
            self.parts[i].rtc.disconnect();
        }
        true
    }

    /// Drives every call connection. Returns frames for data sessions and packets to send.
    pub fn poll(&mut self) -> (Vec<(SocketAddr, Frame)>, Vec<Packet>) {
        let now = Instant::now();
        let mut media: Vec<(u64, Hash, MediaData)> = vec![];
        let mut opened: Vec<(Hash, Arc<TrackIn>)> = vec![];
        let mut keyframes: Vec<(Hash, u64, Mid)> = vec![];
        for p in &mut self.parts {
            if !p.rtc.is_alive() {
                continue;
            }
            // Offer new outgoing tracks.
            if p.pending.is_none() && p.tracks_out.iter().any(|t| t.state == Out::ToOpen) {
                let mut change = p.rtc.sdp_api();
                for t in &mut p.tracks_out {
                    if t.state == Out::ToOpen
                        && let Some(tin) = t.track.upgrade()
                    {
                        let mid = change.add_media(
                            tin.kind,
                            Direction::SendOnly,
                            Some(tin.origin.to_string()),
                            None,
                            None,
                        );
                        t.state = Out::Negotiating(mid);
                    }
                }
                if let Some((offer, pending)) = change.apply() {
                    p.pending = Some(pending);
                    self.frames.push((
                        p.session,
                        Frame::new(frame::CALL_SDP)
                            .bytes(p.conv.to_vec())
                            .bytes(offer.to_sdp_string().into_bytes()),
                    ));
                }
            }
            let _ = p.rtc.handle_input(Input::Timeout(now));
            loop {
                match p.rtc.poll_output() {
                    Ok(Output::Timeout(_)) => break,
                    Ok(Output::Transmit(t)) => self.packets.push((t.source, t.destination, t.contents.to_vec())),
                    Ok(Output::Event(Event::MediaAdded(e))) => {
                        if e.direction != Direction::SendOnly {
                            let t = Arc::new(TrackIn { origin: p.id, mid: e.mid, kind: e.kind });
                            opened.push((p.conv, t.clone()));
                            p.tracks_in.push((t, None));
                        }
                    }
                    Ok(Output::Event(Event::MediaData(d))) => {
                        if !d.contiguous {
                            request_keyframe(p, d.mid);
                        }
                        media.push((p.id, p.conv, d));
                    }
                    Ok(Output::Event(Event::KeyframeRequest(req))) => {
                        if let Some(t) = p.tracks_out.iter().find(|t| matches!(t.state, Out::Open(m) | Out::Negotiating(m) if m == req.mid))
                            && let Some(tin) = t.track.upgrade() {
                                keyframes.push((p.conv, tin.origin, tin.mid));
                            }
                    }
                    Ok(Output::Event(Event::IceConnectionStateChange(str0m::IceConnectionState::Disconnected))) => {
                        p.rtc.disconnect();
                        break;
                    }
                    Ok(_) => {}
                    Err(_) => {
                        p.rtc.disconnect();
                        break;
                    }
                }
            }
        }
        for (conv, t) in opened {
            for p in self
                .parts
                .iter_mut()
                .filter(|p| p.conv == conv && p.id != t.origin)
            {
                p.tracks_out.push(TrackOut {
                    track: Arc::downgrade(&t),
                    state: Out::ToOpen,
                });
            }
        }
        for (origin, conv, d) in media {
            for p in self
                .parts
                .iter_mut()
                .filter(|p| p.conv == conv && p.id != origin)
            {
                let Some(mid) =
                    p.tracks_out
                        .iter()
                        .find_map(|t| match (t.state, t.track.upgrade()) {
                            (Out::Open(m), Some(tin))
                                if tin.origin == origin && tin.mid == d.mid =>
                            {
                                Some(m)
                            }
                            _ => None,
                        })
                else {
                    continue;
                };
                if let Some(w) = p.rtc.writer(mid)
                    && let Some(pt) = w.match_params(d.params)
                {
                    let _ = w.write(pt, d.network_time, d.time, d.data.clone());
                }
            }
        }
        for (conv, origin, mid) in keyframes {
            if let Some(p) = self
                .parts
                .iter_mut()
                .find(|p| p.conv == conv && p.id == origin)
            {
                request_keyframe(p, mid);
            }
        }
        let dead: Vec<Hash> = self
            .parts
            .iter()
            .filter(|p| !p.rtc.is_alive())
            .map(|p| p.conv)
            .collect();
        if !dead.is_empty() {
            self.parts.retain(|p| p.rtc.is_alive());
            for p in &mut self.parts {
                p.tracks_out.retain(|t| t.track.upgrade().is_some());
            }
            for c in dead {
                self.announce(&c);
            }
        }
        (
            std::mem::take(&mut self.frames),
            std::mem::take(&mut self.packets),
        )
    }
}

fn request_keyframe(p: &mut Part, mid: Mid) {
    let Some(entry) = p.tracks_in.iter_mut().find(|(t, _)| t.mid == mid) else {
        return;
    };
    if entry
        .1
        .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
    {
        return;
    }
    entry.1 = Some(Instant::now());
    if let Some(mut w) = p.rtc.writer(mid) {
        let _ = w.request_keyframe(None, KeyframeRequestKind::Pli);
    }
}
