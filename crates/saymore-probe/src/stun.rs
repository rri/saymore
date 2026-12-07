// SPDX-License-Identifier: AGPL-3.0-only
//! A STUN binding responder (RFC 8489, round 9): tells a device the address and port its
//! packets arrive from, so two devices behind IPv4 routers can try to reach each other directly
//! for a call. It answers binding requests only, relays nothing, keeps nothing, and never sees a
//! call: media goes device to device. A modest per-network limit keeps it from being used to
//! flood anyone (a response is barely larger than its request).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Instant;

const COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// Requests answered per network (an IPv4 address, or an IPv6 /64) per minute.
const PER_MINUTE: u32 = 600;

/// The answer to a datagram from `from`, if it is a well-formed binding request.
pub fn answer(req: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
    if req.len() < 20 || req[0] & 0xC0 != 0 {
        return None;
    }
    let kind = u16::from_be_bytes([req[0], req[1]]);
    let len = u16::from_be_bytes([req[2], req[3]]) as usize;
    let cookie = u32::from_be_bytes([req[4], req[5], req[6], req[7]]);
    if kind != BINDING_REQUEST
        || cookie != COOKIE
        || !len.is_multiple_of(4)
        || req.len() != 20 + len
    {
        return None;
    }
    let tid = &req[8..20];
    // An IPv4 sender on a dual-stack socket arrives as ::ffff:a.b.c.d.
    let ip = match from.ip() {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    let mut attr = Vec::with_capacity(20);
    attr.push(0);
    let xport = from.port() ^ (COOKIE >> 16) as u16;
    match ip {
        IpAddr::V4(a) => {
            attr.push(0x01);
            attr.extend_from_slice(&xport.to_be_bytes());
            attr.extend_from_slice(&(u32::from(a) ^ COOKIE).to_be_bytes());
        }
        IpAddr::V6(a) => {
            attr.push(0x02);
            attr.extend_from_slice(&xport.to_be_bytes());
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&COOKIE.to_be_bytes());
            key[4..].copy_from_slice(tid);
            for (b, k) in a.octets().iter().zip(key) {
                attr.push(b ^ k);
            }
        }
    }
    let mut out = Vec::with_capacity(20 + 4 + attr.len());
    out.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    out.extend_from_slice(&((4 + attr.len()) as u16).to_be_bytes());
    out.extend_from_slice(&COOKIE.to_be_bytes());
    out.extend_from_slice(tid);
    out.extend_from_slice(&XOR_MAPPED_ADDRESS.to_be_bytes());
    out.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    out.extend_from_slice(&attr);
    Some(out)
}

/// The network a sender counts against: its IPv4 address, or its IPv6 /64.
fn network(ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => u64::from(u32::from(v4)),
            None => (u128::from(v6) >> 64) as u64 | 1 << 63,
        },
        IpAddr::V4(v4) => u64::from(u32::from(v4)),
    }
}

/// Answers binding requests on `listen` forever.
pub fn serve(listen: &str) {
    let sock = UdpSocket::bind(listen).unwrap_or_else(|e| {
        eprintln!("saymore-probe: can't listen for STUN on {listen}: {e}");
        std::process::exit(1);
    });
    let mut counts: HashMap<u64, u32> = HashMap::new();
    let mut window = Instant::now();
    let mut buf = [0u8; 1500];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf) else {
            continue;
        };
        if window.elapsed().as_secs() >= 60 {
            counts.clear();
            window = Instant::now();
        }
        let c = counts.entry(network(from.ip())).or_insert(0);
        *c += 1;
        if *c > PER_MINUTE {
            continue;
        }
        if let Some(out) = answer(&buf[..n], from) {
            let _ = sock.send_to(&out, from);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5769 §2.1's request (its attributes, which a responder may ignore, stripped) and
    /// §2.2/§2.3's mapped addresses.
    const TID: [u8; 12] = [
        0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
    ];

    fn request() -> Vec<u8> {
        let mut r = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
        r.extend_from_slice(&TID);
        r
    }

    #[test]
    fn answers_ipv4_as_rfc_5769() {
        let out = answer(&request(), "192.0.2.1:32853".parse().unwrap()).unwrap();
        assert_eq!(&out[..2], &[0x01, 0x01]);
        assert_eq!(&out[8..20], &TID);
        // XOR-MAPPED-ADDRESS from RFC 5769 §2.2.
        assert_eq!(
            &out[20..],
            &[
                0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43
            ]
        );
        // An IPv4 sender on a dual-stack socket gets the same.
        let mapped = answer(&request(), "[::ffff:192.0.2.1]:32853".parse().unwrap()).unwrap();
        assert_eq!(mapped, out);
    }

    #[test]
    fn answers_ipv6_as_rfc_5769() {
        let out = answer(
            &request(),
            "[2001:db8:1234:5678:11:2233:4455:6677]:32853"
                .parse()
                .unwrap(),
        )
        .unwrap();
        // XOR-MAPPED-ADDRESS from RFC 5769 §2.3.
        assert_eq!(
            &out[20..],
            &[
                0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0xa1, 0x47, 0x01, 0x13, 0xa9, 0xfa, 0xa5, 0xd3,
                0xf1, 0x79, 0xbc, 0x25, 0xf4, 0xb5, 0xbe, 0xd2, 0xb9, 0xd9
            ]
        );
    }

    #[test]
    fn ignores_anything_else() {
        let from: SocketAddr = "192.0.2.1:1".parse().unwrap();
        let mut r = request();
        r[1] = 0x02; // not a binding request
        assert!(answer(&r, from).is_none());
        let mut r = request();
        r[4] = 0; // no magic cookie
        assert!(answer(&r, from).is_none());
        assert!(answer(&request()[..19], from).is_none());
        assert!(answer(b"saymore-probe/1 0000000000000000", from).is_none());
    }
}
