// SPDX-License-Identifier: AGPL-3.0-only
//! Address discovery for direct paths (D2): the hub answers plain STUN binding requests from
//! its participants' devices, so a browser can learn its public address without asking any
//! third party. Credentialed STUN (ICE) never reaches this code.

use std::net::SocketAddr;

const MAGIC: u32 = 0x2112_A442;

/// Builds a binding success response with XOR-MAPPED-ADDRESS, or `None` if `req` isn't a
/// plain binding request.
pub fn binding_response(req: &[u8], source: SocketAddr) -> Option<Vec<u8>> {
    if req.len() < 20
        || u16::from_be_bytes([req[0], req[1]]) != 0x0001
        || u32::from_be_bytes(req[4..8].try_into().ok()?) != MAGIC
    {
        return None;
    }
    let declared = u16::from_be_bytes([req[2], req[3]]) as usize;
    if req.len() != 20 + declared {
        return None;
    }
    let tid = &req[8..20];
    let mut attr = vec![];
    let port = source.port() ^ (MAGIC >> 16) as u16;
    match source {
        SocketAddr::V4(a) => {
            attr.extend_from_slice(&[0, 1]);
            attr.extend_from_slice(&port.to_be_bytes());
            let ip = u32::from(*a.ip()) ^ MAGIC;
            attr.extend_from_slice(&ip.to_be_bytes());
        }
        SocketAddr::V6(a) => {
            let ip = a.ip().to_ipv4_mapped().map(|v4| {
                let mut v = vec![0, 1];
                v.extend_from_slice(&port.to_be_bytes());
                v.extend_from_slice(&(u32::from(v4) ^ MAGIC).to_be_bytes());
                v
            });
            match ip {
                Some(v) => attr = v,
                None => {
                    attr.extend_from_slice(&[0, 2]);
                    attr.extend_from_slice(&port.to_be_bytes());
                    let mut key = MAGIC.to_be_bytes().to_vec();
                    key.extend_from_slice(tid);
                    for (i, b) in a.ip().octets().iter().enumerate() {
                        attr.push(b ^ key[i]);
                    }
                }
            }
        }
    }
    let mut out = vec![0x01, 0x01];
    out.extend_from_slice(&((4 + attr.len()) as u16).to_be_bytes());
    out.extend_from_slice(&MAGIC.to_be_bytes());
    out.extend_from_slice(tid);
    out.extend_from_slice(&0x0020u16.to_be_bytes());
    out.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    out.extend_from_slice(&attr);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_plain_binding_requests() {
        let mut req = vec![0, 1, 0, 0];
        req.extend_from_slice(&MAGIC.to_be_bytes());
        req.extend_from_slice(&[7; 12]);
        let r = binding_response(&req, "203.0.113.5:4000".parse().unwrap()).unwrap();
        assert_eq!(&r[0..2], &[1, 1]);
        let port = u16::from_be_bytes([r[26], r[27]]) ^ 0x2112;
        assert_eq!(port, 4000);
        let ip = u32::from_be_bytes(r[28..32].try_into().unwrap()) ^ MAGIC;
        assert_eq!(
            std::net::Ipv4Addr::from(ip),
            std::net::Ipv4Addr::new(203, 0, 113, 5)
        );
        assert!(binding_response(&req[..10], "203.0.113.5:4000".parse().unwrap()).is_none());
    }
}
