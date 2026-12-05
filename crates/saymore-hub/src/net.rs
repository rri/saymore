// SPDX-License-Identifier: AGPL-3.0-only
//! The hub's network facts (D3, D39): it is reachable only at its stable global IPv6 addresses,
//! on one UDP port from 5051–5060, chosen at setup. Read from the kernel; there is no port
//! mapping and no outside discovery.

use std::net::{IpAddr, Ipv6Addr};

/// The ports a hub may use: setup picks the first one free on all its addresses, and keeps it.
pub const PORTS: core::ops::RangeInclusive<u16> = 5051..=5060;

/// The first port of `PORTS` that can be bound on every address in `addrs`.
pub fn free_port(addrs: &[Ipv6Addr]) -> Option<u16> {
    PORTS.clone().find(|p| {
        addrs.iter().all(|a| {
            std::net::UdpSocket::bind(std::net::SocketAddr::new(IpAddr::V6(*a), *p)).is_ok()
        })
    })
}

const IFA_F_TEMPORARY: u32 = 0x01;
const IFA_F_DADFAILED: u32 = 0x08;
const IFA_F_DEPRECATED: u32 = 0x20;
const IFA_F_TENTATIVE: u32 = 0x40;

/// A global unicast (2000::/3) address that isn't a temporary privacy address. `deprecated`:
/// the system still holds it but no longer prefers it (for example after renumbering).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct V6 {
    pub addr: Ipv6Addr,
    pub deprecated: bool,
}

/// Parses /proc/net/if_inet6: address, interface index, prefix length, scope, flags, name.
pub fn parse_if_inet6(text: &str) -> Vec<V6> {
    let mut out = vec![];
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 || f[0].len() != 32 {
            continue;
        }
        let Ok(bits) = u128::from_str_radix(f[0], 16) else {
            continue;
        };
        let addr = Ipv6Addr::from(bits);
        let flags = u32::from_str_radix(f[4], 16).unwrap_or(0);
        let global = (addr.segments()[0] & 0xe000) == 0x2000;
        if !global || flags & (IFA_F_TEMPORARY | IFA_F_DADFAILED | IFA_F_TENTATIVE) != 0 {
            continue;
        }
        out.push(V6 {
            addr,
            deprecated: flags & IFA_F_DEPRECATED != 0,
        });
    }
    out.sort();
    out.dedup();
    out
}

/// This machine's stable global IPv6 addresses (deprecated ones included).
pub fn global_ipv6() -> Vec<V6> {
    std::fs::read_to_string("/proc/net/if_inet6")
        .map(|t| parse_if_inet6(&t))
        .unwrap_or_default()
}

/// The addresses to announce: stable, global and preferred.
pub fn announce() -> Vec<Ipv6Addr> {
    global_ipv6()
        .into_iter()
        .filter(|v| !v.deprecated)
        .map(|v| v.addr)
        .collect()
}

/// Whether the system has a default IPv6 route (::/0) in /proc/net/ipv6_route.
pub fn has_default_route() -> bool {
    std::fs::read_to_string("/proc/net/ipv6_route")
        .map(|t| {
            t.lines()
                .any(|l| l.starts_with("00000000000000000000000000000000 00 "))
        })
        .unwrap_or(false)
}

/// Whether an address is reachable from other networks (not private, local or link-local).
pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.octets()[0] == 100 && (a.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(a) => (a.segments()[0] & 0xe000) == 0x2000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_stable_global_addresses() {
        let t = "\
2605a601aa8629000000000000000002 02 80 00 80 wlo1
2605a601aa8629005a426a72cea1b4aa 02 40 00 00 wlo1
2605a601aa862900c0ffee0000000001 02 40 00 01 wlo1
2605a601aa862900aaaaaaaaaaaaaaaa 02 40 00 20 wlo1
fe800000000000001111222233334444 02 40 20 80 wlo1
fd7a115ca1e0000000000000573a5d05 07 80 00 80 tailscale0
00000000000000000000000000000001 01 80 10 80 lo";
        let v = parse_if_inet6(t);
        let addrs: Vec<String> = v.iter().map(|x| x.addr.to_string()).collect();
        assert_eq!(
            addrs,
            [
                "2605:a601:aa86:2900::2",
                "2605:a601:aa86:2900:5a42:6a72:cea1:b4aa",
                "2605:a601:aa86:2900:aaaa:aaaa:aaaa:aaaa"
            ]
        );
        assert!(v[2].deprecated && !v[0].deprecated && !v[1].deprecated);
    }
}
