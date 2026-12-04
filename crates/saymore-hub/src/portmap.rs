// SPDX-License-Identifier: AGPL-3.0-only
//! Making the hub reachable (D4): ask the home router for a mapping of the hub's UDP port with
//! PCP, NAT-PMP or UPnP-IGD (in that order), learn the public IPv4 address from the router's
//! answer, and list the machine's global IPv6 and LAN addresses. No third-party server is ever
//! asked. Where no router protocol works, the operator forwards the port by hand.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq)]
pub struct Mapping {
    pub method: &'static str,
    pub external: Option<Ipv4Addr>,
}

pub const LIFETIME_S: u32 = 3600;

/// The PCP mapping nonce: stable per hub, so `saymore-hub unmap` can delete the mapping later
/// (a PCP server deletes a mapping only for a request with the nonce that created it).
pub fn pcp_nonce(hub_key: &[u8; 32]) -> [u8; 12] {
    let h = saymore_core::crypto::blake3_tagged("saymore/pcp-nonce/1", &[hub_key]);
    let mut n = [0u8; 12];
    n.copy_from_slice(&h[..12]);
    n
}

/// The IPv4 default gateway, from /proc/net/route.
pub fn gateway() -> Option<Ipv4Addr> {
    let routes = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in routes.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() > 2 && f[1] == "00000000" {
            let g = u32::from_str_radix(f[2], 16).ok()?;
            return Some(Ipv4Addr::from(g.swap_bytes()));
        }
    }
    None
}

/// The local address used to reach `to` (no packet is sent).
pub fn local_addr_towards(to: IpAddr) -> Option<IpAddr> {
    let bind: SocketAddr = if to.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let s = UdpSocket::bind(bind).ok()?;
    s.connect(SocketAddr::new(to, 9)).ok()?;
    s.local_addr().ok().map(|a| a.ip())
}

/// Global, non-temporary, non-deprecated IPv6 addresses, from /proc/net/if_inet6.
pub fn global_ipv6() -> Vec<Ipv6Addr> {
    let Ok(s) = std::fs::read_to_string("/proc/net/if_inet6") else {
        return vec![];
    };
    let mut out = vec![];
    for line in s.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 || f[3] != "00" {
            continue;
        }
        let flags = u32::from_str_radix(f[4], 16).unwrap_or(0);
        if flags & (0x01 | 0x20) != 0 {
            continue; // temporary or deprecated
        }
        if let Ok(v) = u128::from_str_radix(f[0], 16) {
            let a = Ipv6Addr::from(v);
            // Skip unique-local (fc00::/7) addresses: not reachable from the internet.
            if a.segments()[0] & 0xfe00 != 0xfc00 {
                out.push(a);
            }
        }
    }
    out
}

fn udp_exchange(to: SocketAddr, req: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let s = UdpSocket::bind(if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).ok()?;
    s.set_read_timeout(Some(timeout)).ok()?;
    let mut buf = [0u8; 1100];
    for _ in 0..3 {
        s.send_to(req, to).ok()?;
        if let Ok((n, from)) = s.recv_from(&mut buf)
            && from.ip() == to.ip()
        {
            return Some(buf[..n].to_vec());
        }
    }
    None
}

fn pcp_map(
    gw: Ipv4Addr,
    me: Ipv4Addr,
    port: u16,
    lifetime: u32,
    nonce: &[u8; 12],
) -> Option<Mapping> {
    let mut req = vec![2u8, 1, 0, 0];
    req.extend_from_slice(&lifetime.to_be_bytes());
    req.extend_from_slice(&me.to_ipv6_mapped().octets());
    req.extend_from_slice(nonce);
    req.extend_from_slice(&[17, 0, 0, 0]);
    req.extend_from_slice(&port.to_be_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    req.extend_from_slice(&Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets());
    let r = udp_exchange(
        SocketAddr::new(gw.into(), 5351),
        &req,
        Duration::from_millis(400),
    )?;
    if r.len() < 60 || r[0] != 2 || r[1] != 0x81 || r[3] != 0 {
        return None;
    }
    if lifetime == 0 {
        return Some(Mapping {
            method: "PCP",
            external: None,
        });
    }
    let ext_port = u16::from_be_bytes([r[42], r[43]]);
    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&r[44..60]).ok()?);
    (ext_port == port).then(|| Mapping {
        method: "PCP",
        external: ip.to_ipv4_mapped(),
    })
}

fn natpmp_map(gw: Ipv4Addr, port: u16, lifetime: u32) -> Option<Mapping> {
    let to = SocketAddr::new(gw.into(), 5351);
    let addr = udp_exchange(to, &[0, 0], Duration::from_millis(400))?;
    if addr.len() < 12 || addr[1] != 128 || addr[2..4] != [0, 0] {
        return None;
    }
    let external = Ipv4Addr::new(addr[8], addr[9], addr[10], addr[11]);
    let mut req = vec![0u8, 1, 0, 0];
    req.extend_from_slice(&port.to_be_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    req.extend_from_slice(&lifetime.to_be_bytes());
    let r = udp_exchange(to, &req, Duration::from_millis(400))?;
    if r.len() < 16 || r[1] != 129 || r[2..4] != [0, 0] {
        return None;
    }
    if lifetime == 0 {
        return Some(Mapping {
            method: "NAT-PMP",
            external: None,
        });
    }
    let ext_port = u16::from_be_bytes([r[10], r[11]]);
    (ext_port == port).then_some(Mapping {
        method: "NAT-PMP",
        external: Some(external),
    })
}

fn http(addr: SocketAddr, req: &str) -> Option<String> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    s.write_all(req.as_bytes()).ok()?;
    let mut out = String::new();
    s.take(256 * 1024).read_to_string(&mut out).ok()?;
    Some(out)
}

fn between<'a>(s: &'a str, a: &str, b: &str) -> Option<&'a str> {
    let i = s.find(a)? + a.len();
    let j = s[i..].find(b)? + i;
    Some(&s[i..j])
}

struct Upnp {
    addr: SocketAddr,
    hostport: String,
    control: String,
    service: &'static str,
}

impl Upnp {
    fn soap(&self, action: &str, args: &str) -> Option<String> {
        let service = self.service;
        let body = format!(
            "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{service}\">{args}</u:{action}></s:Body></s:Envelope>"
        );
        http(
            self.addr,
            &format!(
                "POST {} HTTP/1.0\r\nHost: {}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{service}#{action}\"\r\nContent-Length: {}\r\n\r\n{body}",
                self.control,
                self.hostport,
                body.len()
            ),
        )
    }
}

fn ok(resp: &str) -> bool {
    resp.starts_with("HTTP/1.1 200") || resp.starts_with("HTTP/1.0 200")
}

/// Finds the router's UPnP-IGD connection service.
fn upnp() -> Option<Upnp> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.set_read_timeout(Some(Duration::from_millis(1500))).ok()?;
    let search = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    s.send_to(search.as_bytes(), "239.255.255.250:1900").ok()?;
    let mut buf = [0u8; 2048];
    let (n, _) = s.recv_from(&mut buf).ok()?;
    let resp = String::from_utf8_lossy(&buf[..n]).to_string();
    let location = resp.lines().find_map(|l| {
        l.split_once(':')
            .filter(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.trim().to_string())
    })?;
    let rest = location.strip_prefix("http://")?;
    let (hostport, path) = rest
        .split_once('/')
        .map(|(h, p)| (h, format!("/{p}")))
        .unwrap_or((rest, "/".into()));
    let addr: SocketAddr = hostport.parse().ok()?;
    let desc = http(
        addr,
        &format!("GET {path} HTTP/1.0\r\nHost: {hostport}\r\n\r\n"),
    )?;
    let (service, control) = [
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ]
    .iter()
    .find_map(|st| {
        let i = desc.find(st)?;
        let control = between(&desc[i..], "<controlURL>", "</controlURL>")?;
        Some((*st, control.to_string()))
    })?;
    let control = if control.starts_with('/') {
        control
    } else {
        format!("/{control}")
    };
    Some(Upnp {
        addr,
        hostport: hostport.to_string(),
        control,
        service,
    })
}

fn upnp_map(me: Ipv4Addr, port: u16, lifetime: u32) -> Option<Mapping> {
    let u = upnp()?;
    let add = u.soap(
        "AddPortMapping",
        &format!(
            "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>{port}</NewInternalPort><NewInternalClient>{me}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>saymore-hub</NewPortMappingDescription><NewLeaseDuration>{lifetime}</NewLeaseDuration>"
        ),
    )?;
    if !ok(&add) {
        return None;
    }
    let ext = u.soap("GetExternalIPAddress", "").and_then(|r| {
        between(&r, "<NewExternalIPAddress>", "</NewExternalIPAddress>")
            .and_then(|v| v.trim().parse().ok())
    });
    Some(Mapping {
        method: "UPnP-IGD",
        external: ext,
    })
}

fn upnp_unmap(port: u16) -> bool {
    upnp()
        .and_then(|u| {
            u.soap(
                "DeletePortMapping",
                &format!(
                    "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>UDP</NewProtocol>"
                ),
            )
        })
        .is_some_and(|r| ok(&r))
}

/// Tries every router protocol in turn.
pub fn map_port(port: u16, nonce: &[u8; 12]) -> Option<Mapping> {
    let gw = gateway()?;
    let Some(IpAddr::V4(me)) = local_addr_towards(gw.into()) else {
        return None;
    };
    pcp_map(gw, me, port, LIFETIME_S, nonce)
        .or_else(|| natpmp_map(gw, port, LIFETIME_S))
        .or_else(|| upnp_map(me, port, LIFETIME_S))
}

/// Asks the router to delete the hub's mapping with every protocol (whichever made it), and
/// returns the protocols that confirmed. Routers that know no mapping for the port also confirm.
pub fn unmap_port(port: u16, nonce: &[u8; 12]) -> Vec<&'static str> {
    let Some(gw) = gateway() else {
        return Vec::new();
    };
    let Some(IpAddr::V4(me)) = local_addr_towards(gw.into()) else {
        return Vec::new();
    };
    let mut done = Vec::new();
    if pcp_map(gw, me, port, 0, nonce).is_some() {
        done.push("PCP");
    }
    if natpmp_map(gw, port, 0).is_some() {
        done.push("NAT-PMP");
    }
    if upnp_unmap(port) {
        done.push("UPnP-IGD");
    }
    done
}

/// Whether an address is public (routable on the internet).
pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_unspecified()
                || a.octets()[0] == 100 && (a.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(a) => {
            !(a.is_loopback()
                || a.is_unspecified()
                || (a.segments()[0] & 0xffc0) == 0xfe80
                || (a.segments()[0] & 0xfe00) == 0xfc00)
        }
    }
}

/// The hub's addresses, most useful first: public IPv4 (from the router mapping or configured),
/// global IPv6, then LAN IPv4 (for the owner's devices at home). Loopback is never listed:
/// Firefox won't connect to it.
pub fn addresses(mapping: Option<&Mapping>, manual: &[IpAddr]) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = manual.to_vec();
    if let Some(Some(ext)) = mapping.map(|m| m.external) {
        out.push(ext.into());
    }
    for a in global_ipv6() {
        out.push(a.into());
    }
    if let Some(gw) = gateway()
        && let Some(lan) = local_addr_towards(gw.into())
    {
        out.push(lan);
    }
    let mut seen = vec![];
    out.retain(|a| {
        !a.is_loopback() && !seen.contains(a) && {
            seen.push(*a);
            true
        }
    });
    out.truncate(8);
    out
}

/// Reads one header-terminated line block; used by tests of the HTTP helper.
#[allow(dead_code)]
fn read_headers(s: impl Read) -> Vec<String> {
    BufReader::new(s)
        .lines()
        .map_while(Result::ok)
        .take_while(|l| !l.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ranges() {
        assert!(!is_public(&"192.168.1.5".parse().unwrap()));
        assert!(!is_public(&"100.64.0.1".parse().unwrap()));
        assert!(is_public(&"203.0.113.7".parse().unwrap()));
        assert!(!is_public(&"fd00::1".parse().unwrap()));
        assert!(is_public(&"2a01:4f9::1".parse().unwrap()));
    }

    #[test]
    fn between_extracts() {
        assert_eq!(between("<a>x</a>", "<a>", "</a>"), Some("x"));
    }
}
