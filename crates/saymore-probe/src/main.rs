// SPDX-License-Identifier: AGPL-3.0-only
//! `saymore-probe`: a generic UDP reachability probe, served at https://saymore.fyi/probe behind Caddy.
//!
//!   GET /probe?addr=IPV6&port=N&nonce=HEX32
//!
//! sends the datagram `saymore-probe/1 NONCE` to [addr]:port three times, 300 ms apart, and answers
//! 204. It is generic: it knows nothing about hubs or apps, writes no logs and stores nothing.
//! To keep it from being aimed at other people's machines, it only probes addresses in the
//! requester's own /64 (the requester's address comes from Caddy's X-Forwarded-For), and it
//! answers at most a few requests per /64 per minute (an in-memory counter, cleared every
//! minute).
//!
//!   saymore-probe [LISTEN] [--stun ADDR]     LISTEN default 127.0.0.1:8471
//!
//! With `--stun ADDR` (saymore.fyi: `[::]:3478`) it also answers STUN binding requests there,
//! for calls between devices behind IPv4 routers (`stun`, round 9).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod stun;

const PER_MINUTE: u32 = 6;

struct Limits {
    window: Instant,
    counts: HashMap<u64, u32>,
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut listen = "127.0.0.1:8471".to_string();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--stun" {
            let at = args
                .get(i + 1)
                .cloned()
                .unwrap_or_else(|| "[::]:3478".into());
            std::thread::spawn(move || stun::serve(&at));
            i += 2;
        } else {
            listen = args[i].clone();
            i += 1;
        }
    }
    let server = TcpListener::bind(&listen).unwrap_or_else(|e| {
        eprintln!("saymore-probe: can't listen on {listen}: {e}");
        std::process::exit(1);
    });
    let udp = Arc::new(UdpSocket::bind("[::]:0").expect("an IPv6 UDP socket"));
    let limits = Arc::new(Mutex::new(Limits {
        window: Instant::now(),
        counts: HashMap::new(),
    }));
    for conn in server.incoming().flatten() {
        let (udp, limits) = (udp.clone(), limits.clone());
        std::thread::spawn(move || {
            let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
            let status = handle(&conn, &udp, &limits);
            let _ = (&conn).write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n").as_bytes());
        });
    }
}

/// The network prefix (/64) an address belongs to.
fn net64(a: &Ipv6Addr) -> u64 {
    (u128::from(*a) >> 64) as u64
}

fn handle(conn: &TcpStream, udp: &UdpSocket, limits: &Mutex<Limits>) -> &'static str {
    let mut lines = BufReader::new(conn).lines();
    let Some(Ok(first)) = lines.next() else {
        return "400 Bad Request";
    };
    let mut from: Option<IpAddr> = None;
    for line in lines {
        let Ok(line) = line else { break };
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("x-forwarded-for")
        {
            // Caddy sets this to the client's address; the last entry is the one it saw.
            from = v.split(',').next_back().and_then(|x| x.trim().parse().ok());
        }
    }
    let Some(req) = parse(&first) else {
        return "400 Bad Request";
    };
    let Some(IpAddr::V6(from)) = from else {
        return "403 Forbidden";
    };
    if net64(&from) != net64(&req.addr) || (req.addr.segments()[0] & 0xe000) != 0x2000 {
        return "403 Forbidden";
    }
    {
        let mut l = limits.lock().unwrap();
        if l.window.elapsed() > Duration::from_secs(60) {
            l.window = Instant::now();
            l.counts.clear();
        }
        let n = l.counts.entry(net64(&from)).or_default();
        *n += 1;
        if *n > PER_MINUTE {
            return "429 Too Many Requests";
        }
    }
    let msg = format!("saymore-probe/1 {}", req.nonce);
    let to = SocketAddr::new(IpAddr::V6(req.addr), req.port);
    for i in 0..3 {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(300));
        }
        let _ = udp.send_to(msg.as_bytes(), to);
    }
    "204 No Content"
}

#[derive(Debug, PartialEq)]
struct Probe {
    addr: Ipv6Addr,
    port: u16,
    nonce: String,
}

/// Parses `GET /probe?addr=…&port=…&nonce=… HTTP/1.1`.
fn parse(line: &str) -> Option<Probe> {
    let mut parts = line.split(' ');
    if parts.next()? != "GET" {
        return None;
    }
    let query = parts.next()?.strip_prefix("/probe?")?;
    let (mut addr, mut port, mut nonce) = (None, None, None);
    for kv in query.split('&') {
        let (k, v) = kv.split_once('=')?;
        match k {
            "addr" => addr = v.replace("%3A", ":").replace("%3a", ":").parse().ok(),
            "port" => port = v.parse::<u16>().ok().filter(|p| *p != 0),
            "nonce" if v.len() == 32 && v.bytes().all(|b| b.is_ascii_hexdigit()) => {
                nonce = Some(v.to_string())
            }
            _ => return None,
        }
    }
    Some(Probe {
        addr: addr?,
        port: port?,
        nonce: nonce?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_well_formed_requests() {
        let p = parse(
            "GET /probe?addr=2605:a601::2&port=443&nonce=00112233445566778899aabbccddeeff HTTP/1.1",
        )
        .unwrap();
        assert_eq!(p.addr, "2605:a601::2".parse::<Ipv6Addr>().unwrap());
        assert_eq!(p.port, 443);
        for bad in [
            "POST /probe?addr=2605:a601::2&port=443&nonce=00112233445566778899aabbccddeeff HTTP/1.1",
            "GET /probe?addr=2605:a601::2&port=0&nonce=00112233445566778899aabbccddeeff HTTP/1.1",
            "GET /probe?addr=2605:a601::2&port=443&nonce=xyz HTTP/1.1",
            "GET /probe?addr=1.2.3.4&port=443&nonce=00112233445566778899aabbccddeeff HTTP/1.1",
            "GET /probe?addr=2605:a601::2&port=443&nonce=00112233445566778899aabbccddeeff&extra=1 HTTP/1.1",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn same_network_only() {
        let a: Ipv6Addr = "2605:a601:aa86:2900::2".parse().unwrap();
        let b: Ipv6Addr = "2605:a601:aa86:2900:5a42:6a72:cea1:b4aa".parse().unwrap();
        let c: Ipv6Addr = "2605:a601:aa86:2901::2".parse().unwrap();
        assert_eq!(net64(&a), net64(&b));
        assert_ne!(net64(&a), net64(&c));
    }
}
