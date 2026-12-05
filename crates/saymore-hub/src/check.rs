// SPDX-License-Identifier: AGPL-3.0-only
//! `saymore-hub check`: the setup checks (D39). Each failure names the gap in this computer's
//! environment; the installer stops at the first one and removes what it installed.
//!
//! 1. A stable global IPv6 address and a default IPv6 route.
//! 2. A UDP port from 5051–5060 free on those addresses (the installer passes the one it
//!    picked, from `saymore-hub port`, with `--port`).
//! 3. (The installer opens the port in the machine's own firewall.)
//! 4. With `--probe`: packets from the internet arrive. saymore.fyi's generic probe sends one
//!    datagram carrying a random nonce to the address and port; nothing is stored there.

use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::identity::random;
use crate::net;

const PROBE_URL: &str = "https://saymore.fyi/probe";

pub fn run(args: &[String]) -> Result<(), String> {
    let probe = args.iter().any(|a| a == "--probe");
    let port: u16 = match args.iter().position(|a| a == "--port") {
        Some(i) => args
            .get(i + 1)
            .and_then(|p| p.parse().ok())
            .ok_or("--port needs a number")?,
        None => 0,
    };
    // 1. Address and route.
    let addrs = net::announce();
    if addrs.is_empty() {
        return Err(gap(
            "This computer has no public IPv6 address.",
            "A hub is reached only over IPv6, at a stable public address (not a temporary one). Your internet provider and router have to give this computer IPv6.",
        ));
    }
    if !net::has_default_route() {
        return Err(gap(
            "This computer has no IPv6 route to the internet.",
            "It has a public IPv6 address but no default IPv6 route. Check the router's IPv6 settings.",
        ));
    }
    println!("ok  public IPv6 address: {}", list(&addrs));
    // 2. The port.
    let first = *net::PORTS.start();
    let last = *net::PORTS.end();
    let port = if port == 0 {
        net::free_port(&addrs).ok_or_else(|| {
            gap(
                &format!("UDP ports {first}–{last} are all in use by other programs."),
                &format!("A hub needs one of them to itself. Find the programs with: ss -ulpn 'sport >= :{first} and sport <= :{last}'"),
            )
        })?
    } else {
        port
    };
    let mut sockets = vec![];
    for a in &addrs {
        match UdpSocket::bind(SocketAddr::new(IpAddr::V6(*a), port)) {
            Ok(s) => sockets.push((*a, s)),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                return Err(gap(
                    &format!("UDP port {port} is in use by another program."),
                    &format!(
                        "A hub needs UDP port {port} to itself. Find the program with: ss -ulpn 'sport = :{port}'"
                    ),
                ));
            }
            Err(e) => {
                return Err(format!(
                    "can't use UDP port {port} on {a}: {e}"
                ));
            }
        }
    }
    println!("ok  UDP port {port} is free");
    if !probe {
        return Ok(());
    }
    // 4. From the internet.
    let url = std::env::var("SAYMORE_PROBE_URL").unwrap_or_else(|_| PROBE_URL.into());
    for (a, sock) in &sockets {
        if probe_one(&url, *a, port, sock)? {
            println!("ok  packets from the internet arrive at [{a}]:{port}");
            return Ok(());
        }
    }
    Err(gap(
        &format!("Packets from the internet don't arrive at UDP port {port}."),
        &format!(
            "A test packet sent to [{}]:{port} never arrived. Allow incoming UDP port {port} to this computer in your router's IPv6 firewall (or in your cloud provider's firewall), then run the installer again.",
            addrs[0]
        ),
    ))
}

fn list(a: &[Ipv6Addr]) -> String {
    a.iter()
        .map(|x| x.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn gap(what: &str, how: &str) -> String {
    format!("{what}\n{how}")
}

/// Asks the probe service to send a nonce to (addr, port) and waits for it on `sock`.
fn probe_one(url: &str, addr: Ipv6Addr, port: u16, sock: &UdpSocket) -> Result<bool, String> {
    let nonce: String = random::<16>().iter().map(|b| format!("{b:02x}")).collect();
    let req = format!("{url}?addr={addr}&port={port}&nonce={nonce}");
    let out = Command::new("curl")
        .args([
            "-6",
            "-fsS",
            "--proto",
            "=https,http",
            "--max-time",
            "15",
            &req,
        ])
        .output()
        .map_err(|e| format!("curl is needed for the reachability test: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "saymore.fyi couldn't run the reachability test over IPv6: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let want = format!("saymore-probe/1 {nonce}");
    let until = Instant::now() + Duration::from_secs(6);
    let mut buf = [0u8; 128];
    sock.set_read_timeout(Some(Duration::from_millis(250))).ok();
    while Instant::now() < until {
        if let Ok((n, _)) = sock.recv_from(&mut buf)
            && &buf[..n] == want.as_bytes()
        {
            return Ok(true);
        }
    }
    Ok(false)
}
