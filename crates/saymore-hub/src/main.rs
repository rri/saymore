// SPDX-License-Identifier: AGPL-3.0-only
//! `saymore-hub`: the always-on Linux daemon that makes an identity pool reachable and carries its
//! conversations (docs/PLAN.md §6). Run as a systemd service; manage with the subcommands below.

mod calls;
mod check;
mod hub;
mod identity;
mod net;
mod push;
mod store;
mod update;

use std::net::IpAddr;
use std::process::ExitCode;

use saymore_core::crypto::sign;
use saymore_core::link::{Invite, InviteKind, TAG_INVITE, Ticket};

use crate::hub::{Hub, now_ms};
use crate::identity::{data_dir, random};
use crate::store::Store;

const USAGE: &str = "saymore-hub — the saymore hub daemon

Usage:
  saymore-hub check [--port P] [--probe]   Check that this computer can host a hub: a public IPv6
                                        address and route, a UDP port from 5051–5060 free, and
                                        (--probe) packets from the internet arriving (the
                                        installer runs this).
  saymore-hub port                         Print the UDP port this hub uses, or for a new hub the
                                        first one free from 5051–5060.
  saymore-hub init [--port P] [--new]      Create this hub's key and certificate, on port P (by
                                        default the first free one from 5051–5060).
                                        --new replaces an existing hub with a new one.
  saymore-hub run                          Run the hub (the systemd service does this). It listens
                                        on its UDP port at this computer's public IPv6 addresses.
  saymore-hub pair [--yes]                 Print a one-time link (and QR code) that adds this hub
                                        to your identity pool. Valid for one hour. A hub paired
                                        with another identity is unpaired first, once confirmed
                                        (--yes confirms without asking).
  saymore-hub status                       Show the hub's address, port, owner pool and storage.
  saymore-hub set KEY VALUE                Change a setting: retention_days, max_attachment_mb,
                                        upload_mbps, auto_update (on/off), app_url.
  saymore-hub update [--check]             Install the newest release verified against the signed
                                        release manifest (the update timer runs this).
  saymore-hub version

Environment:
  SAYMORE_HUB_DIR   data directory (default /var/lib/saymore-hub)

For testing only: `init --port PORT` may name a port outside 5051–5060, and `run --bind IP`
listens on the given addresses.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("init") => init(&args[1..]),
        Some("run") => run(&args[1..]),
        Some("pair") => pair(&args[1..]),
        Some("status") => status(),
        Some("set") => set(&args[1..]),
        Some("update") => update::run(args.iter().any(|a| a == "--check")),
        Some("check") => check::run(&args[1..]),
        Some("port") => port(),
        Some("version" | "--version" | "-V") => {
            println!("saymore-hub {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => {
            print!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("saymore-hub: {e}");
            ExitCode::FAILURE
        }
    }
}

fn open() -> Result<(std::path::PathBuf, Store), String> {
    let dir = data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let store = Store::open(&dir)?;
    Ok((dir, store))
}

/// The port the installer opens: the existing hub's, or the first free one for a new hub.
fn port() -> Result<(), String> {
    let dir = data_dir();
    if dir.join("hub.key").exists() {
        let (dir, store) = open()?;
        println!("{}", identity::load(&dir, &store)?.port);
    } else {
        let p = net::free_port(&net::announce())
            .ok_or("UDP ports 5051–5060 are all in use by other programs")?;
        println!("{p}");
    }
    Ok(())
}

fn init(args: &[String]) -> Result<(), String> {
    let (dir, store) = open()?;
    let port = match args.iter().position(|a| a == "--port") {
        Some(i) => Some(
            args.get(i + 1)
                .and_then(|p| p.parse().ok())
                .ok_or("--port needs a number")?,
        ),
        None => Some(
            net::free_port(&net::announce())
                .ok_or("UDP ports 5051–5060 are all in use by other programs")?,
        ),
    };
    let id = identity::init(&dir, &store, port, args.iter().any(|a| a == "--new"))?;
    println!(
        "Created hub {} on UDP port {}.",
        store::hex(&id.key),
        id.port
    );
    println!(
        "Next: start the service (systemctl enable --now saymore-hub), then run `saymore-hub pair`."
    );
    Ok(())
}

fn run(args: &[String]) -> Result<(), String> {
    let (dir, store) = open()?;
    let id = identity::load(&dir, &store)?;
    let mut bind: Vec<IpAddr> = vec![];
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--bind" {
            bind.push(
                args.get(i + 1)
                    .and_then(|a| a.parse().ok())
                    .ok_or("--bind needs an IP address")?,
            );
            i += 2;
        } else {
            return Err(format!("unknown option {}", args[i]));
        }
    }
    update::write_conf(&dir, &store);
    let mut hub = Hub::new(id, store, &bind, &dir)?;
    for a in hub.local_addrs() {
        println!("saymore-hub {} listening on {a}", env!("CARGO_PKG_VERSION"));
    }
    hub.run()
}

pub fn ticket(store: &Store, id: &identity::Identity) -> Ticket {
    let addrs = store
        .setting("addrs_current")
        .map(|s| {
            s.split(',')
                .filter_map(|a| a.parse::<IpAddr>().ok())
                .map(|ip| match ip {
                    IpAddr::V4(a) => saymore_core::link::Addr::V4(a.octets()),
                    IpAddr::V6(a) => saymore_core::link::Addr::V6(a.octets()),
                })
                .collect()
        })
        .unwrap_or_default();
    Ticket {
        hub: id.key,
        rec: saymore_core::link::HubRecord {
            addrs,
            port: id.port,
            ufrag: id.ufrag.clone(),
            pwd: id.pwd.clone(),
            fp: id.fp,
        },
    }
}

fn pair(args: &[String]) -> Result<(), String> {
    let yes = args.iter().any(|a| a == "--yes");
    let (dir, store) = open()?;
    let id = identity::load(&dir, &store)?;
    // Already paired (an identity erased, or another one taking the hub over): unpair first, once
    // the owner of this computer confirms.
    if let Some(owner) = store.setting("owner_pool") {
        println!(
            "This hub is paired with another identity ({}).",
            owner.get(..12).unwrap_or(&owner)
        );
        println!(
            "Pairing it with a new identity unpairs it from that one: the devices of that identity\n\
             and their contacts will no longer reach it through this hub."
        );
        if !yes {
            use std::io::{BufRead, IsTerminal, Write};
            if !std::io::stdin().is_terminal() {
                return Err("add --yes to unpair it and pair it again".into());
            }
            print!("Unpair it and continue? [y/N] ");
            let _ = std::io::stdout().flush();
            let mut answer = String::new();
            let _ = std::io::stdin().lock().read_line(&mut answer);
            if !matches!(answer.trim(), "y" | "Y" | "yes") {
                return Err("nothing changed".into());
            }
        }
        store
            .db
            .execute(
                "DELETE FROM settings WHERE k IN ('owner_pool','pairing_pool')",
                [],
            )
            .map_err(|e| e.to_string())?;
        println!("Unpaired.\n");
    }
    let t = ticket(&store, &id);
    if t.rec.addrs.is_empty() {
        return Err("the hub hasn't published its addresses yet; is the service running?".into());
    }
    let secret: [u8; 16] = random();
    let mut inv = Invite {
        kind: InviteKind::HubPairing,
        pool: [0; 32],
        head: [0; 32],
        secret,
        expiry: now_ms() + 3_600_000,
        tickets: vec![t],
        bound: [0; 32],
        needs_reply: false,
        signer: id.key,
        sig: [0; 64],
    };
    inv.sig = sign(&id.seed, TAG_INVITE, &inv.body());
    store.add_invite(&inv.redeem_token(), 3, inv.expiry, &[0; 32], &[])?;
    let base = store
        .setting("app_url")
        .unwrap_or_else(|| "https://saymore.fyi/".into());
    let link = format!("{base}#h={}", base64url(&inv.encode()));
    println!("Open this link in saymore on one of your devices to add this hub to your identity.");
    println!("It works once, within the next hour.\n\n{link}\n");
    if let Ok(code) =
        qrcode::QrCode::with_error_correction_level(link.as_bytes(), qrcode::EcLevel::L)
    {
        let art = code
            .render::<qrcode::render::unicode::Dense1x2>()
            .quiet_zone(true)
            .build();
        // Dark modules are drawn in the text colour: on a dark terminal they'd come out light
        // (an inverted code many scanners can't read). On a terminal, draw black on white.
        use std::io::IsTerminal;
        if std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() {
            for line in art.lines() {
                println!("\x1b[30;107m{line}\x1b[0m");
            }
        } else {
            println!("{art}");
        }
    }
    Ok(())
}

fn status() -> Result<(), String> {
    let (dir, store) = open()?;
    let id = identity::load(&dir, &store)?;
    println!("hub key        {}", store::hex(&id.key));
    println!("UDP port       {}", id.port);
    println!(
        "addresses      {}",
        store
            .setting("addrs_current")
            .unwrap_or_else(|| "(not yet known; is the service running?)".into())
    );
    println!(
        "owner pool     {}",
        store
            .setting("owner_pool")
            .unwrap_or_else(|| "(not paired; run `saymore-hub pair`)".into())
    );
    let last = store
        .setting("last_external")
        .and_then(|v| v.parse::<u64>().ok());
    println!(
        "reachable      {}",
        match last {
            Some(t) => format!(
                "confirmed {} minutes ago by a device on another network",
                (now_ms().saturating_sub(t)) / 60_000
            ),
            None => "not yet confirmed by a device on another network".into(),
        }
    );
    println!("storage        {} MB", store.usage_bytes() / 1_000_000);
    println!("version        {}", env!("CARGO_PKG_VERSION"));
    Ok(())
}

fn set(args: &[String]) -> Result<(), String> {
    let [k, v] = args else {
        return Err("usage: saymore-hub set KEY VALUE".into());
    };
    const KEYS: &[&str] = &[
        "retention_days",
        "max_attachment_mb",
        "upload_mbps",
        "auto_update",
        "app_url",
        "max_sessions",
        "guest_quota_mb",
    ];
    if !KEYS.contains(&k.as_str()) {
        return Err(format!("unknown setting {k} (one of: {})", KEYS.join(", ")));
    }
    let (dir, store) = open()?;
    store.set_setting(k, v)?;
    update::write_conf(&dir, &store);
    println!("{k} = {v} (restart the service for it to take effect)");
    Ok(())
}

pub fn base64url(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(b.len() * 4 / 3 + 3);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64url_encodes() {
        assert_eq!(super::base64url(b"hello?"), "aGVsbG8_");
        assert_eq!(super::base64url(b"ab"), "YWI");
    }
}
