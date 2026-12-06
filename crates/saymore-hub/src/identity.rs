// SPDX-License-Identifier: AGPL-3.0-only
//! The hub's persistent identity: its signing key, DTLS certificate, sticky UDP port and ICE
//! credentials. All are created once by `saymore-hub init` and reused on every start, so tickets
//! held by devices stay valid across restarts (docs/PLAN.md §6.3).

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use saymore_core::crypto::Key;
use str0m::Rtc;
use str0m::config::DtlsCert;

use crate::store::Store;

pub struct Identity {
    pub seed: [u8; 32],
    pub key: Key,
    pub cert: DtlsCert,
    pub fp: [u8; 32],
    pub port: u16,
    pub ufrag: String,
    pub pwd: String,
}

pub fn data_dir() -> PathBuf {
    std::env::var_os("SAYMORE_HUB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/saymore-hub"))
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the OS random number generator");
    b
}

/// Random ICE-safe text (letters and digits).
pub fn random_ice(len: usize) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(len);
    for b in random::<64>().iter().take(len) {
        out.push(A[*b as usize % A.len()] as char);
    }
    out
}

fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path)
        .map_err(|e| format!("{}: {e} (run `saymore-hub init` first)", path.display()))
}

/// The SHA-256 fingerprint of a DTLS certificate, as WebRTC announces it.
pub fn fingerprint(cert: &DtlsCert) -> [u8; 32] {
    let mut rtc = Rtc::builder()
        .set_dtls_cert(cert.clone())
        .build(Instant::now());
    let fp = rtc.direct_api().local_dtls_fingerprint().clone();
    fp.bytes
        .as_slice()
        .try_into()
        .expect("a sha-256 fingerprint")
}

/// Creates the identity. Refuses to overwrite one unless `fresh` (a new hub, `init --new`).
pub fn init(dir: &Path, store: &Store, port: Option<u16>, fresh: bool) -> Result<Identity, String> {
    let keyfile = dir.join("hub.key");
    if keyfile.exists() {
        if !fresh {
            return Err(format!(
                "{} exists: this hub is already initialized (use `init --new` for a new hub)",
                keyfile.display()
            ));
        }
        for f in ["hub.key", "dtls.cert", "dtls.key"] {
            let _ = std::fs::rename(dir.join(f), dir.join(format!("{f}.old")));
        }
        // A new hub has a new key, so it is not in any pool until paired again.
        let _ = store.db.execute(
            "DELETE FROM settings WHERE k IN ('owner_pool','pairing_pool')",
            [],
        );
    }
    let seed = random::<32>();
    let cert = str0m::crypto::from_feature_flags()
        .dtls_provider
        .generate_certificate()
        .ok_or("couldn't make a DTLS certificate")?;
    write_private(&keyfile, &seed)?;
    write_private(&dir.join("dtls.cert"), &cert.certificate)?;
    write_private(&dir.join("dtls.key"), &cert.private_key)?;
    let port = match port {
        Some(p) => p,
        None => 20000 + (u16::from_be_bytes(random::<2>()) % 40000),
    };
    store.set_setting("port", &port.to_string())?;
    store.set_setting("ufrag", &random_ice(16))?;
    store.set_setting("pwd", &random_ice(32))?;
    load(dir, store)
}

pub fn load(dir: &Path, store: &Store) -> Result<Identity, String> {
    let seed: [u8; 32] = read(&dir.join("hub.key"))?
        .try_into()
        .map_err(|_| "hub.key is damaged")?;
    let cert = DtlsCert {
        certificate: read(&dir.join("dtls.cert"))?,
        private_key: read(&dir.join("dtls.key"))?,
    };
    let port = store
        .setting("port")
        .and_then(|p| p.parse().ok())
        .ok_or("no port configured (run `saymore-hub init`)")?;
    let ufrag = store
        .setting("ufrag")
        .ok_or("no ICE credentials (run `saymore-hub init`)")?;
    let pwd = store
        .setting("pwd")
        .ok_or("no ICE credentials (run `saymore-hub init`)")?;
    let fp = fingerprint(&cert);
    Ok(Identity {
        key: saymore_core::crypto::public_key(&seed),
        seed,
        cert,
        fp,
        port,
        ufrag,
        pwd,
    })
}
