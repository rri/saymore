// SPDX-License-Identifier: AGPL-3.0-only
//! Verified updates (D19, D29). The systemd timer runs `saymore-hub update` daily. It fetches the
//! release manifest, checks its signature against the release key built into this binary, and
//! installs a newer hub binary only if its BLAKE3 hash matches the manifest.
//!
//! Downloads use the system's `curl`, so the hub itself carries no TLS stack.

use std::path::{Path, PathBuf};
use std::process::Command;

use saymore_core::crypto::{blake3, verify};

pub const TAG_RELEASE: &str = "saymore/release/1";
/// The release signing key's public half (hex), from `release.pub` at the repository root.
const RELEASE_KEY_HEX: &str = include_str!("../../../release.pub");

pub struct Manifest {
    pub version: String,
    pub files: Vec<(String, [u8; 32], u64)>,
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Parses and verifies a manifest: lines of `key value…`, the last being `sig HEX` over all
/// bytes before it.
pub fn parse(text: &str, key: &[u8; 32]) -> Result<Manifest, String> {
    let at = text
        .rfind("\nsig ")
        .ok_or("the release manifest isn't signed")?
        + 1;
    let (body, sig_line) = text.split_at(at);
    let sig: [u8; 64] =
        unhex(sig_line.trim_start_matches("sig ").trim()).ok_or("bad signature encoding")?;
    if !verify(key, TAG_RELEASE, body.as_bytes(), &sig) {
        return Err("the release manifest's signature doesn't match the release key".into());
    }
    let mut lines = body.lines();
    if lines.next() != Some("saymore-release 1") {
        return Err("unknown manifest format".into());
    }
    let mut m = Manifest {
        version: String::new(),
        files: vec![],
    };
    for l in lines {
        let f: Vec<&str> = l.split(' ').collect();
        match f.as_slice() {
            ["version", v] => m.version = v.to_string(),
            ["file", name, h, size] => m.files.push((
                name.to_string(),
                unhex(h).ok_or("bad hash")?,
                size.parse().map_err(|_| "bad size")?,
            )),
            _ => {}
        }
    }
    Ok(m)
}

/// Whether the release (`version`, binary `hash`) should replace this build (`current`, its own
/// binary's hash `mine`): a different build, unless it's an older version.
fn wanted(current: &str, mine: Option<&[u8; 32]>, version: &str, hash: &[u8; 32]) -> bool {
    mine != Some(hash) && !newer(current, version)
}

fn newer(a: &str, b: &str) -> bool {
    let p = |s: &str| {
        s.split('.')
            .map(|x| x.parse::<u64>().unwrap_or(0))
            .collect::<Vec<_>>()
    };
    p(a) > p(b)
}

fn fetch(url: &str, to: &Path) -> Result<(), String> {
    let st = Command::new("curl")
        .args(["-fsSL", "--proto", "=https", "--max-time", "300", "-o"])
        .arg(to)
        .arg(url)
        .status()
        .map_err(|e| format!("couldn't run curl: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("download failed: {url}"))
    }
}

/// Settings the updater needs, mirrored by the hub into `update.conf`. The updater runs as root
/// and never opens the hub's database, so it can't leave root-owned database files behind.
fn conf(dir: &Path) -> std::collections::HashMap<String, String> {
    std::fs::read_to_string(dir.join("update.conf"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            l.split_once('=')
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

pub fn write_conf(dir: &Path, store: &crate::store::Store) {
    let text = format!(
        "auto_update={}\napp_url={}\n",
        store.setting("auto_update").unwrap_or_else(|| "on".into()),
        store
            .setting("app_url")
            .unwrap_or_else(|| "https://saymore.fyi/".into())
    );
    let _ = std::fs::write(dir.join("update.conf"), text);
}

fn record(dir: &Path, what: &str) {
    let _ = std::fs::write(
        dir.join("last-update"),
        format!("{} {what}\n", crate::hub::now_ms()),
    );
}

pub fn last(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("last-update"))
        .unwrap_or_default()
        .trim()
        .to_string()
}

pub fn run(check_only: bool) -> Result<(), String> {
    let dir = crate::identity::data_dir();
    let conf = conf(&dir);
    if !check_only
        && conf.get("auto_update").map(String::as_str) == Some("off")
        && std::env::var_os("SAYMORE_UPDATE_FORCE").is_none()
    {
        println!("automatic updates are off (saymore-hub set auto_update on)");
        return Ok(());
    }
    let key: [u8; 32] = unhex(RELEASE_KEY_HEX.trim()).ok_or("this build has no release key")?;
    let base = conf
        .get("app_url")
        .cloned()
        .unwrap_or_else(|| "https://saymore.fyi/".into());
    let tmp = dir.join("update");
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    let mpath = tmp.join("manifest");
    fetch(&format!("{base}releases/manifest"), &mpath)?;
    let text = std::fs::read_to_string(&mpath).map_err(|e| e.to_string())?;
    let m = parse(&text, &key)?;
    let current = env!("CARGO_PKG_VERSION");
    let arch = std::env::consts::ARCH;
    let name = format!("hub/saymore-hub-{arch}");
    let (_, hash, size) = m
        .files
        .iter()
        .find(|f| f.0 == name)
        .ok_or(format!("release {} has no {name}", m.version))?;
    // Up to date means this very build: a release may keep its version number and still change
    // the binary. Never go back to an older version.
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let mine = std::fs::read(&me).map(|b| blake3(&b)).ok();
    if !wanted(current, mine.as_ref(), &m.version, hash) {
        println!("up to date ({current})");
        record(&dir, &format!("checked {current}"));
        return Ok(());
    }
    if check_only {
        println!(
            "update available: {current} → {} (build {})",
            m.version,
            &crate::store::hex(hash)[..12]
        );
        return Ok(());
    }
    let new = tmp.join("saymore-hub.new");
    fetch(&format!("{base}releases/{}/{name}", m.version), &new)?;
    let bytes = std::fs::read(&new).map_err(|e| e.to_string())?;
    if bytes.len() as u64 != *size || blake3(&bytes) != *hash {
        let _ = std::fs::remove_file(&new);
        return Err(
            "the downloaded binary doesn't match the signed manifest; nothing changed".into(),
        );
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    let ok = Command::new(&new)
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        return Err("the new binary doesn't run here; nothing changed".into());
    }
    let me: PathBuf = me;
    let _ = std::fs::copy(&me, me.with_extension("prev"));
    // Same filesystem rename, so the swap is atomic.
    let staged = me.with_extension("new");
    std::fs::copy(&new, &staged).map_err(|e| format!("{}: {e}", staged.display()))?;
    std::fs::rename(&staged, &me).map_err(|e| format!("{}: {e}", me.display()))?;
    record(&dir, &format!("installed {}", m.version));
    println!("installed {} (was {current}); restarting", m.version);
    let _ = Command::new("systemctl")
        .args(["try-restart", "saymore-hub.service"])
        .status();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn a_new_build_of_the_same_version_is_installed() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert!(!wanted("0.2.0", Some(&a), "0.2.0", &a), "the same build");
        assert!(
            wanted("0.2.0", Some(&a), "0.2.0", &b),
            "same version, new build"
        );
        assert!(wanted("0.2.0", Some(&a), "0.3.0", &b), "a newer version");
        assert!(
            !wanted("0.3.0", Some(&a), "0.2.0", &b),
            "never back to an older version"
        );
        assert!(
            wanted("0.2.0", None, "0.2.0", &b),
            "its own binary unreadable: take the release"
        );
    }

    #[test]
    fn manifest_signature_is_enforced() {
        let sk = SigningKey::from_bytes(&[3; 32]);
        let key = sk.verifying_key().to_bytes();
        let body = format!(
            "saymore-release 1\nversion 9.9.9\nfile hub/saymore-hub-x86_64 {} 12\n",
            "ab".repeat(32)
        );
        let sig = sk
            .sign(&saymore_core::crypto::signing_input(
                TAG_RELEASE,
                body.as_bytes(),
            ))
            .to_bytes();
        let text = format!("{body}sig {}\n", crate::store::hex(&sig));
        let m = parse(&text, &key).unwrap();
        assert_eq!(m.version, "9.9.9");
        assert_eq!(m.files.len(), 1);
        assert!(parse(&text.replace("9.9.9", "9.9.8"), &key).is_err());
        assert!(newer("0.10.0", "0.9.9") && !newer("0.2.0", "0.2.0"));
    }
}
