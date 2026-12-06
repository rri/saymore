// SPDX-License-Identifier: AGPL-3.0-only
//! Web Push (RFC 8030, round 7): waking a device that isn't open through its push service, for a
//! message, a call or an approval. The payload is encrypted for the subscription (RFC 8291,
//! aes128gcm); the request is signed with the device's own VAPID key (RFC 8292), which the device
//! handed to its own hubs so any of them can push. Requests go out from one worker thread over
//! HTTPS; a service that answers 404 or 410 has dropped the subscription, and so does the hub.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce};
use hkdf::Hkdf;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use sha2::Sha256;

use saymore_core::crypto::Key;

use crate::store::Store;

/// A device's subscription, as its own hubs hold it.
#[derive(Clone, Debug)]
pub struct Sub {
    pub device: Key,
    pub endpoint: String,
    /// The browser's P-256 key (65 bytes, uncompressed) and auth secret (16 bytes).
    pub p256dh: Vec<u8>,
    pub auth: Vec<u8>,
    /// The device's VAPID private key (32 bytes).
    pub vapid: Vec<u8>,
}

/// How soon and how long: a call rings now or never; a message can wait a day.
#[derive(Clone, Copy)]
pub enum Urgency {
    Call,
    Normal,
}

/// The largest payload sent as it is (push services take 4096 bytes of record; RFC 8291 adds
/// 103 to the plaintext).
pub const MAX_PAYLOAD: usize = 3800;

pub fn b64url(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    s
}

fn hkdf_expand(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, out)
        .expect("short output");
}

/// RFC 8291: `payload` encrypted for the subscription, with the sender's one-time key `eph`
/// (32 bytes) and `salt`. Returns the aes128gcm body.
pub fn encrypt(
    p256dh: &[u8],
    auth: &[u8],
    payload: &[u8],
    eph: &[u8; 32],
    salt: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let ua = PublicKey::from_sec1_bytes(p256dh).map_err(|_| "bad p256dh")?;
    let as_secret = SecretKey::from_slice(eph).map_err(|_| "bad key")?;
    let as_public = as_secret.public_key().as_affine().to_sec1_point(false);
    let as_pub = as_public.as_bytes();
    let shared = p256::ecdh::diffie_hellman(as_secret.to_nonzero_scalar(), ua.as_affine());
    let mut key_info = b"WebPush: info\0".to_vec();
    key_info.extend_from_slice(p256dh);
    key_info.extend_from_slice(as_pub);
    let mut ikm = [0u8; 32];
    hkdf_expand(auth, shared.raw_secret_bytes(), &key_info, &mut ikm);
    let mut cek = [0u8; 16];
    let mut nonce = [0u8; 12];
    hkdf_expand(salt, &ikm, b"Content-Encoding: aes128gcm\0", &mut cek);
    hkdf_expand(salt, &ikm, b"Content-Encoding: nonce\0", &mut nonce);
    let mut plain = payload.to_vec();
    plain.push(2); // the last (and only) record
    let ct = Aes128Gcm::new_from_slice(&cek)
        .map_err(|_| "key")?
        .encrypt(&Nonce::<Aes128Gcm>::from(nonce), plain.as_slice())
        .map_err(|_| "encrypt")?;
    let mut body = Vec::with_capacity(16 + 4 + 1 + 65 + ct.len());
    body.extend_from_slice(salt);
    body.extend_from_slice(&4096u32.to_be_bytes());
    body.push(as_pub.len() as u8);
    body.extend_from_slice(as_pub);
    body.extend_from_slice(&ct);
    Ok(body)
}

/// RFC 8292: the Authorization header for `endpoint`, signed with the device's VAPID key.
pub fn vapid(vapid: &[u8], endpoint: &str, subject: &str, now_s: u64) -> Result<String, String> {
    let key = SigningKey::from_slice(vapid).map_err(|_| "bad vapid key")?;
    let public = key.verifying_key().as_affine().to_sec1_point(false);
    let aud = origin(endpoint).ok_or("bad endpoint")?;
    let header = b64url(br#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = b64url(
        format!(
            r#"{{"aud":"{aud}","exp":{},"sub":"{subject}"}}"#,
            now_s + 12 * 3600
        )
        .as_bytes(),
    );
    let input = format!("{header}.{claims}");
    let sig: Signature = key.sign(input.as_bytes());
    Ok(format!(
        "vapid t={input}.{}, k={}",
        b64url(&sig.to_bytes()),
        b64url(public.as_bytes())
    ))
}

/// `scheme://host[:port]` of a URL.
fn origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split('/').next()?;
    Some(format!("{scheme}://{host}"))
}

struct Job {
    sub: Sub,
    payload: Vec<u8>,
    urgency: Urgency,
    topic: Option<String>,
}

/// Sends pushes from a worker thread. Each hub has one.
pub struct Pusher {
    tx: Sender<Job>,
}

impl Pusher {
    /// `dir`: the hub's data directory (the worker drops gone subscriptions there).
    pub fn start(dir: PathBuf, subject: String) -> Pusher {
        let (tx, rx) = channel::<Job>();
        std::thread::spawn(move || {
            let store = Store::open(&dir).ok();
            for job in rx {
                match send(&job, &subject) {
                    Ok(404 | 410) => {
                        if let Some(s) = &store {
                            let _ = s.drop_push_sub(&job.sub.device);
                        }
                    }
                    Ok(code) if !(200..300).contains(&code) => eprintln!(
                        "push: {code} from {}",
                        origin(&job.sub.endpoint).unwrap_or_default()
                    ),
                    Ok(_) => {}
                    Err(e) => eprintln!("push: {e}"),
                }
            }
        });
        Pusher { tx }
    }

    /// Queues a push; `topic` replaces an undelivered push with the same topic.
    pub fn push(&self, sub: Sub, payload: Vec<u8>, urgency: Urgency, topic: Option<String>) {
        let _ = self.tx.send(Job {
            sub,
            payload,
            urgency,
            topic,
        });
    }
}

fn send(job: &Job, subject: &str) -> Result<u16, String> {
    let eph: [u8; 32] = crate::identity::random();
    let salt: [u8; 16] = crate::identity::random();
    let body = encrypt(&job.sub.p256dh, &job.sub.auth, &job.payload, &eph, &salt)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let auth = vapid(&job.sub.vapid, &job.sub.endpoint, subject, now)?;
    let (ttl, urgency) = match job.urgency {
        Urgency::Call => ("60", "high"),
        Urgency::Normal => ("86400", "normal"),
    };
    let mut headers = vec![
        ("Authorization", auth),
        ("TTL", ttl.into()),
        ("Urgency", urgency.into()),
        ("Content-Encoding", "aes128gcm".into()),
        ("Content-Type", "application/octet-stream".into()),
    ];
    if let Some(t) = &job.topic {
        headers.push(("Topic", t.clone()));
    }
    post(&job.sub.endpoint, &headers, &body)
}

fn tls() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            // ring builds anywhere the hub does (static musl, no C toolchain beyond cc); rustls
            // now prefers aws-lc-rs for post-quantum key exchange, which push requests don't need.
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            Arc::new(
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .expect("TLS versions")
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )
        })
        .clone()
}

/// An HTTP/1.1 POST; returns the status code. HTTPS, or plain HTTP to this machine (tests).
fn post(url: &str, headers: &[(&str, String)], body: &[u8]) -> Result<u16, String> {
    let (scheme, rest) = url.split_once("://").ok_or("bad endpoint")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let tls_on = match scheme {
        "https" => true,
        "http" => false,
        _ => return Err("bad endpoint".into()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || authority.starts_with('[') => (
            h.trim_matches(['[', ']']),
            p.parse::<u16>().map_err(|_| "bad port")?,
        ),
        _ => (
            authority.trim_matches(['[', ']']),
            if tls_on { 443 } else { 80 },
        ),
    };
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("no address")?;
    if !tls_on && !addr.ip().is_loopback() {
        return Err("push endpoints must use HTTPS".into());
    }
    let tcp =
        TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(Duration::from_secs(15))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(15))).ok();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut out = req.into_bytes();
    out.extend_from_slice(body);
    let mut head = [0u8; 64];
    let n = if tls_on {
        let name =
            rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|_| "bad host")?;
        let conn = rustls::ClientConnection::new(tls(), name).map_err(|e| e.to_string())?;
        let mut s = rustls::StreamOwned::new(conn, tcp);
        s.write_all(&out).map_err(|e| e.to_string())?;
        s.read(&mut head).map_err(|e| e.to_string())?
    } else {
        let mut s = tcp;
        s.write_all(&out).map_err(|e| e.to_string())?;
        s.read(&mut head).map_err(|e| e.to_string())?
    };
    let line = String::from_utf8_lossy(&head[..n]);
    line.split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("bad response: {line}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unb64(s: &str) -> Vec<u8> {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = Vec::new();
        let (mut acc, mut bits) = (0u32, 0);
        for c in s.bytes() {
            acc = (acc << 6) | A.iter().position(|&x| x == c).unwrap() as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        out
    }

    /// RFC 8291 Appendix A: the worked example, byte for byte.
    #[test]
    fn encrypts_as_rfc_8291_appendix_a() {
        let ua_public = unb64(
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        );
        let auth = unb64("BTBZMqHH6r4Tts7J_aSIgg");
        let as_private: [u8; 32] = unb64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")
            .try_into()
            .unwrap();
        let salt: [u8; 16] = unb64("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap();
        let body = encrypt(
            &ua_public,
            &auth,
            b"When I grow up, I want to be a watermelon",
            &as_private,
            &salt,
        )
        .unwrap();
        assert_eq!(
            b64url(&body),
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
        );
    }

    #[test]
    fn vapid_header_verifies() {
        use p256::ecdsa::signature::Verifier;
        let k = [7u8; 32];
        let h = vapid(
            &k,
            "https://push.example.net/send/abc",
            "https://saymore.fyi/",
            1_000_000,
        )
        .unwrap();
        let t = h
            .strip_prefix("vapid t=")
            .unwrap()
            .split(", k=")
            .next()
            .unwrap();
        let (input, sig) = t.rsplit_once('.').unwrap();
        let claims = String::from_utf8(unb64(input.split('.').nth(1).unwrap())).unwrap();
        assert!(
            claims.contains(r#""aud":"https://push.example.net""#),
            "{claims}"
        );
        let key = SigningKey::from_slice(&k).unwrap();
        let sig = Signature::from_slice(&unb64(sig)).unwrap();
        assert!(key.verifying_key().verify(input.as_bytes(), &sig).is_ok());
    }
}
