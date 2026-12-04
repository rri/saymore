// SPDX-License-Identifier: AGPL-3.0-only
use std::collections::{HashMap, VecDeque};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use saymore_core::hash::blake3_hash;
use saymore_core::stun::{build_binding_response, parse_binding_request, ReflexiveAddr};

static BAKED_BUNDLE_HTML: &[u8] = include_bytes!("../../../dist/index.html");

const MAX_HTTP_HEADER_BYTES: usize = 8 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
const MAX_INBOX_ENVELOPES: usize = 256;
const MAX_PEERS: usize = 256;
const MAX_CONCURRENT_CONNS: usize = 64;
const MAX_GUEST_MAILBOXES: usize = 64;
const MAX_GUEST_QUEUE: usize = 64;
const GUEST_TTL_MS: u64 = 120_000;

struct GuestMailbox {
    pool_id: String,
    secret_hash: [u8; 32],
    last_active_ms: u64,
    inbox: VecDeque<String>,
}

#[derive(Clone, Debug)]
struct PeerDescriptor {
    instance_id: String,
    pool_id: String,
    signaling_endpoint: String,
    udp_endpoint: String,
    stun_endpoint: String,
    last_seen_ms: u64,
}

struct LocalMailbox {
    pool_id: String,
    secret_hash: Option<[u8; 32]>,
    last_active_ms: u64,
    inbox: VecDeque<String>,
}

struct DaemonState {
    ui_port: u16,
    peer_port: u16,
    stun_port: u16,
    advertise_host: String,
    local_instance_id: String,
    local_pool_id: String,
    bundle_html: Arc<Vec<u8>>,
    bundle_hash_hex: String,
    peers: Vec<PeerDescriptor>,
    local_mailboxes: HashMap<String, LocalMailbox>,
    guest_mailboxes: HashMap<String, GuestMailbox>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_millis() as u64
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

/// Depth-aware JSON string extractor that strictly reads top-level (`depth == 1`) object string fields
/// without external crates, preventing nested object or string-literal key shadowing.
fn parse_json_quoted<I: Iterator<Item = char>>(chars: &mut I) -> Option<String> {
    let mut out = String::new();
    while let Some(c) = chars.next() {
        if c == '"' {
            return Some(out);
        } else if c == '\\' {
            match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000c}'),
                'u' => {
                    let mut hex = 0u32;
                    for _ in 0..4 {
                        hex = (hex << 4) | chars.next()?.to_digit(16)?;
                    }
                    if let Some(ch) = char::from_u32(hex) {
                        out.push(ch);
                    }
                }
                other => out.push(other),
            }
        } else {
            out.push(c);
        }
    }
    None
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let mut chars = json.chars().peekable();
    let mut depth = 0usize;
    let mut expecting_key = false;

    while let Some(c) = chars.next() {
        match c {
            '{' => {
                depth += 1;
                if depth == 1 {
                    expecting_key = true;
                }
            }
            '}' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
                if depth == 0 {
                    return None;
                }
            }
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            ',' if depth == 1 => {
                expecting_key = true;
            }
            '"' => {
                let s = parse_json_quoted(&mut chars)?;
                if depth == 1 && expecting_key {
                    expecting_key = false;
                    while let Some(&ws) = chars.peek() {
                        if ws.is_ascii_whitespace() {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    if chars.next() == Some(':') {
                        while let Some(&ws) = chars.peek() {
                            if ws.is_ascii_whitespace() {
                                chars.next();
                            } else {
                                break;
                            }
                        }
                        if s == key {
                            if chars.next() == Some('"') {
                                return parse_json_quoted(&mut chars);
                            }
                            return None;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn is_safe_endpoint_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '[' | ']'))
}

fn is_safe_id_token(s: &str) -> bool {
    s.len() <= 128 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-'))
}

fn is_valid_peer_port(endpoint: &str, forbidden_ui_port: u16) -> bool {
    if !is_safe_endpoint_token(endpoint) {
        return false;
    }
    if let Some((_, port_str)) = endpoint.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            // Disallow privileged ports (<1024) and local UI control port to prevent SSRF
            return port >= 1024 && port != forbidden_ui_port;
        }
    }
    false
}

fn is_loopback_endpoint(endpoint: &str) -> bool {
    let lower = endpoint.to_ascii_lowercase();
    lower.starts_with("127.")
        || lower.starts_with("localhost:")
        || lower.starts_with("[::1]:")
        || lower.starts_with("0.0.0.0:")
}

fn upsert_peer(state: &mut DaemonState, desc: PeerDescriptor, allow_loopback: bool) {
    let self_sig = format!("{}:{}", state.advertise_host, state.peer_port);
    if desc.signaling_endpoint == self_sig
        || !is_valid_peer_port(&desc.signaling_endpoint, state.ui_port)
    {
        return;
    }
    if !allow_loopback && is_loopback_endpoint(&desc.signaling_endpoint) {
        return;
    }
    if let Some(existing) = state
        .peers
        .iter_mut()
        .find(|p| p.signaling_endpoint == desc.signaling_endpoint)
    {
        if !desc.instance_id.is_empty() && is_safe_id_token(&desc.instance_id) {
            existing.instance_id = desc.instance_id;
        }
        if !desc.pool_id.is_empty() && is_safe_id_token(&desc.pool_id) {
            existing.pool_id = desc.pool_id;
        }
        if !desc.udp_endpoint.is_empty() && is_safe_endpoint_token(&desc.udp_endpoint) {
            existing.udp_endpoint = desc.udp_endpoint;
        }
        if !desc.stun_endpoint.is_empty() && desc.stun_endpoint.len() <= 140 {
            existing.stun_endpoint = desc.stun_endpoint;
        }
        existing.last_seen_ms = now_ms();
        return;
    }
    if state.peers.len() >= MAX_PEERS {
        state.peers.remove(0);
    }
    state.peers.push(desc);
}

fn prune_stale_guests(state: &mut DaemonState, now: u64) {
    state
        .guest_mailboxes
        .retain(|_, g| now.saturating_sub(g.last_active_ms) < GUEST_TTL_MS);
    state
        .local_mailboxes
        .retain(|_, m| now.saturating_sub(m.last_active_ms) < GUEST_TTL_MS);
}

fn enqueue_signal(state: &mut DaemonState, raw_json: String) {
    if raw_json.len() > MAX_HTTP_BODY_BYTES {
        return;
    }
    let now = now_ms();
    prune_stale_guests(state, now);

    let from_inst = extract_json_str(&raw_json, "fromInstanceId").unwrap_or_default();
    let target_inst = extract_json_str(&raw_json, "targetInstanceId").unwrap_or_default();
    let target_pool = extract_json_str(&raw_json, "targetPoolId").unwrap_or_default();

    // 1. Broadcast discovery (empty targetInstanceId): fan out to all other local & guest browser instances
    if target_inst.is_empty() {
        for (id, g) in state.guest_mailboxes.iter_mut() {
            if id != &from_inst {
                if g.inbox.len() >= MAX_GUEST_QUEUE {
                    g.inbox.pop_front();
                }
                g.inbox.push_back(raw_json.clone());
            }
        }
        for (id, m) in state.local_mailboxes.iter_mut() {
            if id != &from_inst {
                if m.inbox.len() >= MAX_INBOX_ENVELOPES {
                    m.inbox.pop_front();
                }
                m.inbox.push_back(raw_json.clone());
            }
        }
        return;
    }

    // 2. Targeted to a specific local UI window/instance on this daemon
    if let Some(loc) = state.local_mailboxes.get_mut(&target_inst) {
        if loc.inbox.len() >= MAX_INBOX_ENVELOPES {
            loc.inbox.pop_front();
        }
        loc.inbox.push_back(raw_json);
        return;
    }

    // 3. Targeted to a browser guest currently open via this peer's link
    if let Some(guest) = state.guest_mailboxes.get_mut(&target_inst) {
        if guest.inbox.len() >= MAX_GUEST_QUEUE {
            guest.inbox.pop_front();
        }
        guest.inbox.push_back(raw_json);
        return;
    }

    // 4. Pool-targeted fallback for local mailboxes (e.g. pool-wide call or invite)
    if !target_pool.is_empty() {
        for (id, m) in state.local_mailboxes.iter_mut() {
            if id != &from_inst && m.pool_id == target_pool {
                if m.inbox.len() >= MAX_INBOX_ENVELOPES {
                    m.inbox.pop_front();
                }
                m.inbox.push_back(raw_json.clone());
            }
        }
    }
}

fn peers_to_json(peers: &[PeerDescriptor]) -> String {
    let mut parts = Vec::with_capacity(peers.len());
    for p in peers {
        parts.push(format!(
            "{{\"instanceId\":\"{}\",\"poolId\":\"{}\",\"signalingEndpoint\":\"{}\",\"udpEndpoint\":\"{}\",\"stunEndpoint\":\"{}\",\"lastSeenMs\":{}}}",
            json_escape(&p.instance_id),
            json_escape(&p.pool_id),
            json_escape(&p.signaling_endpoint),
            json_escape(&p.udp_endpoint),
            json_escape(&p.stun_endpoint),
            p.last_seen_ms
        ));
    }
    format!("[{}]", parts.join(","))
}

// ---- Bounded HTTP/1.1 Parser ----

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    host: String,
    origin: String,
    sec_fetch_site: String,
    has_local_token: bool,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    let header_end;

    loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return None;
        }
    }

    let header_str = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next()?;
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next()?.to_string();
    let full_path = req_parts.next()?;
    let (path_part, query_part) = full_path.split_once('?').unwrap_or((full_path, ""));
    let path = path_part.to_string();
    let query = query_part.to_string();

    let mut content_len = 0usize;
    let mut host = String::new();
    let mut origin = String::new();
    let mut sec_fetch_site = String::new();
    let mut has_local_token = false;

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_low = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            match k_low.as_str() {
                "content-length" => {
                    content_len = v_trim.parse::<usize>().ok()?;
                    if content_len > MAX_HTTP_BODY_BYTES {
                        return None;
                    }
                }
                "host" => host = v_trim.to_ascii_lowercase(),
                "origin" => origin = v_trim.to_ascii_lowercase(),
                "sec-fetch-site" => sec_fetch_site = v_trim.to_ascii_lowercase(),
                "x-saymore-local" => has_local_token = v_trim == "1",
                _ => {}
            }
        }
    }

    let mut body = Vec::with_capacity(content_len);
    body.extend_from_slice(&buf[header_end..]);
    while body.len() < content_len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        let needed = content_len - body.len();
        body.extend_from_slice(&chunk[..core::cmp::min(n, needed)]);
    }
    body.truncate(content_len);

    Some(HttpRequest {
        method,
        path,
        query,
        host,
        origin,
        sec_fetch_site,
        has_local_token,
        body,
    })
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut hdr = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
        status,
        content_type,
        body.len()
    );
    for (k, v) in extra_headers {
        hdr.push_str(k);
        hdr.push_str(": ");
        hdr.push_str(v);
        hdr.push_str("\r\n");
    }
    hdr.push_str("\r\n");
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(body);
}

// ---- Embedded UDP Server: RFC 5389 STUN + UDP Hole-Punching + Direct UDP Signaling ----

fn run_udp_server(udp: Arc<UdpSocket>, shared: Arc<Mutex<DaemonState>>) {
    let mut buf = [0u8; 36_864];
    loop {
        let (len, src) = match udp.recv_from(&mut buf) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let pkt = &buf[..len];

        // 1. Check RFC 5389 STUN Binding Request
        if let Some(tx_id) = parse_binding_request(pkt) {
            let refl = match src {
                SocketAddr::V4(v4) => ReflexiveAddr::V4(v4.ip().octets(), v4.port()),
                SocketAddr::V6(v6) => ReflexiveAddr::V6(v6.ip().octets(), v6.port()),
            };
            let mut resp = [0u8; 44];
            let resp_len = build_binding_response(&tx_id, refl, &mut resp);
            let _ = udp.send_to(&resp[..resp_len], src);
            continue;
        }

        // 2. UDP Hole-Punch Probe
        if pkt.starts_with(b"SAYMORE_PUNCH\0") {
            let _ = udp.send_to(b"SAYMORE_PUNCH_ACK\0", src);
            continue;
        }

        // 3. Direct 1-Hop UDP Signaling Envelope
        if let Some(json_bytes) = pkt.strip_prefix(b"SAYMORE_SIG\0") {
            if let Ok(json_str) = std::str::from_utf8(json_bytes) {
                if let Ok(mut st) = shared.lock() {
                    enqueue_signal(&mut st, json_str.to_string());
                }
            }
        }
    }
}

// ---- Outbound Direct 1-Hop Signaling (HTTP + UDP Hole-Punch Fallback) ----

fn send_direct_signal(
    target_endpoint: &str,
    target_udp: &str,
    payload_json: &str,
    udp_sock: &UdpSocket,
) -> bool {
    if !is_safe_endpoint_token(target_endpoint) {
        return false;
    }

    // Attempt direct 1-hop HTTP POST first
    if let Ok(mut addrs) = target_endpoint.to_socket_addrs() {
        if let Some(addr) = addrs.next() {
            if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(900)) {
                let _ = stream.set_write_timeout(Some(Duration::from_millis(900)));
                let _ = stream.set_read_timeout(Some(Duration::from_millis(900)));
                let req = format!(
                    "POST /api/p2p/signal HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    target_endpoint,
                    payload_json.len(),
                    payload_json
                );
                if stream.write_all(req.as_bytes()).is_ok() {
                    let mut resp = [0u8; 64];
                    if let Ok(n) = stream.read(&mut resp) {
                        if n > 12 && resp[..n].starts_with(b"HTTP/1.1 200") {
                            return true;
                        }
                    }
                }
            }
        }
    }

    // Fallback: UDP hole-punch probe + direct UDP signaling datagram (Locked Decision 7.2)
    let udp_dest = if !target_udp.is_empty() && is_safe_endpoint_token(target_udp) {
        target_udp
    } else {
        target_endpoint
    };
    if let Ok(mut addrs) = udp_dest.to_socket_addrs() {
        if let Some(addr) = addrs.next() {
            let _ = udp_sock.send_to(b"SAYMORE_PUNCH\0", addr);
            let mut dgram = Vec::with_capacity(9 + payload_json.len());
            dgram.extend_from_slice(b"SAYMORE_SIG\0");
            dgram.extend_from_slice(payload_json.as_bytes());
            if dgram.len() <= 32_768 && udp_sock.send_to(&dgram, addr).is_ok() {
                return true;
            }
        }
    }
    false
}

fn fetch_peer_gossip(peer_endpoint: &str, self_announce_json: &str) -> Vec<PeerDescriptor> {
    let mut out = Vec::new();
    if !is_safe_endpoint_token(peer_endpoint) {
        return out;
    }
    let addr = match peer_endpoint.to_socket_addrs().ok().and_then(|mut a| a.next()) {
        Some(a) => a,
        None => return out,
    };
    if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(900)) {
        let _ = stream.set_write_timeout(Some(Duration::from_millis(900)));
        let _ = stream.set_read_timeout(Some(Duration::from_millis(900)));
        let req = format!(
            "POST /api/p2p/gossip HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            peer_endpoint,
            self_announce_json.len(),
            self_announce_json
        );
        if stream.write_all(req.as_bytes()).is_ok() {
            let mut resp = Vec::new();
            let _ = stream.read_to_end(&mut resp);
            if let Ok(text) = std::str::from_utf8(&resp) {
                if let Some(body) = text.split("\r\n\r\n").nth(1) {
                    for item in body.split('{').skip(1) {
                        let obj = format!("{{{}", item);
                        if let Some(sig_ep) = extract_json_str(&obj, "signalingEndpoint") {
                            out.push(PeerDescriptor {
                                instance_id: extract_json_str(&obj, "instanceId").unwrap_or_default(),
                                pool_id: extract_json_str(&obj, "poolId").unwrap_or_default(),
                                signaling_endpoint: sig_ep,
                                udp_endpoint: extract_json_str(&obj, "udpEndpoint").unwrap_or_default(),
                                stun_endpoint: extract_json_str(&obj, "stunEndpoint").unwrap_or_default(),
                                last_seen_ms: now_ms(),
                            });
                        }
                    }
                }
            }
        }
    }
    out
}

// ---- Local 127.0.0.1 UI & Control Server ----

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for k in 0..32 {
        diff |= a[k] ^ b[k];
    }
    diff == 0
}

fn validate_local_request(req: &HttpRequest, ui_port: u16) -> bool {
    let expected_h1 = format!("127.0.0.1:{}", ui_port);
    let expected_h2 = format!("localhost:{}", ui_port);
    if req.host != expected_h1 && req.host != expected_h2 {
        return false;
    }
    if !req.origin.is_empty() {
        let o1 = format!("http://127.0.0.1:{}", ui_port);
        let o2 = format!("http://localhost:{}", ui_port);
        if req.origin != o1 && req.origin != o2 {
            return false;
        }
    }
    if req.path.starts_with("/api/local/") {
        if !req.sec_fetch_site.is_empty()
            && req.sec_fetch_site != "same-origin"
            && req.sec_fetch_site != "none"
        {
            return false;
        }
        // State-mutating local endpoints (POST or destructive queue poll) MUST carry custom header X-Saymore-Local: 1
        // to force CORS preflight rejection against cross-origin <form enctype="text/plain"> and <script> GET attacks.
        if (req.method == "POST" || req.path == "/api/local/signal/poll") && !req.has_local_token {
            return false;
        }
    }
    true
}

fn handle_local_client(
    mut stream: TcpStream,
    shared: Arc<Mutex<DaemonState>>,
    udp_sock: Arc<UdpSocket>,
    ui_port: u16,
) {
    let req = match read_http_request(&mut stream) {
        Some(r) => r,
        None => return,
    };

    // Read-only liveness probe allowing peer-served links to hand off seamlessly to a running local daemon
    if req.method == "GET" && req.path == "/api/local/ping" {
        let expected_h1 = format!("127.0.0.1:{}", ui_port);
        let expected_h2 = format!("localhost:{}", ui_port);
        if req.host == expected_h1 || req.host == expected_h2 {
            let body = format!("{{\"active\":true,\"uiPort\":{}}}", ui_port);
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json",
                &[("Access-Control-Allow-Origin", "*")],
                body.as_bytes(),
            );
            return;
        }
    }

    if !validate_local_request(&req, ui_port) {
        write_http_response(
            &mut stream,
            "403 Forbidden",
            "text/plain; charset=utf-8",
            &[],
            b"Forbidden origin or host",
        );
        return;
    }

    let csp = (
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data: blob:; media-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; connect-src 'self'; frame-ancestors 'self'",
    );

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/index.html") | ("GET", "/") => {
            let bundle = {
                let st = shared.lock().unwrap();
                Arc::clone(&st.bundle_html)
            };
            write_http_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                &[csp, ("X-Frame-Options", "SAMEORIGIN")],
                &bundle,
            );
        }
        ("GET", "/download/saymore-daemon") => {
            if let Ok(exe_path) = env::current_exe() {
                if let Ok(bin_bytes) = fs::read(exe_path) {
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/octet-stream",
                        &[(
                            "Content-Disposition",
                            "attachment; filename=\"saymore-daemon\"",
                        )],
                        &bin_bytes,
                    );
                    return;
                }
            }
            write_http_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                &[],
                b"Binary unavailable",
            );
        }
        ("GET", "/api/local/info") => {
            let body = {
                let mut st = shared.lock().unwrap();
                let now = now_ms();
                prune_stale_guests(&mut st, now);
                let self_ep = format!("{}:{}", st.advertise_host, st.peer_port);
                let self_udp = format!("{}:{}", st.advertise_host, st.stun_port);
                let self_stun = format!("stun:{}:{}", st.advertise_host, st.stun_port);
                let mut all_peers = st.peers.clone();
                for (lid, m) in &st.local_mailboxes {
                    all_peers.push(PeerDescriptor {
                        instance_id: lid.clone(),
                        pool_id: m.pool_id.clone(),
                        signaling_endpoint: self_ep.clone(),
                        udp_endpoint: self_udp.clone(),
                        stun_endpoint: self_stun.clone(),
                        last_seen_ms: m.last_active_ms,
                    });
                }
                for (gid, g) in &st.guest_mailboxes {
                    all_peers.push(PeerDescriptor {
                        instance_id: gid.clone(),
                        pool_id: g.pool_id.clone(),
                        signaling_endpoint: self_ep.clone(),
                        udp_endpoint: self_udp.clone(),
                        stun_endpoint: self_stun.clone(),
                        last_seen_ms: g.last_active_ms,
                    });
                }
                format!(
                    "{{\"uiPort\":{},\"peerEndpoint\":\"{}\",\"udpEndpoint\":\"{}\",\"stunEndpoint\":\"{}\",\"bundleHash\":\"{}\",\"peers\":{}}}",
                    st.ui_port,
                    json_escape(&self_ep),
                    json_escape(&self_udp),
                    json_escape(&self_stun),
                    json_escape(&st.bundle_hash_hex),
                    peers_to_json(&all_peers)
                )
            };
            write_http_response(&mut stream, "200 OK", "application/json", &[], body.as_bytes());
        }
        ("POST", "/api/local/register") => {
            let mut ok = false;
            if let Ok(text) = std::str::from_utf8(&req.body) {
                let mut st = shared.lock().unwrap();
                let now = now_ms();
                prune_stale_guests(&mut st, now);
                let iid = extract_json_str(text, "instanceId").unwrap_or_default();
                let pid = extract_json_str(text, "poolId").unwrap_or_default();
                let sec = extract_json_str(text, "mailboxSecret").unwrap_or_default();
                let provided_hash = if sec.len() >= 16 {
                    Some(blake3_hash(sec.as_bytes()))
                } else {
                    None
                };
                if !iid.is_empty() && is_safe_id_token(&iid) && is_safe_id_token(&pid) {
                    if let Some(existing) = st.local_mailboxes.get_mut(&iid) {
                        let allowed = match (&existing.secret_hash, &provided_hash) {
                            (Some(expected), Some(given)) => constant_time_eq_32(expected, given),
                            (Some(_), None) => false,
                            (None, _) => true,
                        };
                        if allowed {
                            if existing.secret_hash.is_none() && provided_hash.is_some() {
                                existing.secret_hash = provided_hash;
                            }
                            existing.pool_id = pid.clone();
                            existing.last_active_ms = now;
                            st.local_instance_id = iid;
                            st.local_pool_id = pid;
                            ok = true;
                        }
                    } else if st.local_mailboxes.len() < MAX_GUEST_MAILBOXES {
                        st.local_instance_id = iid.clone();
                        st.local_pool_id = pid.clone();
                        st.local_mailboxes.insert(
                            iid,
                            LocalMailbox {
                                pool_id: pid,
                                secret_hash: provided_hash,
                                last_active_ms: now,
                                inbox: VecDeque::new(),
                            },
                        );
                        ok = true;
                    }
                }
            }
            let body = if ok { b"{\"ok\":true}" as &[u8] } else { b"{\"ok\":false}" as &[u8] };
            write_http_response(&mut stream, "200 OK", "application/json", &[], body);
        }
        ("GET", "/api/local/signal/poll") | ("POST", "/api/local/signal/poll") => {
            let mut req_iid = String::new();
            let mut req_sec = String::new();
            for kv in req.query.split('&') {
                if let Some(val) = kv.strip_prefix("instanceId=") {
                    if is_safe_id_token(val) {
                        req_iid = val.to_string();
                    }
                } else if let Some(val) = kv.strip_prefix("secret=") {
                    if is_safe_id_token(val) {
                        req_sec = val.to_string();
                    }
                }
            }
            if let Ok(text) = std::str::from_utf8(&req.body) {
                if req_iid.is_empty() {
                    req_iid = extract_json_str(text, "instanceId").unwrap_or_default();
                }
                if req_sec.is_empty() {
                    req_sec = extract_json_str(text, "mailboxSecret").unwrap_or_default();
                }
            }
            let items = {
                let mut st = shared.lock().unwrap();
                let now = now_ms();
                let lookup_id = if req_iid.is_empty() {
                    st.local_instance_id.clone()
                } else {
                    req_iid
                };
                let mut drained = Vec::new();
                if let Some(loc) = st.local_mailboxes.get_mut(&lookup_id) {
                    let allowed = match &loc.secret_hash {
                        Some(expected) => {
                            if req_sec.is_empty() {
                                false
                            } else {
                                let given = blake3_hash(req_sec.as_bytes());
                                constant_time_eq_32(expected, &given)
                            }
                        }
                        None => true,
                    };
                    if allowed {
                        loc.last_active_ms = now;
                        while let Some(item) = loc.inbox.pop_front() {
                            drained.push(item);
                            if drained.len() >= 32 {
                                break;
                            }
                        }
                    }
                }
                format!("[{}]", drained.join(","))
            };
            write_http_response(&mut stream, "200 OK", "application/json", &[], items.as_bytes());
        }
        ("POST", "/api/local/signal/send") => {
            let mut delivered = false;
            if let Ok(text) = std::str::from_utf8(&req.body) {
                if let Some(target_ep) = extract_json_str(text, "toEndpoint") {
                    let is_self_daemon = {
                        let st = shared.lock().unwrap();
                        let self_ep = format!("{}:{}", st.advertise_host, st.peer_port);
                        let alt_lo = format!("localhost:{}", st.peer_port);
                        let alt_ip = format!("127.0.0.1:{}", st.peer_port);
                        target_ep == self_ep || target_ep == alt_lo || target_ep == alt_ip
                    };
                    if is_self_daemon {
                        let mut st = shared.lock().unwrap();
                        enqueue_signal(&mut st, text.to_string());
                        delivered = true;
                    } else if is_valid_peer_port(&target_ep, ui_port) {
                        let target_udp = {
                            let st = shared.lock().unwrap();
                            st.peers
                                .iter()
                                .find(|p| p.signaling_endpoint == target_ep)
                                .map(|p| p.udp_endpoint.clone())
                                .unwrap_or_default()
                        };
                        delivered = send_direct_signal(&target_ep, &target_udp, text, &udp_sock);
                    }
                }
            }
            let resp = if delivered {
                b"{\"ok\":true}" as &[u8]
            } else {
                b"{\"ok\":false}" as &[u8]
            };
            write_http_response(&mut stream, "200 OK", "application/json", &[], resp);
        }
        ("POST", "/api/local/peers/add") => {
            let mut target_ep = String::new();
            let self_announce = {
                let mut st = shared.lock().unwrap();
                if let Ok(text) = std::str::from_utf8(&req.body) {
                    if let Some(ep) = extract_json_str(text, "endpoint") {
                        if is_valid_peer_port(&ep, ui_port) {
                            target_ep = ep.clone();
                            upsert_peer(
                                &mut st,
                                PeerDescriptor {
                                    instance_id: String::new(),
                                    pool_id: String::new(),
                                    signaling_endpoint: ep,
                                    udp_endpoint: String::new(),
                                    stun_endpoint: String::new(),
                                    last_seen_ms: now_ms(),
                                },
                                true,
                            );
                        }
                    }
                }
                format!(
                    "{{\"instanceId\":\"{}\",\"poolId\":\"{}\",\"signalingEndpoint\":\"{}:{}\",\"udpEndpoint\":\"{}:{}\",\"stunEndpoint\":\"stun:{}:{}\"}}",
                    json_escape(&st.local_instance_id),
                    json_escape(&st.local_pool_id),
                    json_escape(&st.advertise_host),
                    st.peer_port,
                    json_escape(&st.advertise_host),
                    st.stun_port,
                    json_escape(&st.advertise_host),
                    st.stun_port
                )
            };

            if !target_ep.is_empty() {
                let allow_lo = is_loopback_endpoint(&target_ep);
                let discovered = fetch_peer_gossip(&target_ep, &self_announce);
                let mut st = shared.lock().unwrap();
                for d in discovered {
                    upsert_peer(&mut st, d, allow_lo);
                }
            }

            let peers_json = {
                let mut st = shared.lock().unwrap();
                let now = now_ms();
                prune_stale_guests(&mut st, now);
                let self_ep = format!("{}:{}", st.advertise_host, st.peer_port);
                let self_udp = format!("{}:{}", st.advertise_host, st.stun_port);
                let self_stun = format!("stun:{}:{}", st.advertise_host, st.stun_port);
                let mut all_peers = st.peers.clone();
                for (lid, m) in &st.local_mailboxes {
                    all_peers.push(PeerDescriptor {
                        instance_id: lid.clone(),
                        pool_id: m.pool_id.clone(),
                        signaling_endpoint: self_ep.clone(),
                        udp_endpoint: self_udp.clone(),
                        stun_endpoint: self_stun.clone(),
                        last_seen_ms: m.last_active_ms,
                    });
                }
                for (gid, g) in &st.guest_mailboxes {
                    all_peers.push(PeerDescriptor {
                        instance_id: gid.clone(),
                        pool_id: g.pool_id.clone(),
                        signaling_endpoint: self_ep.clone(),
                        udp_endpoint: self_udp.clone(),
                        stun_endpoint: self_stun.clone(),
                        last_seen_ms: g.last_active_ms,
                    });
                }
                peers_to_json(&all_peers)
            };
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json",
                &[],
                peers_json.as_bytes(),
            );
        }
        _ => {
            write_http_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                &[],
                b"Not found",
            );
        }
    }
}

// ---- External Peer Distribution & Direct Signaling Server ----

fn handle_external_peer_client(mut stream: TcpStream, shared: Arc<Mutex<DaemonState>>) {
    let caller_is_loopback = stream
        .peer_addr()
        .map(|a| a.ip().is_loopback())
        .unwrap_or(false);
    let req = match read_http_request(&mut stream) {
        Some(r) => r,
        None => return,
    };

    let peer_csp = (
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data: blob:; media-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; connect-src 'self' http://127.0.0.1:7441; frame-ancestors 'self'",
    );

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") | ("GET", "/bundle") => {
            let (bundle, hash) = {
                let st = shared.lock().unwrap();
                (Arc::clone(&st.bundle_html), st.bundle_hash_hex.clone())
            };
            write_http_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                &[peer_csp, ("X-Frame-Options", "SAMEORIGIN"), ("X-Bundle-Blake3", &hash)],
                &bundle,
            );
        }
        ("POST", "/api/p2p/register") => {
            let mut ok = false;
            if let Ok(text) = std::str::from_utf8(&req.body) {
                let iid = extract_json_str(text, "instanceId").unwrap_or_default();
                let pid = extract_json_str(text, "poolId").unwrap_or_default();
                let sec = extract_json_str(text, "mailboxSecret").unwrap_or_default();
                if !iid.is_empty() && is_safe_id_token(&iid) && is_safe_id_token(&pid) && sec.len() >= 16 {
                    let sec_hash = blake3_hash(sec.as_bytes());
                    let now = now_ms();
                    let mut st = shared.lock().unwrap();
                    prune_stale_guests(&mut st, now);
                    if let Some(existing) = st.guest_mailboxes.get_mut(&iid) {
                        let mut diff = 0u8;
                        for k in 0..32 {
                            diff |= existing.secret_hash[k] ^ sec_hash[k];
                        }
                        if diff == 0 {
                            existing.last_active_ms = now;
                            existing.pool_id = pid;
                            ok = true;
                        }
                    } else if st.guest_mailboxes.len() < MAX_GUEST_MAILBOXES {
                        st.guest_mailboxes.insert(
                            iid,
                            GuestMailbox {
                                pool_id: pid,
                                secret_hash: sec_hash,
                                last_active_ms: now,
                                inbox: VecDeque::new(),
                            },
                        );
                        ok = true;
                    }
                }
            }
            let body = if ok { b"{\"ok\":true}" as &[u8] } else { b"{\"ok\":false}" as &[u8] };
            write_http_response(&mut stream, "200 OK", "application/json", &[], body);
        }
        ("POST", "/api/p2p/poll") => {
            let mut out_json = String::from("[]");
            if let Ok(text) = std::str::from_utf8(&req.body) {
                let iid = extract_json_str(text, "instanceId").unwrap_or_default();
                let sec = extract_json_str(text, "mailboxSecret").unwrap_or_default();
                if !iid.is_empty() && !sec.is_empty() {
                    let sec_hash = blake3_hash(sec.as_bytes());
                    let mut st = shared.lock().unwrap();
                    let now = now_ms();
                    if let Some(guest) = st.guest_mailboxes.get_mut(&iid) {
                        let mut diff = 0u8;
                        for k in 0..32 {
                            diff |= guest.secret_hash[k] ^ sec_hash[k];
                        }
                        if diff == 0 {
                            guest.last_active_ms = now;
                            let mut drained = Vec::new();
                            while let Some(msg) = guest.inbox.pop_front() {
                                drained.push(msg);
                                if drained.len() >= 32 {
                                    break;
                                }
                            }
                            out_json = format!("[{}]", drained.join(","));
                        }
                    }
                }
            }
            write_http_response(&mut stream, "200 OK", "application/json", &[], out_json.as_bytes());
        }
        ("GET", "/download/saymore-daemon") => {
            if let Ok(exe_path) = env::current_exe() {
                if let Ok(bin_bytes) = fs::read(exe_path) {
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/octet-stream",
                        &[(
                            "Content-Disposition",
                            "attachment; filename=\"saymore-daemon\"",
                        )],
                        &bin_bytes,
                    );
                    return;
                }
            }
            write_http_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                &[],
                b"Binary unavailable",
            );
        }
        ("GET", "/api/p2p/gossip") | ("POST", "/api/p2p/gossip") => {
            let body = {
                let mut st = shared.lock().unwrap();
                if req.method == "POST" {
                    if let Ok(text) = std::str::from_utf8(&req.body) {
                        if let Some(sig_ep) = extract_json_str(text, "signalingEndpoint") {
                            upsert_peer(
                                &mut st,
                                PeerDescriptor {
                                    instance_id: extract_json_str(text, "instanceId")
                                        .unwrap_or_default(),
                                    pool_id: extract_json_str(text, "poolId").unwrap_or_default(),
                                    signaling_endpoint: sig_ep,
                                    udp_endpoint: extract_json_str(text, "udpEndpoint")
                                        .unwrap_or_default(),
                                    stun_endpoint: extract_json_str(text, "stunEndpoint")
                                        .unwrap_or_default(),
                                    last_seen_ms: now_ms(),
                                },
                                caller_is_loopback,
                            );
                        }
                    }
                }
                let self_ep = format!("{}:{}", st.advertise_host, st.peer_port);
                let self_udp = format!("{}:{}", st.advertise_host, st.stun_port);
                let self_stun = format!("stun:{}:{}", st.advertise_host, st.stun_port);
                let now = now_ms();
                prune_stale_guests(&mut st, now);

                let mut all = st.peers.clone();
                for (gid, g) in &st.guest_mailboxes {
                    all.insert(
                        0,
                        PeerDescriptor {
                            instance_id: gid.clone(),
                            pool_id: g.pool_id.clone(),
                            signaling_endpoint: self_ep.clone(),
                            udp_endpoint: self_udp.clone(),
                            stun_endpoint: self_stun.clone(),
                            last_seen_ms: g.last_active_ms,
                        },
                    );
                }
                for (lid, m) in &st.local_mailboxes {
                    all.insert(
                        0,
                        PeerDescriptor {
                            instance_id: lid.clone(),
                            pool_id: m.pool_id.clone(),
                            signaling_endpoint: self_ep.clone(),
                            udp_endpoint: self_udp.clone(),
                            stun_endpoint: self_stun.clone(),
                            last_seen_ms: m.last_active_ms,
                        },
                    );
                }
                peers_to_json(&all)
            };
            write_http_response(&mut stream, "200 OK", "application/json", &[], body.as_bytes());
        }
        ("POST", "/api/p2p/signal") => {
            if let Ok(text) = std::str::from_utf8(&req.body) {
                let mut st = shared.lock().unwrap();
                if let Some(from_ep) = extract_json_str(text, "fromEndpoint") {
                    upsert_peer(
                        &mut st,
                        PeerDescriptor {
                            instance_id: extract_json_str(text, "fromInstanceId")
                                .unwrap_or_default(),
                            pool_id: extract_json_str(text, "fromPoolId").unwrap_or_default(),
                            signaling_endpoint: from_ep,
                            udp_endpoint: String::new(),
                            stun_endpoint: String::new(),
                            last_seen_ms: now_ms(),
                        },
                        caller_is_loopback,
                    );
                }
                enqueue_signal(&mut st, text.to_string());
            }
            write_http_response(&mut stream, "200 OK", "application/json", &[], b"{\"ok\":true}");
        }
        _ => {
            write_http_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                &[],
                b"Not found",
            );
        }
    }
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "linux")]
    let _ = Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
}

fn main() {
    let mut ui_port: u16 = 7441;
    let mut peer_port: u16 = 7440;
    let mut stun_port: u16 = 3478;
    let mut advertise_host = String::from("127.0.0.1");
    let mut bind_addr = String::from("0.0.0.0");
    let mut bootstrap_arg = String::new();
    let mut custom_bundle_path: Option<PathBuf> = None;
    let mut auto_open = true;

    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ui-port" if i + 1 < args.len() => {
                ui_port = args[i + 1].parse().unwrap_or(7441);
                i += 2;
            }
            "--peer-port" if i + 1 < args.len() => {
                peer_port = args[i + 1].parse().unwrap_or(7440);
                i += 2;
            }
            "--stun-port" if i + 1 < args.len() => {
                stun_port = args[i + 1].parse().unwrap_or(3478);
                i += 2;
            }
            "--bind" if i + 1 < args.len() => {
                bind_addr = args[i + 1].clone();
                i += 2;
            }
            "--host" if i + 1 < args.len() => {
                advertise_host = args[i + 1].clone();
                i += 2;
            }
            "--bootstrap" if i + 1 < args.len() => {
                bootstrap_arg = args[i + 1].clone();
                i += 2;
            }
            "--bundle" if i + 1 < args.len() => {
                custom_bundle_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--no-open" => {
                auto_open = false;
                i += 1;
            }
            _ => i += 1,
        }
    }

    // Use baked-in bundle by default so saymore-daemon is 100% standalone with zero external files!
    let bundle_bytes = match custom_bundle_path {
        Some(path) => fs::read(&path).unwrap_or_else(|_| BAKED_BUNDLE_HTML.to_vec()),
        None => BAKED_BUNDLE_HTML.to_vec(),
    };
    let hash_bytes = blake3_hash(&bundle_bytes);
    let bundle_hash_hex = bytes_to_hex(&hash_bytes);

    let mut initial_peers = Vec::new();
    for raw_ep in bootstrap_arg.split(',') {
        let trimmed = raw_ep.trim();
        if is_safe_endpoint_token(trimmed) {
            initial_peers.push(PeerDescriptor {
                instance_id: String::new(),
                pool_id: String::new(),
                signaling_endpoint: trimmed.to_string(),
                udp_endpoint: String::new(),
                stun_endpoint: String::new(),
                last_seen_ms: now_ms(),
            });
        }
    }

    let shared = Arc::new(Mutex::new(DaemonState {
        ui_port,
        peer_port,
        stun_port,
        advertise_host: advertise_host.clone(),
        local_instance_id: String::new(),
        local_pool_id: String::new(),
        bundle_html: Arc::new(bundle_bytes),
        bundle_hash_hex: bundle_hash_hex.clone(),
        peers: initial_peers.clone(),
        local_mailboxes: HashMap::new(),
        guest_mailboxes: HashMap::new(),
    }));

    let udp_sock = Arc::new(
        UdpSocket::bind((bind_addr.as_str(), stun_port)).expect("Failed to bind UDP STUN/signaling port"),
    );

    // Spawn embedded RFC 5389 STUN + UDP signaling thread
    {
        let u = Arc::clone(&udp_sock);
        let st = Arc::clone(&shared);
        thread::spawn(move || run_udp_server(u, st));
    }

    // Spawn external peer listener (bounded concurrency against thread-exhaustion DoS)
    let peer_listener =
        TcpListener::bind((bind_addr.as_str(), peer_port)).expect("Failed to bind external peer port");
    {
        let st = Arc::clone(&shared);
        let active_conns = Arc::new(AtomicUsize::new(0));
        thread::spawn(move || {
            for incoming in peer_listener.incoming().flatten() {
                if active_conns.load(Ordering::Relaxed) >= MAX_CONCURRENT_CONNS {
                    drop(incoming);
                    continue;
                }
                active_conns.fetch_add(1, Ordering::Relaxed);
                let cnt = Arc::clone(&active_conns);
                let st_clone = Arc::clone(&st);
                thread::spawn(move || {
                    handle_external_peer_client(incoming, st_clone);
                    cnt.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });
    }

    // Bootstrap gossip exchange if --bootstrap peers were passed
    if !initial_peers.is_empty() {
        let st = Arc::clone(&shared);
        thread::spawn(move || {
            let announce = {
                let guard = st.lock().unwrap();
                format!(
                    "{{\"instanceId\":\"{}\",\"poolId\":\"{}\",\"signalingEndpoint\":\"{}:{}\",\"udpEndpoint\":\"{}:{}\",\"stunEndpoint\":\"stun:{}:{}\"}}",
                    json_escape(&guard.local_instance_id),
                    json_escape(&guard.local_pool_id),
                    json_escape(&guard.advertise_host),
                    guard.peer_port,
                    json_escape(&guard.advertise_host),
                    guard.stun_port,
                    json_escape(&guard.advertise_host),
                    guard.stun_port
                )
            };
            for p in initial_peers {
                let allow_lo = is_loopback_endpoint(&p.signaling_endpoint);
                let found = fetch_peer_gossip(&p.signaling_endpoint, &announce);
                if let Ok(mut guard) = st.lock() {
                    for d in found {
                        upsert_peer(&mut guard, d, allow_lo);
                    }
                }
            }
        });
    }

    let ui_listener =
        TcpListener::bind(("127.0.0.1", ui_port)).expect("Failed to bind local 127.0.0.1 UI port");

    println!(
        "saymore-daemon active:\n  Widget UI:     http://127.0.0.1:{}/\n  Peer Endpoint: http://{}:{}/\n  Peer STUN UDP: stun:{}:{}\n  Bundle BLAKE3: {}",
        ui_port, advertise_host, peer_port, advertise_host, stun_port, bundle_hash_hex
    );

    if auto_open {
        try_open_browser(&format!("http://127.0.0.1:{}/", ui_port));
    }

    let active_ui_conns = Arc::new(AtomicUsize::new(0));
    for incoming in ui_listener.incoming().flatten() {
        if active_ui_conns.load(Ordering::Relaxed) >= MAX_CONCURRENT_CONNS {
            drop(incoming);
            continue;
        }
        active_ui_conns.fetch_add(1, Ordering::Relaxed);
        let cnt = Arc::clone(&active_ui_conns);
        let st_clone = Arc::clone(&shared);
        let u_clone = Arc::clone(&udp_sock);
        thread::spawn(move || {
            handle_local_client(incoming, st_clone, u_clone, ui_port);
            cnt.fetch_sub(1, Ordering::Relaxed);
        });
    }
}
