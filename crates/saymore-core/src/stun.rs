// SPDX-License-Identifier: AGPL-3.0-only
// RFC 5389 STUN Binding Request / Response Codec (#![no_std])

pub const STUN_MAGIC_COOKIE: u32 = 0x2112A442;
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReflexiveAddr {
    V4([u8; 4], u16),
    V6([u8; 16], u16),
}

/// Validates an incoming UDP packet as an RFC 5389 STUN Binding Request and returns its 12-byte Transaction ID.
pub fn parse_binding_request(pkt: &[u8]) -> Option<[u8; 12]> {
    if pkt.len() < 20 {
        return None;
    }
    // Top 2 bits of STUN message type must be 0b00 per RFC 5389 Sec 6
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    if msg_type != STUN_BINDING_REQUEST {
        return None;
    }
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if (msg_len & 0b11) != 0 || 20 + msg_len > pkt.len() {
        return None;
    }
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&pkt[8..20]);
    Some(tx_id)
}

/// Writes an RFC 5389 STUN Binding Success Response containing XOR-MAPPED-ADDRESS into `out` and returns length.
pub fn build_binding_response(tx_id: &[u8; 12], addr: ReflexiveAddr, out: &mut [u8; 44]) -> usize {
    let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();

    match addr {
        ReflexiveAddr::V4(ip, port) => {
            // Attribute length = 8 bytes, total message = 20 + 4 + 8 = 32 bytes
            out[0..2].copy_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
            out[2..4].copy_from_slice(&12u16.to_be_bytes());
            out[4..8].copy_from_slice(&cookie_bytes);
            out[8..20].copy_from_slice(tx_id);

            // Attribute header: XOR-MAPPED-ADDRESS (0x0020), len = 8
            out[20..22].copy_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            out[22..24].copy_from_slice(&8u16.to_be_bytes());
            out[24] = 0x00;
            out[25] = 0x01; // IPv4 family
            let xport = port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            out[26..28].copy_from_slice(&xport.to_be_bytes());
            for i in 0..4 {
                out[28 + i] = ip[i] ^ cookie_bytes[i];
            }
            32
        }
        ReflexiveAddr::V6(ip6, port) => {
            // Attribute length = 20 bytes, total message = 20 + 4 + 20 = 44 bytes
            out[0..2].copy_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
            out[2..4].copy_from_slice(&24u16.to_be_bytes());
            out[4..8].copy_from_slice(&cookie_bytes);
            out[8..20].copy_from_slice(tx_id);

            out[20..22].copy_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
            out[22..24].copy_from_slice(&20u16.to_be_bytes());
            out[24] = 0x00;
            out[25] = 0x02; // IPv6 family
            let xport = port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            out[26..28].copy_from_slice(&xport.to_be_bytes());
            for i in 0..4 {
                out[28 + i] = ip6[i] ^ cookie_bytes[i];
            }
            for i in 0..12 {
                out[32 + i] = ip6[4 + i] ^ tx_id[i];
            }
            44
        }
    }
}
