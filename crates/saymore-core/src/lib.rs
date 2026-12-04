// SPDX-License-Identifier: AGPL-3.0-only
#![no_std]

pub mod aead;
pub mod curve;
pub mod hash;
pub mod protocol;
pub mod stun;

#[cfg(test)]
mod tests {
    use core::cmp::Ordering;
    use crate::aead::{aead_decrypt_in_place, aead_encrypt_in_place};
    use crate::curve::{ed25519_pubkey, ed25519_sign, ed25519_verify, x25519, x25519_pubkey};
    use crate::hash::{blake3_hash, sha512};
    use crate::protocol::{
        compare_signer_priority, is_key_accepted, quorum_required, SignerActivity, GRACE_WINDOW_MS,
    };
    use crate::stun::{build_binding_response, parse_binding_request, ReflexiveAddr};

    fn hex_to_32(h: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        let b = h.as_bytes();
        for i in 0..32 {
            let hi = (b[2 * i] as char).to_digit(16).unwrap() as u8;
            let lo = (b[2 * i + 1] as char).to_digit(16).unwrap() as u8;
            out[i] = (hi << 4) | lo;
        }
        out
    }

    #[test]
    fn test_blake3_official_vectors() {
        // Official BLAKE3 empty hash vector
        let empty = blake3_hash(b"");
        assert_eq!(
            empty,
            hex_to_32("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        );

        // Official BLAKE3 "abc" hash vector
        let abc = blake3_hash(b"abc");
        assert_eq!(
            abc,
            hex_to_32("6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")
        );

        // Official BLAKE3 2048-byte multi-chunk tree vector (0..251 repeating)
        let mut big = [0u8; 2048];
        for i in 0..2048 {
            big[i] = (i % 251) as u8;
        }
        let h_big = blake3_hash(&big);
        assert_eq!(
            h_big,
            hex_to_32("e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a")
        );
    }

    #[test]
    fn test_sha512_abc() {
        let digest = sha512(b"abc");
        assert_eq!(
            &digest[..32],
            &hex_to_32("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a")
        );
    }

    #[test]
    fn test_chacha20_poly1305_rfc8439() {
        let key = hex_to_32("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce: [u8; 12] = [0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let aad: [u8; 12] = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
        let pt = *b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut buf = pt;

        let tag = aead_encrypt_in_place(&key, &nonce, &aad, &mut buf);
        assert_eq!(
            tag,
            [0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91]
        );

        // Tampered tag must fail without decrypting
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert!(!aead_decrypt_in_place(&key, &nonce, &aad, &mut buf, &bad_tag));

        // Valid tag decrypts back to exact plaintext
        assert!(aead_decrypt_in_place(&key, &nonce, &aad, &mut buf, &tag));
        assert_eq!(buf, pt);
    }

    #[test]
    fn test_x25519_rfc7748() {
        let alice_priv = hex_to_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob_priv = hex_to_32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let alice_pub = x25519_pubkey(&alice_priv);
        let bob_pub = x25519_pubkey(&bob_priv);

        assert_eq!(
            alice_pub,
            hex_to_32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        let s1 = x25519(&alice_priv, &bob_pub).unwrap();
        let s2 = x25519(&bob_priv, &alice_pub).unwrap();
        assert_eq!(s1, s2);
        assert_eq!(
            s1,
            hex_to_32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        );
    }

    #[test]
    fn test_ed25519_rfc8032() {
        // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        let seed = hex_to_32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let pubkey = ed25519_pubkey(&seed);
        assert_eq!(
            pubkey,
            hex_to_32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        );
        let msg = [0x72u8];
        let sig = ed25519_sign(&seed, &msg);
        assert_eq!(
            &sig[..32],
            &hex_to_32("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da")
        );
        assert_eq!(
            &sig[32..],
            &hex_to_32("085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
        );
        assert!(ed25519_verify(&pubkey, &msg, &sig));
        assert!(!ed25519_verify(&pubkey, b"wrong", &sig));
    }

    #[test]
    fn test_quorum_grace_and_fork_rules() {
        assert_eq!(quorum_required(1), 1);
        assert_eq!(quorum_required(2), 2);
        assert_eq!(quorum_required(3), 2);
        assert_eq!(quorum_required(4), 3);
        assert_eq!(quorum_required(10), 3);

        assert!(is_key_accepted(true, None, 10_000_000));
        assert!(is_key_accepted(false, Some(1_000_000), 1_000_000 + GRACE_WINDOW_MS - 1));
        assert!(!is_key_accepted(false, Some(1_000_000), 1_000_000 + GRACE_WINDOW_MS));

        let k_active = SignerActivity {
            verified_events: 50,
            last_active_ts: 100,
            pubkey_blake3: [2u8; 32],
        };
        let k_less = SignerActivity {
            verified_events: 12,
            last_active_ts: 999,
            pubkey_blake3: [1u8; 32],
        };
        assert_eq!(compare_signer_priority(&k_active, &k_less), Ordering::Greater);
    }

    #[test]
    fn test_stun_binding_codec() {
        let mut req = [0u8; 20];
        req[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
        req[2..4].copy_from_slice(&0u16.to_be_bytes());
        req[4..8].copy_from_slice(&0x2112A442u32.to_be_bytes());
        req[8..20].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);

        let tx = parse_binding_request(&req).unwrap();
        let mut resp = [0u8; 44];
        let n = build_binding_response(&tx, ReflexiveAddr::V4([198, 51, 100, 42], 51820), &mut resp);
        assert_eq!(n, 32);
        assert_eq!(&resp[0..2], &[0x01, 0x01]);
    }
}
