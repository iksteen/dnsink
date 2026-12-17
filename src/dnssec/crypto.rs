//! Signature verification, key tags and DS digests (via aws-lc-rs).

use aws_lc_rs::digest;
use aws_lc_rs::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};

use crate::wire::Name;
use crate::wire::rdata::Dnskey;

pub const DNSKEY_ZONE: u16 = 0x0100;
pub const DNSKEY_REVOKE: u16 = 0x0080;
pub const DNSKEY_SEP: u16 = 0x0001;

pub const ALG_RSASHA1: u8 = 5;
pub const ALG_RSASHA1_NSEC3: u8 = 7;
pub const ALG_RSASHA256: u8 = 8;
pub const ALG_RSASHA512: u8 = 10;
pub const ALG_ECDSAP256: u8 = 13;
pub const ALG_ECDSAP384: u8 = 14;
pub const ALG_ED25519: u8 = 15;

pub const DIGEST_SHA1: u8 = 1;
pub const DIGEST_SHA256: u8 = 2;
pub const DIGEST_SHA384: u8 = 4;

/// Signing algorithms we can validate. Anything else (Ed448, GOST, DSA,
/// private algorithms) makes a zone insecure, never bogus (RFC 4035 §5.2).
pub fn algorithm_supported(alg: u8) -> bool {
    matches!(
        alg,
        ALG_RSASHA1
            | ALG_RSASHA1_NSEC3
            | ALG_RSASHA256
            | ALG_RSASHA512
            | ALG_ECDSAP256
            | ALG_ECDSAP384
            | ALG_ED25519
    )
}

pub fn digest_supported(digest_type: u8) -> bool {
    matches!(digest_type, DIGEST_SHA1 | DIGEST_SHA256 | DIGEST_SHA384)
}

/// RFC 4034 Appendix B (algorithm 1 is not supported, so its special
/// case is not needed).
pub fn key_tag(key: &Dnskey) -> u16 {
    let mut rdata = Vec::with_capacity(4 + key.public_key.len());
    rdata.extend_from_slice(&key.flags.to_be_bytes());
    rdata.push(key.protocol);
    rdata.push(key.algorithm);
    rdata.extend_from_slice(&key.public_key);
    let mut acc: u32 = 0;
    for (i, b) in rdata.iter().enumerate() {
        acc += if i % 2 == 0 {
            u32::from(*b) << 8
        } else {
            u32::from(*b)
        };
    }
    acc += (acc >> 16) & 0xffff;
    (acc & 0xffff) as u16
}

fn dnskey_rdata(key: &Dnskey) -> Vec<u8> {
    let mut rdata = Vec::with_capacity(4 + key.public_key.len());
    rdata.extend_from_slice(&key.flags.to_be_bytes());
    rdata.push(key.protocol);
    rdata.push(key.algorithm);
    rdata.extend_from_slice(&key.public_key);
    rdata
}

/// DS digest of `key` owned by `owner` (RFC 4034 §5.1.4), or `None` for an
/// unsupported digest type.
pub fn ds_digest(owner: &Name, key: &Dnskey, digest_type: u8) -> Option<Vec<u8>> {
    let alg = match digest_type {
        DIGEST_SHA1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        DIGEST_SHA256 => &digest::SHA256,
        DIGEST_SHA384 => &digest::SHA384,
        _ => return None,
    };
    let mut ctx = digest::Context::new(alg);
    ctx.update(owner.to_lowercase().as_wire());
    ctx.update(&dnskey_rdata(key));
    Some(ctx.finish().as_ref().to_vec())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// Algorithm or key format we can't use (treated like an unknown
    /// algorithm).
    Unsupported,
    /// The signature does not verify.
    Invalid,
}

/// RFC 3110 §2: exponent length (1 or 3 bytes), exponent, modulus.
fn rsa_components(key: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&first, rest) = key.split_first()?;
    let (elen, rest) = if first == 0 {
        if rest.len() < 2 {
            return None;
        }
        (
            usize::from(u16::from_be_bytes([rest[0], rest[1]])),
            &rest[2..],
        )
    } else {
        (usize::from(first), rest)
    };
    if elen == 0 || rest.len() <= elen {
        return None;
    }
    let (e, n) = rest.split_at(elen);
    Some((e, n))
}

/// Verify `signature` over `message` with a DNSKEY's public key.
pub fn verify(
    algorithm: u8,
    public_key: &[u8],
    message: &[u8],
    sig: &[u8],
) -> Result<(), CryptoError> {
    let result = match algorithm {
        ALG_RSASHA1 | ALG_RSASHA1_NSEC3 | ALG_RSASHA256 | ALG_RSASHA512 => {
            let (e, n) = rsa_components(public_key).ok_or(CryptoError::Unsupported)?;
            // aws-lc-rs verifies 1024..=8192-bit moduli; smaller keys are as
            // good as unsigned and treated like an unknown algorithm.
            let bits = n
                .iter()
                .position(|&b| b != 0)
                .map_or(0, |i| (n.len() - i) * 8);
            if !(1024..=8192).contains(&bits) {
                return Err(CryptoError::Unsupported);
            }
            let params = match algorithm {
                ALG_RSASHA256 => &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                ALG_RSASHA512 => &signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY,
                _ => &signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
            };
            RsaPublicKeyComponents { n, e }.verify(params, message, sig)
        }
        ALG_ECDSAP256 | ALG_ECDSAP384 => {
            let (alg, len) = if algorithm == ALG_ECDSAP256 {
                (&signature::ECDSA_P256_SHA256_FIXED, 64)
            } else {
                (&signature::ECDSA_P384_SHA384_FIXED, 96)
            };
            if public_key.len() != len {
                return Err(CryptoError::Unsupported);
            }
            // DNSSEC stores x || y; aws-lc-rs wants the uncompressed SEC1 point.
            let mut point = Vec::with_capacity(len + 1);
            point.push(4);
            point.extend_from_slice(public_key);
            UnparsedPublicKey::new(alg, &point).verify(message, sig)
        }
        ALG_ED25519 => {
            if public_key.len() != 32 {
                return Err(CryptoError::Unsupported);
            }
            UnparsedPublicKey::new(&signature::ED25519, public_key).verify(message, sig)
        }
        _ => return Err(CryptoError::Unsupported),
    };
    result.map_err(|_| CryptoError::Invalid)
}

/// Whether `key` can be used at all: a zone key, DNSSEC protocol, not
/// revoked, and an algorithm and key format we support.
pub fn key_usable(key: &Dnskey) -> bool {
    key.protocol == 3
        && key.flags & DNSKEY_ZONE != 0
        && key.flags & DNSKEY_REVOKE == 0
        && algorithm_supported(key.algorithm)
}
