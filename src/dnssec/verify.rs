//! Verifying one RRset against a zone's trusted keys.

use super::canonical::{signed_data, signed_owner};
use super::crypto::{self, CryptoError, key_tag, key_usable};
use super::{Budget, DnssecLimits, Ede, Outcome};
use crate::wire::rdata::{Dnskey, Rrsig};
use crate::wire::{Name, RData, RType, Record};

/// RFC 1982 serial arithmetic: `a <= b`.
fn serial_le(a: u32, b: u32) -> bool {
    (b.wrapping_sub(a) as i32) >= 0
}

/// A verified RRset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// Set when the RRset was synthesized from a wildcard: the closest
    /// encloser, whose `*` child the signature covers.
    pub wildcard_encloser: Option<Name>,
}

/// Signatures in `records` covering `owner`/`rtype`.
pub fn rrsigs_for<'a>(
    records: &'a [Record],
    owner: &'a Name,
    rtype: RType,
) -> impl Iterator<Item = &'a Rrsig> + 'a {
    records.iter().filter_map(move |r| match &r.rdata {
        RData::Rrsig(s) if r.name == *owner && s.type_covered == rtype => Some(&**s),
        _ => None,
    })
}

/// Verify the RRset `rrset` (all one owner, type and class) with the keys
/// of `zone`. On success the TTLs are capped to the signature's original
/// TTL and remaining validity (RFC 4035 §5.3.3).
///
/// Work is bounded: at most `max_rrsigs_per_rrset` signatures and, per
/// signature, `max_key_tag_collisions` keys are tried, and every attempt
/// is charged to `budget` (KeyTrap, CVE-2023-50387).
pub fn verify_rrset(
    rrset: &mut [Record],
    sigs: &[&Rrsig],
    zone: &Name,
    keys: &[Dnskey],
    now: u32,
    limits: &DnssecLimits,
    budget: &mut Budget,
) -> Result<Verified, Outcome> {
    let Some(first) = rrset.first() else {
        return Err(Outcome::Bogus(Ede::Bogus));
    };
    let owner = first.name.clone();
    let rtype = first.rtype();
    let class = first.class;
    if sigs.is_empty() {
        return Err(Outcome::Bogus(Ede::RrsigsMissing));
    }

    let mut considered = false;
    let mut saw_key = false;
    let mut expired = false;
    let mut not_yet = false;
    let mut supported = false;
    let candidates = sigs
        .iter()
        .filter(|s| {
            s.type_covered == rtype && s.signer == *zone && owner.is_subdomain_of(&s.signer)
        })
        .take(limits.max_rrsigs_per_rrset);
    for sig in candidates {
        considered = true;
        if !crypto::algorithm_supported(sig.algorithm) {
            continue;
        }
        supported = true;
        if !serial_le(sig.inception, now) {
            not_yet = true;
            continue;
        }
        if !serial_le(now, sig.expiration) {
            expired = true;
            continue;
        }
        let Some(data) = signed_data(sig, &owner, class, rrset.iter().map(|r| &r.rdata)) else {
            continue;
        };
        let keys = keys
            .iter()
            .filter(|k| k.algorithm == sig.algorithm && key_usable(k) && key_tag(k) == sig.key_tag)
            .take(limits.max_key_tag_collisions);
        for key in keys {
            saw_key = true;
            budget.charge_validation()?;
            match crypto::verify(sig.algorithm, &key.public_key, &data, &sig.signature) {
                Ok(()) => {
                    let remaining = sig.expiration.wrapping_sub(now);
                    let ttl_cap = sig.original_ttl.min(remaining);
                    for r in rrset.iter_mut() {
                        r.ttl = r.ttl.min(ttl_cap);
                    }
                    let wildcard_encloser = (usize::from(sig.labels) < owner.label_count()
                        && signed_owner(&owner, sig.labels)
                            .is_some_and(|w| w != owner.to_lowercase()))
                    .then(|| owner.suffix(usize::from(sig.labels)))
                    .flatten();
                    return Ok(Verified { wildcard_encloser });
                }
                Err(CryptoError::Unsupported | CryptoError::Invalid) => {}
            }
        }
    }
    let ede = if !considered {
        // Signatures, but none by this zone for this RRset.
        Ede::RrsigsMissing
    } else if saw_key {
        Ede::Bogus
    } else if expired {
        Ede::SignatureExpired
    } else if not_yet {
        Ede::SignatureNotYetValid
    } else if supported {
        Ede::DnskeyMissing
    } else {
        // Only unknown algorithms: the parent's DS check decides whether
        // that makes the zone insecure; here it means no usable signature.
        Ede::UnsupportedDnskeyAlgorithm
    };
    Err(Outcome::Bogus(ede))
}
