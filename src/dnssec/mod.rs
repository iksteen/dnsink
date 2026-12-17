//! DNSSEC validation primitives: crypto, canonical form, RRset
//! verification and authenticated denial (NSEC and NSEC3).
//!
//! These are pure functions over already-parsed records. The recursor
//! drives them (finding keys from the trust anchor down) and threads one
//! [`Budget`] per client query through every check, so a hostile zone can
//! only make dnsink do a bounded amount of crypto and hashing.

mod anchors;
pub mod canonical;
pub mod crypto;
pub mod denial;
pub mod encoding;
mod verify;

#[cfg(test)]
mod tests;

pub use anchors::root_trust_anchors;
pub use denial::{Cut, Denial, Proof};
pub use verify::{Verified, rrsigs_for, verify_rrset};

use crate::wire::Name;
use crate::wire::rdata::{Dnskey, Ds};

/// Bounds on validation work (KeyTrap, NSEC3 hashing: CVE-2023-50387 and
/// CVE-2023-50868).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnssecLimits {
    /// Keys tried per signature when key tags collide.
    pub max_key_tag_collisions: usize,
    /// Signatures tried per RRset.
    pub max_rrsigs_per_rrset: usize,
    /// Signature verifications per client query, in total.
    pub max_validations: usize,
    /// NSEC3 hash computations per client query, in total.
    pub max_nsec3_hashes: usize,
    /// NSEC3 records with more iterations make a response insecure
    /// instead of being hashed (RFC 9276 §3.2).
    pub max_nsec3_iterations: u16,
}

impl Default for DnssecLimits {
    fn default() -> DnssecLimits {
        DnssecLimits {
            max_key_tag_collisions: 4,
            max_rrsigs_per_rrset: 8,
            max_validations: 64,
            max_nsec3_hashes: 64,
            max_nsec3_iterations: 50,
        }
    }
}

/// Validation work left for one client query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Budget {
    pub validations_left: usize,
    pub hashes_left: usize,
    /// Signature verifications performed (for statistics and tests).
    pub validations_done: usize,
}

impl Budget {
    pub fn new(limits: &DnssecLimits) -> Budget {
        Budget {
            validations_left: limits.max_validations,
            hashes_left: limits.max_nsec3_hashes,
            validations_done: 0,
        }
    }

    fn charge_validation(&mut self) -> Result<(), Outcome> {
        if self.validations_left == 0 {
            return Err(Outcome::Exhausted);
        }
        self.validations_left -= 1;
        self.validations_done += 1;
        Ok(())
    }

    fn charge_hash(&mut self) -> Result<(), Outcome> {
        if self.hashes_left == 0 {
            return Err(Outcome::Exhausted);
        }
        self.hashes_left -= 1;
        Ok(())
    }
}

/// Why validation did not succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Provably unsigned (or signed with algorithms we can't check).
    Insecure,
    Bogus(Ede),
    /// The query's validation budget ran out.
    Exhausted,
}

/// Extended DNS Error codes (RFC 8914) for validation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ede {
    UnsupportedDnskeyAlgorithm,
    UnsupportedDsDigest,
    Bogus,
    SignatureExpired,
    SignatureNotYetValid,
    DnskeyMissing,
    RrsigsMissing,
    NoZoneKeyBit,
    NsecMissing,
    UnsupportedNsec3Iterations,
}

impl Ede {
    pub fn code(self) -> u16 {
        match self {
            Ede::UnsupportedDnskeyAlgorithm => 1,
            Ede::UnsupportedDsDigest => 2,
            Ede::Bogus => 6,
            Ede::SignatureExpired => 7,
            Ede::SignatureNotYetValid => 8,
            Ede::DnskeyMissing => 9,
            Ede::RrsigsMissing => 10,
            Ede::NoZoneKeyBit => 11,
            Ede::NsecMissing => 12,
            Ede::UnsupportedNsec3Iterations => 27,
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Ede::UnsupportedDnskeyAlgorithm => "unsupported DNSKEY algorithm",
            Ede::UnsupportedDsDigest => "unsupported DS digest type",
            Ede::Bogus => "DNSSEC bogus",
            Ede::SignatureExpired => "signature expired",
            Ede::SignatureNotYetValid => "signature not yet valid",
            Ede::DnskeyMissing => "no DNSKEY matches the DS",
            Ede::RrsigsMissing => "RRSIGs missing",
            Ede::NoZoneKeyBit => "no zone key bit set",
            Ede::NsecMissing => "no proof of non-existence",
            Ede::UnsupportedNsec3Iterations => "NSEC3 iterations above limit",
        }
    }
}

/// Keys of `owner`'s DNSKEY set that a DS (or trust anchor) vouches for:
/// matching key tag, algorithm and digest. At most
/// `max_key_tag_collisions` digests are computed per DS.
///
/// `Err(Insecure)` when no DS uses a supported algorithm and digest type
/// (RFC 4035 §5.2: treat the zone as unsigned).
pub fn trusted_keys<'a>(
    owner: &Name,
    ds_set: &[Ds],
    dnskeys: &'a [Dnskey],
    limits: &DnssecLimits,
) -> Result<Vec<&'a Dnskey>, Outcome> {
    let usable: Vec<&Ds> = ds_set
        .iter()
        .filter(|ds| {
            crypto::algorithm_supported(ds.algorithm) && crypto::digest_supported(ds.digest_type)
        })
        .collect();
    if usable.is_empty() {
        return Err(Outcome::Insecure);
    }
    // RFC 4509 §3: if a SHA-256 DS exists, ignore SHA-1 ones.
    let has_sha256 = usable
        .iter()
        .any(|ds| ds.digest_type == crypto::DIGEST_SHA256);
    let mut trusted = Vec::new();
    for ds in usable {
        if has_sha256 && ds.digest_type == crypto::DIGEST_SHA1 {
            continue;
        }
        let candidates = dnskeys
            .iter()
            .filter(|k| {
                k.algorithm == ds.algorithm && k.protocol == 3 && crypto::key_tag(k) == ds.key_tag
            })
            .take(limits.max_key_tag_collisions);
        for key in candidates {
            if key.flags & crypto::DNSKEY_REVOKE != 0 {
                continue;
            }
            if crypto::ds_digest(owner, key, ds.digest_type).is_some_and(|d| *d == *ds.digest)
                && !trusted.contains(&key)
            {
                trusted.push(key);
            }
        }
    }
    if trusted.is_empty() {
        let any_zone_key = dnskeys.iter().any(|k| k.flags & crypto::DNSKEY_ZONE != 0);
        return Err(Outcome::Bogus(if dnskeys.is_empty() || any_zone_key {
            Ede::DnskeyMissing
        } else {
            Ede::NoZoneKeyBit
        }));
    }
    Ok(trusted)
}
