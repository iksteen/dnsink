//! Authenticated denial of existence: NSEC (RFC 4035 §5.4, RFC 6840 §4)
//! and NSEC3 (RFC 5155 §8).
//!
//! A [`Denial`] is built from authority records that have already been
//! verified. NSEC records at a delegation point ("parent side") or at a
//! DNAME can't deny names below them, so a parent can't deny data in a
//! child zone. NSEC3 hashing is charged to the query's [`Budget`], and
//! NSEC3 chains with more iterations than allowed make the answer
//! insecure without being hashed at all.

use aws_lc_rs::digest;

use super::encoding::base32hex_decode;
use super::{Budget, DnssecLimits, Ede, Outcome};
use crate::wire::rdata::{Nsec, Nsec3, TypeBitmap};
use crate::wire::{Name, RData, RType, Record};

const NSEC3_SHA1: u8 = 1;
const NSEC3_OPT_OUT: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    Secure,
    /// Valid, but only proves the answer insecure: NSEC3 opt-out, or an
    /// iteration count above the limit.
    Insecure(Option<Ede>),
    /// No valid proof in the response.
    Missing,
}

/// What a DS denial says about a name, for finding zone cuts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    /// A delegation without DS: the child is unsigned.
    Insecure,
    NotACut,
}

pub struct Denial<'a> {
    zone: &'a Name,
    nsec: Vec<(&'a Name, &'a Nsec)>,
    nsec3: Vec<([u8; 20], &'a Nsec3)>,
    salt: &'a [u8],
    iterations: u16,
    too_many_iterations: bool,
}

fn common_ancestor(a: &Name, b: &Name) -> Name {
    let max = a.label_count().min(b.label_count());
    (0..=max)
        .rev()
        .filter_map(|k| Some((a.suffix(k)?, b.suffix(k)?)))
        .find(|(x, y)| x == y)
        .map(|(x, _)| x)
        .unwrap_or_else(Name::root)
}

fn wildcard_of(name: &Name) -> Option<Name> {
    Name::from_labels(std::iter::once(&b"*"[..]).chain(name.labels())).ok()
}

/// Whether `name` falls strictly between `owner` and `next` in canonical
/// order, with the last record wrapping around to the apex.
fn nsec_covers(owner: &Name, next: &Name, name: &Name) -> bool {
    use std::cmp::Ordering::*;
    let after_owner = owner.canonical_cmp(name) == Less;
    let before_next = name.canonical_cmp(next) == Less;
    if owner.canonical_cmp(next) == Less {
        after_owner && before_next
    } else {
        after_owner || before_next
    }
}

fn hash_covers(owner: &[u8], next: &[u8], hash: &[u8]) -> bool {
    if owner < next {
        owner < hash && hash < next
    } else {
        owner < hash || hash < next
    }
}

/// Delegation point (NS without SOA) or DNAME: can't deny names below.
fn blocks_descendants(types: &TypeBitmap) -> bool {
    types.contains(RType::DNAME) || (types.contains(RType::NS) && !types.contains(RType::SOA))
}

fn type_absent(types: &TypeBitmap, qtype: RType) -> bool {
    if types.contains(qtype) || (qtype != RType::CNAME && types.contains(RType::CNAME)) {
        return false;
    }
    if qtype == RType::DS {
        // A child-side apex record can't deny the parent's DS.
        !types.contains(RType::SOA)
    } else {
        // A parent-side delegation record can only deny DS.
        !(types.contains(RType::NS) && !types.contains(RType::SOA))
    }
}

pub fn nsec3_hash(name: &Name, salt: &[u8], iterations: u16) -> [u8; 20] {
    let round = |input: &[u8]| {
        let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(input);
        ctx.update(salt);
        let mut out = [0u8; 20];
        out.copy_from_slice(ctx.finish().as_ref());
        out
    };
    let mut h = round(name.to_lowercase().as_wire());
    for _ in 0..iterations {
        h = round(&h);
    }
    h
}

enum Encloser<'a> {
    /// The query name itself has a matching NSEC3.
    QnameMatches(&'a Nsec3),
    Found {
        ce: Name,
        next_closer_cover: &'a Nsec3,
    },
    NoProof,
}

impl<'a> Denial<'a> {
    /// Collect the NSEC/NSEC3 records of `zone` from verified `records`.
    pub fn new(zone: &'a Name, records: &'a [Record], limits: &DnssecLimits) -> Denial<'a> {
        let mut nsec = Vec::new();
        let mut nsec3 = Vec::new();
        for r in records {
            match &r.rdata {
                RData::Nsec(n) if r.name.is_subdomain_of(zone) => nsec.push((&r.name, &**n)),
                RData::Nsec3(n)
                    if n.hash_algorithm == NSEC3_SHA1 && n.flags & !NSEC3_OPT_OUT == 0 =>
                {
                    let Some(label) = r.name.labels().next() else {
                        continue;
                    };
                    if r.name.parent().as_ref() != Some(zone) || n.next_hashed.len() != 20 {
                        continue;
                    }
                    if let Some(hash) =
                        base32hex_decode(label).and_then(|h| <[u8; 20]>::try_from(h).ok())
                    {
                        nsec3.push((hash, &**n));
                    }
                }
                _ => {}
            }
        }
        // All NSEC3 records of one proof must share the chain parameters.
        let (salt, iterations) = nsec3
            .first()
            .map_or((&[][..], 0), |(_, n)| (&n.salt[..], n.iterations));
        nsec3.retain(|(_, n)| *n.salt == *salt && n.iterations == iterations);
        Denial {
            zone,
            nsec,
            nsec3,
            salt,
            iterations,
            too_many_iterations: iterations > limits.max_nsec3_iterations,
        }
    }

    fn uses_nsec3(&self) -> bool {
        self.nsec.is_empty() && !self.nsec3.is_empty()
    }

    fn hash(&self, name: &Name, budget: &mut Budget) -> Result<[u8; 20], Outcome> {
        budget.charge_hash()?;
        Ok(nsec3_hash(name, self.salt, self.iterations))
    }

    fn nsec3_matching(&self, hash: &[u8; 20]) -> Option<&'a Nsec3> {
        self.nsec3.iter().find(|(h, _)| h == hash).map(|(_, n)| *n)
    }

    fn nsec3_covering(&self, hash: &[u8; 20]) -> Option<&'a Nsec3> {
        self.nsec3
            .iter()
            .find(|(h, n)| hash_covers(h, &n.next_hashed, hash))
            .map(|(_, n)| *n)
    }

    fn nsec_matching(&self, name: &Name) -> Option<&'a Nsec> {
        self.nsec.iter().find(|(o, _)| *o == name).map(|(_, n)| *n)
    }

    /// An NSEC proving `name` does not exist (and usable for it).
    fn nsec_covering(&self, name: &Name) -> Option<(&'a Name, &'a Nsec)> {
        self.nsec
            .iter()
            .find(|(o, n)| {
                *o != name
                    && nsec_covers(o, &n.next, name)
                    && !(name.is_subdomain_of(o) && blocks_descendants(&n.types))
            })
            .copied()
    }

    /// RFC 4035 §5.4: the closest encloser is the deepest ancestor of
    /// `name` shared with the covering NSEC's owner or next name.
    fn nsec_encloser(&self, name: &Name, owner: &Name, next: &Name) -> Name {
        let a = common_ancestor(name, owner);
        let b = common_ancestor(name, next);
        let ce = if a.label_count() >= b.label_count() {
            a
        } else {
            b
        };
        if ce.is_subdomain_of(self.zone) {
            ce
        } else {
            self.zone.clone()
        }
    }

    /// RFC 5155 §8.3 closest encloser proof.
    fn closest_encloser(&self, qname: &Name, budget: &mut Budget) -> Result<Encloser<'a>, Outcome> {
        if !qname.is_subdomain_of(self.zone) {
            return Ok(Encloser::NoProof);
        }
        let mut prev_cover: Option<&Nsec3> = None;
        for k in (self.zone.label_count()..=qname.label_count()).rev() {
            let name = qname.suffix(k).expect("k <= label count");
            let hash = self.hash(&name, budget)?;
            if let Some(m) = self.nsec3_matching(&hash) {
                if k == qname.label_count() {
                    return Ok(Encloser::QnameMatches(m));
                }
                if blocks_descendants(&m.types) {
                    return Ok(Encloser::NoProof);
                }
                return Ok(match prev_cover {
                    Some(c) => Encloser::Found {
                        ce: name,
                        next_closer_cover: c,
                    },
                    None => Encloser::NoProof,
                });
            }
            prev_cover = self.nsec3_covering(&hash);
        }
        Ok(Encloser::NoProof)
    }

    fn nsec3_iterations_check(&self) -> Option<Proof> {
        (self.uses_nsec3() && self.too_many_iterations)
            .then_some(Proof::Insecure(Some(Ede::UnsupportedNsec3Iterations)))
    }

    /// Proof that `qname` does not exist (NXDOMAIN).
    pub fn nxdomain(&self, qname: &Name, budget: &mut Budget) -> Result<Proof, Outcome> {
        if let Some(p) = self.nsec3_iterations_check() {
            return Ok(p);
        }
        if !self.nsec.is_empty() {
            let Some((owner, cover)) = self.nsec_covering(qname) else {
                return Ok(Proof::Missing);
            };
            let ce = self.nsec_encloser(qname, owner, &cover.next);
            let Some(wildcard) = wildcard_of(&ce) else {
                return Ok(Proof::Missing);
            };
            let wildcard_denied = wildcard == *qname || self.nsec_covering(&wildcard).is_some();
            return Ok(if wildcard_denied {
                Proof::Secure
            } else {
                Proof::Missing
            });
        }
        if self.nsec3.is_empty() {
            return Ok(Proof::Missing);
        }
        let Encloser::Found {
            ce,
            next_closer_cover,
        } = self.closest_encloser(qname, budget)?
        else {
            return Ok(Proof::Missing);
        };
        let Some(wildcard) = wildcard_of(&ce) else {
            return Ok(Proof::Missing);
        };
        let hash = self.hash(&wildcard, budget)?;
        if self.nsec3_covering(&hash).is_none() {
            return Ok(Proof::Missing);
        }
        Ok(if next_closer_cover.flags & NSEC3_OPT_OUT != 0 {
            Proof::Insecure(None)
        } else {
            Proof::Secure
        })
    }

    /// Proof that `qname` exists but has no `qtype` records (NODATA).
    pub fn nodata(
        &self,
        qname: &Name,
        qtype: RType,
        budget: &mut Budget,
    ) -> Result<Proof, Outcome> {
        if let Some(p) = self.nsec3_iterations_check() {
            return Ok(p);
        }
        if !self.nsec.is_empty() {
            if let Some(m) = self.nsec_matching(qname) {
                return Ok(if type_absent(&m.types, qtype) {
                    Proof::Secure
                } else {
                    Proof::Missing
                });
            }
            if let Some((owner, cover)) = self.nsec_covering(qname) {
                // Empty non-terminal: the next name lies below qname.
                if cover.next.is_subdomain_of(qname) && cover.next != *qname {
                    return Ok(Proof::Secure);
                }
                // Wildcard NODATA.
                let ce = self.nsec_encloser(qname, owner, &cover.next);
                if let Some(m) = wildcard_of(&ce).and_then(|w| self.nsec_matching(&w))
                    && type_absent(&m.types, qtype)
                {
                    return Ok(Proof::Secure);
                }
            }
            return Ok(Proof::Missing);
        }
        if self.nsec3.is_empty() {
            return Ok(Proof::Missing);
        }
        match self.closest_encloser(qname, budget)? {
            Encloser::QnameMatches(m) => Ok(if type_absent(&m.types, qtype) {
                Proof::Secure
            } else {
                Proof::Missing
            }),
            Encloser::Found {
                ce,
                next_closer_cover,
            } => {
                // RFC 5155 §8.6: DS at an opt-out (unsigned) delegation.
                if qtype == RType::DS && next_closer_cover.flags & NSEC3_OPT_OUT != 0 {
                    return Ok(Proof::Insecure(None));
                }
                // §8.7: wildcard NODATA.
                let Some(wildcard) = wildcard_of(&ce) else {
                    return Ok(Proof::Missing);
                };
                let hash = self.hash(&wildcard, budget)?;
                Ok(match self.nsec3_matching(&hash) {
                    Some(m) if type_absent(&m.types, qtype) => Proof::Secure,
                    _ => Proof::Missing,
                })
            }
            Encloser::NoProof => Ok(Proof::Missing),
        }
    }

    /// Proof that `qname` itself doesn't exist, for an answer synthesized
    /// from the wildcard below `encloser` (RFC 4035 §5.3.4, RFC 5155 §8.8).
    pub fn wildcard_expansion(
        &self,
        qname: &Name,
        encloser: &Name,
        budget: &mut Budget,
    ) -> Result<Proof, Outcome> {
        if let Some(p) = self.nsec3_iterations_check() {
            return Ok(p);
        }
        if !self.nsec.is_empty() {
            return Ok(if self.nsec_covering(qname).is_some() {
                Proof::Secure
            } else {
                Proof::Missing
            });
        }
        let Some(next_closer) = qname.suffix(encloser.label_count() + 1) else {
            return Ok(Proof::Missing);
        };
        if self.nsec3.is_empty() || !qname.is_subdomain_of(encloser) || next_closer == *encloser {
            return Ok(Proof::Missing);
        }
        let hash = self.hash(&next_closer, budget)?;
        Ok(if self.nsec3_covering(&hash).is_some() {
            Proof::Secure
        } else {
            Proof::Missing
        })
    }

    /// For a validated DS NODATA at `name`: is `name` an unsigned
    /// delegation, or no zone cut at all?
    pub fn cut(&self, name: &Name, budget: &mut Budget) -> Result<Cut, Outcome> {
        let is_delegation = |t: &TypeBitmap| t.contains(RType::NS) && !t.contains(RType::SOA);
        if !self.nsec.is_empty() {
            return Ok(match self.nsec_matching(name) {
                Some(m) if is_delegation(&m.types) => Cut::Insecure,
                _ => Cut::NotACut,
            });
        }
        if self.nsec3.is_empty() || self.too_many_iterations {
            return Ok(Cut::NotACut);
        }
        Ok(match self.closest_encloser(name, budget)? {
            Encloser::QnameMatches(m) if is_delegation(&m.types) => Cut::Insecure,
            Encloser::Found {
                next_closer_cover, ..
            } if next_closer_cover.flags & NSEC3_OPT_OUT != 0 => Cut::Insecure,
            _ => Cut::NotACut,
        })
    }
}
