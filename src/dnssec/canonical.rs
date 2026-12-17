//! Canonical form (RFC 4034 §6) and the data an RRSIG signs (§3.1.8.1).

use crate::wire::rdata::{Mx, Rrsig, Soa, Srv};
use crate::wire::{Class, Name, RData};

/// RDATA in canonical form: uncompressed, with embedded names lowercased
/// for the types RFC 4034 §6.2 lists (as amended by RFC 6840 §5.1, which
/// takes NSEC off the list). Types we keep opaque are used as received.
pub fn canonical_rdata(rdata: &RData) -> Vec<u8> {
    let lowered = match rdata {
        RData::Ns(n) => RData::Ns(n.to_lowercase()),
        RData::Cname(n) => RData::Cname(n.to_lowercase()),
        RData::Dname(n) => RData::Dname(n.to_lowercase()),
        RData::Ptr(n) => RData::Ptr(n.to_lowercase()),
        RData::Mx(mx) => RData::Mx(Box::new(Mx {
            preference: mx.preference,
            exchange: mx.exchange.to_lowercase(),
        })),
        RData::Soa(soa) => RData::Soa(Box::new(Soa {
            mname: soa.mname.to_lowercase(),
            rname: soa.rname.to_lowercase(),
            ..(**soa).clone()
        })),
        RData::Srv(srv) => RData::Srv(Box::new(Srv {
            target: srv.target.to_lowercase(),
            ..(**srv).clone()
        })),
        RData::Rrsig(sig) => RData::Rrsig(Box::new(Rrsig {
            signer: sig.signer.to_lowercase(),
            ..(**sig).clone()
        })),
        other => return other.to_wire(),
    };
    lowered.to_wire()
}

/// The owner name the signature covers: `owner`, or the wildcard it was
/// expanded from when the RRSIG has fewer labels (RFC 4035 §5.3.2).
/// `None` if the label count is impossible.
pub fn signed_owner(owner: &Name, labels: u8) -> Option<Name> {
    let labels = usize::from(labels);
    let count = owner.label_count();
    let is_wildcard = owner.labels().next() == Some(&b"*"[..]);
    let own = count - usize::from(is_wildcard);
    if labels > count {
        return None;
    }
    if labels >= own {
        return Some(owner.to_lowercase());
    }
    let base = owner.suffix(labels)?;
    Name::from_labels(std::iter::once(&b"*"[..]).chain(base.labels()))
        .ok()
        .map(|n| n.to_lowercase())
}

/// RRSIG RDATA without the signature, signer lowercased, then each RR of
/// the set in canonical order with the original TTL (duplicates removed).
pub fn signed_data<'a>(
    sig: &Rrsig,
    owner: &Name,
    class: Class,
    rdatas: impl IntoIterator<Item = &'a RData>,
) -> Option<Vec<u8>> {
    let owner = signed_owner(owner, sig.labels)?;
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&sig.type_covered.0.to_be_bytes());
    out.push(sig.algorithm);
    out.push(sig.labels);
    out.extend_from_slice(&sig.original_ttl.to_be_bytes());
    out.extend_from_slice(&sig.expiration.to_be_bytes());
    out.extend_from_slice(&sig.inception.to_be_bytes());
    out.extend_from_slice(&sig.key_tag.to_be_bytes());
    out.extend_from_slice(sig.signer.to_lowercase().as_wire());

    let mut rdatas: Vec<Vec<u8>> = rdatas.into_iter().map(canonical_rdata).collect();
    rdatas.sort();
    rdatas.dedup();
    for rdata in rdatas {
        out.extend_from_slice(owner.as_wire());
        out.extend_from_slice(&sig.type_covered.0.to_be_bytes());
        out.extend_from_slice(&class.0.to_be_bytes());
        out.extend_from_slice(&sig.original_ttl.to_be_bytes());
        out.extend_from_slice(&u16::try_from(rdata.len()).ok()?.to_be_bytes());
        out.extend_from_slice(&rdata);
    }
    Some(out)
}
