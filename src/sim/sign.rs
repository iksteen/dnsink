//! Signing simulated zones (DNSKEY, RRSIG, NSEC or NSEC3), for DNSSEC
//! tests. Keys are Ed25519 or ECDSA P-256, generated with aws-lc-rs.

use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair,
};

use super::zone::Zone;
use crate::dnssec::canonical::signed_data;
use crate::dnssec::crypto::{self, DIGEST_SHA256, DNSKEY_SEP};
use crate::dnssec::denial::nsec3_hash;
use crate::dnssec::encoding::base32hex_encode;
use crate::wire::rdata::{Dnskey, Ds, Nsec, Nsec3, Nsec3Param, Rrsig, TypeBitmap};
use crate::wire::{Class, Name, RData, RType, Record};

enum Pair {
    Ed25519(Ed25519KeyPair),
    Ecdsa(EcdsaKeyPair),
}

/// A zone signing key.
#[derive(Clone)]
pub struct SigningKey {
    pub dnskey: Dnskey,
    pair: Arc<Pair>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SigningKey(tag {}, alg {})",
            self.tag(),
            self.dnskey.algorithm
        )
    }
}

impl SigningKey {
    /// `flags` 257 for a KSK (or CSK), 256 for a ZSK.
    pub fn ed25519(flags: u16) -> SigningKey {
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");
        let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref()).expect("pkcs8");
        SigningKey {
            dnskey: Dnskey {
                flags,
                protocol: 3,
                algorithm: crypto::ALG_ED25519,
                public_key: pair.public_key().as_ref().into(),
            },
            pair: Arc::new(Pair::Ed25519(pair)),
        }
    }

    pub fn ecdsa_p256(flags: u16) -> SigningKey {
        let rng = SystemRandom::new();
        let doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("keygen");
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref())
            .expect("pkcs8");
        SigningKey {
            dnskey: Dnskey {
                flags,
                protocol: 3,
                algorithm: crypto::ALG_ECDSAP256,
                // Strip the SEC1 0x04 prefix: DNSSEC stores x || y.
                public_key: pair.public_key().as_ref()[1..].into(),
            },
            pair: Arc::new(Pair::Ecdsa(pair)),
        }
    }

    pub fn tag(&self) -> u16 {
        crypto::key_tag(&self.dnskey)
    }

    /// The SHA-256 DS record for this key at `owner`.
    pub fn ds(&self, owner: &Name) -> Ds {
        Ds {
            key_tag: self.tag(),
            algorithm: self.dnskey.algorithm,
            digest_type: DIGEST_SHA256,
            digest: crypto::ds_digest(owner, &self.dnskey, DIGEST_SHA256)
                .expect("sha256")
                .into(),
        }
    }

    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        match &*self.pair {
            Pair::Ed25519(p) => p.sign(data).as_ref().to_vec(),
            Pair::Ecdsa(p) => p
                .sign(&SystemRandom::new(), data)
                .expect("sign")
                .as_ref()
                .to_vec(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenialKind {
    Nsec,
    Nsec3 {
        iterations: u16,
        salt: Vec<u8>,
        opt_out: bool,
    },
}

#[derive(Debug, Clone)]
pub struct SignOptions {
    pub denial: DenialKind,
    pub inception: u32,
    pub expiration: u32,
}

impl Default for SignOptions {
    fn default() -> SignOptions {
        SignOptions {
            denial: DenialKind::Nsec,
            inception: 1_600_000_000,
            expiration: 1_800_000_000,
        }
    }
}

/// How a zone was signed, so answers can include the right proofs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    pub nsec3: Option<(Vec<u8>, u16)>,
}

/// An RRSIG over `rrset` by `key` (no signature yet if `key` is None).
pub fn make_rrsig(rrset: &[Record], signer: &Name, key: &SigningKey, opts: &SignOptions) -> Record {
    let owner = &rrset[0].name;
    let wildcard = owner.labels().next() == Some(&b"*"[..]);
    let labels = owner.label_count() - usize::from(wildcard);
    let mut sig = Rrsig {
        type_covered: rrset[0].rtype(),
        algorithm: key.dnskey.algorithm,
        labels: labels as u8,
        original_ttl: rrset[0].ttl,
        expiration: opts.expiration,
        inception: opts.inception,
        key_tag: key.tag(),
        signer: signer.clone(),
        signature: Box::new([]),
    };
    let data =
        signed_data(&sig, owner, rrset[0].class, rrset.iter().map(|r| &r.rdata)).expect("signable");
    sig.signature = key.sign(&data).into();
    Record {
        name: owner.clone(),
        class: Class::IN,
        ttl: rrset[0].ttl,
        rdata: RData::Rrsig(Box::new(sig)),
    }
}

fn sort_canonical(names: &mut Vec<Name>) {
    names.sort_by(|a, b| a.canonical_cmp(b));
    names.dedup();
}

impl Zone {
    /// Whether `name` is authoritative data here (not below a cut).
    pub(crate) fn authoritative(&self, name: &Name) -> bool {
        if !name.is_subdomain_of(&self.origin) {
            return false;
        }
        let base = self.origin.label_count();
        !(base + 1..name.label_count()).any(|k| {
            let anc = name.suffix(k).unwrap();
            self.records
                .iter()
                .any(|r| r.name == anc && r.rtype() == RType::NS)
        })
    }

    pub(crate) fn is_cut(&self, name: &Name) -> bool {
        *name != self.origin
            && self
                .records
                .iter()
                .any(|r| r.name == *name && r.rtype() == RType::NS)
    }

    /// Sign the zone: DNSKEYs at the apex, an NSEC or NSEC3 chain, and an
    /// RRSIG for every authoritative RRset. With both KSKs (SEP flag) and
    /// ZSKs, KSKs sign only the DNSKEY set.
    pub fn sign(&mut self, keys: &[SigningKey], opts: &SignOptions) {
        let origin = self.origin.clone();
        for k in keys {
            self.records.push(Record {
                name: origin.clone(),
                class: Class::IN,
                ttl: 3600,
                rdata: RData::Dnskey(Box::new(k.dnskey.clone())),
            });
        }
        let neg_ttl = self
            .records
            .iter()
            .find_map(|r| match &r.rdata {
                RData::Soa(s) if r.name == origin => Some(s.minimum.min(r.ttl)),
                _ => None,
            })
            .unwrap_or(300);

        let mut owners: Vec<Name> = self
            .records
            .iter()
            .map(|r| r.name.clone())
            .filter(|n| self.authoritative(n))
            .collect();
        sort_canonical(&mut owners);
        let types_at = |zone: &Zone, name: &Name| -> Vec<RType> {
            let cut = zone.is_cut(name);
            let mut t: Vec<RType> = zone
                .records
                .iter()
                .filter(|r| r.name == *name)
                .map(Record::rtype)
                .filter(|t| !cut || matches!(*t, RType::NS | RType::DS))
                .collect();
            t.sort_by_key(|t| t.0);
            t.dedup();
            t
        };

        match &opts.denial {
            DenialKind::Nsec => {
                for (i, name) in owners.iter().enumerate() {
                    let next = owners.get(i + 1).cloned().unwrap_or_else(|| origin.clone());
                    let mut types = types_at(self, name);
                    types.extend([RType::NSEC, RType::RRSIG]);
                    self.records.push(Record {
                        name: name.clone(),
                        class: Class::IN,
                        ttl: neg_ttl,
                        rdata: RData::Nsec(Box::new(Nsec {
                            next,
                            types: TypeBitmap::from_types(types),
                        })),
                    });
                }
                self.signed = Some(Signed { nsec3: None });
            }
            DenialKind::Nsec3 {
                iterations,
                salt,
                opt_out,
            } => {
                let insecure_cut = |zone: &Zone, n: &Name| {
                    zone.is_cut(n)
                        && !zone
                            .records
                            .iter()
                            .any(|r| r.name == *n && r.rtype() == RType::DS)
                };
                let mut hashed: Vec<Name> = Vec::new();
                for name in &owners {
                    if *opt_out && insecure_cut(self, name) {
                        continue;
                    }
                    for k in origin.label_count()..=name.label_count() {
                        hashed.push(name.suffix(k).unwrap());
                    }
                }
                sort_canonical(&mut hashed);
                let mut entries: Vec<([u8; 20], Vec<RType>)> = hashed
                    .iter()
                    .map(|n| {
                        let mut types = types_at(self, n);
                        if types.iter().any(|t| *t != RType::NS || !self.is_cut(n))
                            && !types.is_empty()
                        {
                            types.push(RType::RRSIG);
                        }
                        if *n == origin {
                            types.push(RType::NSEC3PARAM);
                        }
                        (nsec3_hash(n, salt, *iterations), types)
                    })
                    .collect();
                entries.sort_by_key(|e| e.0);
                for (i, (hash, types)) in entries.iter().enumerate() {
                    let next = entries[(i + 1) % entries.len()].0;
                    let label = base32hex_encode(hash);
                    let owner =
                        Name::from_labels(std::iter::once(label.as_bytes()).chain(origin.labels()))
                            .unwrap();
                    self.records.push(Record {
                        name: owner,
                        class: Class::IN,
                        ttl: neg_ttl,
                        rdata: RData::Nsec3(Box::new(Nsec3 {
                            hash_algorithm: 1,
                            flags: u8::from(*opt_out),
                            iterations: *iterations,
                            salt: salt.clone().into(),
                            next_hashed: next.into(),
                            types: TypeBitmap::from_types(types.clone()),
                        })),
                    });
                }
                self.records.push(Record {
                    name: origin.clone(),
                    class: Class::IN,
                    ttl: 0,
                    rdata: RData::Nsec3Param(Box::new(Nsec3Param {
                        hash_algorithm: 1,
                        flags: 0,
                        iterations: *iterations,
                        salt: salt.clone().into(),
                    })),
                });
                self.signed = Some(Signed {
                    nsec3: Some((salt.clone(), *iterations)),
                });
            }
        }

        let ksks: Vec<&SigningKey> = keys
            .iter()
            .filter(|k| k.dnskey.flags & DNSKEY_SEP != 0)
            .collect();
        let zsks: Vec<&SigningKey> = keys
            .iter()
            .filter(|k| k.dnskey.flags & DNSKEY_SEP == 0)
            .collect();
        let split = !ksks.is_empty() && !zsks.is_empty();
        let mut sets: Vec<(Name, RType)> = self
            .records
            .iter()
            .filter(|r| self.authoritative(&r.name) || r.rtype() == RType::NSEC3)
            .filter(|r| !(self.is_cut(&r.name) && r.rtype() == RType::NS))
            .map(|r| (r.name.clone(), r.rtype()))
            .collect();
        sets.sort_by(|a, b| a.0.canonical_cmp(&b.0).then(a.1.0.cmp(&b.1.0)));
        sets.dedup();
        let mut sigs = Vec::new();
        for (owner, rtype) in sets {
            let rrset: Vec<Record> = self
                .records
                .iter()
                .filter(|r| r.name == owner && r.rtype() == rtype)
                .cloned()
                .collect();
            let signers: Vec<&SigningKey> = match (split, rtype == RType::DNSKEY) {
                (false, _) => keys.iter().collect(),
                (true, true) => ksks.clone(),
                (true, false) => zsks.clone(),
            };
            for key in signers {
                sigs.push(make_rrsig(&rrset, &origin, key, opts));
            }
        }
        self.records.extend(sigs);
    }
}
