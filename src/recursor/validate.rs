//! DNSSEC validation of resolution steps.
//!
//! Every step fetched from upstream is validated before it is cached.
//! Keys are found like Unbound does: starting at the trust anchor, walk
//! down toward the zone that signed the data (or, for unsigned data, its
//! owner name), one label at a time, fetching DS and DNSKEY sets through
//! the normal (cached, budgeted) resolution path. The walk ends at the
//! signer, or as insecure at the first delegation proven to have no DS.
//! Stripping signatures from a secure zone therefore makes data bogus,
//! never insecure.

use super::{Ctx, Fail, Recursor, Step, chain_end};
use crate::cache::Validation;
use crate::dnssec::{Cut, Denial, Ede, Outcome, Proof, rrsigs_for, trusted_keys, verify_rrset};
use crate::upstream::net::Network;
use crate::wire::rdata::{Dnskey, Ds, Rrsig};
use crate::wire::{Name, RData, RType, Rcode, Record};

/// What validating something concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
    Secure,
    Insecure,
    Bogus(Ede),
}

impl Verdict {
    fn and(self, other: Verdict) -> Verdict {
        match (self, other) {
            (Verdict::Bogus(e), _) | (_, Verdict::Bogus(e)) => Verdict::Bogus(e),
            (Verdict::Insecure, _) | (_, Verdict::Insecure) => Verdict::Insecure,
            _ => Verdict::Secure,
        }
    }
}

/// The trusted keys for a name, as found by walking from the anchor.
#[derive(Debug, Clone)]
pub(super) enum Keys {
    Secure { zone: Name, keys: Vec<Dnskey> },
    Insecure,
    Bogus(Ede),
}

fn from_outcome(o: Outcome) -> Result<Verdict, Fail> {
    match o {
        Outcome::Insecure => Ok(Verdict::Insecure),
        Outcome::Bogus(e) => Ok(Verdict::Bogus(e)),
        Outcome::Exhausted => Err(Fail::Budget),
    }
}

/// RRsets in `records` (RRSIGs excluded): owner, type and record indices.
fn rrsets(records: &[Record]) -> Vec<(Name, RType, Vec<usize>)> {
    let mut out: Vec<(Name, RType, Vec<usize>)> = Vec::new();
    for (i, r) in records.iter().enumerate() {
        if r.rtype() == RType::RRSIG {
            continue;
        }
        match out
            .iter_mut()
            .find(|(n, t, _)| *n == r.name && *t == r.rtype())
        {
            Some((_, _, idx)) => idx.push(i),
            None => out.push((r.name.clone(), r.rtype(), vec![i])),
        }
    }
    out
}

/// Whether `step` denies data (NXDOMAIN or NODATA) rather than answering.
fn is_negative(name: &Name, qtype: RType, step: &Step) -> bool {
    if step.next.is_some() {
        return false;
    }
    if step.rcode == Rcode::NXDOMAIN || step.answers.is_empty() {
        return true;
    }
    qtype != RType::CNAME && chain_end(name, qtype, &step.answers).is_some()
}

/// A CNAME synthesized from a DNAME we verified (it has no signature of
/// its own, RFC 6672 §5.3.1).
fn synthesized(owner: &Name, records: &[Record], idx: &[usize], dnames: &[(Name, Name)]) -> bool {
    let [i] = idx else { return false };
    let RData::Cname(target) = &records[*i].rdata else {
        return false;
    };
    dnames.iter().any(|(d_owner, d_target)| {
        if !owner.is_subdomain_of(d_owner) || owner == d_owner {
            return false;
        }
        let keep = owner.label_count() - d_owner.label_count();
        let prefix: Vec<&[u8]> = owner.labels().take(keep).collect();
        Name::from_labels(prefix.into_iter().chain(d_target.labels())).is_ok_and(|n| n == *target)
    })
}

impl<N: Network> Recursor<N> {
    pub(super) fn validating(&self) -> bool {
        !self.cfg.trust_anchors.is_empty()
    }

    fn now32(&self) -> u32 {
        // RRSIG times are 32-bit serial numbers (RFC 4034 §3.1.5).
        self.clock.unix_secs() as u32
    }

    /// Validate a step fetched from upstream, setting its validation state.
    pub(super) async fn validate_step(
        &self,
        name: &Name,
        qtype: RType,
        step: &mut Step,
        ctx: &mut Ctx,
    ) -> Result<(), Fail> {
        if !self.validating() || qtype == RType::RRSIG {
            return Ok(());
        }
        let verdict = if qtype == RType::DNSKEY {
            self.validate_dnskey(name, &mut step.answers, ctx).await?
        } else {
            self.check_step(name, qtype, step, ctx).await?
        };
        (step.validation, step.ede) = match verdict {
            Verdict::Secure => (Validation::Secure, None),
            Verdict::Insecure => (Validation::Insecure, None),
            Verdict::Bogus(e) => (Validation::Bogus, Some(e)),
        };
        if let Verdict::Bogus(e) = verdict {
            tracing::debug!(%name, %qtype, "bogus: {}", e.text());
        }
        Ok(())
    }

    /// Where to look for keys for an RRset: its signer, or for unsigned
    /// data its owner (DS lives in the parent, so its parent).
    fn key_target(owner: &Name, sigs: &[Rrsig], name: &Name, qtype: RType) -> Name {
        if let Some(s) = sigs.iter().find(|s| owner.is_subdomain_of(&s.signer)) {
            return s.signer.clone();
        }
        if qtype == RType::DS && owner == name {
            return owner.parent().unwrap_or_else(Name::root);
        }
        owner.clone()
    }

    async fn keys_cached(
        &self,
        target: &Name,
        cache: &mut Vec<(Name, Keys)>,
        ctx: &mut Ctx,
    ) -> Result<Keys, Fail> {
        if let Some((_, k)) = cache.iter().find(|(n, _)| n == target) {
            return Ok(k.clone());
        }
        let keys = self.find_keys(target, ctx).await?;
        cache.push((target.clone(), keys.clone()));
        Ok(keys)
    }

    /// Verify each RRset of `records` (all RRsets, or only `filter`ed
    /// types), capping TTLs in place. Returns the combined verdict, the
    /// secure zone keys were found in, and wildcard expansions seen.
    async fn verify_section(
        &self,
        records: &mut [Record],
        name: &Name,
        qtype: RType,
        keys_cache: &mut Vec<(Name, Keys)>,
        ctx: &mut Ctx,
    ) -> Result<(Verdict, Option<Name>, Vec<(Name, Name)>), Fail> {
        let now = self.now32();
        let limits = self.cfg.dnssec_limits.clone();
        let mut verdict = Verdict::Secure;
        let mut secure_zone = None;
        let mut wildcards = Vec::new();
        let mut dnames: Vec<(Name, Name)> = Vec::new();
        for (owner, rtype, idx) in rrsets(records) {
            if rtype == RType::CNAME && synthesized(&owner, records, &idx, &dnames) {
                continue;
            }
            let sigs: Vec<Rrsig> = rrsigs_for(records, &owner, rtype).cloned().collect();
            let target = Self::key_target(&owner, &sigs, name, qtype);
            match self.keys_cached(&target, keys_cache, ctx).await? {
                Keys::Insecure => verdict = verdict.and(Verdict::Insecure),
                Keys::Bogus(e) => return Ok((Verdict::Bogus(e), None, wildcards)),
                Keys::Secure { zone, keys } => {
                    let mut rrset: Vec<Record> = idx.iter().map(|&i| records[i].clone()).collect();
                    let sig_refs: Vec<&Rrsig> = sigs.iter().collect();
                    match verify_rrset(
                        &mut rrset,
                        &sig_refs,
                        &zone,
                        &keys,
                        now,
                        &limits,
                        &mut ctx.budget,
                    ) {
                        Ok(v) => {
                            let ttl = rrset.iter().map(|r| r.ttl).min().unwrap_or(0);
                            for (&i, r) in idx.iter().zip(rrset) {
                                records[i].ttl = r.ttl;
                            }
                            for r in records.iter_mut() {
                                if r.name == owner
                                    && matches!(&r.rdata, RData::Rrsig(s) if s.type_covered == rtype)
                                {
                                    r.ttl = r.ttl.min(ttl);
                                }
                            }
                            if let Some(enc) = v.wildcard_encloser {
                                wildcards.push((owner.clone(), enc));
                            }
                            if rtype == RType::DNAME
                                && let RData::Dname(t) = &records[idx[0]].rdata
                            {
                                dnames.push((owner.clone(), t.clone()));
                            }
                            secure_zone.get_or_insert(zone);
                        }
                        Err(o) => {
                            let v = from_outcome(o)?;
                            if let Verdict::Bogus(_) = v {
                                return Ok((v, None, wildcards));
                            }
                            verdict = verdict.and(v);
                        }
                    }
                }
            }
        }
        Ok((verdict, secure_zone, wildcards))
    }

    async fn check_step(
        &self,
        name: &Name,
        qtype: RType,
        step: &mut Step,
        ctx: &mut Ctx,
    ) -> Result<Verdict, Fail> {
        let mut keys_cache = Vec::new();
        let (mut verdict, _, wildcards) = self
            .verify_section(&mut step.answers, name, qtype, &mut keys_cache, ctx)
            .await?;
        if let Verdict::Bogus(_) = verdict {
            return Ok(verdict);
        }
        let negative = is_negative(name, qtype, step);
        if !negative && wildcards.is_empty() {
            return Ok(verdict);
        }

        // Denial records: SOA, NSEC and NSEC3 in the authority section.
        let (auth_verdict, zone, _) = self
            .verify_section(&mut step.authorities, name, qtype, &mut keys_cache, ctx)
            .await?;
        verdict = verdict.and(auth_verdict);
        if verdict != Verdict::Secure {
            return Ok(verdict);
        }
        let denied = if step.answers.is_empty() {
            name.clone()
        } else {
            chain_end(name, qtype, &step.answers).unwrap_or_else(|| name.clone())
        };
        let zone = match zone {
            Some(z) => z,
            None => {
                // Nothing in the authority section: only fine where the
                // name isn't covered by a secure zone at all.
                let target = if qtype == RType::DS && denied == *name {
                    name.parent().unwrap_or_else(Name::root)
                } else {
                    denied.clone()
                };
                return Ok(
                    match self.keys_cached(&target, &mut keys_cache, ctx).await? {
                        Keys::Secure { .. } => Verdict::Bogus(Ede::NsecMissing),
                        Keys::Insecure => Verdict::Insecure,
                        Keys::Bogus(e) => Verdict::Bogus(e),
                    },
                );
            }
        };
        let limits = self.cfg.dnssec_limits.clone();
        let denial = Denial::new(&zone, &step.authorities, &limits);
        let mut proofs = Vec::new();
        for (owner, encloser) in &wildcards {
            proofs.push(denial.wildcard_expansion(owner, encloser, &mut ctx.budget));
        }
        if negative {
            proofs.push(if step.rcode == Rcode::NXDOMAIN {
                denial.nxdomain(&denied, &mut ctx.budget)
            } else {
                denial.nodata(&denied, qtype, &mut ctx.budget)
            });
        }
        for proof in proofs {
            verdict = verdict.and(match proof {
                Ok(Proof::Secure) => Verdict::Secure,
                Ok(Proof::Insecure(_)) => Verdict::Insecure,
                Ok(Proof::Missing) => Verdict::Bogus(Ede::NsecMissing),
                Err(o) => from_outcome(o)?,
            });
        }
        Ok(verdict)
    }

    /// A DNSKEY set is validated by its parent's DS (or the trust anchor):
    /// a key the DS vouches for must sign the whole set.
    async fn validate_dnskey(
        &self,
        name: &Name,
        answers: &mut [Record],
        ctx: &mut Ctx,
    ) -> Result<Verdict, Fail> {
        let ds_set: Vec<Ds> = if name.is_root() {
            self.cfg.trust_anchors.clone()
        } else {
            let ds = self.resolve_one(name, RType::DS, ctx).await?;
            match ds.validation {
                Validation::Bogus => return Ok(Verdict::Bogus(ds.ede.unwrap_or(Ede::Bogus))),
                Validation::Insecure | Validation::Indeterminate => return Ok(Verdict::Insecure),
                Validation::Secure => {}
            }
            let set: Vec<Ds> = ds
                .answers
                .iter()
                .filter(|r| r.name == *name)
                .filter_map(|r| match &r.rdata {
                    RData::Ds(d) => Some((**d).clone()),
                    _ => None,
                })
                .collect();
            if set.is_empty() {
                // Proven: no DS, so the zone is unsigned for us.
                return Ok(Verdict::Insecure);
            }
            set
        };
        let dnskeys: Vec<Dnskey> = answers
            .iter()
            .filter(|r| r.name == *name)
            .filter_map(|r| match &r.rdata {
                RData::Dnskey(k) => Some((**k).clone()),
                _ => None,
            })
            .collect();
        let limits = self.cfg.dnssec_limits.clone();
        let trusted: Vec<Dnskey> = match trusted_keys(name, &ds_set, &dnskeys, &limits) {
            Ok(t) => t.into_iter().cloned().collect(),
            Err(o) => return from_outcome(o),
        };
        let idx: Vec<usize> = answers
            .iter()
            .enumerate()
            .filter(|(_, r)| r.name == *name && r.rtype() == RType::DNSKEY)
            .map(|(i, _)| i)
            .collect();
        let mut rrset: Vec<Record> = idx.iter().map(|&i| answers[i].clone()).collect();
        let sigs: Vec<Rrsig> = rrsigs_for(answers, name, RType::DNSKEY).cloned().collect();
        let sig_refs: Vec<&Rrsig> = sigs.iter().collect();
        match verify_rrset(
            &mut rrset,
            &sig_refs,
            name,
            &trusted,
            self.now32(),
            &limits,
            &mut ctx.budget,
        ) {
            Ok(_) => {
                for (&i, r) in idx.iter().zip(rrset) {
                    answers[i].ttl = r.ttl;
                }
                Ok(Verdict::Secure)
            }
            Err(o) => from_outcome(o),
        }
    }

    /// The validated DNSKEY set of `zone`.
    async fn zone_keys(&self, zone: &Name, ctx: &mut Ctx) -> Result<Keys, Fail> {
        let step = self.resolve_one(zone, RType::DNSKEY, ctx).await?;
        Ok(match step.validation {
            Validation::Secure => {
                let keys: Vec<Dnskey> = step
                    .answers
                    .iter()
                    .filter(|r| r.name == *zone)
                    .filter_map(|r| match &r.rdata {
                        RData::Dnskey(k) => Some((**k).clone()),
                        _ => None,
                    })
                    .collect();
                if keys.is_empty() {
                    Keys::Bogus(Ede::DnskeyMissing)
                } else {
                    Keys::Secure {
                        zone: zone.clone(),
                        keys,
                    }
                }
            }
            Validation::Bogus => Keys::Bogus(step.ede.unwrap_or(Ede::DnskeyMissing)),
            Validation::Insecure | Validation::Indeterminate => Keys::Insecure,
        })
    }

    /// Walk from the trust anchor toward `target`: the deepest secure zone
    /// enclosing it, or insecure at the first unsigned delegation.
    pub(super) async fn find_keys(&self, target: &Name, ctx: &mut Ctx) -> Result<Keys, Fail> {
        let mut zone = Name::root();
        let mut keys = match self.zone_keys(&zone, ctx).await? {
            Keys::Secure { keys, .. } => keys,
            other => return Ok(other),
        };
        for k in 1..=target.label_count() {
            let child = target.suffix(k).expect("k <= label count");
            let ds = self.resolve_one(&child, RType::DS, ctx).await?;
            match ds.validation {
                Validation::Bogus => return Ok(Keys::Bogus(ds.ede.unwrap_or(Ede::Bogus))),
                Validation::Insecure | Validation::Indeterminate => return Ok(Keys::Insecure),
                Validation::Secure => {}
            }
            if ds
                .answers
                .iter()
                .any(|r| r.name == child && r.rtype() == RType::DS)
            {
                match self.zone_keys(&child, ctx).await? {
                    Keys::Secure { keys: k2, .. } => {
                        zone = child;
                        keys = k2;
                    }
                    other => return Ok(other),
                }
                continue;
            }
            // Nothing exists below an NXDOMAIN or a CNAME.
            if ds.rcode == Rcode::NXDOMAIN || ds.answers.iter().any(|r| r.rtype() == RType::CNAME) {
                break;
            }
            let limits = self.cfg.dnssec_limits.clone();
            let denial = Denial::new(&zone, &ds.authorities, &limits);
            match denial.cut(&child, &mut ctx.budget) {
                Ok(Cut::Insecure) => return Ok(Keys::Insecure),
                Ok(Cut::NotACut) => {}
                Err(o) => {
                    from_outcome(o)?;
                }
            }
        }
        Ok(Keys::Secure { zone, keys })
    }
}
