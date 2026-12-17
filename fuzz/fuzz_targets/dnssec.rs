#![no_main]

//! Run the DNSSEC proof and verification code over the records of any
//! message that parses: hostile NSEC/NSEC3/RRSIG/DNSKEY/DS contents must
//! never panic or escape the work budget.

use dnsink::dnssec::{Budget, Denial, DnssecLimits, rrsigs_for, trusted_keys, verify_rrset};
use dnsink::wire::rdata::{Dnskey, Ds, Rrsig};
use dnsink::wire::{Message, Name, RData, RType};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(msg) = Message::parse(data) else { return };
    let Some(q) = msg.questions.first() else { return };
    let limits = DnssecLimits::default();
    let mut budget = Budget::new(&limits);
    let zone = q.name.parent().unwrap_or_else(Name::root);

    let denial = Denial::new(&zone, &msg.authorities, &limits);
    let _ = denial.nxdomain(&q.name, &mut budget);
    let _ = denial.nodata(&q.name, q.qtype, &mut budget);
    let _ = denial.wildcard_expansion(&q.name, &zone, &mut budget);
    let _ = denial.cut(&q.name, &mut budget);

    let keys: Vec<Dnskey> = msg
        .answers
        .iter()
        .filter_map(|r| match &r.rdata {
            RData::Dnskey(k) => Some((**k).clone()),
            _ => None,
        })
        .collect();
    let ds: Vec<Ds> = msg
        .authorities
        .iter()
        .filter_map(|r| match &r.rdata {
            RData::Ds(d) => Some((**d).clone()),
            _ => None,
        })
        .collect();
    let _ = trusted_keys(&zone, &ds, &keys, &limits);

    let mut rrset: Vec<_> = msg
        .answers
        .iter()
        .filter(|r| r.name == q.name && r.rtype() == q.qtype && r.rtype() != RType::RRSIG)
        .cloned()
        .collect();
    if !rrset.is_empty() {
        let sigs: Vec<Rrsig> = rrsigs_for(&msg.answers, &q.name, q.qtype).cloned().collect();
        let refs: Vec<&Rrsig> = sigs.iter().collect();
        let _ = verify_rrset(&mut rrset, &refs, &zone, &keys, 1_700_000_000, &limits, &mut budget);
    }
    assert!(budget.validations_done <= limits.max_validations);
});
