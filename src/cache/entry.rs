//! The compact cache entry encoding, shared by the memory cache and the
//! disk store.
//!
//! An entry is one cached response. All records live in a single exactly
//! sized `Box<[u8]>`, each encoded as:
//!
//! ```text
//! u16 len           length of everything after this field
//! u8  flags         bit 0: owner name present
//! [owner]           uncompressed wire name, only if it differs from the query name
//! u16 type, u16 class, u32 ttl
//! rdata             uncompressed wire format, the rest of the record
//! ```
//!
//! Records are in section order; two `u16` byte offsets mark where the
//! authority and additional sections start.

use std::cell::RefCell;

use bitflags::bitflags;

use crate::wire::{Class, Name, RData, RType, Rcode, Reader, Record, WireError};

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct EntryFlags: u8 {
        /// A negative answer (NXDOMAIN or NODATA).
        const NEGATIVE = 1 << 0;
        // Bits 1-2 hold the validation state, see `Validation`.
        const VALIDATION = 0b11 << 1;
    }
}

/// DNSSEC validation state of a cached response (RFC 4035 §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Validation {
    #[default]
    Indeterminate,
    Insecure,
    Secure,
    Bogus,
}

impl Validation {
    fn bits(self) -> u8 {
        (self as u8) << 1
    }

    fn from_bits(bits: u8) -> Validation {
        match (bits >> 1) & 0b11 {
            0 => Validation::Indeterminate,
            1 => Validation::Insecure,
            2 => Validation::Secure,
            _ => Validation::Bogus,
        }
    }
}

const OWNER_PRESENT: u8 = 1;

/// One cached response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    records: Box<[u8]>,
    authority_start: u16,
    additional_start: u16,
    /// Cache time (seconds) when the entry was stored.
    stored_at: u32,
    /// Seconds after `stored_at` at which the whole entry expires.
    ttl: u32,
    rcode: u8,
    flags: EntryFlags,
}

/// Why a response could not be encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    /// A record or the whole entry exceeds the 16-bit length fields.
    TooLarge,
}

/// A decoded entry, with TTLs counted down to the time of the lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub rcode: Rcode,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
    pub validation: Validation,
    pub negative: bool,
}

thread_local! {
    /// Encoding goes through this reusable buffer, then gets copied into an
    /// exactly sized allocation.
    static SCRATCH: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(4096));
}

fn encode_record(
    buf: &mut Vec<u8>,
    qname: &Name,
    rec: &Record,
    max_ttl: u32,
) -> Result<(), EncodeError> {
    let start = buf.len();
    buf.extend_from_slice(&[0, 0]);
    if rec.name == *qname {
        buf.push(0);
    } else {
        buf.push(OWNER_PRESENT);
        buf.extend_from_slice(rec.name.as_wire());
    }
    buf.extend_from_slice(&rec.rtype().0.to_be_bytes());
    buf.extend_from_slice(&rec.class.0.to_be_bytes());
    buf.extend_from_slice(&rec.ttl.min(max_ttl).to_be_bytes());
    rec.rdata.encode_into(buf);
    let len = u16::try_from(buf.len() - start - 2).map_err(|_| EncodeError::TooLarge)?;
    buf[start..start + 2].copy_from_slice(&len.to_be_bytes());
    Ok(())
}

/// An entry's encoded records and header fields, as the disk store keeps
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawParts<R> {
    pub records: R,
    pub authority_start: u16,
    pub additional_start: u16,
    pub rcode: u8,
    pub flags: u8,
}

/// Subtract `elapsed` from every record TTL in an encoded record list, in
/// place. `None` if the list is malformed.
fn count_down(records: &mut [u8], elapsed: u32) -> Option<()> {
    let mut pos = 0;
    while pos < records.len() {
        let len = u16::from_be_bytes([*records.get(pos)?, *records.get(pos + 1)?]) as usize;
        let body = records.get_mut(pos + 2..pos + 2 + len)?;
        let mut i = 1;
        if *body.first()? & OWNER_PRESENT != 0 {
            // An uncompressed wire name: labels up to the root label.
            loop {
                let l = *body.get(i)? as usize;
                i += 1;
                if l == 0 {
                    break;
                }
                if l > 63 {
                    return None;
                }
                i += l;
            }
        }
        // type (2), class (2), then the TTL.
        let ttl_bytes = body.get_mut(i + 4..i + 8)?;
        let ttl = u32::from_be_bytes(ttl_bytes.try_into().ok()?).saturating_sub(elapsed);
        ttl_bytes.copy_from_slice(&ttl.to_be_bytes());
        pos += 2 + len;
    }
    Some(())
}

impl Entry {
    /// Encode a response to a question for `qname`. `ttl` is the lifetime
    /// of the entry, already capped by the cache's policy; record TTLs are
    /// capped to it as well.
    pub fn encode(
        qname: &Name,
        rcode: Rcode,
        sections: [&[Record]; 3],
        validation: Validation,
        negative: bool,
        stored_at: u32,
        ttl: u32,
    ) -> Result<Entry, EncodeError> {
        SCRATCH.with(|scratch| {
            let mut buf = scratch.borrow_mut();
            buf.clear();
            let mut starts = [0u16; 2];
            for (i, section) in sections.iter().enumerate() {
                if i > 0 {
                    starts[i - 1] = u16::try_from(buf.len()).map_err(|_| EncodeError::TooLarge)?;
                }
                for rec in section.iter() {
                    encode_record(&mut buf, qname, rec, ttl)?;
                }
            }
            if buf.len() > u16::MAX as usize {
                return Err(EncodeError::TooLarge);
            }
            let mut flags = EntryFlags::from_bits_retain(validation.bits());
            flags.set(EntryFlags::NEGATIVE, negative);
            Ok(Entry {
                records: Box::from(&buf[..]),
                authority_start: starts[0],
                additional_start: starts[1],
                stored_at,
                ttl,
                rcode: rcode.0 as u8,
                flags,
            })
        })
    }

    pub fn rcode(&self) -> Rcode {
        Rcode(self.rcode as u16)
    }

    pub fn validation(&self) -> Validation {
        Validation::from_bits(self.flags.bits())
    }

    pub fn is_negative(&self) -> bool {
        self.flags.contains(EntryFlags::NEGATIVE)
    }

    pub fn stored_at(&self) -> u32 {
        self.stored_at
    }

    pub fn ttl(&self) -> u32 {
        self.ttl
    }

    /// Cache time at which the entry expires.
    pub fn expires_at(&self) -> u64 {
        self.stored_at as u64 + self.ttl as u64
    }

    pub fn is_expired(&self, now: u32) -> bool {
        now as u64 >= self.expires_at()
    }

    /// Size of the record data, for memory accounting.
    pub fn data_len(&self) -> usize {
        self.records.len()
    }

    /// The raw parts, for the disk store.
    pub fn raw_parts(&self) -> RawParts<&[u8]> {
        RawParts {
            records: &self.records,
            authority_start: self.authority_start,
            additional_start: self.additional_start,
            rcode: self.rcode,
            flags: self.flags.bits(),
        }
    }

    /// Rebuild an entry from parts read back from disk, rebased onto the
    /// current cache clock: stored at `now` with `ttl` seconds left, every
    /// record TTL counted down by the `elapsed` seconds since it was
    /// stored. `None` if the parts are inconsistent (the data is not
    /// trusted: a corrupt or tampered file must not cause a panic).
    pub fn from_disk(
        parts: RawParts<Box<[u8]>>,
        elapsed: u32,
        now: u32,
        ttl: u32,
    ) -> Option<Entry> {
        let RawParts {
            mut records,
            authority_start,
            additional_start,
            rcode,
            flags,
        } = parts;
        let len = records.len();
        if len > u16::MAX as usize
            || authority_start as usize > len
            || additional_start < authority_start
            || additional_start as usize > len
            || rcode > 0x0f
            || flags & !EntryFlags::all().bits() != 0
        {
            return None;
        }
        count_down(&mut records, elapsed)?;
        Some(Entry {
            records,
            authority_start,
            additional_start,
            stored_at: now,
            ttl,
            rcode,
            flags: EntryFlags::from_bits_retain(flags),
        })
    }

    /// Decode for a response to `qname` at cache time `now`. Without
    /// `dnssec_ok`, DNSSEC records the client didn't ask for are left out.
    pub fn decode(
        &self,
        qname: &Name,
        qtype: RType,
        now: u32,
        dnssec_ok: bool,
    ) -> Result<Decoded, WireError> {
        let elapsed = now.saturating_sub(self.stored_at);
        let mut sections: [Vec<Record>; 3] = Default::default();
        let mut r = Reader::new(&self.records);
        while r.remaining() > 0 {
            let section = match r.position() {
                p if p >= self.additional_start as usize => 2,
                p if p >= self.authority_start as usize => 1,
                _ => 0,
            };
            let len = r.u16()? as usize;
            let mut rec = r.sub(len)?;
            let flags = rec.u8()?;
            let name = if flags & OWNER_PRESENT != 0 {
                rec.name_uncompressed()?
            } else {
                qname.clone()
            };
            let rtype = RType(rec.u16()?);
            let class = Class(rec.u16()?);
            let ttl = rec.u32()?.saturating_sub(elapsed);
            if !dnssec_ok && rtype != qtype && is_dnssec_type(rtype) {
                // Skip the RDATA without parsing it.
                continue;
            }
            let rdata = RData::parse(rtype, &mut rec)?;
            sections[section].push(Record {
                name,
                class,
                ttl,
                rdata,
            });
        }
        let [answers, authorities, additionals] = sections;
        Ok(Decoded {
            rcode: self.rcode(),
            answers,
            authorities,
            additionals,
            validation: self.validation(),
            negative: self.is_negative(),
        })
    }
}

fn is_dnssec_type(t: RType) -> bool {
    matches!(
        t,
        RType::RRSIG | RType::NSEC | RType::NSEC3 | RType::DNSKEY | RType::DS
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::rdata::{Rrsig, Soa};
    use proptest::prelude::*;
    use std::net::Ipv4Addr;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn rec(name: &str, ttl: u32, rdata: RData) -> Record {
        Record {
            name: n(name),
            class: Class::IN,
            ttl,
            rdata,
        }
    }

    fn a(name: &str, ttl: u32, last: u8) -> Record {
        rec(name, ttl, RData::A(Ipv4Addr::new(192, 0, 2, last)))
    }

    fn enc(qname: &str, sections: [&[Record]; 3]) -> Entry {
        Entry::encode(
            &n(qname),
            Rcode::NOERROR,
            sections,
            Validation::Secure,
            false,
            100,
            300,
        )
        .unwrap()
    }

    #[test]
    fn round_trip_with_sections() {
        let answers = [
            rec("www.example.com", 300, RData::Cname(n("web.example.net"))),
            a("web.example.net", 60, 1),
            a("web.example.net", 60, 2),
        ];
        let authorities = [rec("example.net", 300, RData::Ns(n("ns1.example.net")))];
        let additionals = [a("ns1.example.net", 200, 53)];
        let e = enc("www.example.com", [&answers, &authorities, &additionals]);
        let d = e
            .decode(&n("www.example.com"), RType::A, 100, true)
            .unwrap();
        assert_eq!(d.answers, answers);
        assert_eq!(d.authorities, authorities);
        assert_eq!(d.additionals, additionals);
        assert_eq!(d.validation, Validation::Secure);
        assert_eq!(d.rcode, Rcode::NOERROR);
    }

    #[test]
    fn owner_is_elided_and_rebuilt_from_the_query() {
        let one = enc(
            "www.example.com",
            [&[a("www.example.com", 300, 1)], &[], &[]],
        );
        let other = enc(
            "www.example.com",
            [&[a("other.example.com", 300, 1)], &[], &[]],
        );
        // len(2) + flags(1) + type/class/ttl(8) + A(4)
        assert_eq!(one.data_len(), 15);
        assert_eq!(other.data_len(), 15 + n("other.example.com").wire_len());
        // The owner takes the case of the question being answered.
        let d = one
            .decode(&n("WWW.example.COM"), RType::A, 100, false)
            .unwrap();
        assert!(d.answers[0].name.eq_exact(&n("WWW.example.COM")));
    }

    #[test]
    fn ttls_count_down() {
        let e = enc(
            "x.example",
            [&[a("x.example", 300, 1), a("x.example", 30, 2)], &[], &[]],
        );
        let d = e.decode(&n("x.example"), RType::A, 110, false).unwrap();
        assert_eq!(d.answers[0].ttl, 290);
        assert_eq!(d.answers[1].ttl, 20);
        let d = e.decode(&n("x.example"), RType::A, 200, false).unwrap();
        assert_eq!(d.answers[1].ttl, 0, "saturates");
        assert!(!e.is_expired(399));
        assert!(e.is_expired(400));
    }

    #[test]
    fn dnssec_records_only_with_do() {
        let sig = rec(
            "x.example",
            300,
            RData::Rrsig(Box::new(Rrsig {
                type_covered: RType::A,
                algorithm: 13,
                labels: 2,
                original_ttl: 300,
                expiration: 2,
                inception: 1,
                key_tag: 1,
                signer: n("example"),
                signature: vec![0; 64].into(),
            })),
        );
        let e = enc(
            "x.example",
            [&[a("x.example", 300, 1), sig.clone()], &[], &[]],
        );
        assert_eq!(
            e.decode(&n("x.example"), RType::A, 100, true)
                .unwrap()
                .answers
                .len(),
            2
        );
        assert_eq!(
            e.decode(&n("x.example"), RType::A, 100, false)
                .unwrap()
                .answers
                .len(),
            1
        );
        // Asking for RRSIG explicitly returns it even without DO.
        let e = enc("x.example", [&[sig], &[], &[]]);
        assert_eq!(
            e.decode(&n("x.example"), RType::RRSIG, 100, false)
                .unwrap()
                .answers
                .len(),
            1
        );
    }

    #[test]
    fn negative_entry() {
        let soa = rec(
            "example",
            3600,
            RData::Soa(Box::new(Soa {
                mname: n("ns.example"),
                rname: n("hostmaster.example"),
                serial: 1,
                refresh: 2,
                retry: 3,
                expire: 4,
                minimum: 300,
            })),
        );
        let e = Entry::encode(
            &n("nope.example"),
            Rcode::NXDOMAIN,
            [&[], std::slice::from_ref(&soa), &[]],
            Validation::Insecure,
            true,
            0,
            300,
        )
        .unwrap();
        assert!(e.is_negative());
        let d = e.decode(&n("nope.example"), RType::A, 0, false).unwrap();
        assert_eq!(d.rcode, Rcode::NXDOMAIN);
        assert!(d.answers.is_empty());
        assert_eq!(d.authorities[0].rdata, soa.rdata);
        assert_eq!(
            d.authorities[0].ttl, 300,
            "record TTL capped to the entry lifetime"
        );
        assert_eq!(d.validation, Validation::Insecure);
    }

    #[test]
    fn too_large_is_rejected() {
        let big = rec(
            "x.example",
            1,
            RData::Unknown {
                rtype: RType(65280),
                data: vec![0; 65530].into(),
            },
        );
        assert_eq!(
            Entry::encode(
                &n("x.example"),
                Rcode::NOERROR,
                [&[big], &[], &[]],
                Validation::Indeterminate,
                false,
                0,
                1
            ),
            Err(EncodeError::TooLarge)
        );
        let medium = rec(
            "x.example",
            1,
            RData::Unknown {
                rtype: RType(65280),
                data: vec![0; 30000].into(),
            },
        );
        assert_eq!(
            Entry::encode(
                &n("x.example"),
                Rcode::NOERROR,
                [&[medium.clone(), medium.clone(), medium], &[], &[]],
                Validation::Indeterminate,
                false,
                0,
                1
            ),
            Err(EncodeError::TooLarge)
        );
    }

    #[test]
    fn validation_bits() {
        for v in [
            Validation::Indeterminate,
            Validation::Insecure,
            Validation::Secure,
            Validation::Bogus,
        ] {
            for negative in [false, true] {
                let e = Entry::encode(&n("x"), Rcode::NOERROR, [&[], &[], &[]], v, negative, 0, 1)
                    .unwrap();
                assert_eq!(e.validation(), v);
                assert_eq!(e.is_negative(), negative);
            }
        }
    }

    fn arb_name() -> impl Strategy<Value = Name> {
        prop::collection::vec("[a-c]{1,3}", 1..4).prop_map(|l| n(&l.join(".")))
    }

    fn arb_record() -> impl Strategy<Value = Record> {
        (
            arb_name(),
            any::<u32>(),
            prop_oneof![
                any::<[u8; 4]>().prop_map(|b| RData::A(b.into())),
                any::<[u8; 16]>().prop_map(|b| RData::Aaaa(b.into())),
                arb_name().prop_map(RData::Cname),
                prop::collection::vec(prop::collection::vec(any::<u8>(), 0..50), 1..3)
                    .prop_map(|s| RData::Txt(s.into_iter().map(Vec::into_boxed_slice).collect())),
            ],
        )
            .prop_map(|(name, ttl, rdata)| Record {
                name,
                class: Class::IN,
                ttl,
                rdata,
            })
    }

    proptest! {
        #[test]
        fn encode_decode_round_trip(
            qname in arb_name(),
            sections in prop::array::uniform3(prop::collection::vec(arb_record(), 0..5)),
        ) {
            let e = Entry::encode(&qname, Rcode::NOERROR, [&sections[0], &sections[1], &sections[2]],
                Validation::Indeterminate, false, 7, u32::MAX).unwrap();
            let d = e.decode(&qname, RType::A, 7, true).unwrap();
            prop_assert_eq!(d.answers, sections[0].clone());
            prop_assert_eq!(d.authorities, sections[1].clone());
            prop_assert_eq!(d.additionals, sections[2].clone());
        }
    }
}
