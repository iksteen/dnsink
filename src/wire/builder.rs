use std::collections::HashMap;

use super::header::{Counts, HEADER_LEN};
use super::{Edns, EdnsOption, Header, MAX_MESSAGE_LEN, Name, Question, RType, Record};

/// Low-level output buffer with optional name compression.
pub(crate) struct Encoder {
    buf: Vec<u8>,
    /// Lowercased name suffix (wire form) -> offset of its first occurrence.
    names: Option<HashMap<Box<[u8]>, u16>>,
    /// Keys inserted into `names`, in order, so a rollback can undo them.
    journal: Vec<Box<[u8]>>,
}

/// Offsets at or above this cannot be the target of a compression pointer.
const MAX_POINTER_TARGET: usize = 0x3fff;

impl Encoder {
    pub(crate) fn compressed() -> Encoder {
        Encoder {
            buf: Vec::with_capacity(512),
            names: Some(HashMap::new()),
            journal: Vec::new(),
        }
    }

    pub(crate) fn uncompressed() -> Encoder {
        Encoder {
            buf: Vec::new(),
            names: None,
            journal: Vec::new(),
        }
    }

    /// Uncompressed, appending to an existing buffer (for scratch reuse).
    pub(crate) fn uncompressed_into(buf: Vec<u8>) -> Encoder {
        Encoder {
            buf,
            names: None,
            journal: Vec::new(),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.buf.len()
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub(crate) fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub(crate) fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub(crate) fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub(crate) fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    /// Write a name. With `compress`, a known suffix is replaced by a
    /// pointer. Suffixes written here are always recorded as future targets,
    /// even when this name itself may not be compressed.
    pub(crate) fn name(&mut self, name: &Name, compress: bool) {
        let wire = name.as_wire();
        let Some(names) = &mut self.names else {
            self.buf.extend_from_slice(wire);
            return;
        };
        let lower = wire.to_ascii_lowercase();
        let mut pos = 0;
        while lower[pos] != 0 {
            let suffix = &lower[pos..];
            if compress && let Some(&target) = names.get(suffix) {
                self.buf.extend_from_slice(&wire[..pos]);
                self.buf.extend_from_slice(&(0xc000 | target).to_be_bytes());
                return;
            }
            let offset = self.buf.len() + pos;
            if offset <= MAX_POINTER_TARGET && !names.contains_key(suffix) {
                let key: Box<[u8]> = suffix.into();
                names.insert(key.clone(), offset as u16);
                self.journal.push(key);
            }
            pos += 1 + lower[pos] as usize;
        }
        self.buf.extend_from_slice(wire);
    }

    fn mark(&self) -> (usize, usize) {
        (self.buf.len(), self.journal.len())
    }

    fn rollback(&mut self, (len, journal): (usize, usize)) {
        self.buf.truncate(len);
        if let Some(names) = &mut self.names {
            for key in self.journal.drain(journal..) {
                names.remove(&key);
            }
        }
    }
}

/// Message section a record is pushed into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Section {
    Question,
    Answer,
    Authority,
    Additional,
}

/// Why a push into a [`MessageBuilder`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushError {
    /// The item did not fit within the size limit. For the question, answer
    /// and authority sections the builder has set TC; nothing was written.
    Full,
    /// Sections must be filled in order; this one is already closed.
    OutOfOrder,
    /// Too many items for the 16-bit section count.
    TooMany,
}

/// A saved builder state, see [`MessageBuilder::checkpoint`].
#[derive(Debug, Clone, Copy)]
pub struct Checkpoint {
    enc: (usize, usize),
    counts: Counts,
}

/// Serializes a message incrementally under a size limit, with name
/// compression. Room for the OPT record is reserved up front, so EDNS is
/// never what gets cut.
pub struct MessageBuilder {
    enc: Encoder,
    header: Header,
    counts: Counts,
    section: Section,
    limit: usize,
    /// `limit` plus the room reserved for the OPT record.
    max_len: usize,
    edns: Option<Edns>,
    pad_block: Option<usize>,
}

impl MessageBuilder {
    /// `limit` is the maximum message size, including the OPT record. It is
    /// clamped to 512..=65535.
    pub fn new(header: Header, limit: usize, edns: Option<Edns>) -> MessageBuilder {
        let limit = limit.clamp(512, MAX_MESSAGE_LEN);
        let reserve = edns.as_ref().map_or(0, Edns::wire_len);
        let mut enc = Encoder::compressed();
        enc.bytes(&[0; HEADER_LEN]);
        MessageBuilder {
            enc,
            header,
            counts: Counts::default(),
            section: Section::Question,
            limit: limit.saturating_sub(reserve),
            max_len: limit,
            edns,
            pad_block: None,
        }
    }

    /// Pad the finished message with an EDNS Padding option (RFC 7830) to
    /// a multiple of `block` bytes, as far as the size limit allows. Has no
    /// effect without EDNS.
    pub fn pad_to(&mut self, block: usize) {
        self.pad_block = Some(block.max(1));
    }

    pub fn header_mut(&mut self) -> &mut Header {
        &mut self.header
    }

    pub fn edns_mut(&mut self) -> Option<&mut Edns> {
        self.edns.as_mut()
    }

    /// Bytes written so far, excluding the reserved OPT record.
    pub fn len(&self) -> usize {
        self.enc.len()
    }

    pub fn is_empty(&self) -> bool {
        self.counts == Counts::default()
    }

    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            enc: self.enc.mark(),
            counts: self.counts,
        }
    }

    /// Undo everything pushed since `cp` (e.g. to drop a partial RRset).
    pub fn rollback(&mut self, cp: Checkpoint) {
        self.enc.rollback(cp.enc);
        self.counts = cp.counts;
    }

    fn enter(&mut self, section: Section) -> Result<(), PushError> {
        if section < self.section {
            return Err(PushError::OutOfOrder);
        }
        self.section = section;
        Ok(())
    }

    fn count_mut(&mut self, section: Section) -> &mut u16 {
        match section {
            Section::Question => &mut self.counts.qd,
            Section::Answer => &mut self.counts.an,
            Section::Authority => &mut self.counts.ns,
            Section::Additional => &mut self.counts.ar,
        }
    }

    fn commit(&mut self, section: Section, mark: (usize, usize)) -> Result<(), PushError> {
        if self.enc.len() > self.limit {
            self.enc.rollback(mark);
            if section != Section::Additional {
                self.header.tc = true;
            }
            return Err(PushError::Full);
        }
        let count = self.count_mut(section);
        *count = count.checked_add(1).ok_or(PushError::TooMany)?;
        Ok(())
    }

    pub fn question(&mut self, q: &Question) -> Result<(), PushError> {
        self.enter(Section::Question)?;
        let mark = self.enc.mark();
        self.enc.name(&q.name, true);
        self.enc.u16(q.qtype.0);
        self.enc.u16(q.qclass.0);
        self.commit(Section::Question, mark)
    }

    pub fn record(&mut self, section: Section, rec: &Record) -> Result<(), PushError> {
        debug_assert!(section != Section::Question);
        debug_assert!(rec.rtype() != RType::OPT, "OPT is managed by the builder");
        self.enter(section)?;
        let mark = self.enc.mark();
        self.enc.name(&rec.name, true);
        self.enc.u16(rec.rtype().0);
        self.enc.u16(rec.class.0);
        self.enc.u32(rec.ttl);
        let len_at = self.enc.len();
        self.enc.u16(0);
        rec.rdata.encode(&mut self.enc);
        let rdlen = self.enc.len() - len_at - 2;
        let Ok(rdlen) = u16::try_from(rdlen) else {
            self.enc.rollback(mark);
            return Err(PushError::Full);
        };
        self.enc.buf[len_at..len_at + 2].copy_from_slice(&rdlen.to_be_bytes());
        self.commit(section, mark)
    }

    /// Append the OPT record (if any), write the header and return the bytes.
    pub fn finish(mut self) -> Vec<u8> {
        if let (Some(block), Some(edns)) = (self.pad_block, &mut self.edns) {
            // The padding option's own 4-byte header counts too.
            let unpadded = self.enc.len() + edns.wire_len() + 4;
            let padded = unpadded.next_multiple_of(block).min(self.max_len);
            if padded >= unpadded {
                edns.options.push(EdnsOption {
                    code: EdnsOption::PADDING,
                    data: vec![0; padded - unpadded].into(),
                });
            }
        }
        if let Some(edns) = &self.edns {
            self.enc.u8(0);
            self.enc.u16(RType::OPT.0);
            self.enc.u16(edns.udp_size);
            let ttl = (edns.ext_rcode as u32) << 24
                | (edns.version as u32) << 16
                | (edns.dnssec_ok as u32) << 15
                | (edns.z & 0x7fff) as u32;
            self.enc.u32(ttl);
            let rdlen: usize = edns.options.iter().map(|o| 4 + o.data.len()).sum();
            self.enc.u16(rdlen as u16);
            for opt in &edns.options {
                self.enc.u16(opt.code);
                self.enc.u16(opt.data.len() as u16);
                self.enc.bytes(&opt.data);
            }
            self.counts.ar += 1;
        }
        let mut buf = self.enc.into_bytes();
        self.header.write(self.counts, &mut buf[..HEADER_LEN]);
        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Class, Message, RData};
    use proptest::prelude::*;
    use std::net::Ipv4Addr;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn a(name: &str, last: u8) -> Record {
        Record {
            name: n(name),
            class: Class::IN,
            ttl: 60,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, last)),
        }
    }

    fn q(name: &str) -> Question {
        Question {
            name: n(name),
            qtype: RType::A,
            qclass: Class::IN,
        }
    }

    #[test]
    fn compression_reuses_suffixes() {
        let mut b = MessageBuilder::new(Header::default(), 512, None);
        b.question(&q("www.example.com")).unwrap();
        b.record(Section::Answer, &a("WWW.EXAMPLE.COM", 1)).unwrap();
        b.record(Section::Answer, &a("mail.example.com", 2))
            .unwrap();
        let wire = b.finish();
        // Question at 12 (17 bytes + 4), answer owner is a bare pointer to 12.
        assert_eq!(&wire[33..35], &[0xc0, 0x0c]);
        // Second owner: "mail" + pointer to "example.com" at 16.
        assert_eq!(&wire[49..56], b"\x04mail\xc0\x10");
        let msg = Message::parse(&wire).unwrap();
        assert_eq!(msg.answers[1].name, n("mail.example.com"));
    }

    #[test]
    fn truncation_sets_tc_and_stays_parseable() {
        let mut b = MessageBuilder::new(Header::default(), 512, Some(Edns::default()));
        b.question(&q("example.com")).unwrap();
        let mut pushed = 0;
        let mut i = 0u32;
        loop {
            let name = format!("host{i}.example.com");
            match b.record(Section::Answer, &a(&name, 1)) {
                Ok(()) => pushed += 1,
                Err(PushError::Full) => break,
                Err(e) => panic!("{e:?}"),
            }
            i += 1;
        }
        let wire = b.finish();
        assert!(wire.len() <= 512, "{} bytes", wire.len());
        let msg = Message::parse(&wire).unwrap();
        assert!(msg.header.tc);
        assert_eq!(msg.answers.len(), pushed);
        assert!(msg.edns.is_some(), "OPT space is reserved");
    }

    #[test]
    fn additional_overflow_does_not_set_tc() {
        let mut b = MessageBuilder::new(Header::default(), 512, None);
        b.question(&q("example.com")).unwrap();
        while b
            .record(Section::Additional, &a("x.example.com", 1))
            .is_ok()
        {}
        let msg = Message::parse(&b.finish()).unwrap();
        assert!(!msg.header.tc);
    }

    #[test]
    fn sections_in_order() {
        let mut b = MessageBuilder::new(Header::default(), 512, None);
        b.record(Section::Authority, &a("a.example", 1)).unwrap();
        assert_eq!(
            b.record(Section::Answer, &a("a.example", 1)),
            Err(PushError::OutOfOrder)
        );
        assert_eq!(b.question(&q("a.example")), Err(PushError::OutOfOrder));
    }

    #[test]
    fn rollback_undoes_compression_targets() {
        let mut b = MessageBuilder::new(Header::default(), 512, None);
        b.question(&q("example.com")).unwrap();
        let cp = b.checkpoint();
        b.record(Section::Answer, &a("www.other.net", 1)).unwrap();
        b.rollback(cp);
        b.record(Section::Answer, &a("www.other.net", 2)).unwrap();
        // If the rolled-back suffixes were still registered, this record
        // would point into bytes that were overwritten.
        let msg = Message::parse(&b.finish()).unwrap();
        assert_eq!(msg.answers.len(), 1);
        assert_eq!(msg.answers[0].name, n("www.other.net"));
        assert_eq!(msg.answers[0].rdata, RData::A(Ipv4Addr::new(192, 0, 2, 2)));
    }

    #[test]
    fn no_pointers_beyond_0x3fff() {
        let mut b = MessageBuilder::new(Header::default(), 65535, None);
        b.question(&q("example.com")).unwrap();
        for i in 0..2000 {
            b.record(Section::Answer, &a(&format!("h{i}.example.com"), 1))
                .unwrap();
        }
        let msg = Message::parse(&b.finish()).unwrap();
        assert_eq!(msg.answers.len(), 2000);
        assert_eq!(msg.answers[1999].name, n("h1999.example.com"));
    }

    fn arb_name() -> impl Strategy<Value = Name> {
        prop::collection::vec(prop::collection::vec(any::<u8>(), 1..12), 0..5)
            .prop_map(|labels| Name::from_labels(labels.iter().map(Vec::as_slice)).unwrap())
    }

    fn arb_rdata() -> impl Strategy<Value = RData> {
        prop_oneof![
            any::<[u8; 4]>().prop_map(|b| RData::A(b.into())),
            any::<[u8; 16]>().prop_map(|b| RData::Aaaa(b.into())),
            arb_name().prop_map(RData::Ns),
            arb_name().prop_map(RData::Cname),
            arb_name().prop_map(RData::Dname),
            (any::<u16>(), arb_name()).prop_map(|(preference, exchange)| RData::Mx(Box::new(
                crate::wire::rdata::Mx {
                    preference,
                    exchange
                }
            ))),
            prop::collection::vec(prop::collection::vec(any::<u8>(), 0..40), 1..4)
                .prop_map(|s| { RData::Txt(s.into_iter().map(Vec::into_boxed_slice).collect()) }),
            (1000u16..2000, prop::collection::vec(any::<u8>(), 0..30)).prop_map(|(t, d)| {
                RData::Unknown {
                    rtype: RType(t),
                    data: d.into(),
                }
            }),
        ]
    }

    fn arb_record() -> impl Strategy<Value = Record> {
        (
            arb_name(),
            any::<u16>(),
            0u32..=i32::MAX as u32,
            arb_rdata(),
        )
            .prop_map(|(name, class, ttl, rdata)| Record {
                name,
                class: Class(class),
                ttl,
                rdata,
            })
    }

    proptest! {
        #[test]
        fn build_parse_round_trip(
            id: u16,
            qname in arb_name(),
            answers in prop::collection::vec(arb_record(), 0..6),
            authorities in prop::collection::vec(arb_record(), 0..4),
            additionals in prop::collection::vec(arb_record(), 0..4),
            edns: bool,
        ) {
            let msg = Message {
                header: Header { id, qr: true, ..Header::default() },
                questions: vec![Question { name: qname, qtype: RType::A, qclass: Class::IN }],
                answers,
                authorities,
                additionals,
                edns: edns.then(Edns::default),
            };
            let wire = msg.to_wire(65535);
            prop_assert_eq!(Message::parse(&wire).unwrap(), msg);
        }

        #[test]
        fn parse_never_panics(buf in prop::collection::vec(any::<u8>(), 0..600)) {
            let _ = Message::parse(&buf);
        }

        #[test]
        fn parse_never_panics_with_valid_header(
            mut buf in prop::collection::vec(any::<u8>(), 12..600),
            qd in 0u8..4, an in 0u8..8, ns in 0u8..4, ar in 0u8..4,
        ) {
            buf[4..12].copy_from_slice(&[0, qd, 0, an, 0, ns, 0, ar]);
            let _ = Message::parse(&buf);
        }
    }

    fn padded(limit: usize, edns: Option<Edns>, records: usize) -> Vec<u8> {
        let mut b = MessageBuilder::new(Header::default(), limit, edns);
        b.question(&Question {
            name: n("example.com"),
            qtype: RType::A,
            qclass: Class::IN,
        })
        .unwrap();
        for i in 0..records {
            b.record(Section::Answer, &a("example.com", i as u8))
                .unwrap();
        }
        b.pad_to(468);
        b.finish()
    }

    #[test]
    fn padding_fills_to_the_block_size() {
        for records in [0, 1, 20, 40] {
            let wire = padded(MAX_MESSAGE_LEN, Some(Edns::default()), records);
            assert_eq!(
                wire.len() % 468,
                0,
                "{records} records: {} bytes",
                wire.len()
            );
            let msg = Message::parse(&wire).unwrap();
            assert_eq!(msg.answers.len(), records);
            let pad = msg
                .edns
                .unwrap()
                .option(EdnsOption::PADDING)
                .unwrap()
                .to_vec();
            assert!(pad.iter().all(|&b| b == 0), "padding octets are zero");
        }
    }

    #[test]
    fn padding_never_exceeds_the_limit() {
        // 27 records make 476 bytes: past one block, and the next (936)
        // is over the 512-byte limit, so pad only up to the limit.
        let wire = padded(512, Some(Edns::default()), 27);
        assert_eq!(wire.len(), 512);
        assert!(Message::parse(&wire).is_ok());
    }

    #[test]
    fn padding_needs_edns() {
        let wire = padded(MAX_MESSAGE_LEN, None, 1);
        assert!(Message::parse(&wire).unwrap().edns.is_none());
        assert_ne!(wire.len() % 468, 0);
    }
}
