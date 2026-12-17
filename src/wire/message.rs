use super::builder::{MessageBuilder, Section};
use super::header::{Counts, HEADER_LEN};
use super::{Class, Header, MAX_MESSAGE_LEN, Name, RData, RType, Rcode, Reader, WireError};

/// A question section entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Question {
    pub name: Name,
    pub qtype: RType,
    pub qclass: Class,
}

/// A resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub class: Class,
    pub ttl: u32,
    pub rdata: RData,
}

impl Record {
    pub fn rtype(&self) -> RType {
        self.rdata.rtype()
    }
}

/// An EDNS(0) option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdnsOption {
    pub code: u16,
    pub data: Box<[u8]>,
}

impl EdnsOption {
    pub const COOKIE: u16 = 10;
    pub const EDE: u16 = 15;
    pub const PADDING: u16 = 12;
}

/// The EDNS(0) pseudo-record (OPT, RFC 6891), lifted out of the additional
/// section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edns {
    pub udp_size: u16,
    /// Upper 8 bits of the extended response code.
    pub ext_rcode: u8,
    pub version: u8,
    pub dnssec_ok: bool,
    /// The remaining 15 flag bits (must be zero, kept for round-tripping).
    pub z: u16,
    pub options: Vec<EdnsOption>,
}

impl Default for Edns {
    fn default() -> Edns {
        Edns {
            udp_size: super::DEFAULT_EDNS_UDP_SIZE,
            ext_rcode: 0,
            version: 0,
            dnssec_ok: false,
            z: 0,
            options: Vec::new(),
        }
    }
}

impl Edns {
    pub fn option(&self, code: u16) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|o| o.code == code)
            .map(|o| &*o.data)
    }

    /// Wire length of the OPT record carrying this EDNS data.
    pub(crate) fn wire_len(&self) -> usize {
        11 + self.options.iter().map(|o| 4 + o.data.len()).sum::<usize>()
    }

    fn parse(rec_class: u16, ttl: u32, r: &mut Reader<'_>) -> Result<Edns, WireError> {
        let mut options = Vec::new();
        while r.remaining() > 0 {
            let code = r.u16().map_err(|_| WireError::BadOpt)?;
            let len = r.u16().map_err(|_| WireError::BadOpt)? as usize;
            let data = r.bytes(len).map_err(|_| WireError::BadOpt)?;
            options.push(EdnsOption {
                code,
                data: data.into(),
            });
        }
        Ok(Edns {
            udp_size: rec_class,
            ext_rcode: (ttl >> 24) as u8,
            version: (ttl >> 16) as u8,
            dnssec_ok: ttl & 0x8000 != 0,
            z: (ttl & 0x7fff) as u16,
            options,
        })
    }
}

/// A parsed DNS message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    /// Additional records, excluding OPT (see [`Message::edns`]).
    pub additionals: Vec<Record>,
    pub edns: Option<Edns>,
}

/// Smallest possible encoded question / record, used to bound
/// preallocation by the bytes actually present rather than by the
/// (untrusted) header counts.
const MIN_QUESTION_LEN: usize = 5;
const MIN_RECORD_LEN: usize = 11;

fn capacity(count: u16, remaining: usize, min_len: usize) -> usize {
    (count as usize).min(remaining / min_len)
}

/// RFC 2181 §8: a TTL with the most significant bit set is treated as zero.
fn sanitize_ttl(ttl: u32) -> u32 {
    if ttl > i32::MAX as u32 { 0 } else { ttl }
}

impl Message {
    /// Parse a complete message.
    ///
    /// Trailing bytes after the last section are ignored (some middleboxes
    /// pad). Counts larger than the data fail with [`WireError::Truncated`].
    pub fn parse(buf: &[u8]) -> Result<Message, WireError> {
        if buf.len() > MAX_MESSAGE_LEN {
            return Err(WireError::Truncated);
        }
        let mut r = Reader::new(buf);
        let (header, counts) = Header::parse(&mut r)?;
        let mut msg = Message {
            header,
            ..Message::default()
        };

        msg.questions = Vec::with_capacity(capacity(counts.qd, r.remaining(), MIN_QUESTION_LEN));
        for _ in 0..counts.qd {
            msg.questions.push(Question {
                name: r.name()?,
                qtype: RType(r.u16()?),
                qclass: Class(r.u16()?),
            });
        }

        for (section, count) in [
            (Section::Answer, counts.an),
            (Section::Authority, counts.ns),
            (Section::Additional, counts.ar),
        ] {
            let mut records = Vec::with_capacity(capacity(count, r.remaining(), MIN_RECORD_LEN));
            for _ in 0..count {
                let name = r.name()?;
                let rtype = RType(r.u16()?);
                let class = r.u16()?;
                let ttl = r.u32()?;
                let rdlen = r.u16()? as usize;
                let mut rd = r.sub(rdlen)?;
                if rtype == RType::OPT {
                    if section != Section::Additional || !name.is_root() {
                        return Err(WireError::BadOpt);
                    }
                    if msg.edns.is_some() {
                        return Err(WireError::MultipleOpt);
                    }
                    msg.edns = Some(Edns::parse(class, ttl, &mut rd)?);
                    continue;
                }
                records.push(Record {
                    name,
                    class: Class(class),
                    ttl: sanitize_ttl(ttl),
                    rdata: RData::parse(rtype, &mut rd)?,
                });
            }
            match section {
                Section::Answer => msg.answers = records,
                Section::Authority => msg.authorities = records,
                Section::Additional => msg.additionals = records,
                Section::Question => unreachable!(),
            }
        }
        Ok(msg)
    }

    /// Parse only the header and section counts, for answering garbage
    /// with FORMERR without trusting anything else.
    pub fn parse_header(buf: &[u8]) -> Result<Header, WireError> {
        if buf.len() < HEADER_LEN {
            return Err(WireError::Truncated);
        }
        let (header, _): (Header, Counts) = Header::parse(&mut Reader::new(buf))?;
        Ok(header)
    }

    /// The full (extended) response code.
    pub fn rcode(&self) -> Rcode {
        let ext = self.edns.as_ref().map_or(0, |e| e.ext_rcode as u16);
        Rcode(ext << 4 | self.header.rcode as u16)
    }

    /// Set the full response code, splitting it between the header and EDNS.
    pub fn set_rcode(&mut self, rcode: Rcode) {
        self.header.rcode = (rcode.0 & 0xf) as u8;
        if let Some(edns) = &mut self.edns {
            edns.ext_rcode = (rcode.0 >> 4) as u8;
        }
    }

    /// The single question, if there is exactly one.
    pub fn question(&self) -> Option<&Question> {
        match self.questions.as_slice() {
            [q] => Some(q),
            _ => None,
        }
    }

    /// Serialize, truncating (and setting TC) if the message exceeds `limit`.
    pub fn to_wire(&self, limit: usize) -> Vec<u8> {
        let mut b = MessageBuilder::new(self.header, limit, self.edns.clone());
        for q in &self.questions {
            if b.question(q).is_err() {
                return b.finish();
            }
        }
        for (section, records) in [
            (Section::Answer, &self.answers),
            (Section::Authority, &self.authorities),
            (Section::Additional, &self.additionals),
        ] {
            for rec in records {
                if b.record(section, rec).is_err() {
                    return b.finish();
                }
            }
        }
        b.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::rdata::Soa;
    use std::net::Ipv4Addr;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    /// A response for www.example.com A captured from a real server:
    /// one compressed answer and an OPT record with DO set.
    const RESPONSE: &[u8] = &[
        0xab, 0xcd, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, // header
        0x03, b'w', b'w', b'w', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o',
        b'm', 0x00, 0x00, 0x01, 0x00, 0x01, // question
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x04, 93, 184, 216,
        34, // answer
        0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, // OPT
    ];

    #[test]
    fn parse_response() {
        let msg = Message::parse(RESPONSE).unwrap();
        assert_eq!(msg.header.id, 0xabcd);
        assert!(msg.header.qr && msg.header.rd && msg.header.ra);
        assert_eq!(
            msg.question(),
            Some(&Question {
                name: n("www.example.com"),
                qtype: RType::A,
                qclass: Class::IN
            })
        );
        assert_eq!(msg.answers.len(), 1);
        assert_eq!(msg.answers[0].name, n("www.example.com"));
        assert_eq!(msg.answers[0].ttl, 3600);
        assert_eq!(
            msg.answers[0].rdata,
            RData::A(Ipv4Addr::new(93, 184, 216, 34))
        );
        let edns = msg.edns.as_ref().unwrap();
        assert_eq!(edns.udp_size, 1232);
        assert!(edns.dnssec_ok);
        assert!(msg.additionals.is_empty());
        assert_eq!(msg.rcode(), Rcode::NOERROR);
    }

    #[test]
    fn round_trip_is_identical() {
        let msg = Message::parse(RESPONSE).unwrap();
        assert_eq!(msg.to_wire(512), RESPONSE);
    }

    #[test]
    fn hostile_counts_larger_than_data() {
        let mut buf = RESPONSE.to_vec();
        buf[11] = 0xff; // ARCOUNT = 255
        assert_eq!(Message::parse(&buf), Err(WireError::Truncated));
        let mut buf = RESPONSE.to_vec();
        buf[7] = 0xff; // ANCOUNT = 255: the OPT record lands in the answers
        assert_eq!(Message::parse(&buf), Err(WireError::BadOpt));
        let mut buf = RESPONSE[..12].to_vec();
        buf[4] = 0xff;
        buf[5] = 0xff; // QDCOUNT = 65535 with no data
        assert_eq!(Message::parse(&buf), Err(WireError::Truncated));
    }

    #[test]
    fn hostile_rdlength_mismatch() {
        let mut buf = RESPONSE.to_vec();
        buf[44] = 0x05; // A record claims 5 bytes of RDATA
        assert!(Message::parse(&buf).is_err());
        let mut buf = RESPONSE.to_vec();
        buf[44] = 0x03; // A record claims 3 bytes
        assert!(Message::parse(&buf).is_err());
    }

    #[test]
    fn hostile_truncated_everywhere() {
        // Every proper prefix of a valid message must fail cleanly.
        for len in 0..RESPONSE.len() {
            assert!(
                Message::parse(&RESPONSE[..len]).is_err(),
                "prefix of {len} bytes"
            );
        }
    }

    #[test]
    fn hostile_multiple_opt() {
        let mut buf = RESPONSE.to_vec();
        buf[11] = 2;
        buf.extend_from_slice(&RESPONSE[RESPONSE.len() - 11..]);
        assert_eq!(Message::parse(&buf), Err(WireError::MultipleOpt));
    }

    #[test]
    fn hostile_opt_outside_additional() {
        // Move the OPT record into the answer section.
        let mut buf = RESPONSE[..33].to_vec();
        buf[7] = 1;
        buf[11] = 0;
        buf.extend_from_slice(&RESPONSE[RESPONSE.len() - 11..]);
        assert_eq!(Message::parse(&buf), Err(WireError::BadOpt));
    }

    #[test]
    fn hostile_opt_with_bad_options() {
        let mut buf = RESPONSE.to_vec();
        let len = buf.len();
        buf[len - 1] = 3; // RDLENGTH 3: half an option header
        buf.extend_from_slice(&[0, 10, 0]);
        assert_eq!(Message::parse(&buf), Err(WireError::BadOpt));
    }

    #[test]
    fn trailing_bytes_ignored() {
        let mut buf = RESPONSE.to_vec();
        buf.extend_from_slice(&[0, 0, 0]);
        assert!(Message::parse(&buf).is_ok());
    }

    #[test]
    fn ttl_with_msb_is_zero() {
        let mut buf = RESPONSE.to_vec();
        buf[39] = 0x80;
        let msg = Message::parse(&buf).unwrap();
        assert_eq!(msg.answers[0].ttl, 0);
    }

    #[test]
    fn extended_rcode() {
        let mut msg = Message::parse(RESPONSE).unwrap();
        msg.set_rcode(Rcode::BADCOOKIE);
        let back = Message::parse(&msg.to_wire(512)).unwrap();
        assert_eq!(back.rcode(), Rcode::BADCOOKIE);
    }

    #[test]
    fn soa_in_authority() {
        let msg = Message {
            header: Header {
                qr: true,
                rcode: 3,
                ..Header::default()
            },
            questions: vec![Question {
                name: n("nope.example.com"),
                qtype: RType::A,
                qclass: Class::IN,
            }],
            authorities: vec![Record {
                name: n("example.com"),
                class: Class::IN,
                ttl: 300,
                rdata: RData::Soa(Box::new(Soa {
                    mname: n("ns1.example.com"),
                    rname: n("hostmaster.example.com"),
                    serial: 2024010101,
                    refresh: 7200,
                    retry: 3600,
                    expire: 1209600,
                    minimum: 300,
                })),
            }],
            ..Message::default()
        };
        let wire = msg.to_wire(512);
        assert_eq!(Message::parse(&wire).unwrap(), msg);
    }
}
