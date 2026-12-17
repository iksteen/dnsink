use std::net::{Ipv4Addr, Ipv6Addr};

use super::builder::Encoder;
use super::{Name, RType, Reader, WireError};

/// Typed record data. Types dnsink does not interpret stay opaque.
///
/// Rare or large variants are boxed so the common A/AAAA records stay small.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(Name),
    Cname(Name),
    Dname(Name),
    Ptr(Name),
    Mx(Box<Mx>),
    Soa(Box<Soa>),
    Txt(Box<[Box<[u8]>]>),
    Srv(Box<Srv>),
    Ds(Box<Ds>),
    Dnskey(Box<Dnskey>),
    Rrsig(Box<Rrsig>),
    Nsec(Box<Nsec>),
    Nsec3(Box<Nsec3>),
    Nsec3Param(Box<Nsec3Param>),
    Unknown { rtype: RType, data: Box<[u8]> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mx {
    pub preference: u16,
    pub exchange: Name,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Soa {
    pub mname: Name,
    pub rname: Name,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Srv {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: Name,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ds {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: Box<[u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dnskey {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    pub public_key: Box<[u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rrsig {
    pub type_covered: RType,
    pub algorithm: u8,
    pub labels: u8,
    pub original_ttl: u32,
    pub expiration: u32,
    pub inception: u32,
    pub key_tag: u16,
    pub signer: Name,
    pub signature: Box<[u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec {
    pub next: Name,
    pub types: TypeBitmap,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec3 {
    pub hash_algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: Box<[u8]>,
    pub next_hashed: Box<[u8]>,
    pub types: TypeBitmap,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec3Param {
    pub hash_algorithm: u8,
    pub flags: u8,
    pub iterations: u16,
    pub salt: Box<[u8]>,
}

/// NSEC/NSEC3 type bitmap (RFC 4034 §4.1.2), kept in validated wire form.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TypeBitmap(Box<[u8]>);

impl TypeBitmap {
    /// Validate and wrap wire-format window blocks.
    pub fn from_wire(wire: &[u8]) -> Result<TypeBitmap, WireError> {
        let mut pos = 0;
        let mut last_window: Option<u8> = None;
        while pos < wire.len() {
            let (window, len) = match wire.get(pos..pos + 2) {
                Some(&[w, l]) => (w, l as usize),
                _ => return Err(WireError::BadRdata("type bitmap truncated")),
            };
            if last_window.is_some_and(|last| window <= last) {
                return Err(WireError::BadRdata("type bitmap windows out of order"));
            }
            if !(1..=32).contains(&len) {
                return Err(WireError::BadRdata("type bitmap block length"));
            }
            if wire.len() < pos + 2 + len {
                return Err(WireError::BadRdata("type bitmap truncated"));
            }
            last_window = Some(window);
            pos += 2 + len;
        }
        Ok(TypeBitmap(wire.into()))
    }

    /// Build a bitmap from a set of types.
    pub fn from_types<I: IntoIterator<Item = RType>>(types: I) -> TypeBitmap {
        let mut types: Vec<u16> = types.into_iter().map(|t| t.0).collect();
        types.sort_unstable();
        types.dedup();
        let mut out = Vec::new();
        let mut i = 0;
        while i < types.len() {
            let window = (types[i] >> 8) as u8;
            let mut bits = [0u8; 32];
            let mut max = 0;
            while i < types.len() && (types[i] >> 8) as u8 == window {
                let low = (types[i] & 0xff) as usize;
                bits[low / 8] |= 0x80 >> (low % 8);
                max = low / 8;
                i += 1;
            }
            out.push(window);
            out.push(max as u8 + 1);
            out.extend_from_slice(&bits[..=max]);
        }
        TypeBitmap(out.into_boxed_slice())
    }

    pub fn as_wire(&self) -> &[u8] {
        &self.0
    }

    pub fn contains(&self, rtype: RType) -> bool {
        self.iter().any(|t| t == rtype)
    }

    pub fn iter(&self) -> impl Iterator<Item = RType> + '_ {
        let mut blocks = Vec::new();
        let mut pos = 0;
        while pos < self.0.len() {
            let window = self.0[pos] as u16;
            let len = self.0[pos + 1] as usize;
            blocks.push((window, &self.0[pos + 2..pos + 2 + len]));
            pos += 2 + len;
        }
        blocks.into_iter().flat_map(|(window, bits)| {
            bits.iter().enumerate().flat_map(move |(byte, &b)| {
                (0..8)
                    .filter(move |bit| b & (0x80 >> bit) != 0)
                    .map(move |bit| RType(window << 8 | (byte * 8 + bit) as u16))
            })
        })
    }
}

fn rest(r: &mut Reader<'_>) -> Result<Box<[u8]>, WireError> {
    Ok(r.bytes(r.remaining())?.into())
}

impl RData {
    pub fn rtype(&self) -> RType {
        match self {
            RData::A(_) => RType::A,
            RData::Aaaa(_) => RType::AAAA,
            RData::Ns(_) => RType::NS,
            RData::Cname(_) => RType::CNAME,
            RData::Dname(_) => RType::DNAME,
            RData::Ptr(_) => RType::PTR,
            RData::Mx(_) => RType::MX,
            RData::Soa(_) => RType::SOA,
            RData::Txt(_) => RType::TXT,
            RData::Srv(_) => RType::SRV,
            RData::Ds(_) => RType::DS,
            RData::Dnskey(_) => RType::DNSKEY,
            RData::Rrsig(_) => RType::RRSIG,
            RData::Nsec(_) => RType::NSEC,
            RData::Nsec3(_) => RType::NSEC3,
            RData::Nsec3Param(_) => RType::NSEC3PARAM,
            RData::Unknown { rtype, .. } => *rtype,
        }
    }

    /// Parse RDATA of type `rtype`. `r` must be limited to exactly the
    /// RDATA (see [`Reader::sub`]); anything left over is an error.
    ///
    /// Compressed names are accepted in the RFC 1035 types, and leniently in
    /// SRV and DNAME which some servers compress. DNSSEC types must never be
    /// compressed (RFC 4034).
    pub fn parse(rtype: RType, r: &mut Reader<'_>) -> Result<RData, WireError> {
        let rdata = match rtype {
            RType::A => {
                let b = r.bytes(4).map_err(|_| WireError::RdataLength)?;
                RData::A(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
            }
            RType::AAAA => {
                let b: [u8; 16] = r
                    .bytes(16)
                    .map_err(|_| WireError::RdataLength)?
                    .try_into()
                    .expect("16 bytes");
                RData::Aaaa(Ipv6Addr::from(b))
            }
            RType::NS => RData::Ns(r.name()?),
            RType::CNAME => RData::Cname(r.name()?),
            RType::DNAME => RData::Dname(r.name()?),
            RType::PTR => RData::Ptr(r.name()?),
            RType::MX => RData::Mx(Box::new(Mx {
                preference: r.u16()?,
                exchange: r.name()?,
            })),
            RType::SOA => RData::Soa(Box::new(Soa {
                mname: r.name()?,
                rname: r.name()?,
                serial: r.u32()?,
                refresh: r.u32()?,
                retry: r.u32()?,
                expire: r.u32()?,
                minimum: r.u32()?,
            })),
            RType::TXT => {
                let mut strings = Vec::new();
                while r.remaining() > 0 {
                    let len = r.u8()? as usize;
                    strings.push(r.bytes(len)?.into());
                }
                if strings.is_empty() {
                    return Err(WireError::BadRdata("TXT without strings"));
                }
                RData::Txt(strings.into_boxed_slice())
            }
            RType::SRV => RData::Srv(Box::new(Srv {
                priority: r.u16()?,
                weight: r.u16()?,
                port: r.u16()?,
                target: r.name()?,
            })),
            RType::DS => RData::Ds(Box::new(Ds {
                key_tag: r.u16()?,
                algorithm: r.u8()?,
                digest_type: r.u8()?,
                digest: rest(r)?,
            })),
            RType::DNSKEY => RData::Dnskey(Box::new(Dnskey {
                flags: r.u16()?,
                protocol: r.u8()?,
                algorithm: r.u8()?,
                public_key: rest(r)?,
            })),
            RType::RRSIG => RData::Rrsig(Box::new(Rrsig {
                type_covered: RType(r.u16()?),
                algorithm: r.u8()?,
                labels: r.u8()?,
                original_ttl: r.u32()?,
                expiration: r.u32()?,
                inception: r.u32()?,
                key_tag: r.u16()?,
                signer: r.name_uncompressed()?,
                signature: rest(r)?,
            })),
            RType::NSEC => RData::Nsec(Box::new(Nsec {
                next: r.name_uncompressed()?,
                types: TypeBitmap::from_wire(&rest(r)?)?,
            })),
            RType::NSEC3 => {
                let hash_algorithm = r.u8()?;
                let flags = r.u8()?;
                let iterations = r.u16()?;
                let salt_len = r.u8()? as usize;
                let salt = r.bytes(salt_len)?.into();
                let hash_len = r.u8()? as usize;
                if hash_len == 0 {
                    return Err(WireError::BadRdata("empty NSEC3 hash"));
                }
                let next_hashed = r.bytes(hash_len)?.into();
                RData::Nsec3(Box::new(Nsec3 {
                    hash_algorithm,
                    flags,
                    iterations,
                    salt,
                    next_hashed,
                    types: TypeBitmap::from_wire(&rest(r)?)?,
                }))
            }
            RType::NSEC3PARAM => {
                let hash_algorithm = r.u8()?;
                let flags = r.u8()?;
                let iterations = r.u16()?;
                let salt_len = r.u8()? as usize;
                RData::Nsec3Param(Box::new(Nsec3Param {
                    hash_algorithm,
                    flags,
                    iterations,
                    salt: r.bytes(salt_len)?.into(),
                }))
            }
            RType::OPT => return Err(WireError::BadOpt),
            _ => RData::Unknown {
                rtype,
                data: rest(r)?,
            },
        };
        if r.remaining() != 0 {
            return Err(WireError::RdataLength);
        }
        Ok(rdata)
    }

    /// Encode the RDATA (without the length prefix). Names are compressed
    /// only in the RFC 1035 types (RFC 3597 §4).
    pub(crate) fn encode(&self, enc: &mut Encoder) {
        match self {
            RData::A(a) => enc.bytes(&a.octets()),
            RData::Aaaa(a) => enc.bytes(&a.octets()),
            RData::Ns(n) | RData::Cname(n) | RData::Ptr(n) => enc.name(n, true),
            RData::Dname(n) => enc.name(n, false),
            RData::Mx(mx) => {
                enc.u16(mx.preference);
                enc.name(&mx.exchange, true);
            }
            RData::Soa(soa) => {
                enc.name(&soa.mname, true);
                enc.name(&soa.rname, true);
                for v in [soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum] {
                    enc.u32(v);
                }
            }
            RData::Txt(strings) => {
                for s in strings.iter() {
                    enc.u8(s.len() as u8);
                    enc.bytes(s);
                }
            }
            RData::Srv(srv) => {
                enc.u16(srv.priority);
                enc.u16(srv.weight);
                enc.u16(srv.port);
                enc.name(&srv.target, false);
            }
            RData::Ds(ds) => {
                enc.u16(ds.key_tag);
                enc.u8(ds.algorithm);
                enc.u8(ds.digest_type);
                enc.bytes(&ds.digest);
            }
            RData::Dnskey(k) => {
                enc.u16(k.flags);
                enc.u8(k.protocol);
                enc.u8(k.algorithm);
                enc.bytes(&k.public_key);
            }
            RData::Rrsig(s) => {
                enc.u16(s.type_covered.0);
                enc.u8(s.algorithm);
                enc.u8(s.labels);
                enc.u32(s.original_ttl);
                enc.u32(s.expiration);
                enc.u32(s.inception);
                enc.u16(s.key_tag);
                enc.name(&s.signer, false);
                enc.bytes(&s.signature);
            }
            RData::Nsec(n) => {
                enc.name(&n.next, false);
                enc.bytes(n.types.as_wire());
            }
            RData::Nsec3(n) => {
                enc.u8(n.hash_algorithm);
                enc.u8(n.flags);
                enc.u16(n.iterations);
                enc.u8(n.salt.len() as u8);
                enc.bytes(&n.salt);
                enc.u8(n.next_hashed.len() as u8);
                enc.bytes(&n.next_hashed);
                enc.bytes(n.types.as_wire());
            }
            RData::Nsec3Param(n) => {
                enc.u8(n.hash_algorithm);
                enc.u8(n.flags);
                enc.u16(n.iterations);
                enc.u8(n.salt.len() as u8);
                enc.bytes(&n.salt);
            }
            RData::Unknown { data, .. } => enc.bytes(data),
        }
    }

    /// Append uncompressed wire-format RDATA to `buf`.
    pub fn encode_into(&self, buf: &mut Vec<u8>) {
        let mut enc = Encoder::uncompressed_into(std::mem::take(buf));
        self.encode(&mut enc);
        *buf = enc.into_bytes();
    }

    /// Uncompressed wire-format RDATA.
    pub fn to_wire(&self) -> Vec<u8> {
        let mut enc = Encoder::uncompressed();
        self.encode(&mut enc);
        enc.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(rtype: RType, data: &[u8]) -> Result<RData, WireError> {
        let mut r = Reader::new(data);
        let mut sub = r.sub(data.len()).unwrap();
        RData::parse(rtype, &mut sub)
    }

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    #[test]
    fn a_and_aaaa_lengths() {
        assert_eq!(
            parse(RType::A, &[192, 0, 2, 1]),
            Ok(RData::A(Ipv4Addr::new(192, 0, 2, 1)))
        );
        assert_eq!(parse(RType::A, &[192, 0, 2]), Err(WireError::RdataLength));
        assert_eq!(
            parse(RType::A, &[192, 0, 2, 1, 0]),
            Err(WireError::RdataLength)
        );
        assert!(parse(RType::AAAA, &[0; 16]).is_ok());
        assert_eq!(parse(RType::AAAA, &[0; 15]), Err(WireError::RdataLength));
    }

    #[test]
    fn txt() {
        assert_eq!(
            parse(RType::TXT, b"\x02hi\x00"),
            Ok(RData::Txt(vec![b"hi"[..].into(), b""[..].into()].into()))
        );
        assert_eq!(
            parse(RType::TXT, b""),
            Err(WireError::BadRdata("TXT without strings"))
        );
        assert_eq!(parse(RType::TXT, b"\x05hi"), Err(WireError::Truncated));
    }

    #[test]
    fn trailing_bytes_rejected() {
        assert_eq!(
            parse(RType::NS, b"\x03com\x00\x00"),
            Err(WireError::RdataLength)
        );
    }

    #[test]
    fn dnssec_names_must_not_be_compressed() {
        // NSEC with a compression pointer as next name.
        let mut r = Reader::new(b"\x03com\x00\xc0\x00\x00\x01\x40");
        r.bytes(5).unwrap();
        let mut sub = r.sub(5).unwrap();
        assert_eq!(
            RData::parse(RType::NSEC, &mut sub),
            Err(WireError::CompressionNotAllowed)
        );
    }

    #[test]
    fn opt_is_not_rdata() {
        assert_eq!(parse(RType::OPT, b""), Err(WireError::BadOpt));
    }

    #[test]
    fn unknown_is_opaque() {
        assert_eq!(
            parse(RType(65280), b"\x01\x02"),
            Ok(RData::Unknown {
                rtype: RType(65280),
                data: b"\x01\x02"[..].into()
            })
        );
    }

    #[test]
    fn type_bitmap_rfc4034_example() {
        // RFC 4034 §4.3: A MX RRSIG NSEC TYPE1234.
        let mut wire = b"\x00\x06\x40\x01\x00\x00\x00\x03\x04\x1b".to_vec();
        wire.extend_from_slice(&[0; 26]);
        wire.push(0x20);
        let wire = &wire[..];
        let bm = TypeBitmap::from_wire(wire).unwrap();
        let types: Vec<RType> = bm.iter().collect();
        assert_eq!(
            types,
            [RType::A, RType::MX, RType::RRSIG, RType::NSEC, RType(1234)]
        );
        assert_eq!(TypeBitmap::from_types(types).as_wire(), wire);
        assert!(bm.contains(RType::MX));
        assert!(!bm.contains(RType::AAAA));
    }

    #[test]
    fn type_bitmap_rejects_malformed() {
        assert!(TypeBitmap::from_wire(b"").is_ok());
        assert!(TypeBitmap::from_wire(b"\x00").is_err());
        assert!(TypeBitmap::from_wire(b"\x00\x00").is_err());
        assert!(TypeBitmap::from_wire(b"\x00\x21").is_err());
        assert!(TypeBitmap::from_wire(b"\x00\x02\x40").is_err());
        assert!(TypeBitmap::from_wire(b"\x01\x01\x40\x00\x01\x40").is_err());
        assert!(TypeBitmap::from_wire(b"\x00\x01\x40\x00\x01\x40").is_err());
    }

    #[test]
    fn round_trip_typed() {
        let samples = [
            RData::Mx(Box::new(Mx {
                preference: 10,
                exchange: n("mail.example.com"),
            })),
            RData::Soa(Box::new(Soa {
                mname: n("ns.example.com"),
                rname: n("hostmaster.example.com"),
                serial: 1,
                refresh: 2,
                retry: 3,
                expire: 4,
                minimum: 5,
            })),
            RData::Nsec3(Box::new(Nsec3 {
                hash_algorithm: 1,
                flags: 1,
                iterations: 0,
                salt: Box::new([]),
                next_hashed: vec![0xab; 20].into(),
                types: TypeBitmap::from_types([RType::A, RType::RRSIG]),
            })),
            RData::Rrsig(Box::new(Rrsig {
                type_covered: RType::A,
                algorithm: 13,
                labels: 2,
                original_ttl: 3600,
                expiration: 2,
                inception: 1,
                key_tag: 12345,
                signer: n("example.com"),
                signature: vec![1; 64].into(),
            })),
        ];
        for rdata in samples {
            let wire = rdata.to_wire();
            assert_eq!(parse(rdata.rtype(), &wire).unwrap(), rdata);
        }
    }
}
