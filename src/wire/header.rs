use std::fmt;

use super::{Reader, WireError};

/// Header length in bytes.
pub const HEADER_LEN: usize = 12;

/// DNS opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Opcode(pub u8);

impl Opcode {
    pub const QUERY: Opcode = Opcode(0);
    pub const NOTIFY: Opcode = Opcode(4);
    pub const UPDATE: Opcode = Opcode(5);
}

/// DNS response code (the 4 header bits; extended codes combine with EDNS).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rcode(pub u16);

impl Rcode {
    pub const NOERROR: Rcode = Rcode(0);
    pub const FORMERR: Rcode = Rcode(1);
    pub const SERVFAIL: Rcode = Rcode(2);
    pub const NXDOMAIN: Rcode = Rcode(3);
    pub const NOTIMP: Rcode = Rcode(4);
    pub const REFUSED: Rcode = Rcode(5);
    pub const BADVERS: Rcode = Rcode(16);
    pub const BADCOOKIE: Rcode = Rcode(23);
}

impl fmt::Debug for Rcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            0 => "NOERROR",
            1 => "FORMERR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            4 => "NOTIMP",
            5 => "REFUSED",
            16 => "BADVERS",
            23 => "BADCOOKIE",
            n => return write!(f, "RCODE{n}"),
        };
        f.write_str(name)
    }
}

/// The fixed 12-byte message header, minus the section counts (which the
/// parser and builder manage).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    pub id: u16,
    pub qr: bool,
    pub opcode: u8,
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    pub z: bool,
    pub ad: bool,
    pub cd: bool,
    /// Lower 4 bits of the response code.
    pub rcode: u8,
}

/// Section counts as found in a raw header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Counts {
    pub qd: u16,
    pub an: u16,
    pub ns: u16,
    pub ar: u16,
}

impl Header {
    pub fn opcode(&self) -> Opcode {
        Opcode(self.opcode)
    }

    pub(crate) fn flags(&self) -> u16 {
        (self.qr as u16) << 15
            | ((self.opcode & 0xf) as u16) << 11
            | (self.aa as u16) << 10
            | (self.tc as u16) << 9
            | (self.rd as u16) << 8
            | (self.ra as u16) << 7
            | (self.z as u16) << 6
            | (self.ad as u16) << 5
            | (self.cd as u16) << 4
            | (self.rcode & 0xf) as u16
    }

    pub(crate) fn from_flags(id: u16, f: u16) -> Header {
        Header {
            id,
            qr: f & 0x8000 != 0,
            opcode: ((f >> 11) & 0xf) as u8,
            aa: f & 0x0400 != 0,
            tc: f & 0x0200 != 0,
            rd: f & 0x0100 != 0,
            ra: f & 0x0080 != 0,
            z: f & 0x0040 != 0,
            ad: f & 0x0020 != 0,
            cd: f & 0x0010 != 0,
            rcode: (f & 0xf) as u8,
        }
    }

    pub(crate) fn parse(r: &mut Reader<'_>) -> Result<(Header, Counts), WireError> {
        let id = r.u16()?;
        let flags = r.u16()?;
        let counts = Counts {
            qd: r.u16()?,
            an: r.u16()?,
            ns: r.u16()?,
            ar: r.u16()?,
        };
        Ok((Header::from_flags(id, flags), counts))
    }

    pub(crate) fn write(&self, counts: Counts, out: &mut [u8]) {
        out[0..2].copy_from_slice(&self.id.to_be_bytes());
        out[2..4].copy_from_slice(&self.flags().to_be_bytes());
        out[4..6].copy_from_slice(&counts.qd.to_be_bytes());
        out[6..8].copy_from_slice(&counts.an.to_be_bytes());
        out[8..10].copy_from_slice(&counts.ns.to_be_bytes());
        out[10..12].copy_from_slice(&counts.ar.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn flags_round_trip(id: u16, flags: u16) {
            let h = Header::from_flags(id, flags);
            prop_assert_eq!(h.flags(), flags);
        }
    }

    #[test]
    fn known_flags() {
        // Standard recursive query: RD only.
        let h = Header::from_flags(0x1234, 0x0100);
        assert!(h.rd && !h.qr && !h.tc);
        // Response, RD+RA, NXDOMAIN.
        let h = Header::from_flags(0, 0x8183);
        assert!(h.qr && h.rd && h.ra);
        assert_eq!(h.rcode, 3);
    }
}
