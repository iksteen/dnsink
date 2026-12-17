use super::name::{MAX_LABEL_LEN, MAX_NAME_LEN};
use super::{Name, WireError};

/// Upper bound on compression pointers followed while reading one name.
/// Pointers must also point strictly backwards, which already guarantees
/// termination; the cap bounds the work per name.
pub const MAX_POINTERS: usize = 32;

/// Bounds-checked cursor over a complete DNS message.
///
/// Names may be compressed with pointers into the whole buffer, so the
/// reader always holds the entire message, not just the part being read.
#[derive(Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf, pos: 0 }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn buffer(&self) -> &'a [u8] {
        self.buf
    }

    pub fn u8(&mut self) -> Result<u8, WireError> {
        let b = *self.buf.get(self.pos).ok_or(WireError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    pub fn u16(&mut self) -> Result<u16, WireError> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, WireError> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).ok_or(WireError::Truncated)?;
        let b = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
        self.pos = end;
        Ok(b)
    }

    /// Restrict reading to the next `len` bytes; returns a reader over the
    /// same message whose end is `pos + len`, and advances `self` past them.
    pub fn sub(&mut self, len: usize) -> Result<Reader<'a>, WireError> {
        let end = self.pos.checked_add(len).ok_or(WireError::Truncated)?;
        if end > self.buf.len() {
            return Err(WireError::Truncated);
        }
        let sub = Reader {
            buf: &self.buf[..end],
            pos: self.pos,
        };
        self.pos = end;
        Ok(sub)
    }

    /// Read a possibly compressed name.
    pub fn name(&mut self) -> Result<Name, WireError> {
        self.read_name(true)
    }

    /// Read a name that must not use compression (e.g. DNSSEC RDATA).
    pub fn name_uncompressed(&mut self) -> Result<Name, WireError> {
        self.read_name(false)
    }

    fn read_name(&mut self, allow_compression: bool) -> Result<Name, WireError> {
        let mut wire = Vec::with_capacity(32);
        // Position we are reading labels from; `self.pos` only advances
        // until the first pointer.
        let mut pos = self.pos;
        // Every pointer must target an offset below this bound, which starts
        // at the first byte of the name and shrinks with every jump.
        let mut bound = self.pos;
        let mut jumped = false;
        let mut pointers = 0;
        loop {
            let len = *self.buf.get(pos).ok_or(WireError::Truncated)?;
            match len & 0xc0 {
                0x00 => {
                    let len = len as usize;
                    debug_assert!(len <= MAX_LABEL_LEN);
                    let label = self
                        .buf
                        .get(pos + 1..pos + 1 + len)
                        .ok_or(WireError::Truncated)?;
                    wire.push(len as u8);
                    wire.extend_from_slice(label);
                    if wire.len() > MAX_NAME_LEN {
                        return Err(WireError::NameTooLong);
                    }
                    pos += 1 + len;
                    if !jumped {
                        self.pos = pos;
                    }
                    if len == 0 {
                        return Ok(Name::from_wire_unchecked(wire.into_boxed_slice()));
                    }
                }
                0xc0 => {
                    if !allow_compression {
                        return Err(WireError::CompressionNotAllowed);
                    }
                    let lo = *self.buf.get(pos + 1).ok_or(WireError::Truncated)?;
                    let target = (((len & 0x3f) as usize) << 8) | lo as usize;
                    if target >= bound {
                        return Err(WireError::BadPointer);
                    }
                    pointers += 1;
                    if pointers > MAX_POINTERS {
                        return Err(WireError::TooManyPointers);
                    }
                    if !jumped {
                        self.pos = pos + 2;
                        jumped = true;
                    }
                    bound = target;
                    pos = target;
                }
                // 0x40 (extended label types, RFC 6891 obsoleted) and 0x80
                // (reserved).
                _ => return Err(WireError::BadLabelType),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    #[test]
    fn integers_and_truncation() {
        let mut r = Reader::new(&[1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(r.u8(), Ok(1));
        assert_eq!(r.u16(), Ok(0x0203));
        assert_eq!(r.u32(), Ok(0x04050607));
        assert_eq!(r.u8(), Err(WireError::Truncated));
        let mut r = Reader::new(&[1]);
        assert_eq!(r.u16(), Err(WireError::Truncated));
        assert_eq!(r.position(), 0);
    }

    #[test]
    fn plain_name() {
        let buf = b"\x03www\x07example\x03com\x00rest";
        let mut r = Reader::new(buf);
        assert!(r.name().unwrap().eq_exact(&n("www.example.com")));
        assert_eq!(r.position(), 17);
    }

    #[test]
    fn compressed_name() {
        // "example.com" at 0, then "www" + pointer to 0 at 13.
        let buf = b"\x07example\x03com\x00\x03www\xc0\x00tail";
        let mut r = Reader::new(buf);
        r.bytes(13).unwrap();
        assert_eq!(r.name().unwrap(), n("www.example.com"));
        assert_eq!(r.position(), 19, "reader resumes after the pointer");
    }

    #[test]
    fn chained_pointers() {
        // 0: com, 5: example -> 0, 15: www -> 5, 21: name -> 15
        let mut buf = Vec::new();
        buf.extend_from_slice(b"\x03com\x00");
        buf.extend_from_slice(b"\x07example\xc0\x00");
        buf.extend_from_slice(b"\x03www\xc0\x05");
        buf.extend_from_slice(b"\xc0\x0f");
        let mut r = Reader::new(&buf);
        r.bytes(21).unwrap();
        assert_eq!(r.name().unwrap(), n("www.example.com"));
        assert_eq!(r.position(), 23);
    }

    #[test]
    fn hostile_pointer_to_self() {
        let buf = b"\xc0\x00";
        assert_eq!(Reader::new(buf).name(), Err(WireError::BadPointer));
    }

    #[test]
    fn hostile_pointer_loop() {
        // 0: "a" -> 4, 4: "b" -> 0. The second pointer is forward of the
        // first target bound, so it is rejected before it can loop.
        let buf = b"\x01a\xc0\x04\x01b\xc0\x00";
        let mut r = Reader::new(buf);
        r.bytes(4).unwrap();
        // Name at 4: "b", pointer to 0 (ok, backwards), then "a", pointer
        // to 4 which is not below the bound (0): rejected.
        assert_eq!(r.name(), Err(WireError::BadPointer));
    }

    #[test]
    fn hostile_forward_pointer() {
        let buf = b"\xc0\x02\x03com\x00";
        assert_eq!(Reader::new(buf).name(), Err(WireError::BadPointer));
    }

    #[test]
    fn hostile_pointer_past_end() {
        let mut buf = vec![0u8; 10];
        buf.extend_from_slice(b"\xc0\xff");
        let mut r = Reader::new(&buf);
        r.bytes(10).unwrap();
        // Target 0xff is beyond the pointer itself.
        assert_eq!(r.name(), Err(WireError::BadPointer));
    }

    #[test]
    fn hostile_truncated_pointer() {
        assert_eq!(Reader::new(b"\xc0").name(), Err(WireError::Truncated));
    }

    #[test]
    fn hostile_truncated_label() {
        assert_eq!(Reader::new(b"\x05ab").name(), Err(WireError::Truncated));
        assert_eq!(Reader::new(b"\x02ab").name(), Err(WireError::Truncated));
    }

    #[test]
    fn hostile_bad_label_types() {
        assert_eq!(
            Reader::new(b"\x41ab\x00").name(),
            Err(WireError::BadLabelType)
        );
        assert_eq!(
            Reader::new(b"\x81ab\x00").name(),
            Err(WireError::BadLabelType)
        );
    }

    #[test]
    fn hostile_name_too_long_via_pointers() {
        // A chain of pointers that each add a 63-byte label: the total
        // exceeds 255 bytes and must be rejected.
        let mut buf = Vec::new();
        buf.push(0); // root at 0
        let mut prev = 0usize;
        for _ in 0..5 {
            let here = buf.len();
            buf.push(63);
            buf.extend_from_slice(&[b'a'; 63]);
            buf.push(0xc0 | (prev >> 8) as u8);
            buf.push(prev as u8);
            prev = here;
        }
        let mut r = Reader::new(&buf);
        r.bytes(prev).unwrap();
        assert_eq!(r.name(), Err(WireError::NameTooLong));
    }

    #[test]
    fn hostile_too_many_pointers() {
        // Pointer-only chain: each pointer jumps two bytes back.
        let mut buf = vec![0u8]; // root at 0
        buf.extend_from_slice(&[0xc0, 0x00]); // at 1 -> 0
        for i in 0..40usize {
            let target = 1 + 2 * i;
            buf.extend_from_slice(&[0xc0 | (target >> 8) as u8, target as u8]);
        }
        let start = buf.len() - 2;
        let mut r = Reader::new(&buf);
        r.bytes(start).unwrap();
        assert_eq!(r.name(), Err(WireError::TooManyPointers));
    }

    #[test]
    fn compression_disallowed() {
        let buf = b"\x03com\x00\xc0\x00";
        let mut r = Reader::new(buf);
        r.bytes(5).unwrap();
        assert_eq!(r.name_uncompressed(), Err(WireError::CompressionNotAllowed));
    }

    #[test]
    fn sub_reader_limits_reads_but_keeps_pointers() {
        let buf = b"\x03com\x00\x01a\xc0\x00\xff\xff";
        let mut r = Reader::new(buf);
        r.bytes(5).unwrap();
        let mut sub = r.sub(4).unwrap();
        assert_eq!(sub.name().unwrap(), n("a.com"));
        assert_eq!(sub.remaining(), 0);
        assert_eq!(sub.u8(), Err(WireError::Truncated));
        assert_eq!(r.position(), 9);
        assert_eq!(r.sub(3).err(), Some(WireError::Truncated));
    }
}
