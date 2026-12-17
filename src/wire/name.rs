use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use thiserror::Error;

/// Maximum length of a single label, in bytes.
pub const MAX_LABEL_LEN: usize = 63;
/// Maximum length of a name in uncompressed wire format, including the root label.
pub const MAX_NAME_LEN: usize = 255;

/// An absolute domain name.
///
/// Stored as uncompressed wire format (length-prefixed labels, terminated by
/// the empty root label). Case is preserved, but equality, hashing and
/// ordering are case-insensitive as DNS requires. Use [`Name::eq_exact`] for
/// a case-sensitive comparison (0x20 verification).
#[derive(Clone)]
pub struct Name(Box<[u8]>);

/// Error parsing a name from presentation format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NameError {
    #[error("empty label")]
    EmptyLabel,
    #[error("label longer than 63 bytes")]
    LabelTooLong,
    #[error("name longer than 255 bytes")]
    NameTooLong,
    #[error("invalid escape sequence")]
    BadEscape,
}

impl Name {
    /// The root name `.`.
    pub fn root() -> Name {
        Name(Box::new([0]))
    }

    /// Build a name from wire bytes the caller has already validated.
    pub(crate) fn from_wire_unchecked(wire: Box<[u8]>) -> Name {
        debug_assert!(Self::validate_wire(&wire));
        Name(wire)
    }

    /// Build a name from uncompressed wire format, validating it.
    pub fn from_wire(wire: &[u8]) -> Option<Name> {
        Self::validate_wire(wire).then(|| Name(wire.into()))
    }

    fn validate_wire(wire: &[u8]) -> bool {
        if wire.is_empty() || wire.len() > MAX_NAME_LEN {
            return false;
        }
        let mut pos = 0;
        loop {
            let Some(&len) = wire.get(pos) else {
                return false;
            };
            let len = len as usize;
            if len > MAX_LABEL_LEN {
                return false;
            }
            if len == 0 {
                return pos + 1 == wire.len();
            }
            pos += 1 + len;
        }
    }

    /// Build a name from a sequence of labels (most specific first).
    pub fn from_labels<'a, I>(labels: I) -> Result<Name, NameError>
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        let mut wire = Vec::with_capacity(32);
        for label in labels {
            if label.is_empty() {
                return Err(NameError::EmptyLabel);
            }
            if label.len() > MAX_LABEL_LEN {
                return Err(NameError::LabelTooLong);
            }
            wire.push(label.len() as u8);
            wire.extend_from_slice(label);
            if wire.len() + 1 > MAX_NAME_LEN {
                return Err(NameError::NameTooLong);
            }
        }
        wire.push(0);
        Ok(Name(wire.into_boxed_slice()))
    }

    /// Uncompressed wire format, including the root label.
    pub fn as_wire(&self) -> &[u8] {
        &self.0
    }

    /// Length in uncompressed wire format.
    pub fn wire_len(&self) -> usize {
        self.0.len()
    }

    pub fn is_root(&self) -> bool {
        self.0.len() == 1
    }

    /// Labels from most to least specific, excluding the root label.
    pub fn labels(&self) -> Labels<'_> {
        Labels {
            wire: &self.0,
            pos: 0,
        }
    }

    /// Number of labels, excluding the root label.
    pub fn label_count(&self) -> usize {
        self.labels().count()
    }

    /// The name with its first label removed, or `None` for the root.
    pub fn parent(&self) -> Option<Name> {
        if self.is_root() {
            return None;
        }
        let skip = 1 + self.0[0] as usize;
        Some(Name(self.0[skip..].into()))
    }

    /// The last `n` labels of this name (its ancestor with `n` labels).
    /// Returns `None` if the name has fewer than `n` labels.
    pub fn suffix(&self, n: usize) -> Option<Name> {
        let total = self.label_count();
        let mut pos = 0;
        for _ in 0..total.checked_sub(n)? {
            pos += 1 + self.0[pos] as usize;
        }
        Some(Name(self.0[pos..].into()))
    }

    /// Whether `self` equals `ancestor` or is below it, comparing whole
    /// labels case-insensitively.
    pub fn is_subdomain_of(&self, ancestor: &Name) -> bool {
        let want = ancestor.0.len();
        if want > self.0.len() {
            return false;
        }
        let mut pos = 0;
        while self.0.len() - pos > want {
            pos += 1 + self.0[pos] as usize;
        }
        self.0.len() - pos == want && self.0[pos..].eq_ignore_ascii_case(&ancestor.0)
    }

    /// Case-sensitive comparison, for 0x20 verification.
    pub fn eq_exact(&self, other: &Name) -> bool {
        self.0 == other.0
    }

    /// A copy with every ASCII letter lowercased.
    pub fn to_lowercase(&self) -> Name {
        Name(self.0.to_ascii_lowercase().into_boxed_slice())
    }

    /// A copy with the case of each ASCII letter chosen at random (0x20 encoding).
    pub fn randomize_case<R: rand::Rng + ?Sized>(&self, rng: &mut R) -> Name {
        let mut wire = self.0.clone();
        let mut bits = 0u64;
        let mut left = 0;
        let mut pos = 0;
        while wire[pos] != 0 {
            let len = wire[pos] as usize;
            for b in &mut wire[pos + 1..pos + 1 + len] {
                if b.is_ascii_alphabetic() {
                    if left == 0 {
                        bits = rng.next_u64();
                        left = 64;
                    }
                    if bits & 1 == 1 {
                        *b ^= 0x20;
                    }
                    bits >>= 1;
                    left -= 1;
                }
            }
            pos += 1 + len;
        }
        Name(wire)
    }

    /// RFC 4034 §6.1 canonical ordering: compare labels right to left,
    /// each as lowercased bytes.
    pub fn canonical_cmp(&self, other: &Name) -> Ordering {
        let a: Vec<&[u8]> = self.labels().collect();
        let b: Vec<&[u8]> = other.labels().collect();
        for (la, lb) in a.iter().rev().zip(b.iter().rev()) {
            let ord = la
                .iter()
                .map(u8::to_ascii_lowercase)
                .cmp(lb.iter().map(u8::to_ascii_lowercase));
            if ord != Ordering::Equal {
                return ord;
            }
        }
        a.len().cmp(&b.len())
    }
}

/// Iterator over the labels of a [`Name`].
pub struct Labels<'a> {
    wire: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for Labels<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let len = self.wire[self.pos] as usize;
        if len == 0 {
            return None;
        }
        let label = &self.wire[self.pos + 1..self.pos + 1 + len];
        self.pos += 1 + len;
        Some(label)
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Name) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }
}

impl Eq for Name {}

impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Length bytes are <= 63 and never alphabetic, so lowercasing the
        // whole wire form only touches label contents.
        for b in self.0.iter() {
            state.write_u8(b.to_ascii_lowercase());
        }
    }
}

impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Name) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Name {
    fn cmp(&self, other: &Name) -> Ordering {
        self.canonical_cmp(other)
    }
}

impl FromStr for Name {
    type Err = NameError;

    /// Parse presentation format. A trailing dot is optional: all names are
    /// absolute. Supports `\.`, `\\` and `\DDD` escapes.
    fn from_str(s: &str) -> Result<Name, NameError> {
        if s == "." {
            return Ok(Name::root());
        }
        let s = s.as_bytes();
        let s = match s.last() {
            Some(b'.') if !s.ends_with(b"\\.") || s.ends_with(b"\\\\.") => &s[..s.len() - 1],
            _ => s,
        };
        let mut wire = Vec::with_capacity(s.len() + 2);
        let mut label_start = 0;
        wire.push(0);
        let mut i = 0;
        let finish_label = |wire: &mut Vec<u8>, label_start: usize| {
            let len = wire.len() - label_start - 1;
            if len == 0 {
                return Err(NameError::EmptyLabel);
            }
            if len > MAX_LABEL_LEN {
                return Err(NameError::LabelTooLong);
            }
            wire[label_start] = len as u8;
            Ok(())
        };
        while i < s.len() {
            match s[i] {
                b'.' => {
                    finish_label(&mut wire, label_start)?;
                    label_start = wire.len();
                    wire.push(0);
                    i += 1;
                }
                b'\\' => {
                    let rest = &s[i + 1..];
                    match rest {
                        [a, b, c, ..] if a.is_ascii_digit() => {
                            if !b.is_ascii_digit() || !c.is_ascii_digit() {
                                return Err(NameError::BadEscape);
                            }
                            let v = (a - b'0') as u32 * 100
                                + (b - b'0') as u32 * 10
                                + (c - b'0') as u32;
                            let v = u8::try_from(v).map_err(|_| NameError::BadEscape)?;
                            wire.push(v);
                            i += 4;
                        }
                        [a, ..] if !a.is_ascii_digit() => {
                            wire.push(*a);
                            i += 2;
                        }
                        _ => return Err(NameError::BadEscape),
                    }
                }
                b => {
                    wire.push(b);
                    i += 1;
                }
            }
            if wire.len() + 1 > MAX_NAME_LEN {
                return Err(NameError::NameTooLong);
            }
        }
        finish_label(&mut wire, label_start)?;
        wire.push(0);
        Ok(Name(wire.into_boxed_slice()))
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        for label in self.labels() {
            for &b in label {
                match b {
                    b'.' | b'\\' => write!(f, "\\{}", b as char)?,
                    0x21..=0x7e => write!(f, "{}", b as char)?,
                    _ => write!(f, "\\{b:03}")?,
                }
            }
            f.write_str(".")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::hash_map::DefaultHasher;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn hash(name: &Name) -> u64 {
        let mut h = DefaultHasher::new();
        name.hash(&mut h);
        h.finish()
    }

    #[test]
    fn parse_and_display() {
        assert_eq!(n("example.com").as_wire(), b"\x07example\x03com\x00");
        assert_eq!(n("example.com.").as_wire(), b"\x07example\x03com\x00");
        assert_eq!(n(".").as_wire(), b"\x00");
        assert_eq!(n("example.com").to_string(), "example.com.");
        assert_eq!(Name::root().to_string(), ".");
    }

    #[test]
    fn escapes() {
        let name = n(r"a\.b.c");
        assert_eq!(name.as_wire(), b"\x03a.b\x01c\x00");
        assert_eq!(name.to_string(), r"a\.b.c.");
        let name = n(r"\000\255x.y");
        assert_eq!(name.as_wire(), b"\x03\x00\xffx\x01y\x00");
        assert_eq!(name.to_string(), r"\000\255x.y.");
        assert_eq!(n(r"a\\.b").as_wire(), b"\x02a\\\x01b\x00");
        assert_eq!(n(r"a\.").as_wire(), b"\x02a.\x00");
        assert_eq!("a\\256.b".parse::<Name>(), Err(NameError::BadEscape));
        assert_eq!("a\\25".parse::<Name>(), Err(NameError::BadEscape));
        assert_eq!("a\\".parse::<Name>(), Err(NameError::BadEscape));
    }

    #[test]
    fn rejects_bad_names() {
        assert_eq!("".parse::<Name>(), Err(NameError::EmptyLabel));
        assert_eq!("a..b".parse::<Name>(), Err(NameError::EmptyLabel));
        assert_eq!(".a".parse::<Name>(), Err(NameError::EmptyLabel));
        let long_label = "a".repeat(64);
        assert_eq!(long_label.parse::<Name>(), Err(NameError::LabelTooLong));
        assert!("a".repeat(63).parse::<Name>().is_ok());
        // 4 labels of 63 = 4*64 + 1 = 257 bytes.
        let long_name = vec!["a".repeat(63); 4].join(".");
        assert_eq!(long_name.parse::<Name>(), Err(NameError::NameTooLong));
        // 3*64 + 62 + 1 = 255 bytes: the maximum.
        let max = format!("{}.{}", vec!["a".repeat(63); 3].join("."), "a".repeat(61));
        assert_eq!(n(&max).wire_len(), MAX_NAME_LEN);
    }

    #[test]
    fn case_insensitive_eq_and_hash() {
        let a = n("Example.COM");
        let b = n("example.com");
        assert_eq!(a, b);
        assert_eq!(hash(&a), hash(&b));
        assert!(!a.eq_exact(&b));
        assert!(a.eq_exact(&n("Example.COM")));
        assert_ne!(n("example.com"), n("example.org"));
    }

    #[test]
    fn labels_and_parent() {
        let name = n("www.example.com");
        let labels: Vec<&[u8]> = name.labels().collect();
        assert_eq!(labels, [&b"www"[..], b"example", b"com"]);
        assert_eq!(name.label_count(), 3);
        assert_eq!(name.parent(), Some(n("example.com")));
        assert_eq!(n("com").parent(), Some(Name::root()));
        assert_eq!(Name::root().parent(), None);
        assert_eq!(name.suffix(2), Some(n("example.com")));
        assert_eq!(name.suffix(0), Some(Name::root()));
        assert_eq!(name.suffix(3), Some(name.clone()));
        assert_eq!(name.suffix(4), None);
    }

    #[test]
    fn subdomain() {
        let name = n("www.Example.com");
        assert!(name.is_subdomain_of(&n("example.COM")));
        assert!(name.is_subdomain_of(&name));
        assert!(name.is_subdomain_of(&Name::root()));
        assert!(!name.is_subdomain_of(&n("ample.com")));
        assert!(!name.is_subdomain_of(&n("www.example.com.evil")));
        assert!(!n("example.com").is_subdomain_of(&name));
        // Label alignment: "xample.com" bytes are a suffix but not a label suffix.
        assert!(!n("aexample.com").is_subdomain_of(&n("example.com")));
    }

    #[test]
    fn canonical_order_rfc4034() {
        // Example ordering from RFC 4034 section 6.1.
        let ordered = [
            "example",
            "a.example",
            "yljkjljk.a.example",
            "Z.a.example",
            "zABC.a.EXAMPLE",
            "z.example",
            "\\001.z.example",
            "*.z.example",
            "\\200.z.example",
        ];
        let names: Vec<Name> = ordered.iter().map(|s| n(s)).collect();
        for w in names.windows(2) {
            assert_eq!(
                w[0].canonical_cmp(&w[1]),
                Ordering::Less,
                "{} < {}",
                w[0],
                w[1]
            );
        }
    }

    #[test]
    fn randomize_case_preserves_name() {
        let mut rng = rand::rng();
        let name = n("www.example-domain.com");
        let mut saw_change = false;
        for _ in 0..16 {
            let r = name.randomize_case(&mut rng);
            assert_eq!(r, name);
            saw_change |= !r.eq_exact(&name);
        }
        assert!(saw_change);
    }

    #[test]
    fn from_wire_validates() {
        assert!(Name::from_wire(b"\x03com\x00").is_some());
        assert!(Name::from_wire(b"\x03com").is_none());
        assert!(Name::from_wire(b"\x03com\x00\x00").is_none());
        assert!(Name::from_wire(b"\x40").is_none());
        assert!(Name::from_wire(b"").is_none());
    }

    proptest! {
        #[test]
        fn presentation_round_trip(labels in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..20), 0..8)) {
            let name = Name::from_labels(labels.iter().map(Vec::as_slice)).unwrap();
            let parsed: Name = name.to_string().parse().unwrap();
            prop_assert!(parsed.eq_exact(&name));
        }

        #[test]
        fn from_str_never_panics(s in ".{0,300}") {
            let _ = s.parse::<Name>();
        }
    }
}
