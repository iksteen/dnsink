//! Text encodings used by DNSSEC: base32hex (NSEC3 owner labels, RFC 4648
//! §7, unpadded), hex and base64 (trust anchors and keys in config).

const B32HEX: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

/// Unpadded lowercase base32hex.
pub fn base32hex_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut acc: u64 = 0;
    let mut bits = 0;
    for &b in data {
        acc = (acc << 8) | u64::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32HEX[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32HEX[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Decode unpadded base32hex (either case). Rejects non-zero trailing bits.
pub fn base32hex_decode(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let mut acc: u64 = 0;
    let mut bits = 0;
    for &c in text {
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'v' => c - b'a' + 10,
            b'A'..=b'V' => c - b'A' + 10,
            _ => return None,
        };
        acc = (acc << 5) | u64::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits >= 5 || acc & ((1 << bits) - 1) != 0 {
        return None;
    }
    Some(out)
}

pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .chunks(2)
        .map(|p| {
            let s = std::str::from_utf8(p).ok()?;
            u8::from_str_radix(s, 16).ok()
        })
        .collect()
}

/// Standard base64 with optional padding; whitespace is ignored.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut padding = 0;
    for c in text.bytes().filter(|b| !b.is_ascii_whitespace()) {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                padding += 1;
                continue;
            }
            _ => return None,
        };
        if padding > 0 {
            return None;
        }
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    (padding <= 2).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn rfc4648_base32hex_vectors() {
        for (plain, enc) in [
            ("", ""),
            ("f", "co"),
            ("fo", "cpng"),
            ("foo", "cpnmu"),
            ("foob", "cpnmuog"),
            ("fooba", "cpnmuoj1"),
            ("foobar", "cpnmuoj1e8"),
        ] {
            assert_eq!(base32hex_encode(plain.as_bytes()), enc);
            assert_eq!(base32hex_decode(enc.as_bytes()).unwrap(), plain.as_bytes());
            assert_eq!(
                base32hex_decode(enc.to_uppercase().as_bytes()).unwrap(),
                plain.as_bytes()
            );
        }
        assert!(base32hex_decode(b"w").is_none());
        assert!(base32hex_decode(b"cp").is_none(), "non-zero trailing bits");
    }

    #[test]
    fn base64_and_hex() {
        assert_eq!(base64_decode("Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(base64_decode("Zm9vYg==").unwrap(), b"foob");
        assert_eq!(base64_decode("Zm9v\n YmE=").unwrap(), b"fooba");
        assert!(base64_decode("Zm9v!").is_none());
        assert_eq!(hex_decode("0aFF").unwrap(), [0x0a, 0xff]);
        assert!(hex_decode("abc").is_none());
    }

    proptest! {
        #[test]
        fn base32hex_round_trips(data in proptest::collection::vec(any::<u8>(), 0..64)) {
            prop_assert_eq!(base32hex_decode(base32hex_encode(&data).as_bytes()).unwrap(), data);
        }

        #[test]
        fn decoders_never_panic(text in ".{0,80}") {
            let _ = base32hex_decode(text.as_bytes());
            let _ = base64_decode(&text);
            let _ = hex_decode(&text);
        }
    }
}
