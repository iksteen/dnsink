//! The on-disk segment format.
//!
//! A segment is an 8-byte header (`DNSINK\0` and a version byte) followed
//! by frames:
//!
//! ```text
//! u32 payload length | u32 CRC-32 of the payload | payload
//! ```
//!
//! and a payload is one cache entry with its key and wall-clock times:
//!
//! ```text
//! u32 expires (unix) | u32 stored (unix) | u16 type | u16 class
//! u8 rcode | u8 flags | u16 authority start | u16 additional start
//! key name (uncompressed wire, lowercase) | entry records (the same
//! length-prefixed encoding the memory cache uses)
//! ```
//!
//! All integers are big-endian. Files are only ever appended to; a crash
//! leaves at most a truncated last frame, which the scanner cuts off.
//! Everything read back is checked: segments are parsed like network
//! input, since a corrupt (or tampered) file must never cause a panic.

use crate::cache::{CacheKey, Entry, RawParts};
use crate::wire::{Class, Name, RType};

pub const MAGIC: &[u8; 7] = b"DNSINK\0";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 8;
const FRAME_HEADER: usize = 8;
const FIXED: usize = 4 + 4 + 2 + 2 + 1 + 1 + 2 + 2;
/// Largest payload a frame may carry: the fixed fields, a maximal name and
/// a maximal record list.
pub const MAX_PAYLOAD: usize = FIXED + 255 + u16::MAX as usize;

pub fn header() -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..7].copy_from_slice(MAGIC);
    h[7] = VERSION;
    h
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Header {
    Current,
    /// A segment written by another (future) version: left alone.
    UnknownVersion,
    NotASegment,
}

pub fn check_header(bytes: &[u8]) -> Header {
    match bytes.get(..HEADER_LEN) {
        Some(h) if h[..7] == *MAGIC && h[7] == VERSION => Header::Current,
        Some(h) if h[..7] == *MAGIC => Header::UnknownVersion,
        _ => Header::NotASegment,
    }
}

/// One entry as stored on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskRecord<'a> {
    pub expires: u32,
    pub stored: u32,
    pub rtype: RType,
    pub class: Class,
    pub rcode: u8,
    pub flags: u8,
    pub authority_start: u16,
    pub additional_start: u16,
    pub name: Name,
    pub records: &'a [u8],
}

impl DiskRecord<'_> {
    pub fn key(&self) -> CacheKey {
        CacheKey::new(&self.name, self.rtype, self.class)
    }

    /// The entry, rebased onto cache time `now_mono` at wall time
    /// `now_unix`. `None` if expired or malformed.
    pub fn entry(&self, now_unix: u32, now_mono: u32) -> Option<Entry> {
        if self.expires <= now_unix {
            return None;
        }
        Entry::from_disk(
            RawParts {
                records: self.records.into(),
                authority_start: self.authority_start,
                additional_start: self.additional_start,
                rcode: self.rcode,
                flags: self.flags,
            },
            now_unix.saturating_sub(self.stored),
            now_mono,
            self.expires - now_unix,
        )
    }
}

/// A complete frame (header and payload) for `entry` under `key`.
pub fn encode_frame(key: &CacheKey, entry: &Entry, stored: u32, expires: u32) -> Vec<u8> {
    let RawParts {
        records,
        authority_start: auth,
        additional_start: add,
        rcode,
        flags,
    } = entry.raw_parts();
    let name = key.name.as_wire();
    let mut out = Vec::with_capacity(FRAME_HEADER + FIXED + name.len() + records.len());
    out.extend_from_slice(&[0; FRAME_HEADER]);
    out.extend_from_slice(&expires.to_be_bytes());
    out.extend_from_slice(&stored.to_be_bytes());
    out.extend_from_slice(&key.rtype.0.to_be_bytes());
    out.extend_from_slice(&key.class.0.to_be_bytes());
    out.push(rcode);
    out.push(flags);
    out.extend_from_slice(&auth.to_be_bytes());
    out.extend_from_slice(&add.to_be_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(records);
    let payload_len = (out.len() - FRAME_HEADER) as u32;
    let crc = crc32fast::hash(&out[FRAME_HEADER..]);
    out[..4].copy_from_slice(&payload_len.to_be_bytes());
    out[4..8].copy_from_slice(&crc.to_be_bytes());
    out
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Parse a payload (after the CRC check).
pub fn parse_payload(payload: &[u8]) -> Option<DiskRecord<'_>> {
    let expires = be32(payload, 0)?;
    let stored = be32(payload, 4)?;
    let rtype = RType(be16(payload, 8)?);
    let class = Class(be16(payload, 10)?);
    let rcode = *payload.get(12)?;
    let flags = *payload.get(13)?;
    let authority_start = be16(payload, 14)?;
    let additional_start = be16(payload, 16)?;
    let mut end = FIXED;
    loop {
        let l = *payload.get(end)? as usize;
        end += 1 + l;
        if l == 0 {
            break;
        }
        if end - FIXED > 255 {
            return None;
        }
    }
    let name = Name::from_wire(payload.get(FIXED..end)?)?;
    let records = payload.get(end..)?;
    if records.len() > u16::MAX as usize {
        return None;
    }
    Some(DiskRecord {
        expires,
        stored,
        rtype,
        class,
        rcode,
        flags,
        authority_start,
        additional_start,
        name,
        records,
    })
}

/// Check and parse one complete frame (as read back for a lookup).
pub fn parse_frame(frame: &[u8]) -> Option<DiskRecord<'_>> {
    let len = be32(frame, 0)? as usize;
    let crc = be32(frame, 4)?;
    let payload = frame.get(FRAME_HEADER..FRAME_HEADER + len)?;
    if frame.len() != FRAME_HEADER + len || crc32fast::hash(payload) != crc {
        return None;
    }
    parse_payload(payload)
}

/// A frame found by [`scan`].
#[derive(Debug)]
pub struct Scanned<'a> {
    /// Offset of the frame in the segment, and its total length.
    pub offset: usize,
    pub len: usize,
    pub record: DiskRecord<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanEnd {
    /// Bytes up to the end of the last complete frame: anything after it
    /// is a torn write (or garbage) and is cut off.
    pub valid_len: usize,
    /// Frames skipped for a CRC mismatch or an unparseable payload.
    pub corrupt: usize,
}

/// Walk the frames of a segment (`bytes` includes the header, which the
/// caller has checked).
pub fn scan<'a>(bytes: &'a [u8], mut f: impl FnMut(Scanned<'a>)) -> ScanEnd {
    let mut pos = HEADER_LEN.min(bytes.len());
    let mut corrupt = 0;
    while let (Some(len), Some(crc)) = (be32(bytes, pos), be32(bytes, pos + 4)) {
        let len = len as usize;
        if len > MAX_PAYLOAD {
            // A length no writer produces: the rest can't be trusted.
            break;
        }
        let Some(payload) = bytes.get(pos + FRAME_HEADER..pos + FRAME_HEADER + len) else {
            break;
        };
        match (crc32fast::hash(payload) == crc)
            .then(|| parse_payload(payload))
            .flatten()
        {
            Some(record) => f(Scanned {
                offset: pos,
                len: FRAME_HEADER + len,
                record,
            }),
            None => corrupt += 1,
        }
        pos += FRAME_HEADER + len;
    }
    ScanEnd {
        valid_len: pos,
        corrupt,
    }
}
