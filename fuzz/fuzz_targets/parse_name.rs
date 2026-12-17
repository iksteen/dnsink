#![no_main]

use dnsink::wire::Reader;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // First two bytes pick the offset to start reading the name at, so
    // compression pointers into earlier bytes get exercised.
    if data.len() < 2 {
        return;
    }
    let start = u16::from_be_bytes([data[0], data[1]]) as usize;
    let buf = &data[2..];
    if start > buf.len() {
        return;
    }
    let mut r = Reader::new(buf);
    if r.bytes(start).is_ok()
        && let Ok(name) = r.name()
    {
        assert!(name.wire_len() <= 255);
        assert!(name.labels().all(|l| !l.is_empty() && l.len() <= 63));
    }
});
