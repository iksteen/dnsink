#![no_main]

use dnsink::store::segment;
use libfuzzer_sys::fuzz_target;

const NOW: u32 = 1_700_000_000;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, body)) = data.split_first() else {
        return;
    };
    let mut bytes = segment::header().to_vec();
    if mode & 1 == 0 {
        // Raw frames: exercises the framing and torn-tail handling.
        bytes.extend_from_slice(body);
    } else {
        // One frame with a correct CRC, so the payload parser and the
        // entry checks see the fuzzer's bytes.
        bytes.extend_from_slice(&(body.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&crc32fast::hash(body).to_be_bytes());
        bytes.extend_from_slice(body);
    }
    let end = segment::scan(&bytes, |s| {
        assert!(s.offset + s.len <= bytes.len());
        if let Some(e) = s.record.entry(NOW, 0) {
            let _ = e.decode(&s.record.name, s.record.rtype, 0, true);
            let _ = e.decode(&s.record.name, s.record.rtype, 10, false);
        }
        let _ = segment::parse_frame(&bytes[s.offset..s.offset + s.len]);
    });
    assert!(end.valid_len <= bytes.len());
});
