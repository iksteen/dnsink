#![no_main]

use dnsink::blocking::Blocklists;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&cut, data)) = data.split_first() else {
        return;
    };
    let mut parser = Blocklists::default().parser();
    for chunk in data.chunks(cut as usize + 1) {
        if parser.feed(chunk).is_err() {
            return;
        }
    }
    if let Ok(list) = parser.finish() {
        assert!(!list.is_empty());
    }
});
