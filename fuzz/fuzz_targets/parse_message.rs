#![no_main]

use dnsink::wire::Message;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = Message::parse(data) {
        // Anything that parses must serialize and parse back to the same message.
        let wire = msg.to_wire(65535);
        let again = Message::parse(&wire).expect("re-parse of serialized message");
        assert_eq!(again, msg);
    }
});
