#![no_main]

use dnsink::server::doh::base64url_decode;
use dnsink::wire::Message;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The `dns=` parameter of a DoH GET request, as an attacker sends it.
    if let Ok(text) = std::str::from_utf8(data)
        && let Some(bytes) = base64url_decode(text)
    {
        assert!(bytes.len() <= text.len());
        let _ = Message::parse(&bytes);
    }
});
