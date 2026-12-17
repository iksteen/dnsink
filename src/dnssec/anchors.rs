//! The built-in root trust anchors, from IANA's root-anchors.xml.

use super::encoding::hex_decode;
use crate::wire::rdata::Ds;

/// (key tag, algorithm, digest type, digest) of the root KSKs.
const ROOT_ANCHORS: &[(u16, u8, u8, &str)] = &[
    // KSK-2017
    (
        20326,
        8,
        2,
        "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
    ),
    // KSK-2024
    (
        38696,
        8,
        2,
        "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
    ),
];

pub fn root_trust_anchors() -> Vec<Ds> {
    ROOT_ANCHORS
        .iter()
        .map(|&(key_tag, algorithm, digest_type, digest)| Ds {
            key_tag,
            algorithm,
            digest_type,
            digest: hex_decode(digest).expect("valid anchor digest").into(),
        })
        .collect()
}
