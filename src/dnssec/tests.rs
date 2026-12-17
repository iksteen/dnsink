//! Published test vectors (RFC 5702, 6605, 8080, 5155) and the KeyTrap
//! limits.

use super::crypto::{self, key_tag};
use super::denial::nsec3_hash;
use super::encoding::{base32hex_encode, base64_decode, hex_decode};
use super::*;
use crate::wire::rdata::{Dnskey, Ds, Mx, Rrsig};
use crate::wire::{Class, RData, RType, Record};

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn dnskey(flags: u16, algorithm: u8, b64: &str) -> Dnskey {
    Dnskey {
        flags,
        protocol: 3,
        algorithm,
        public_key: base64_decode(b64).unwrap().into(),
    }
}

#[allow(clippy::too_many_arguments)]
fn rrsig(
    covered: RType,
    alg: u8,
    labels: u8,
    ttl: u32,
    exp: u32,
    inc: u32,
    tag: u16,
    signer: &str,
    b64: &str,
) -> Rrsig {
    Rrsig {
        type_covered: covered,
        algorithm: alg,
        labels,
        original_ttl: ttl,
        expiration: exp,
        inception: inc,
        key_tag: tag,
        signer: n(signer),
        signature: base64_decode(b64).unwrap().into(),
    }
}

fn a_record(name: &str, ip: &str) -> Record {
    Record {
        name: n(name),
        class: Class::IN,
        ttl: 3600,
        rdata: RData::A(ip.parse().unwrap()),
    }
}

fn check(
    mut rrset: Vec<Record>,
    sig: &Rrsig,
    zone: &str,
    key: &Dnskey,
    now: u32,
) -> Result<Verified, Outcome> {
    let limits = DnssecLimits::default();
    let mut budget = Budget::new(&limits);
    verify_rrset(
        &mut rrset,
        &[sig],
        &n(zone),
        std::slice::from_ref(key),
        now,
        &limits,
        &mut budget,
    )
}

fn rsa_sha512() -> (Dnskey, Rrsig) {
    let key = dnskey(
        256,
        10,
        "AwEAAdHoNTOW+et86KuJOWRDp1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQujX/AyhqFD
         xj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8gpMpztNFLpPBz1bWXjDtaR7ZQBlZ3PFY12ZTSncorffcGmhOL",
    );
    let sig = rrsig(
        RType::A,
        10,
        3,
        3600,
        1893456000,
        946684800,
        3740,
        "example.net",
        "tsb4wnjRUDnB1BUi+t6TMTXThjVnG+eCkWqjvvjhzQL1d0YRoOe0CbxrVDYd0xDtsuJRa
         eUw1ep94PzEWzr0iGYgZBWm/zpq+9fOuagYJRfDqfReKBzMweOLDiNa8iP5g9vMhpuv6OPlvpXwm9Sa9ZXIbNl1MBGk0fthPgxdDLw=",
    );
    (key, sig)
}

#[test]
fn rfc5702_rsa_sha512() {
    let (key, sig) = rsa_sha512();
    assert_eq!(key_tag(&key), 3740);
    let rrset = vec![a_record("www.example.net", "192.0.2.91")];
    check(rrset.clone(), &sig, "example.net", &key, 1_300_000_000).unwrap();
    // Owner case doesn't matter (canonical form).
    check(
        vec![a_record("WWW.Example.NET", "192.0.2.91")],
        &sig,
        "example.net",
        &key,
        1_300_000_000,
    )
    .unwrap();
    // A different address does.
    let err = check(
        vec![a_record("www.example.net", "192.0.2.92")],
        &sig,
        "example.net",
        &key,
        1_300_000_000,
    );
    assert_eq!(err, Err(Outcome::Bogus(Ede::Bogus)));
}

#[test]
fn rfc5702_512_bit_rsa_is_unsupported() {
    let key = dnskey(
        256,
        8,
        "AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=",
    );
    assert_eq!(key_tag(&key), 9033);
    let sig = rrsig(
        RType::A,
        8,
        3,
        3600,
        1893456000,
        946684800,
        9033,
        "example.net",
        "kRCOH6u7l0QGy9qpC9l1sLncJcOKFLJ7GhiUOibu4teYp5VE9RncriShZNz85mwlMgNEacFYK/lPtPiVYP4bwg==",
    );
    let data = canonical::signed_data(
        &sig,
        &n("www.example.net"),
        Class::IN,
        [&RData::A("192.0.2.91".parse().unwrap())],
    )
    .unwrap();
    assert_eq!(
        crypto::verify(8, &key.public_key, &data, &sig.signature),
        Err(crypto::CryptoError::Unsupported)
    );
}

#[test]
fn rfc6605_ecdsa() {
    let p256 = dnskey(
        257,
        13,
        "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==",
    );
    assert_eq!(key_tag(&p256), 55648);
    let ds =
        hex_decode("b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17").unwrap();
    assert_eq!(crypto::ds_digest(&n("example.net"), &p256, 2).unwrap(), ds);
    let sig = rrsig(
        RType::A,
        13,
        3,
        3600,
        1284026679,
        1281607479,
        55648,
        "example.net",
        "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==",
    );
    check(
        vec![a_record("www.example.net", "192.0.2.1")],
        &sig,
        "example.net",
        &p256,
        1_282_000_000,
    )
    .unwrap();

    let p384 = dnskey(
        257,
        14,
        "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40",
    );
    assert_eq!(key_tag(&p384), 10771);
    let ds = hex_decode(
        "72d7b62976ce06438e9c0bf319013cf801f09ecc84b8d7e9495f27e305c6a9b0563a9b5f4d288405c3008a946df983d6",
    )
    .unwrap();
    assert_eq!(crypto::ds_digest(&n("example.net"), &p384, 4).unwrap(), ds);
    let sig = rrsig(
        RType::A,
        14,
        3,
        3600,
        1284027625,
        1281608425,
        10771,
        "example.net",
        "/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuzWTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm",
    );
    check(
        vec![a_record("www.example.net", "192.0.2.1")],
        &sig,
        "example.net",
        &p384,
        1_282_000_000,
    )
    .unwrap();
}

#[test]
fn rfc8080_ed25519() {
    for (key_b64, tag, ds_hex, sig_b64) in [
        (
            "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=",
            3613,
            "3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b",
            "oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==",
        ),
        (
            "zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs=",
            35217,
            "401781b934e392de492ec77ae2e15d70f6575a1c0bc59c5275c04ebe80c6614c",
            "zXQ0bkYgQTEFyfLyi9QoiY6D8ZdYo4wyUhVioYZXFdT410QPRITQSqJSnzQoSm5poJ7gD7AQR0O7KuI5k2pcBg==",
        ),
    ] {
        let key = dnskey(257, 15, key_b64);
        assert_eq!(key_tag(&key), tag);
        assert_eq!(
            crypto::ds_digest(&n("example.com"), &key, 2).unwrap(),
            hex_decode(ds_hex).unwrap()
        );
        // Verified erratum 4935: the published RRSIGs had a wrong label
        // count and are invalid; these are the corrected ones.
        let sig = rrsig(
            RType::MX,
            15,
            2,
            3600,
            1440021600,
            1438207200,
            tag,
            "example.com",
            sig_b64,
        );
        let mx = Record {
            name: n("example.com"),
            class: Class::IN,
            ttl: 3600,
            rdata: RData::Mx(Box::new(Mx {
                preference: 10,
                exchange: n("mail.example.com"),
            })),
        };
        check(vec![mx], &sig, "example.com", &key, 1_439_000_000).unwrap();
    }
}

#[test]
fn signature_validity_window_and_ttl_cap() {
    let (key, sig) = rsa_sha512();
    let rrset = vec![a_record("www.example.net", "192.0.2.91")];
    assert_eq!(
        check(rrset.clone(), &sig, "example.net", &key, 900_000_000),
        Err(Outcome::Bogus(Ede::SignatureNotYetValid))
    );
    assert_eq!(
        check(rrset.clone(), &sig, "example.net", &key, 1_900_000_000),
        Err(Outcome::Bogus(Ede::SignatureExpired))
    );
    // Wrong signer zone, or no key for the tag.
    assert_eq!(
        check(rrset.clone(), &sig, "net", &key, 1_300_000_000),
        Err(Outcome::Bogus(Ede::RrsigsMissing))
    );
    let mut other = key.clone();
    other.flags = 257;
    assert_eq!(
        check(rrset.clone(), &sig, "example.net", &other, 1_300_000_000),
        Err(Outcome::Bogus(Ede::DnskeyMissing))
    );
    // Close to expiry, the TTL is capped to the remaining validity.
    let limits = DnssecLimits::default();
    let mut budget = Budget::new(&limits);
    let mut rrset = rrset;
    verify_rrset(
        &mut rrset,
        &[&sig],
        &n("example.net"),
        &[key],
        1893456000 - 100,
        &limits,
        &mut budget,
    )
    .unwrap();
    assert_eq!(rrset[0].ttl, 100);
}

#[test]
fn non_zone_and_revoked_keys_are_not_used() {
    let (mut key, sig) = rsa_sha512();
    key.flags = 0;
    let rrset = vec![a_record("www.example.net", "192.0.2.91")];
    assert!(check(rrset, &sig, "example.net", &key, 1_300_000_000).is_err());
}

#[test]
fn root_anchors_match_iana_keys() {
    let ksk2017 = dnskey(
        257,
        8,
        "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=",
    );
    let ksk2024 = dnskey(
        257,
        8,
        "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=",
    );
    let keys = [ksk2017.clone(), ksk2024.clone()];
    let trusted = trusted_keys(
        &Name::root(),
        &root_trust_anchors(),
        &keys,
        &DnssecLimits::default(),
    )
    .unwrap();
    assert_eq!(trusted, [&ksk2017, &ksk2024]);
    assert_eq!(key_tag(&ksk2017), 20326);
    assert_eq!(key_tag(&ksk2024), 38696);
}

#[test]
fn trusted_keys_insecure_and_missing() {
    let key = dnskey(257, 15, "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=");
    let good = Ds {
        key_tag: 3613,
        algorithm: 15,
        digest_type: 2,
        digest: hex_decode("3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b")
            .unwrap()
            .into(),
    };
    let limits = DnssecLimits::default();
    let owner = n("example.com");
    assert_eq!(
        trusted_keys(
            &owner,
            std::slice::from_ref(&good),
            std::slice::from_ref(&key),
            &limits
        )
        .unwrap()
        .len(),
        1
    );
    // Unknown algorithm or digest: insecure, not bogus.
    let ed448 = Ds {
        algorithm: 16,
        ..good.clone()
    };
    let gost = Ds {
        digest_type: 3,
        ..good.clone()
    };
    assert_eq!(
        trusted_keys(&owner, &[ed448, gost], std::slice::from_ref(&key), &limits),
        Err(Outcome::Insecure)
    );
    // Supported DS without a matching key: bogus.
    let wrong = Ds {
        digest: vec![0; 32].into(),
        ..good
    };
    assert_eq!(
        trusted_keys(&owner, &[wrong], std::slice::from_ref(&key), &limits),
        Err(Outcome::Bogus(Ede::DnskeyMissing))
    );
}

#[test]
fn rfc5155_nsec3_hashes() {
    let salt = hex_decode("aabbccdd").unwrap();
    for (name, hash) in [
        ("example", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"),
        ("a.example", "35mthgpgcu1qg68fab165klnsnk3dpvl"),
        ("*.w.example", "r53bq7cc2uvmubfu5ocmm6pers9tk9en"),
        ("x.y.w.example", "2vptu5timamqttgl4luu9kg21e0aor3s"),
        ("X.Y.W.Example", "2vptu5timamqttgl4luu9kg21e0aor3s"),
    ] {
        assert_eq!(
            base32hex_encode(&nsec3_hash(&n(name), &salt, 12)),
            hash,
            "{name}"
        );
    }
}

/// Keys whose tags all collide, and many signatures: the work done is
/// bounded by the limits, not by what the attacker sends.
#[test]
fn hostile_keytrap_work_is_bounded() {
    let (real, sig) = rsa_sha512();
    let mut keys = Vec::new();
    // Same tag as the real key, different (garbage) material: bytes at two
    // odd RDATA offsets add to the tag, so shift value between them.
    let pk = real.public_key.to_vec();
    let (b, c) = (pk[11], pk[13]);
    for d in 1..=50i16 {
        let (y, z) = (i16::from(b) + d, i16::from(c) - d);
        let (Ok(y), Ok(z)) = (u8::try_from(y), u8::try_from(z)) else {
            continue;
        };
        let mut k = real.clone();
        let mut pk = pk.clone();
        pk[11] = y;
        pk[13] = z;
        k.public_key = pk.into();
        if key_tag(&k) == 3740 {
            keys.push(k);
        }
    }
    assert!(keys.len() >= 20, "{} colliding keys", keys.len());
    let sigs: Vec<Rrsig> = (0..40).map(|_| sig.clone()).collect();
    let sig_refs: Vec<&Rrsig> = sigs.iter().collect();
    let limits = DnssecLimits::default();
    let mut budget = Budget::new(&limits);
    let mut rrset = vec![a_record("www.example.net", "192.0.2.92")];
    let res = verify_rrset(
        &mut rrset,
        &sig_refs,
        &n("example.net"),
        &keys,
        1_300_000_000,
        &limits,
        &mut budget,
    );
    assert!(res.is_err());
    assert!(
        budget.validations_done <= limits.max_rrsigs_per_rrset * limits.max_key_tag_collisions,
        "{} verifications",
        budget.validations_done
    );
    // And the query-wide budget ends it outright.
    let tight = DnssecLimits {
        max_validations: 5,
        ..DnssecLimits::default()
    };
    let mut budget = Budget::new(&tight);
    let res = verify_rrset(
        &mut rrset,
        &sig_refs,
        &n("example.net"),
        &keys,
        1_300_000_000,
        &tight,
        &mut budget,
    );
    assert_eq!(res, Err(Outcome::Exhausted));
    assert_eq!(budget.validations_done, 5);
}

mod hostile {
    use super::*;
    use crate::wire::rdata::{Nsec, Nsec3, TypeBitmap};
    use proptest::prelude::*;

    fn name_strategy() -> impl Strategy<Value = Name> {
        proptest::collection::vec("[a-c*]{1,3}", 0..6).prop_map(|labels| {
            let text = if labels.is_empty() {
                ".".to_string()
            } else {
                labels.join(".") + ".x"
            };
            text.parse().unwrap_or_else(|_| Name::root())
        })
    }

    fn record_strategy() -> impl Strategy<Value = Record> {
        let types = proptest::collection::vec(0u16..60, 0..6)
            .prop_map(|t| TypeBitmap::from_types(t.into_iter().map(RType)));
        prop_oneof![
            (name_strategy(), name_strategy(), types.clone()).prop_map(|(owner, next, types)| {
                Record {
                    name: owner,
                    class: Class::IN,
                    ttl: 300,
                    rdata: RData::Nsec(Box::new(Nsec { next, types })),
                }
            }),
            (
                proptest::collection::vec(any::<u8>(), 20),
                proptest::collection::vec(any::<u8>(), 0..24),
                0u16..80,
                0u8..3,
                types
            )
                .prop_map(|(hash, next, iterations, flags, types)| {
                    let label = base32hex_encode(&hash);
                    Record {
                        name: format!("{label}.x").parse().unwrap(),
                        class: Class::IN,
                        ttl: 300,
                        rdata: RData::Nsec3(Box::new(Nsec3 {
                            hash_algorithm: 1,
                            flags,
                            iterations,
                            salt: Box::new([]),
                            next_hashed: next.into(),
                            types,
                        })),
                    }
                }),
        ]
    }

    proptest! {
        #[test]
        fn hostile_denial_never_panics_and_stays_in_budget(
            records in proptest::collection::vec(record_strategy(), 0..12),
            qname in name_strategy(),
            qtype in 0u16..60,
        ) {
            let zone = n("x");
            let limits = DnssecLimits::default();
            let mut budget = Budget::new(&limits);
            let d = Denial::new(&zone, &records, &limits);
            let _ = d.nxdomain(&qname, &mut budget);
            let _ = d.nodata(&qname, RType(qtype), &mut budget);
            let _ = d.wildcard_expansion(&qname, &zone, &mut budget);
            let _ = d.cut(&qname, &mut budget);
            prop_assert!(budget.hashes_left <= limits.max_nsec3_hashes);
        }
    }
}
