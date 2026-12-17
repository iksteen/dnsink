use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use super::segment::{self, Header};
use super::*;
use crate::cache::{Cache, CacheConfig};
use crate::clock::MockClock;
use crate::wire::{Class, Name, RData, RType, Rcode, Record};

const T0: u64 = 1_700_000_000;

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn cfg(dir: &Path) -> StoreConfig {
    StoreConfig {
        // Tests trigger compaction themselves.
        compact_interval: Duration::from_secs(3600),
        ..StoreConfig::new(dir)
    }
}

fn key(i: usize) -> CacheKey {
    CacheKey::new(&n(&format!("host{i}.example.com")), RType::A, Class::IN)
}

fn entry(i: usize, ttl: u32, validation: Validation) -> Entry {
    let rec = Record {
        name: key(i).name,
        class: Class::IN,
        ttl,
        rdata: RData::A(Ipv4Addr::from(0x0a00_0000 + i as u32)),
    };
    Entry::encode(
        &key(i).name,
        Rcode::NOERROR,
        [&[rec], &[], &[]],
        validation,
        false,
        0,
        ttl,
    )
    .unwrap()
}

fn addr_of(e: &Entry, i: usize, now: u32) -> (Ipv4Addr, u32) {
    let d = e.decode(&key(i).name, RType::A, now, false).unwrap();
    match d.answers[0].rdata {
        RData::A(a) => (a, d.answers[0].ttl),
        _ => panic!(),
    }
}

fn segment_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut v: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .collect();
    v.sort();
    v
}

fn write_entries(dir: &Path, clock: SharedClock, range: std::ops::Range<usize>, ttl: u32) {
    let store = Store::open(cfg(dir), clock).unwrap();
    for i in range {
        store.put(&key(i), &entry(i, ttl, Validation::Secure), 0);
    }
    store.flush();
}

#[test]
fn round_trip_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    write_entries(dir.path(), MockClock::new(T0), 0..100, 3600);
    // Ten minutes later, in a new process: monotonic time starts over.
    let store = Store::open(cfg(dir.path()), MockClock::new(T0 + 600)).unwrap();
    assert_eq!(store.len(), 100);
    for i in [0, 42, 99] {
        let e = store.get_blocking(&key(i), 0).unwrap();
        assert_eq!(e.ttl(), 3000);
        assert_eq!(e.validation(), Validation::Secure);
        assert_eq!(
            addr_of(&e, i, 0),
            (Ipv4Addr::from(0x0a00_0000 + i as u32), 3000)
        );
        // And it counts down on the new clock from there.
        assert_eq!(addr_of(&e, i, 100).1, 2900);
    }
    assert!(store.get_blocking(&key(1000), 0).is_none());
}

#[test]
fn expired_entries_are_dropped_on_load() {
    let dir = tempfile::tempdir().unwrap();
    let clock = MockClock::new(T0);
    write_entries(dir.path(), clock.clone(), 0..10, 120);
    write_entries(dir.path(), clock, 10..20, 3600);
    let store = Store::open(cfg(dir.path()), MockClock::new(T0 + 600)).unwrap();
    assert_eq!(store.len(), 10);
    assert!(store.get_blocking(&key(3), 0).is_none());
    assert!(store.get_blocking(&key(13), 0).is_some());
}

#[test]
fn newest_copy_wins_even_when_expired() {
    let dir = tempfile::tempdir().unwrap();
    let clock = MockClock::new(T0);
    write_entries(dir.path(), clock.clone(), 0..1, 3600);
    write_entries(dir.path(), clock, 0..1, 120);
    let store = Store::open(cfg(dir.path()), MockClock::new(T0 + 600)).unwrap();
    assert!(
        store.get_blocking(&key(0), 0).is_none(),
        "the superseded copy is not resurrected"
    );
}

#[test]
fn hostile_torn_tail_is_cut_off_and_appends_continue() {
    let dir = tempfile::tempdir().unwrap();
    write_entries(dir.path(), MockClock::new(T0), 0..10, 3600);
    let path = &segment_files(dir.path())[0];
    let len = fs::metadata(path).unwrap().len();
    OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_len(len - 5)
        .unwrap();

    let store = Store::open(cfg(dir.path()), MockClock::new(T0)).unwrap();
    assert_eq!(store.len(), 9);
    store.put(&key(10), &entry(10, 3600, Validation::Insecure), 0);
    store.flush();
    drop(store);
    let store = Store::open(cfg(dir.path()), MockClock::new(T0)).unwrap();
    assert_eq!(store.len(), 10);
    assert!(store.get_blocking(&key(10), 0).is_some());
    assert_eq!(store.stats().corrupt.load(Ordering::Relaxed), 0);
}

#[test]
fn hostile_corrupt_record_is_skipped() {
    let dir = tempfile::tempdir().unwrap();
    write_entries(dir.path(), MockClock::new(T0), 0..10, 3600);
    let path = &segment_files(dir.path())[0];
    let mut bytes = fs::read(path).unwrap();
    let mut offsets = Vec::new();
    segment::scan(&bytes, |s| offsets.push((s.offset, s.len)));
    let (off, len) = offsets[5];
    bytes[off + len - 3] ^= 0x55;
    fs::write(path, &bytes).unwrap();

    let store = Store::open(cfg(dir.path()), MockClock::new(T0)).unwrap();
    assert_eq!(store.len(), 9);
    assert_eq!(store.stats().corrupt.load(Ordering::Relaxed), 1);
    assert!(store.get_blocking(&key(4), 0).is_some());
    assert!(store.get_blocking(&key(6), 0).is_some());
}

#[test]
fn unknown_versions_and_foreign_files_are_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let mut future = segment::header().to_vec();
    future[7] = 99;
    future.extend_from_slice(b"whatever a later version writes");
    fs::write(dir.path().join("00000001.seg"), &future).unwrap();
    fs::write(dir.path().join("00000002.seg"), b"not a segment at all").unwrap();
    fs::write(dir.path().join("notes.txt"), b"ignored").unwrap();

    let store = Store::open(cfg(dir.path()), MockClock::new(T0)).unwrap();
    assert!(store.is_empty());
    store.put(&key(1), &entry(1, 3600, Validation::Secure), 0);
    store.flush();
    assert!(store.get_blocking(&key(1), 0).is_some());
    drop(store);
    assert_eq!(
        fs::read(dir.path().join("00000001.seg")).unwrap(),
        future,
        "untouched"
    );
    assert!(
        dir.path().join("00000003.seg").exists(),
        "new segments get fresh ids"
    );
}

#[test]
fn short_lived_and_bogus_entries_are_not_written() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(cfg(dir.path()), MockClock::new(T0)).unwrap();
    store.put(&key(1), &entry(1, 30, Validation::Secure), 0);
    store.put(&key(2), &entry(2, 3600, Validation::Bogus), 0);
    store.put(&key(3), &entry(3, 3600, Validation::Insecure), 0);
    store.flush();
    assert_eq!(store.len(), 1);
    assert!(store.get_blocking(&key(3), 0).is_some());
}

#[test]
fn compaction_reclaims_overwritten_space() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        StoreConfig {
            segment_bytes: 4096,
            ..cfg(dir.path())
        },
        MockClock::new(T0),
    )
    .unwrap();
    for round in 0..40u32 {
        for i in 0..20 {
            store.put(&key(i), &entry(i, 3600 + round, Validation::Secure), 0);
        }
        store.flush();
    }
    let before = store.disk_bytes();
    let files_before = segment_files(dir.path()).len();
    store.compact();
    let after = store.disk_bytes();
    assert!(after * 4 < before, "{before} -> {after} bytes");
    assert!(segment_files(dir.path()).len() < files_before);
    assert_eq!(store.len(), 20);
    for i in 0..20 {
        assert_eq!(
            store.get_blocking(&key(i), 0).unwrap().ttl(),
            3639,
            "latest copy kept"
        );
    }
    // Survives a restart too.
    drop(store);
    let store = Store::open(cfg(dir.path()), MockClock::new(T0)).unwrap();
    assert_eq!(store.len(), 20);
}

#[test]
fn byte_budget_drops_the_oldest_segments() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        StoreConfig {
            segment_bytes: 4096,
            max_bytes: 16 * 1024,
            ..cfg(dir.path())
        },
        MockClock::new(T0),
    )
    .unwrap();
    for i in 0..1000 {
        store.put(&key(i), &entry(i, 3600, Validation::Secure), 0);
    }
    store.flush();
    store.compact();
    assert!(store.disk_bytes() <= 16 * 1024, "{}", store.disk_bytes());
    assert!(store.get_blocking(&key(999), 0).is_some(), "newest kept");
    assert!(store.get_blocking(&key(0), 0).is_none(), "oldest dropped");
}

#[test]
fn expiry_during_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let clock = MockClock::new(T0);
    let store = Store::open(cfg(dir.path()), clock.clone()).unwrap();
    store.put(&key(1), &entry(1, 120, Validation::Secure), 0);
    store.flush();
    assert!(store.get_blocking(&key(1), 0).is_some());
    clock.advance(Duration::from_secs(121));
    assert!(store.get_blocking(&key(1), 121).is_none());
    store.compact();
    assert!(store.is_empty());
}

#[test]
fn hostile_tampered_frame_with_valid_crc() {
    // Offsets that point past the record data, with a correct CRC: the
    // CRC only catches accidents, the parser must catch the rest.
    let dir = tempfile::tempdir().unwrap();
    let e = entry(1, 3600, Validation::Secure);
    let mut frame = segment::encode_frame(&key(1), &e, T0 as u32, T0 as u32 + 3600);
    frame[8 + 14..8 + 16].copy_from_slice(&0xffffu16.to_be_bytes());
    let crc = crc32fast::hash(&frame[8..]);
    frame[4..8].copy_from_slice(&crc.to_be_bytes());
    let mut seg = segment::header().to_vec();
    seg.extend_from_slice(&frame);
    fs::write(dir.path().join("00000001.seg"), &seg).unwrap();

    let store = Store::open(cfg(dir.path()), MockClock::new(T0)).unwrap();
    assert!(store.get_blocking(&key(1), 0).is_none());
}

#[tokio::test]
async fn cache_writes_behind_and_loads_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let rec = Record {
        name: n("www.example.com"),
        class: Class::IN,
        ttl: 3600,
        rdata: RData::A(Ipv4Addr::new(192, 0, 2, 80)),
    };
    {
        let clock = MockClock::new(T0);
        let store = Store::open(cfg(dir.path()), clock.clone()).unwrap();
        let cache = Cache::with_store(CacheConfig::default(), clock, store.clone());
        assert!(cache.insert(
            &n("www.example.com"),
            RType::A,
            Class::IN,
            Rcode::NOERROR,
            [std::slice::from_ref(&rec), &[], &[]],
            Validation::Secure,
        ));
        store.flush();
    }
    let clock = MockClock::new(T0 + 60);
    let store = Store::open(cfg(dir.path()), clock.clone()).unwrap();
    let cache = Cache::with_store(CacheConfig::default(), clock, store);
    assert!(
        cache
            .lookup(&n("www.example.com"), RType::A, Class::IN, false)
            .is_none()
    );
    let d = cache
        .lookup_or_load(&n("WWW.example.com"), RType::A, Class::IN, false)
        .await
        .unwrap();
    assert_eq!(d.answers[0].ttl, 3540);
    assert!(
        d.answers[0].name.eq_exact(&n("WWW.example.com")),
        "client spelling"
    );
    assert_eq!(d.validation, Validation::Secure);
    assert!(
        cache
            .lookup(&n("www.example.com"), RType::A, Class::IN, false)
            .is_some(),
        "promoted to memory"
    );
}

#[test]
fn header_checks() {
    assert_eq!(segment::check_header(&segment::header()), Header::Current);
    assert_eq!(
        segment::check_header(b"DNSINK\0\x02"),
        Header::UnknownVersion
    );
    assert_eq!(segment::check_header(b"short"), Header::NotASegment);
}

mod hostile {
    use super::*;
    use proptest::prelude::*;

    fn valid_segment() -> Vec<u8> {
        let mut seg = segment::header().to_vec();
        for i in 0..5 {
            seg.extend_from_slice(&segment::encode_frame(
                &key(i),
                &entry(i, 3600, Validation::Secure),
                T0 as u32,
                T0 as u32 + 3600,
            ));
        }
        seg
    }

    fn exercise(bytes: &[u8]) {
        segment::scan(bytes, |s| {
            if let Some(e) = s.record.entry(T0 as u32, 0) {
                let _ = e.decode(&s.record.name, s.record.rtype, 0, true);
            }
        });
    }

    proptest! {
        #[test]
        fn hostile_scan_never_panics_on_garbage(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let mut bytes = segment::header().to_vec();
            bytes.extend_from_slice(&data);
            exercise(&bytes);
        }

        #[test]
        fn hostile_scan_never_panics_on_damaged_segments(
            flips in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..8),
            cut in any::<usize>(),
        ) {
            let mut bytes = valid_segment();
            for (pos, x) in flips {
                let i = pos % bytes.len();
                bytes[i] ^= x;
            }
            bytes.truncate(segment::HEADER_LEN + cut % bytes.len());
            exercise(&bytes);
        }

        #[test]
        fn hostile_valid_crc_garbage_payloads(payload in proptest::collection::vec(any::<u8>(), 0..300)) {
            // Garbage that passes the CRC reaches the payload parser.
            let mut bytes = segment::header().to_vec();
            bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            bytes.extend_from_slice(&crc32fast::hash(&payload).to_be_bytes());
            bytes.extend_from_slice(&payload);
            exercise(&bytes);
        }
    }
}

#[tokio::test]
async fn entries_evicted_from_memory_are_read_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let clock = MockClock::new(T0);
    let store = Store::open(cfg(dir.path()), clock.clone()).unwrap();
    let small = CacheConfig {
        max_bytes: 16 * 1024,
        ..CacheConfig::default()
    };
    let cache = Cache::with_store(small, clock, store.clone());
    for i in 0..500 {
        let rec = Record {
            name: key(i).name,
            class: Class::IN,
            ttl: 3600,
            rdata: RData::A(Ipv4Addr::from(0x0a00_0000 + i as u32)),
        };
        cache.insert(
            &key(i).name,
            RType::A,
            Class::IN,
            Rcode::NOERROR,
            [&[rec], &[], &[]],
            Validation::Secure,
        );
    }
    store.flush();
    assert!(cache.len() < 200, "memory holds only part: {}", cache.len());
    for i in 0..500 {
        let d = cache
            .lookup_or_load(&key(i).name, RType::A, Class::IN, false)
            .await
            .unwrap();
        assert_eq!(
            d.answers[0].rdata,
            RData::A(Ipv4Addr::from(0x0a00_0000 + i as u32))
        );
    }
}

#[test]
fn a_changed_tag_discards_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let tagged = |tag: &str| StoreConfig {
        tag: Some(tag.into()),
        ..cfg(dir.path())
    };
    let store = Store::open(tagged("anchors: a"), MockClock::new(T0)).unwrap();
    store.put(&key(1), &entry(1, 3600, Validation::Secure), 0);
    store.flush();
    drop(store);
    let store = Store::open(tagged("anchors: a"), MockClock::new(T0)).unwrap();
    assert_eq!(store.len(), 1, "same tag: kept");
    drop(store);
    let store = Store::open(tagged("anchors: b"), MockClock::new(T0)).unwrap();
    assert!(store.is_empty(), "other anchors: discarded");
    store.put(&key(2), &entry(2, 3600, Validation::Secure), 0);
    store.flush();
    drop(store);
    let store = Store::open(tagged("anchors: b"), MockClock::new(T0)).unwrap();
    assert_eq!(store.len(), 1);
}
