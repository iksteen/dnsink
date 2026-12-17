//! Memory regression test for the cache entry layout.
//!
//! Counts live heap bytes with a wrapping global allocator while filling
//! the cache with the benchmark mix from Cloudflare's 1.1.1.1 cache post:
//! 56% A, 25% AAAA, 19% TXT (64-224 bytes), 1-4 records per entry. Their
//! optimized layout reached about 420 bytes per entry; we must stay below.

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicIsize, Ordering};

use dnsink::cache::{Cache, CacheConfig, Validation};
use dnsink::clock::SystemClock;
use dnsink::wire::{Class, Name, RData, RType, Rcode, Record};

struct Counting;

static LIVE: AtomicIsize = AtomicIsize::new(0);

// SAFETY: forwards to the system allocator, only adding bookkeeping.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LIVE.fetch_add(
            new_size as isize - layout.size() as isize,
            Ordering::Relaxed,
        );
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Deterministic xorshift, so the mix is the same on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// The 1.1.1.1 cache benchmark only has one test; keep this file to it so
/// no other test's allocations disturb the count.
#[test]
fn bytes_per_entry_stay_below_cloudflare_baseline() {
    const ENTRIES: usize = 50_000;
    const CEILING: isize = 420;

    let cache = Cache::new(
        CacheConfig {
            max_bytes: usize::MAX / 2,
            ..CacheConfig::default()
        },
        SystemClock::shared(),
    );
    let mut rng = Rng(0x9e3779b97f4a7c15);
    // Warm up thread-locals (the scratch buffer) before measuring.
    let warm: Name = "warm.example".parse().unwrap();
    cache.insert(
        &warm,
        RType::A,
        Class::IN,
        Rcode::NOERROR,
        [
            &[Record {
                name: warm.clone(),
                class: Class::IN,
                ttl: 300,
                rdata: RData::A(Ipv4Addr::LOCALHOST),
            }],
            &[],
            &[],
        ],
        Validation::Insecure,
    );
    cache.remove(&warm, RType::A, Class::IN);

    let before = LIVE.load(Ordering::Relaxed);
    for i in 0..ENTRIES {
        let name: Name = format!("host{i}.zone{}.example.com", i % 997)
            .parse()
            .unwrap();
        let roll = rng.below(100);
        let (rtype, count) = (
            match roll {
                0..56 => RType::A,
                56..81 => RType::AAAA,
                _ => RType::TXT,
            },
            1 + rng.below(4) as usize,
        );
        let records: Vec<Record> = (0..count)
            .map(|_| Record {
                name: name.clone(),
                class: Class::IN,
                ttl: 3600,
                rdata: match rtype {
                    RType::A => RData::A(Ipv4Addr::from(rng.next() as u32)),
                    RType::AAAA => RData::Aaaa(Ipv6Addr::from(rng.next() as u128)),
                    _ => {
                        let len = 64 + rng.below(161) as usize;
                        RData::Txt(vec![vec![b'x'; len].into_boxed_slice()].into())
                    }
                },
            })
            .collect();
        assert!(cache.insert(
            &name,
            rtype,
            Class::IN,
            Rcode::NOERROR,
            [&records, &[], &[]],
            Validation::Insecure
        ));
    }
    let after = LIVE.load(Ordering::Relaxed);
    assert_eq!(cache.len(), ENTRIES);

    let per_entry = (after - before) / ENTRIES as isize;
    println!(
        "{per_entry} bytes per entry (heap, requested sizes), cache accounts {}",
        cache.bytes() / ENTRIES
    );
    assert!(
        per_entry <= CEILING,
        "{per_entry} bytes per entry exceeds the {CEILING}-byte ceiling"
    );
}
