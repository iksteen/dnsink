//! Real memory use of a full cache under eviction churn, with mimalloc.
//!
//! ```sh
//! cargo run --release --example cache_mem -- [budget MiB (32)] [fills (4)]
//! ```
//!
//! Inserts the 1.1.1.1 benchmark mix (see tests/cache_size.rs) until
//! `fills` times the byte budget has gone through the cache, so eviction
//! runs most of the time, and reports the process's resident memory next
//! to the budget after each fill. RSS that keeps growing from fill to fill
//! would mean fragmentation or a leak.

use std::net::{Ipv4Addr, Ipv6Addr};

use dnsink::cache::{Cache, CacheConfig, Validation};
use dnsink::clock::SystemClock;
use dnsink::wire::{Class, Name, RData, RType, Rcode, Record};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn rss_kib() -> u64 {
    // ps rather than /proc, which macOS doesn't have.
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .expect("ps");
    let rss = String::from_utf8_lossy(&out.stdout);
    rss.trim().parse().expect("RSS from ps")
}

fn main() {
    let mut args = std::env::args().skip(1);
    let budget_mib: usize = args
        .next()
        .map_or(32, |a| a.parse().expect("budget in MiB"));
    let fills: usize = args.next().map_or(4, |a| a.parse().expect("fills"));
    let base = rss_kib();
    let cache = Cache::new(
        CacheConfig {
            max_bytes: budget_mib << 20,
            ..CacheConfig::default()
        },
        SystemClock::shared(),
    );
    let mut x: u64 = 0x9e3779b97f4a7c15;
    let mut rng = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    println!(
        "budget {budget_mib} MiB, process baseline {} MiB",
        base / 1024
    );
    println!("fill  entries   accounted MiB  rss MiB  rss/budget");
    let mut inserted: usize = 0;
    for fill in 1..=fills {
        let mut through = 0usize;
        while through < budget_mib << 20 {
            let name: Name = format!("host{inserted}.zone{}.example.com", inserted % 997)
                .parse()
                .unwrap();
            inserted += 1;
            let (rtype, count) = (
                match rng() % 100 {
                    0..56 => RType::A,
                    56..81 => RType::AAAA,
                    _ => RType::TXT,
                },
                1 + (rng() % 4) as usize,
            );
            let records: Vec<Record> = (0..count)
                .map(|_| Record {
                    name: name.clone(),
                    class: Class::IN,
                    ttl: 3600,
                    rdata: match rtype {
                        RType::A => RData::A(Ipv4Addr::from(rng() as u32)),
                        RType::AAAA => RData::Aaaa(Ipv6Addr::from(rng() as u128)),
                        _ => {
                            let len = 64 + (rng() % 161) as usize;
                            RData::Txt(vec![vec![b'x'; len].into_boxed_slice()].into())
                        }
                    },
                })
                .collect();
            let before = cache.bytes();
            cache.insert(
                &name,
                rtype,
                Class::IN,
                Rcode::NOERROR,
                [&records, &[], &[]],
                Validation::Insecure,
            );
            through += cache.bytes().saturating_sub(before).max(200);
            // Lookups mark entries recently used, as real traffic does.
            if inserted.is_multiple_of(3) {
                let back = inserted - 1 - (rng() as usize % inserted.min(50_000));
                let old: Name = format!("host{back}.zone{}.example.com", back % 997)
                    .parse()
                    .unwrap();
                let _ = cache.get(&old, RType::A, Class::IN);
            }
        }
        let rss = rss_kib().saturating_sub(base) as f64 / 1024.0;
        println!(
            "{fill:>4}  {:>7}  {:>13.1}  {rss:>7.1}  {:>10.2}",
            cache.len(),
            cache.bytes() as f64 / 1048576.0,
            rss / budget_mib as f64
        );
    }
}
