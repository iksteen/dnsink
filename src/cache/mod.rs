//! The in-memory response cache.
//!
//! Sharded; each shard keeps its entries in a slot vector indexed by a
//! `hashbrown::HashTable` of slot numbers (so each key is stored once), and
//! evicts with CLOCK under a byte budget. Keys are hashed with std's
//! SipHash, randomly keyed, because query names are attacker-chosen.

pub mod entry;

use std::hash::{BuildHasher, RandomState};
use std::mem::size_of;
use std::sync::{Arc, Mutex};

use hashbrown::HashTable;

pub use entry::{Decoded, EncodeError, Entry, RawParts, Validation};

use crate::clock::SharedClock;
use crate::store::Store;
use crate::wire::{Class, Name, RData, RType, Rcode, Record};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheConfig {
    /// Memory budget for the whole cache, in bytes (approximate).
    pub max_bytes: usize,
    /// Cap on the lifetime of positive entries.
    pub max_ttl: u32,
    /// Cap on negative entries (RFC 2308 §5).
    pub max_negative_ttl: u32,
    /// Cap on entries that failed DNSSEC validation (RFC 4035 §4.7).
    pub max_bogus_ttl: u32,
    /// Floor for entry lifetimes; 0 keeps TTLs as published.
    pub min_ttl: u32,
}

impl Default for CacheConfig {
    fn default() -> CacheConfig {
        CacheConfig {
            max_bytes: 32 << 20,
            max_ttl: 86_400,
            max_negative_ttl: 3_600,
            max_bogus_ttl: 60,
            min_ttl: 0,
        }
    }
}

/// Cache key: the question, with the name lowercased.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub name: Name,
    pub rtype: RType,
    pub class: Class,
}

impl CacheKey {
    pub fn new(name: &Name, rtype: RType, class: Class) -> CacheKey {
        CacheKey {
            name: name.to_lowercase(),
            rtype,
            class,
        }
    }
}

struct Slot {
    key: CacheKey,
    hash: u64,
    entry: Arc<Entry>,
    referenced: bool,
}

/// Bytes charged for an entry: the slot, its table entry, the key name, the
/// `Arc` allocation and the record data.
fn cost(key: &CacheKey, entry: &Entry) -> usize {
    size_of::<Slot>()
        + 8
        + key.name.wire_len()
        + 2 * size_of::<usize>()
        + size_of::<Entry>()
        + entry.data_len()
}

#[derive(Default)]
struct Shard {
    table: HashTable<u32>,
    slots: Vec<Slot>,
    hand: usize,
    bytes: usize,
}

impl Shard {
    fn find(&self, hash: u64, key: &CacheKey) -> Option<usize> {
        self.table
            .find(hash, |&i| self.slots[i as usize].key == *key)
            .map(|&i| i as usize)
    }

    fn remove_at(&mut self, idx: usize) {
        let hash = self.slots[idx].hash;
        if let Ok(e) = self.table.find_entry(hash, |&i| i as usize == idx) {
            e.remove();
        }
        let last = self.slots.len() - 1;
        if idx != last {
            let moved = self.slots[last].hash;
            if let Some(i) = self.table.find_mut(moved, |&i| i as usize == last) {
                *i = idx as u32;
            }
        }
        let slot = self.slots.swap_remove(idx);
        self.bytes -= cost(&slot.key, &slot.entry);
        if self.hand > self.slots.len() {
            self.hand = 0;
        }
    }

    /// CLOCK: sweep, giving referenced live entries a second chance.
    fn evict_one(&mut self, now: u32) -> bool {
        if self.slots.is_empty() {
            return false;
        }
        loop {
            if self.hand >= self.slots.len() {
                self.hand = 0;
            }
            let slot = &mut self.slots[self.hand];
            if slot.referenced && !slot.entry.is_expired(now) {
                slot.referenced = false;
                self.hand += 1;
                continue;
            }
            self.remove_at(self.hand);
            return true;
        }
    }
}

const SHARDS: usize = 16;

pub struct Cache {
    cfg: CacheConfig,
    shards: Box<[Mutex<Shard>]>,
    hasher: RandomState,
    clock: SharedClock,
    /// Disk store behind the memory cache, if configured.
    store: Option<Arc<Store>>,
    /// Skip entries from the store that were never validated (written
    /// while validation was off), so they can't bypass it now.
    store_requires_validation: bool,
}

impl Cache {
    pub fn new(cfg: CacheConfig, clock: SharedClock) -> Cache {
        Cache {
            cfg,
            shards: (0..SHARDS).map(|_| Mutex::new(Shard::default())).collect(),
            hasher: RandomState::new(),
            clock,
            store: None,
            store_requires_validation: false,
        }
    }

    /// A cache that writes new entries behind to `store` and falls back to
    /// it on misses ([`Cache::lookup_or_load`]).
    pub fn with_store(cfg: CacheConfig, clock: SharedClock, store: Arc<Store>) -> Cache {
        Cache {
            store: Some(store),
            ..Cache::new(cfg, clock)
        }
    }

    /// Ignore stored entries whose validation state is Indeterminate.
    pub fn require_validation_from_store(&mut self, on: bool) {
        self.store_requires_validation = on;
    }

    fn accept_from_store(&self, entry: &Entry) -> bool {
        !(self.store_requires_validation && entry.validation() == Validation::Indeterminate)
    }

    pub fn store(&self) -> Option<&Arc<Store>> {
        self.store.as_ref()
    }

    /// Current cache time in seconds (monotonic).
    pub fn now(&self) -> u32 {
        self.clock.monotonic().as_secs() as u32
    }

    fn shard(&self, hash: u64) -> &Mutex<Shard> {
        &self.shards[(hash >> 32) as usize % SHARDS]
    }

    /// How long a response may be cached, or `None` if it must not be.
    fn lifetime(
        &self,
        rcode: Rcode,
        sections: [&[Record]; 3],
        validation: Validation,
    ) -> Option<(u32, bool)> {
        let [answers, authorities, _] = sections;
        let negative = rcode == Rcode::NXDOMAIN || (rcode == Rcode::NOERROR && answers.is_empty());
        if rcode != Rcode::NOERROR && rcode != Rcode::NXDOMAIN {
            return None;
        }
        let (ttl, cap) = if negative {
            // RFC 2308 §5: the SOA's TTL and MINIMUM bound negative caching;
            // without a SOA, don't cache at all.
            let soa_ttl = authorities.iter().find_map(|r| match &r.rdata {
                RData::Soa(soa) => Some(r.ttl.min(soa.minimum)),
                _ => None,
            })?;
            (soa_ttl, self.cfg.max_negative_ttl)
        } else {
            let min = sections
                .iter()
                .flat_map(|s| s.iter())
                .map(|r| r.ttl)
                .min()?;
            (min, self.cfg.max_ttl)
        };
        let cap = if validation == Validation::Bogus {
            cap.min(self.cfg.max_bogus_ttl)
        } else {
            cap
        };
        let ttl = ttl.min(cap).max(self.cfg.min_ttl);
        (ttl > 0).then_some((ttl, negative))
    }

    /// Store a response to `(name, rtype, class)`. Returns whether it was
    /// cached (uncacheable responses and oversized entries are not).
    pub fn insert(
        &self,
        name: &Name,
        rtype: RType,
        class: Class,
        rcode: Rcode,
        sections: [&[Record]; 3],
        validation: Validation,
    ) -> bool {
        let Some((ttl, negative)) = self.lifetime(rcode, sections, validation) else {
            return false;
        };
        let now = self.now();
        let Ok(entry) = Entry::encode(name, rcode, sections, validation, negative, now, ttl) else {
            return false;
        };
        let key = CacheKey::new(name, rtype, class);
        if let Some(store) = &self.store {
            store.put(&key, &entry, now);
        }
        self.insert_entry(key, entry)
    }

    /// Store an already encoded entry (also used when loading from disk).
    pub fn insert_entry(&self, key: CacheKey, entry: Entry) -> bool {
        let now = self.now();
        if entry.is_expired(now) {
            return false;
        }
        let hash = self.hasher.hash_one(&key);
        let new_cost = cost(&key, &entry);
        let budget = self.cfg.max_bytes / SHARDS;
        if new_cost > budget {
            return false;
        }
        let mut shard = self.shard(hash).lock().expect("cache shard lock");
        if let Some(idx) = shard.find(hash, &key) {
            shard.remove_at(idx);
        }
        while shard.bytes + new_cost > budget && shard.evict_one(now) {}
        let idx = shard.slots.len() as u32;
        shard.bytes += new_cost;
        shard.slots.push(Slot {
            key,
            hash,
            entry: Arc::new(entry),
            referenced: false,
        });
        let Shard { table, slots, .. } = &mut *shard;
        table.insert_unique(hash, idx, |&i| slots[i as usize].hash);
        true
    }

    /// The live entry for a question, if cached.
    pub fn get(&self, name: &Name, rtype: RType, class: Class) -> Option<Arc<Entry>> {
        let key = CacheKey::new(name, rtype, class);
        let hash = self.hasher.hash_one(&key);
        let now = self.now();
        let mut shard = self.shard(hash).lock().expect("cache shard lock");
        let idx = shard.find(hash, &key)?;
        if shard.slots[idx].entry.is_expired(now) {
            shard.remove_at(idx);
            return None;
        }
        let slot = &mut shard.slots[idx];
        slot.referenced = true;
        Some(slot.entry.clone())
    }

    /// Look up and decode a cached response for `name` (as the client
    /// spelled it), with TTLs counted down.
    pub fn lookup(
        &self,
        name: &Name,
        rtype: RType,
        class: Class,
        dnssec_ok: bool,
    ) -> Option<Decoded> {
        let entry = self.get(name, rtype, class)?;
        entry.decode(name, rtype, self.now(), dnssec_ok).ok()
    }

    /// Fill memory from the disk store, up to the memory budget. Blocking.
    /// Returns the number of entries loaded.
    pub fn warm_from_store(&self) -> usize {
        let Some(store) = &self.store else {
            return 0;
        };
        let mut n = 0;
        store.load_all(self.now(), |key, entry| {
            n += usize::from(self.accept_from_store(&entry) && self.insert_entry(key, entry));
        });
        n
    }

    /// [`Cache::lookup`], falling back to the disk store on a miss. An
    /// entry found on disk is promoted back into memory.
    pub async fn lookup_or_load(
        &self,
        name: &Name,
        rtype: RType,
        class: Class,
        dnssec_ok: bool,
    ) -> Option<Decoded> {
        if let Some(d) = self.lookup(name, rtype, class, dnssec_ok) {
            return Some(d);
        }
        let store = self.store.as_ref()?;
        let key = CacheKey::new(name, rtype, class);
        let now = self.now();
        let entry = store
            .get(&key, now)
            .await
            .filter(|e| self.accept_from_store(e))?;
        let decoded = entry.decode(name, rtype, now, dnssec_ok).ok()?;
        self.insert_entry(key, entry);
        Some(decoded)
    }

    pub fn remove(&self, name: &Name, rtype: RType, class: Class) {
        let key = CacheKey::new(name, rtype, class);
        let hash = self.hasher.hash_one(&key);
        let mut shard = self.shard(hash).lock().expect("cache shard lock");
        if let Some(idx) = shard.find(hash, &key) {
            shard.remove_at(idx);
        }
    }

    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().expect("cache shard lock").slots.len())
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Approximate memory charged to the cache.
    pub fn bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().expect("cache shard lock").bytes)
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::MockClock;
    use crate::wire::rdata::Soa;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn a(name: &str, ttl: u32) -> Record {
        Record {
            name: n(name),
            class: Class::IN,
            ttl,
            rdata: RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        }
    }

    fn soa(ttl: u32, minimum: u32) -> Record {
        Record {
            name: n("example"),
            class: Class::IN,
            ttl,
            rdata: RData::Soa(Box::new(Soa {
                mname: n("ns.example"),
                rname: n("hostmaster.example"),
                serial: 1,
                refresh: 2,
                retry: 3,
                expire: 4,
                minimum,
            })),
        }
    }

    fn cache(cfg: CacheConfig) -> (Cache, Arc<MockClock>) {
        let clock = MockClock::new(0);
        clock.advance(Duration::from_secs(1000));
        (Cache::new(cfg, clock.clone()), clock)
    }

    fn put(c: &Cache, name: &str, ttl: u32) -> bool {
        c.insert(
            &n(name),
            RType::A,
            Class::IN,
            Rcode::NOERROR,
            [&[a(name, ttl)], &[], &[]],
            Validation::Insecure,
        )
    }

    fn has(c: &Cache, name: &str) -> bool {
        c.get(&n(name), RType::A, Class::IN).is_some()
    }

    #[test]
    fn insert_lookup_case_insensitive() {
        let (c, _) = cache(CacheConfig::default());
        assert!(put(&c, "WWW.example.com", 300));
        let d = c
            .lookup(&n("www.EXAMPLE.com"), RType::A, Class::IN, false)
            .unwrap();
        assert_eq!(d.answers.len(), 1);
        assert!(d.answers[0].name.eq_exact(&n("www.EXAMPLE.com")));
        assert!(
            c.lookup(&n("www.example.com"), RType::AAAA, Class::IN, false)
                .is_none()
        );
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn expiry_and_countdown() {
        let (c, clock) = cache(CacheConfig::default());
        put(&c, "x.example", 60);
        clock.advance(Duration::from_secs(59));
        assert_eq!(
            c.lookup(&n("x.example"), RType::A, Class::IN, false)
                .unwrap()
                .answers[0]
                .ttl,
            1
        );
        clock.advance(Duration::from_secs(1));
        assert!(
            c.lookup(&n("x.example"), RType::A, Class::IN, false)
                .is_none()
        );
        assert_eq!(c.len(), 0, "expired entries are removed on access");
    }

    #[test]
    fn ttl_caps_and_floor() {
        let (c, _) = cache(CacheConfig {
            max_ttl: 100,
            min_ttl: 10,
            ..CacheConfig::default()
        });
        put(&c, "long.example", 1_000_000);
        let e = c.get(&n("long.example"), RType::A, Class::IN).unwrap();
        assert_eq!(e.ttl(), 100);
        let d = c
            .lookup(&n("long.example"), RType::A, Class::IN, false)
            .unwrap();
        assert_eq!(d.answers[0].ttl, 100, "record TTLs are capped too");
        put(&c, "short.example", 1);
        assert_eq!(
            c.get(&n("short.example"), RType::A, Class::IN)
                .unwrap()
                .ttl(),
            10
        );
    }

    #[test]
    fn zero_ttl_is_not_cached() {
        let (c, _) = cache(CacheConfig::default());
        assert!(!put(&c, "zero.example", 0));
    }

    #[test]
    fn negative_caching_rfc2308() {
        let (c, _) = cache(CacheConfig::default());
        let insert = |name: &str, rcode, auth: &[Record]| {
            c.insert(
                &n(name),
                RType::A,
                Class::IN,
                rcode,
                [&[], auth, &[]],
                Validation::Insecure,
            )
        };
        // TTL is min(SOA TTL, SOA MINIMUM).
        assert!(insert("nx1.example", Rcode::NXDOMAIN, &[soa(3600, 300)]));
        assert_eq!(
            c.get(&n("nx1.example"), RType::A, Class::IN).unwrap().ttl(),
            300
        );
        assert!(insert("nx2.example", Rcode::NXDOMAIN, &[soa(120, 900)]));
        assert_eq!(
            c.get(&n("nx2.example"), RType::A, Class::IN).unwrap().ttl(),
            120
        );
        // NODATA works the same.
        assert!(insert("nodata.example", Rcode::NOERROR, &[soa(3600, 600)]));
        let e = c.get(&n("nodata.example"), RType::A, Class::IN).unwrap();
        assert!(e.is_negative());
        // Capped at max_negative_ttl.
        assert!(insert("nx3.example", Rcode::NXDOMAIN, &[soa(86400, 86400)]));
        assert_eq!(
            c.get(&n("nx3.example"), RType::A, Class::IN).unwrap().ttl(),
            3600
        );
        // No SOA: not cached.
        assert!(!insert("nx4.example", Rcode::NXDOMAIN, &[]));
        // SERVFAIL is never cached here.
        assert!(!insert("fail.example", Rcode::SERVFAIL, &[soa(300, 300)]));
    }

    #[test]
    fn bogus_entries_are_short_lived() {
        let (c, _) = cache(CacheConfig::default());
        c.insert(
            &n("bad.example"),
            RType::A,
            Class::IN,
            Rcode::NOERROR,
            [&[a("bad.example", 3600)], &[], &[]],
            Validation::Bogus,
        );
        let e = c.get(&n("bad.example"), RType::A, Class::IN).unwrap();
        assert_eq!(e.ttl(), 60);
        assert_eq!(e.validation(), Validation::Bogus);
    }

    #[test]
    fn replacing_an_entry() {
        let (c, _) = cache(CacheConfig::default());
        put(&c, "x.example", 60);
        let before = c.bytes();
        put(&c, "x.example", 120);
        assert_eq!(c.len(), 1);
        assert_eq!(c.bytes(), before);
        assert_eq!(
            c.get(&n("x.example"), RType::A, Class::IN).unwrap().ttl(),
            120
        );
        c.remove(&n("x.example"), RType::A, Class::IN);
        assert!(c.is_empty());
        assert_eq!(c.bytes(), 0);
    }

    #[test]
    fn hostile_byte_budget_holds_under_a_flood() {
        let (c, _) = cache(CacheConfig {
            max_bytes: 64 * 1024,
            ..CacheConfig::default()
        });
        for i in 0..20_000 {
            put(&c, &format!("random{i}.attacker.example"), 300);
        }
        assert!(c.bytes() <= 64 * 1024, "{} bytes", c.bytes());
        assert!(c.len() > 100, "the budget is actually used: {}", c.len());
        // Accounting stays consistent after heavy churn.
        let recount: usize = c
            .shards
            .iter()
            .map(|s| {
                let s = s.lock().unwrap();
                s.slots
                    .iter()
                    .map(|sl| cost(&sl.key, &sl.entry))
                    .sum::<usize>()
            })
            .sum();
        assert_eq!(recount, c.bytes());
    }

    #[test]
    fn clock_keeps_recently_used_entries() {
        // A budget per shard of a few entries; use one key space and check
        // that referenced entries outlive unreferenced ones.
        let (c, _) = cache(CacheConfig {
            max_bytes: SHARDS * 2_000,
            ..CacheConfig::default()
        });
        let hot: Vec<String> = (0..40).map(|i| format!("hot{i}.example")).collect();
        for name in &hot {
            put(&c, name, 300);
        }
        for _ in 0..3 {
            for name in &hot {
                has(&c, name);
            }
            for i in 0..40 {
                put(&c, &format!("cold{i}-{}.example", c.len()), 300);
            }
        }
        let hot_alive = hot.iter().filter(|h| has(&c, h)).count();
        let total = c.len();
        assert!(
            hot_alive * 2 > hot.len(),
            "{hot_alive} of {} hot entries survived (cache holds {total})",
            hot.len()
        );
    }

    #[test]
    fn expired_entries_are_evicted_first() {
        let (c, clock) = cache(CacheConfig {
            max_bytes: SHARDS * 1_000,
            ..CacheConfig::default()
        });
        put(&c, "short.example", 5);
        has(&c, "short.example");
        clock.advance(Duration::from_secs(10));
        for i in 0..200 {
            put(&c, &format!("n{i}.example"), 300);
        }
        assert!(!has(&c, "short.example"));
    }

    #[test]
    fn oversized_entry_is_refused() {
        let (c, _) = cache(CacheConfig {
            max_bytes: SHARDS * 100,
            ..CacheConfig::default()
        });
        assert!(!put(&c, "x.example", 300));
    }
}
