//! The disk-backed cache store: an append-only segment log behind the
//! in-memory cache, so cached answers survive restarts and the cache can
//! hold more than fits in memory.
//!
//! - Writes are write-behind: [`Store::put`] encodes a frame and hands it
//!   to a dedicated writer thread over a bounded queue (dropped when full:
//!   this is a cache). The writer appends, flushes, and only then points
//!   the index at the new data, so readers never see unwritten bytes.
//! - The index lives in memory: a keyed 64-bit hash of the cache key to a
//!   16-byte location. Reads check the key stored in the frame, so a hash
//!   collision is a miss, never a wrong answer.
//! - Reads ([`Store::get`]) run on tokio's blocking pool.
//! - Startup scans the segments ([`segment::scan`]) to rebuild the index.
//! - The writer periodically drops expired entries, rewrites segments that
//!   are mostly dead (compaction) and deletes the oldest segments when the
//!   store is over its byte budget.
//!
//! Times on disk are wall-clock (unix) seconds; entries are rebased onto
//! the monotonic cache clock when read back.

pub mod segment;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasher, BuildHasherDefault, Hasher, RandomState};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::cache::{CacheKey, Entry, Validation};
use crate::clock::SharedClock;
use segment::{HEADER_LEN, Header};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreConfig {
    pub dir: PathBuf,
    /// Disk budget for all segments together.
    pub max_bytes: u64,
    /// Size at which the writer starts a new segment.
    pub segment_bytes: u64,
    /// Entries with less lifetime left than this aren't written.
    pub min_ttl: u32,
    /// Writes queued for the writer thread before new ones are dropped.
    pub queue: usize,
    /// How often expired entries are dropped and segments compacted.
    pub compact_interval: Duration,
    /// Segments with less than this share of live bytes are rewritten.
    pub compact_live_percent: u64,
    /// Describes what the stored entries depend on (for answers: the
    /// trust anchors they were validated under). Kept in a `TAG` file;
    /// when it differs on open, the store starts empty.
    pub tag: Option<String>,
}

impl StoreConfig {
    pub fn new(dir: impl Into<PathBuf>) -> StoreConfig {
        StoreConfig {
            dir: dir.into(),
            max_bytes: 64 << 20,
            segment_bytes: 4 << 20,
            min_ttl: 60,
            queue: 4096,
            compact_interval: Duration::from_secs(300),
            compact_live_percent: 50,
            tag: None,
        }
    }
}

/// Where an entry's frame lives, and when it expires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Loc {
    seg: u32,
    off: u32,
    len: u32,
    expires: u32,
}

/// The index keys are already SipHash values: don't hash them again.
#[derive(Default)]
struct Identity(u64);

impl Hasher for Identity {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 << 8) | u64::from(b);
        }
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = v;
    }
}

struct Segment {
    path: PathBuf,
    /// Read handle, shared with lookups (an unlinked file stays readable).
    file: Arc<File>,
    size: u64,
}

#[derive(Default)]
struct Index {
    map: HashMap<u64, Loc, BuildHasherDefault<Identity>>,
    segments: BTreeMap<u32, Segment>,
}

/// Counters for monitoring and tests.
#[derive(Debug, Default)]
pub struct StoreStats {
    pub written: AtomicU64,
    pub dropped: AtomicU64,
    pub hits: AtomicU64,
    pub corrupt: AtomicU64,
}

enum Msg {
    Put {
        hash: u64,
        expires: u32,
        frame: Vec<u8>,
    },
    Flush(SyncSender<()>),
    Compact(SyncSender<()>),
}

pub struct Store {
    cfg: StoreConfig,
    clock: SharedClock,
    hasher: RandomState,
    index: Arc<Mutex<Index>>,
    tx: Option<SyncSender<Msg>>,
    writer: Option<JoinHandle<()>>,
    stats: Arc<StoreStats>,
}

fn segment_path(dir: &Path, id: u32) -> PathBuf {
    dir.join(format!("{id:08}.seg"))
}

fn segment_id(path: &Path) -> Option<u32> {
    let name = path.file_name()?.to_str()?;
    name.strip_suffix(".seg")?.parse().ok()
}

impl Store {
    /// Open (or create) the store in `cfg.dir` and rebuild the index.
    /// Blocking: call it from `spawn_blocking` (or before the runtime).
    pub fn open(cfg: StoreConfig, clock: SharedClock) -> io::Result<Arc<Store>> {
        fs::create_dir_all(&cfg.dir)?;
        if let Some(tag) = &cfg.tag {
            check_tag(&cfg.dir, tag)?;
        }
        let mut ids: Vec<u32> = fs::read_dir(&cfg.dir)?
            .filter_map(|e| e.ok())
            .filter_map(|e| segment_id(&e.path()))
            .collect();
        ids.sort_unstable();
        let next_id = ids.last().map_or(1, |&id| id + 1);

        let hasher = RandomState::new();
        let stats = Arc::new(StoreStats::default());
        let now = clock.unix_secs() as u32;
        let mut index = Index::default();
        let mut last_current: Option<u32> = None;
        for &id in &ids {
            let path = segment_path(&cfg.dir, id);
            let bytes = fs::read(&path)?;
            if segment::check_header(&bytes) != Header::Current {
                tracing::warn!(path = %path.display(), "ignoring segment of another format or version");
                last_current = None;
                continue;
            }
            let end = segment::scan(&bytes, |s| {
                let hash = hasher.hash_one(s.record.key());
                if s.record.expires <= now {
                    // A newer, expired copy also supersedes older ones.
                    index.map.remove(&hash);
                    return;
                }
                index.map.insert(
                    hash,
                    Loc {
                        seg: id,
                        off: s.offset as u32,
                        len: s.len as u32,
                        expires: s.record.expires,
                    },
                );
            });
            stats
                .corrupt
                .fetch_add(end.corrupt as u64, Ordering::Relaxed);
            if end.valid_len < bytes.len() {
                tracing::warn!(path = %path.display(), "cutting off {} bytes of torn or corrupt data", bytes.len() - end.valid_len);
                OpenOptions::new()
                    .write(true)
                    .open(&path)?
                    .set_len(end.valid_len as u64)?;
            }
            index.segments.insert(
                id,
                Segment {
                    file: Arc::new(File::open(&path)?),
                    path,
                    size: end.valid_len as u64,
                },
            );
            last_current = Some(id);
        }

        // Keep appending to the last segment if it is ours and has room.
        let mut next_id = next_id;
        let active = match last_current {
            Some(id) if index.segments[&id].size < cfg.segment_bytes => id,
            _ => {
                let id = next_id;
                next_id += 1;
                index.segments.insert(id, new_segment(&cfg.dir, id)?);
                id
            }
        };
        let active_file = OpenOptions::new()
            .append(true)
            .open(&index.segments[&active].path)?;
        tracing::info!(
            entries = index.map.len(),
            segments = index.segments.len(),
            "disk cache loaded from {}",
            cfg.dir.display()
        );

        let index = Arc::new(Mutex::new(index));
        let (tx, rx) = mpsc::sync_channel(cfg.queue);
        let writer = Writer {
            cfg: cfg.clone(),
            clock: clock.clone(),
            index: index.clone(),
            stats: stats.clone(),
            active,
            next_id,
            out: BufWriter::new(active_file),
            pending: Vec::new(),
        };
        let handle = std::thread::Builder::new()
            .name("dnsink-store".into())
            .spawn(move || writer.run(rx))?;
        Ok(Arc::new(Store {
            cfg,
            clock,
            hasher,
            index,
            tx: Some(tx),
            writer: Some(handle),
            stats,
        }))
    }

    pub fn stats(&self) -> &StoreStats {
        &self.stats
    }

    /// Entries currently indexed.
    pub fn len(&self) -> usize {
        self.index.lock().expect("store index").map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes in all segments.
    pub fn disk_bytes(&self) -> u64 {
        let index = self.index.lock().expect("store index");
        index.segments.values().map(|s| s.size).sum()
    }

    /// Queue `entry` (stored at cache time `now_mono`) for writing.
    /// Never blocks: when the queue is full the write is dropped.
    pub fn put(&self, key: &CacheKey, entry: &Entry, now_mono: u32) {
        let remaining = entry.expires_at().saturating_sub(u64::from(now_mono));
        if remaining < u64::from(self.cfg.min_ttl) || entry.validation() == Validation::Bogus {
            return;
        }
        let now_unix = self.clock.unix_secs() as u32;
        let stored = now_unix.saturating_sub(now_mono.saturating_sub(entry.stored_at()));
        let expires = stored.saturating_add(entry.ttl());
        let frame = segment::encode_frame(key, entry, stored, expires);
        let msg = Msg::Put {
            hash: self.hasher.hash_one(key),
            expires,
            frame,
        };
        if let Some(tx) = &self.tx
            && let Err(TrySendError::Full(_)) = tx.try_send(msg)
        {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Whether `key` may be on disk (a cheap, in-memory check).
    pub fn contains(&self, key: &CacheKey) -> bool {
        let hash = self.hasher.hash_one(key);
        self.index
            .lock()
            .expect("store index")
            .map
            .contains_key(&hash)
    }

    /// Read `key` back, rebased onto cache time `now_mono`. Blocking.
    pub fn get_blocking(&self, key: &CacheKey, now_mono: u32) -> Option<Entry> {
        let hash = self.hasher.hash_one(key);
        let (file, loc) = {
            let index = self.index.lock().expect("store index");
            let loc = *index.map.get(&hash)?;
            (index.segments.get(&loc.seg)?.file.clone(), loc)
        };
        let now_unix = self.clock.unix_secs() as u32;
        if loc.expires <= now_unix {
            return None;
        }
        let mut frame = vec![0u8; loc.len as usize];
        file.read_exact_at(&mut frame, u64::from(loc.off)).ok()?;
        let Some(record) = segment::parse_frame(&frame) else {
            self.stats.corrupt.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        if record.key() != *key {
            return None;
        }
        let entry = record.entry(now_unix, now_mono)?;
        self.stats.hits.fetch_add(1, Ordering::Relaxed);
        Some(entry)
    }

    /// Read `key` back on the blocking pool, if the index has it.
    pub async fn get(self: &Arc<Self>, key: &CacheKey, now_mono: u32) -> Option<Entry> {
        if !self.contains(key) {
            return None;
        }
        let store = self.clone();
        let key = key.clone();
        tokio::task::spawn_blocking(move || store.get_blocking(&key, now_mono))
            .await
            .ok()
            .flatten()
    }

    /// Every live entry, rebased onto cache time `now_mono`, oldest segment
    /// first (so later, newer entries win any eviction in the caller).
    /// Blocking: reads each segment once.
    pub fn load_all(&self, now_mono: u32, mut f: impl FnMut(CacheKey, Entry)) {
        let now_unix = self.clock.unix_secs() as u32;
        let segments: Vec<(u32, Arc<File>, u64)> = {
            let index = self.index.lock().expect("store index");
            index
                .segments
                .iter()
                .map(|(id, s)| (*id, s.file.clone(), s.size))
                .collect()
        };
        for (id, file, size) in segments {
            let mut bytes = vec![0u8; size as usize];
            if let Err(e) = file.read_exact_at(&mut bytes, 0) {
                tracing::warn!("reading disk cache segment {id} failed: {e}");
                continue;
            }
            let mut found = Vec::new();
            segment::scan(&bytes, |s| found.push(s));
            let index = self.index.lock().expect("store index");
            let live: Vec<_> = found
                .into_iter()
                .filter(|s| {
                    let hash = self.hasher.hash_one(s.record.key());
                    index
                        .map
                        .get(&hash)
                        .is_some_and(|loc| loc.seg == id && loc.off as usize == s.offset)
                })
                .collect();
            drop(index);
            for s in live {
                if let Some(entry) = s.record.entry(now_unix, now_mono) {
                    f(s.record.key(), entry);
                }
            }
        }
    }

    fn request(&self, make: impl FnOnce(SyncSender<()>) -> Msg) {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if let Some(tx) = &self.tx
            && tx.send(make(reply_tx)).is_ok()
        {
            let _ = reply_rx.recv();
        }
    }

    /// Write everything queued so far and wait for it. Blocking.
    pub fn flush(&self) {
        self.request(Msg::Flush);
    }

    /// Run expiry, compaction and the byte budget now. Blocking.
    pub fn compact(&self) {
        self.request(Msg::Compact);
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // Closing the queue makes the writer flush and exit.
        self.tx.take();
        if let Some(handle) = self.writer.take() {
            let _ = handle.join();
        }
    }
}

/// Discard the store's segments if they were written under another tag.
fn check_tag(dir: &Path, tag: &str) -> io::Result<()> {
    let path = dir.join("TAG");
    match fs::read_to_string(&path) {
        Ok(old) if old == tag => return Ok(()),
        Ok(_) => tracing::info!("{} changed: discarding the disk cache", path.display()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        if segment_id(&p).is_some() && segment::check_header(&fs::read(&p)?) == Header::Current {
            fs::remove_file(&p)?;
        }
    }
    let tmp = dir.join("TAG.tmp");
    fs::write(&tmp, tag)?;
    fs::rename(&tmp, &path)
}

fn new_segment(dir: &Path, id: u32) -> io::Result<Segment> {
    let path = segment_path(dir, id);
    let mut f = OpenOptions::new()
        .create_new(true)
        .append(true)
        .open(&path)?;
    f.write_all(&segment::header())?;
    f.flush()?;
    Ok(Segment {
        file: Arc::new(File::open(&path)?),
        path,
        size: HEADER_LEN as u64,
    })
}

/// The writer thread's state: the only code that changes segments.
struct Writer {
    cfg: StoreConfig,
    clock: SharedClock,
    index: Arc<Mutex<Index>>,
    stats: Arc<StoreStats>,
    active: u32,
    /// Above every segment id on disk, including ignored ones.
    next_id: u32,
    out: BufWriter<File>,
    /// Frames written to `out` but not yet flushed and indexed.
    pending: Vec<(u64, Loc)>,
}

impl Writer {
    fn run(mut self, rx: Receiver<Msg>) {
        let mut next_compaction = Instant::now() + self.cfg.compact_interval;
        loop {
            let msg = if self.pending.is_empty() {
                let wait = next_compaction.saturating_duration_since(Instant::now());
                match rx.recv_timeout(wait) {
                    Ok(m) => m,
                    Err(RecvTimeoutError::Timeout) => {
                        self.compact();
                        next_compaction = Instant::now() + self.cfg.compact_interval;
                        continue;
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            } else {
                // Batch whatever is queued, then commit it in one flush.
                match rx.try_recv() {
                    Ok(m) => m,
                    Err(TryRecvError::Empty) => {
                        self.commit();
                        continue;
                    }
                    Err(TryRecvError::Disconnected) => break,
                }
            };
            match msg {
                Msg::Put {
                    hash,
                    expires,
                    frame,
                } => {
                    if let Err(e) = self.append(hash, expires, &frame) {
                        tracing::warn!("disk cache write failed: {e}");
                    }
                }
                Msg::Flush(reply) => {
                    self.commit();
                    let _ = reply.send(());
                }
                Msg::Compact(reply) => {
                    self.commit();
                    self.compact();
                    let _ = reply.send(());
                }
            }
        }
        self.commit();
    }

    fn active_size(&self) -> u64 {
        self.index.lock().expect("store index").segments[&self.active].size
    }

    /// Append one frame to the active segment (starting a new one if it is
    /// full). The index learns about it at the next commit.
    fn append(&mut self, hash: u64, expires: u32, frame: &[u8]) -> io::Result<Loc> {
        let size = self.active_size();
        if size + frame.len() as u64 > self.cfg.segment_bytes && size > HEADER_LEN as u64 {
            self.rotate()?;
        }
        self.out.write_all(frame)?;
        let mut index = self.index.lock().expect("store index");
        let seg = index
            .segments
            .get_mut(&self.active)
            .expect("active segment");
        let loc = Loc {
            seg: self.active,
            off: seg.size as u32,
            len: frame.len() as u32,
            expires,
        };
        seg.size += frame.len() as u64;
        drop(index);
        self.pending.push((hash, loc));
        self.stats.written.fetch_add(1, Ordering::Relaxed);
        Ok(loc)
    }

    /// Flush the active segment, then publish pending locations.
    fn commit(&mut self) {
        if let Err(e) = self.out.flush() {
            tracing::warn!("disk cache flush failed: {e}");
            self.pending.clear();
            return;
        }
        let mut index = self.index.lock().expect("store index");
        for (hash, loc) in self.pending.drain(..) {
            index.map.insert(hash, loc);
        }
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.commit();
        let id = self.next_id;
        self.next_id += 1;
        let seg = new_segment(&self.cfg.dir, id)?;
        let file = OpenOptions::new().append(true).open(&seg.path)?;
        self.index
            .lock()
            .expect("store index")
            .segments
            .insert(id, seg);
        self.out = BufWriter::new(file);
        self.active = id;
        Ok(())
    }

    fn delete_segment(&mut self, id: u32) {
        let mut index = self.index.lock().expect("store index");
        index.map.retain(|_, loc| loc.seg != id);
        if let Some(seg) = index.segments.remove(&id) {
            drop(index);
            if let Err(e) = fs::remove_file(&seg.path) {
                tracing::warn!(path = %seg.path.display(), "removing segment failed: {e}");
            }
        }
    }

    /// Drop expired entries, rewrite mostly dead segments, then enforce
    /// the byte budget by deleting the oldest segments.
    fn compact(&mut self) {
        let now = self.clock.unix_secs() as u32;
        let victims: Vec<u32> = {
            let mut index = self.index.lock().expect("store index");
            index.map.retain(|_, loc| loc.expires > now);
            let mut live: HashMap<u32, u64> = HashMap::new();
            for loc in index.map.values() {
                *live.entry(loc.seg).or_default() += u64::from(loc.len);
            }
            index
                .segments
                .iter()
                .filter(|(id, _)| **id != self.active)
                .filter(|(id, seg)| {
                    let l = live.get(id).copied().unwrap_or(0);
                    l * 100
                        < seg.size.saturating_sub(HEADER_LEN as u64) * self.cfg.compact_live_percent
                        || l == 0
                })
                .map(|(id, _)| *id)
                .collect()
        };
        for id in victims {
            if let Err(e) = self.rewrite(id) {
                tracing::warn!("disk cache compaction failed: {e}");
                return;
            }
        }
        loop {
            let oldest = {
                let index = self.index.lock().expect("store index");
                let total: u64 = index.segments.values().map(|s| s.size).sum();
                if total <= self.cfg.max_bytes {
                    break;
                }
                match index.segments.keys().next() {
                    Some(&id) if id != self.active => id,
                    _ => break,
                }
            };
            self.delete_segment(oldest);
        }
    }

    /// Copy the live frames of segment `id` to the active segment and
    /// delete it.
    fn rewrite(&mut self, id: u32) -> io::Result<()> {
        let (file, live): (Arc<File>, Vec<(u64, Loc)>) = {
            let index = self.index.lock().expect("store index");
            let Some(seg) = index.segments.get(&id) else {
                return Ok(());
            };
            let live = index
                .map
                .iter()
                .filter(|(_, loc)| loc.seg == id)
                .map(|(h, loc)| (*h, *loc))
                .collect();
            (seg.file.clone(), live)
        };
        for (hash, loc) in live {
            let mut frame = vec![0u8; loc.len as usize];
            file.read_exact_at(&mut frame, u64::from(loc.off))?;
            if segment::parse_frame(&frame).is_none() {
                self.stats.corrupt.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            self.append(hash, loc.expires, &frame)?;
        }
        self.commit();
        self.delete_segment(id);
        Ok(())
    }
}
