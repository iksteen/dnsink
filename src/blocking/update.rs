//! Keeps the blocklists current.
//!
//! Every list has a task that downloads it when its copy is older than the
//! refresh interval, or rereads it when a local file changes. A download
//! that fails, or that holds no names, leaves the list in use as it is.
//!
//! With a cache directory, the last good download of each list is kept in
//! `lists/`, named after the hash of its URL: a few header lines (comments
//! to the list parser) with the URL and validators, then the list as
//! received. The file's modification time says when it was last known to be
//! current. These copies are loaded before dnsink starts listening, so a
//! restart neither opens a gap in the blocking nor needs a download.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use rustls::RootCertStore;
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, spawn_blocking};
use tokio::time::{Instant, sleep};

use super::fetch::{Fetched, Fetcher, MAX_BODY, Validators};
use super::list::{List, ListError};
use super::{Blocklists, Source};
use crate::clock::SharedClock;
use crate::server::{Handler, Resolver};

/// How often a local list is checked for changes.
const FILE_POLL: Duration = Duration::from_secs(5);
/// Wait after a failed download; doubles up to `MAX_RETRY`.
const FIRST_RETRY: Duration = Duration::from_secs(10);
const MAX_RETRY: Duration = Duration::from_secs(3600);
/// Recheck the wall clock at least this often while waiting: it may be set
/// late (no battery-backed clock) or the machine may have slept.
const MAX_SLEEP: Duration = Duration::from_secs(3600);
/// Downloads at once, each of which holds a whole list in memory.
const PARALLEL: usize = 2;

const HEADER: &str = "#! dnsink list 1";

/// What to keep current. Changes while running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub sources: Vec<Source>,
    /// How old a copy may get before asking for a newer one.
    pub refresh: Duration,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            sources: Vec::new(),
            refresh: Duration::from_secs(86_400),
        }
    }
}

/// A downloaded list that is in use.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Copy {
    validators: Validators,
    /// When the server last said this is the current version (unix time).
    checked: u64,
}

type Stamp = (SystemTime, u64);

/// What we know of a source: for URLs the copy in use, for files the
/// modification time and size of what was read.
#[derive(Debug, PartialEq, Eq)]
pub struct State(StateKind);

#[derive(Debug, PartialEq, Eq)]
enum StateKind {
    Url(Option<Copy>),
    File(Option<Stamp>),
}

pub struct Updater<R> {
    lists: Arc<Blocklists>,
    fetcher: Fetcher<R>,
    dir: Option<PathBuf>,
    clock: SharedClock,
    permits: Semaphore,
}

impl<R: Resolver> Updater<R> {
    /// Keep `lists` current, with copies in `dir` if given. Hosts are
    /// found through `handler` and must prove themselves to `roots`.
    pub fn new(
        lists: Arc<Blocklists>,
        handler: Arc<Handler<R>>,
        roots: RootCertStore,
        dir: Option<PathBuf>,
        clock: SharedClock,
    ) -> Arc<Updater<R>> {
        Arc::new(Updater {
            lists,
            fetcher: Fetcher::new(handler, roots),
            dir,
            clock,
            permits: Semaphore::new(PARALLEL),
        })
    }

    /// Take into use what is on disk for `sources`: saved copies and local
    /// files. Removes saved copies of any other list.
    pub async fn load(&self, sources: &[Source]) -> Vec<(Source, State)> {
        self.remove_others(sources).await;
        let mut loaded = Vec::with_capacity(sources.len());
        for source in sources {
            loaded.push((source.clone(), self.load_one(source).await));
        }
        loaded
    }

    async fn load_one(&self, source: &Source) -> State {
        State(match source {
            Source::Url(url) => StateKind::Url(self.load_copy(url).await),
            Source::File(path) => StateKind::File(self.load_file(path).await),
        })
    }

    /// Keep the lists current, starting from what `load` returned, and
    /// follow changes of the settings. Runs until the task is dropped.
    pub async fn run(
        self: Arc<Self>,
        loaded: Vec<(Source, State)>,
        mut settings: watch::Receiver<Settings>,
    ) {
        let mut tasks: HashMap<Source, Task> = HashMap::new();
        for (source, state) in loaded {
            let task = self.clone().follow(source.clone(), state, &settings);
            tasks.insert(source, task);
        }
        loop {
            let sources = settings.borrow_and_update().sources.clone();
            let dropped: Vec<Source> = tasks
                .keys()
                .filter(|s| !sources.contains(s))
                .cloned()
                .collect();
            for source in dropped {
                // Wait for it to end, so it can't put its list back.
                if let Some(mut task) = tasks.remove(&source) {
                    task.0.abort();
                    let _ = (&mut task.0).await;
                }
            }
            self.lists.retain(|s| sources.contains(s));
            self.remove_others(&sources).await;
            for source in sources {
                if let Entry::Vacant(slot) = tasks.entry(source) {
                    let source = slot.key().clone();
                    let state = self.load_one(&source).await;
                    slot.insert(self.clone().follow(source, state, &settings));
                }
            }
            if settings.changed().await.is_err() {
                // The settings are final.
                std::future::pending::<()>().await;
            }
        }
    }

    fn follow(
        self: Arc<Self>,
        source: Source,
        state: State,
        settings: &watch::Receiver<Settings>,
    ) -> Task {
        let settings = settings.clone();
        Task(tokio::spawn(async move {
            match (source, state.0) {
                (Source::Url(url), StateKind::Url(copy)) => {
                    self.follow_url(url, copy, settings).await
                }
                (Source::File(path), StateKind::File(stamp)) => self.follow_file(path, stamp).await,
                _ => unreachable!("load returns the state of its source"),
            }
        }))
    }

    async fn follow_url(
        &self,
        url: String,
        mut copy: Option<Copy>,
        mut settings: watch::Receiver<Settings>,
    ) {
        let mut failures = 0;
        let mut retry_at = Instant::now();
        loop {
            let refresh = settings.borrow_and_update().refresh;
            let wait = match &copy {
                _ if failures > 0 => retry_at.saturating_duration_since(Instant::now()),
                Some(copy) => due_in(copy.checked, refresh, self.clock.unix_secs()),
                None => Duration::ZERO,
            };
            if !wait.is_zero() {
                tokio::select! {
                    _ = sleep(wait.min(MAX_SLEEP)) => {}
                    Ok(()) = settings.changed() => {}
                }
                continue;
            }
            match self.refresh(&url, copy.as_ref()).await {
                Ok(new) => {
                    copy = Some(new);
                    failures = 0;
                }
                Err(e) => {
                    let wait = retry_after(failures);
                    failures += 1;
                    retry_at = Instant::now() + wait;
                    let using = match copy {
                        Some(_) => "still using the previous version",
                        None => "nothing is blocked by it yet",
                    };
                    tracing::warn!("blocklist {url}: {e}; {using}, retrying in {wait:?}");
                }
            }
        }
    }

    /// Ask for a newer version of the list at `url`, and use it.
    async fn refresh(&self, url: &str, copy: Option<&Copy>) -> Result<Copy, String> {
        let _permit = self.permits.acquire().await.map_err(|e| e.to_string())?;
        let have = copy.map(|c| c.validators.clone()).unwrap_or_default();
        let fetched = self.fetcher.fetch(url, &have).await?;
        let checked = self.clock.unix_secs();
        let saved_at = self.copy_path(url);
        let (body, validators) = match (fetched, copy) {
            (Fetched::Body { body, validators }, _) => (body, validators),
            (Fetched::NotModified, None) => return Err("unexpected \"not modified\"".into()),
            (Fetched::NotModified, Some(copy)) => {
                tracing::debug!("blocklist {url}: no change");
                if let Some(path) = saved_at {
                    let touch = move || {
                        File::options()
                            .append(true)
                            .open(path)?
                            .set_modified(UNIX_EPOCH + Duration::from_secs(checked))
                    };
                    if let Ok(Err(e)) = spawn_blocking(touch).await {
                        tracing::warn!("blocklist {url}: can't update the saved copy: {e}");
                    }
                }
                return Ok(Copy {
                    checked,
                    ..copy.clone()
                });
            }
        };
        let copy = Copy {
            validators,
            checked,
        };
        let parser = self.lists.parser();
        let (owned_url, to_save) = (url.to_string(), copy.clone());
        let list = spawn_blocking(move || {
            let mut parser = parser;
            parser.feed(&body)?;
            let list = parser.finish()?;
            if let Some(path) = saved_at
                && let Err(e) = save(&path, &owned_url, &to_save, &body)
            {
                tracing::warn!("blocklist {owned_url}: can't save {}: {e}", path.display());
            }
            Ok::<List, ListError>(list)
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
        self.take(Source::Url(url.into()), list, "downloaded");
        Ok(copy)
    }

    fn take(&self, source: Source, list: List, how: &str) {
        tracing::info!(
            "blocklist {source}: {how}, {} names ({} unusable rules skipped)",
            list.len(),
            list.skipped
        );
        self.lists.set(source, list);
    }

    fn copy_path(&self, url: &str) -> Option<PathBuf> {
        Some(self.dir.as_ref()?.join(file_name(url)))
    }

    async fn load_copy(&self, url: &str) -> Option<Copy> {
        let path = self.copy_path(url)?;
        let (parser, owned_url) = (self.lists.parser(), url.to_string());
        let shown = path.display().to_string();
        let loaded = spawn_blocking(move || -> Result<Option<(List, Copy)>, String> {
            let (data, (modified, _)) = match read_list(&path) {
                Ok(read) => read,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.to_string()),
            };
            let validators = parse_header(&data, &owned_url).ok_or("not a saved copy of it")?;
            let mut parser = parser;
            parser
                .feed(&data)
                .and_then(|()| parser.finish())
                .map(|list| {
                    let checked = modified
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    Some((
                        list,
                        Copy {
                            validators,
                            checked,
                        },
                    ))
                })
                .map_err(|e| e.to_string())
        })
        .await;
        match loaded {
            Ok(Ok(found)) => {
                let (list, copy) = found?;
                self.take(Source::Url(url.into()), list, "loaded the saved copy");
                Some(copy)
            }
            Ok(Err(e)) => {
                tracing::warn!("blocklist {url}: ignoring {shown}: {e}");
                None
            }
            Err(_) => None,
        }
    }

    /// Read a local list. Returns the stamp of what is now in use.
    async fn load_file(&self, path: &Path) -> Option<Stamp> {
        let (parser, owned) = (self.lists.parser(), path.to_path_buf());
        let source = Source::File(path.into());
        let loaded = spawn_blocking(move || {
            let mut parser = parser;
            let (data, stamp) = read_list(&owned).map_err(|e| e.to_string())?;
            match parser.feed(&data).and_then(|()| parser.finish()) {
                Ok(list) => Ok((Some(list), stamp)),
                // The user's own file: if it's empty, they emptied it.
                Err(ListError::Empty) => Ok((None, stamp)),
                Err(e) => Err(e.to_string()),
            }
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        match loaded {
            Ok((list, stamp)) => {
                match list {
                    Some(list) => self.take(source, list, "loaded"),
                    None => {
                        tracing::warn!("blocklist {source}: no names in it");
                        self.lists.retain(|s| *s != source);
                    }
                }
                Some(stamp)
            }
            Err(e) => {
                tracing::warn!("blocklist {source}: {e}");
                None
            }
        }
    }

    async fn follow_file(&self, path: PathBuf, mut used: Option<Stamp>) {
        let mut seen = used;
        loop {
            sleep(FILE_POLL).await;
            let stamp = match tokio::fs::metadata(&path).await {
                Ok(m) => m.modified().ok().map(|t| (t, m.len())),
                Err(_) => None,
            };
            if stamp == seen {
                continue;
            }
            seen = stamp;
            if stamp.is_none() {
                tracing::warn!(
                    "blocklist {} is gone; still using what was read",
                    path.display()
                );
            } else if stamp != used {
                used = self.load_file(&path).await.or(used);
            }
        }
    }

    /// Delete saved copies of lists that aren't in `sources`.
    async fn remove_others(&self, sources: &[Source]) {
        let Some(dir) = self.dir.clone() else {
            return;
        };
        let keep: Vec<String> = sources
            .iter()
            .filter_map(|s| match s {
                Source::Url(url) => Some(file_name(url)),
                Source::File(_) => None,
            })
            .collect();
        let _ = spawn_blocking(move || {
            for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
                // Only files named the way we name them.
                if let Some(name) = entry.file_name().to_str()
                    && is_file_name(name)
                    // A temporary file of a list we do keep may be in use.
                    && !keep.iter().any(|k| name.starts_with(k.as_str()))
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        })
        .await;
    }
}

/// A list's task, which ends with it.
struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// How long until a list checked at `checked` is due again. A time in the
/// future is from a clock that was wrong then or is wrong now: check.
fn due_in(checked: u64, refresh: Duration, now: u64) -> Duration {
    match now.checked_sub(checked) {
        Some(age) => refresh.saturating_sub(Duration::from_secs(age)),
        None => Duration::ZERO,
    }
}

fn retry_after(failures: u32) -> Duration {
    FIRST_RETRY
        .saturating_mul(1 << failures.min(16))
        .min(MAX_RETRY)
}

const EXTENSION: &str = ".list";
const TEMPORARY: &str = ".list.tmp";

fn file_name(url: &str) -> String {
    let hash = digest(&SHA256, url.as_bytes());
    let hex: String = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    hex + EXTENSION
}

fn is_file_name(name: &str) -> bool {
    name.strip_suffix(EXTENSION)
        .or_else(|| name.strip_suffix(TEMPORARY))
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A list file, and the stamp of what was read.
fn read_list(path: &Path) -> io::Result<(Vec<u8>, Stamp)> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    let mut data = Vec::new();
    // Room for our header on a saved copy of the largest allowed size.
    let max = MAX_BODY as u64 + 64 * 1024;
    file.take(max + 1).read_to_end(&mut data)?;
    if data.len() as u64 > max {
        return Err(io::Error::other("too large"));
    }
    Ok((data, (meta.modified()?, meta.len())))
}

/// Write a copy so that a crash leaves either the old file or the new one.
fn save(path: &Path, url: &str, copy: &Copy, body: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(&TEMPORARY[1..]);
    let mut f = File::create(&tmp)?;
    let mut header = format!("{HEADER}\n#! url {url}\n");
    if let Some(etag) = &copy.validators.etag {
        header += &format!("#! etag {etag}\n");
    }
    if let Some(date) = &copy.validators.last_modified {
        header += &format!("#! last-modified {date}\n");
    }
    header.push('\n');
    f.write_all(header.as_bytes())?;
    f.write_all(body)?;
    f.set_modified(UNIX_EPOCH + Duration::from_secs(copy.checked))?;
    f.sync_all()?;
    fs::rename(&tmp, path)
}

/// The validators in a saved copy's header, if it is one of `url`.
fn parse_header(data: &[u8], url: &str) -> Option<Validators> {
    let mut lines = data
        .split(|&b| b == b'\n')
        .map_while(|l| std::str::from_utf8(l).ok());
    if lines.next()? != HEADER || lines.next()?.strip_prefix("#! url ")? != url {
        return None;
    }
    let mut v = Validators::default();
    for line in lines.take_while(|l| !l.is_empty()) {
        if let Some(etag) = line.strip_prefix("#! etag ") {
            v.etag = Some(etag.into());
        } else if let Some(date) = line.strip_prefix("#! last-modified ") {
            v.last_modified = Some(date.into());
        }
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::super::Match;
    use super::super::fetch::testing::{Server, handler, ok};
    use super::*;
    use crate::clock::{MockClock, SystemClock};
    use crate::server::ServFail;
    use crate::sync::MutexExt;
    use proptest::prelude::*;

    const NOW: u64 = 1_800_000_000;

    struct Setup {
        server: Server,
        dir: tempfile::TempDir,
        clock: Arc<MockClock>,
    }

    async fn setup(body: &'static str) -> Setup {
        Setup {
            server: Server::start(move |_| ok("etag: \"v1\"\r\n", body)).await,
            dir: tempfile::tempdir().unwrap(),
            clock: MockClock::new(NOW),
        }
    }

    impl Setup {
        /// As after a (re)start.
        fn updater(&self) -> (Arc<Updater<ServFail>>, Arc<Blocklists>) {
            let lists = Arc::new(Blocklists::default());
            let u = Updater::new(
                lists.clone(),
                handler(),
                self.server.roots.clone(),
                Some(self.dir.path().join("lists")),
                self.clock.clone(),
            );
            (u, lists)
        }

        fn source(&self) -> Source {
            Source::Url(self.server.url("/a"))
        }

        fn files(&self) -> usize {
            fs::read_dir(self.dir.path().join("lists")).map_or(0, |d| d.count())
        }
    }

    fn blocks(lists: &Blocklists, name: &str) -> bool {
        lists.check(&name.parse().unwrap()) == Match::Blocked
    }

    async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
        for _ in 0..1000 {
            if f() {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("never happened: {what}");
    }

    #[tokio::test]
    async fn the_saved_copy_survives_a_restart() {
        let s = setup("ads.example\n").await;
        let url = s.server.url("/a");
        let (u, lists) = s.updater();
        let copy = u.refresh(&url, None).await.unwrap();
        assert_eq!(copy.checked, NOW);
        assert!(blocks(&lists, "ads.example"));

        // The server is down, but the list is there at once, and still
        // known to be fresh.
        s.server.script(|_| Vec::new());
        let (u, lists) = s.updater();
        let loaded = u.load(&[s.source()]).await;
        assert!(blocks(&lists, "ads.example"));
        assert_eq!(
            loaded,
            [(s.source(), State(StateKind::Url(Some(copy.clone()))))]
        );
        // Refreshing fails and changes nothing.
        assert!(u.refresh(&url, Some(&copy)).await.is_err());
        assert!(blocks(&lists, "ads.example"));

        // "Not modified" renews the copy, also on disk.
        s.server
            .script(|_| b"HTTP/1.1 304 Not Modified\r\n\r\n".to_vec());
        s.clock.advance(Duration::from_secs(1000));
        let copy = u.refresh(&url, Some(&copy)).await.unwrap();
        assert_eq!(copy.checked, NOW + 1000);
        let (u, _) = s.updater();
        let loaded = u.load(&[s.source()]).await;
        assert_eq!(loaded[0].1, State(StateKind::Url(Some(copy))));
        let requests = s.server.requests.locked();
        assert!(requests[2].contains("if-none-match: \"v1\""));
    }

    #[tokio::test]
    async fn hostile_downloads_leave_the_list_alone() {
        let s = setup("ads.example\n").await;
        let url = s.server.url("/a");
        let (u, lists) = s.updater();
        let copy = u.refresh(&url, None).await.unwrap();
        for body in ["", "<html>Log in to continue</html>\n", "# empty\n"] {
            s.server.script(move |_| ok("", body));
            let e = u.refresh(&url, Some(&copy)).await.unwrap_err();
            assert!(e.contains("no domain names"), "{e}");
            assert!(blocks(&lists, "ads.example"));
        }
        // Nor does it end up on disk.
        let (u, lists) = s.updater();
        u.load(&[s.source()]).await;
        assert!(blocks(&lists, "ads.example"));
    }

    #[tokio::test]
    async fn hostile_saved_copies_are_ignored() {
        let s = setup("ads.example\n").await;
        let url = s.server.url("/a");
        let (u, _) = s.updater();
        u.refresh(&url, None).await.unwrap();
        let path = u.copy_path(&url).unwrap();
        let good = fs::read(&path).unwrap();
        for bad in [
            &b""[..],
            b"ads.example\n",
            b"#! dnsink list 2\n#! url x\n\nads.example\n",
            &good[..good.len() / 2],
            b"\xff\xfe\x00",
        ] {
            fs::write(&path, bad).unwrap();
            let (u, lists) = s.updater();
            let loaded = u.load(&[s.source()]).await;
            assert_eq!(loaded[0].1, State(StateKind::Url(None)));
            assert_eq!(lists.names(), 0);
        }
    }

    #[tokio::test]
    async fn lists_come_and_go_with_the_settings() {
        let s = setup("ads.example\n").await;
        s.server.script(|req| {
            let name = if req.starts_with("get /a ") { "a" } else { "b" };
            ok("", &format!("{name}.example\n"))
        });
        let (a, b) = (s.source(), Source::Url(s.server.url("/b")));
        let settings = |sources: &[&Source]| Settings {
            sources: sources.iter().map(|s| (*s).clone()).collect(),
            ..Settings::default()
        };
        // A file that isn't ours stays.
        fs::create_dir(s.dir.path().join("lists")).unwrap();
        fs::write(s.dir.path().join("lists/notes.list"), "x").unwrap();
        let (u, lists) = s.updater();
        let (tx, rx) = watch::channel(settings(&[&a]));
        let task = tokio::spawn(u.clone().run(u.load(std::slice::from_ref(&a)).await, rx));
        eventually("a is loaded", || blocks(&lists, "a.example")).await;
        tx.send(settings(&[&a, &b])).unwrap();
        eventually("b is loaded", || blocks(&lists, "b.example")).await;
        assert!(blocks(&lists, "a.example"));
        assert_eq!(s.files(), 3, "both saved copies are kept");
        tx.send(settings(&[&b])).unwrap();
        eventually("a is gone", || !blocks(&lists, "a.example")).await;
        assert!(blocks(&lists, "b.example"));
        tx.send(settings(&[])).unwrap();
        eventually("both copies are gone", || s.files() == 1).await;
        assert_eq!(lists.names(), 0);
        assert_eq!(s.server.requests.locked().len(), 2, "fetched once each");
        task.abort();
    }

    #[tokio::test]
    async fn old_lists_are_refreshed_and_failures_retried() {
        let s = setup("old.example\n").await;
        let (u, _) = s.updater();
        u.refresh(&s.server.url("/a"), None).await.unwrap();
        s.server.script(|_| ok("", "new.example\n"));
        // Saved a day ago: used at once, then replaced.
        s.clock.advance(Duration::from_secs(86_400));
        let (u, lists) = s.updater();
        let loaded = u.load(&[s.source()]).await;
        assert!(blocks(&lists, "old.example"));
        let (_tx, rx) = watch::channel(Settings {
            sources: vec![s.source()],
            ..Settings::default()
        });
        let task = tokio::spawn(u.run(loaded, rx));
        eventually("refreshed", || blocks(&lists, "new.example")).await;
        assert!(!blocks(&lists, "old.example"));
        task.abort();
    }

    #[test]
    fn timing() {
        let day = Duration::from_secs(86_400);
        assert_eq!(due_in(NOW, day, NOW), day);
        assert_eq!(due_in(NOW, day, NOW + 86_399), Duration::from_secs(1));
        assert_eq!(due_in(NOW, day, NOW + 90_000), Duration::ZERO);
        assert_eq!(due_in(NOW, day, NOW - 5), Duration::ZERO);
        assert_eq!(retry_after(0), FIRST_RETRY);
        assert_eq!(retry_after(1), FIRST_RETRY * 2);
        assert_eq!(retry_after(u32::MAX), MAX_RETRY);
    }

    #[tokio::test(start_paused = true)]
    async fn local_files_are_followed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("my.txt");
        let lists = Arc::new(Blocklists::default());
        let u = Updater::new(
            lists.clone(),
            handler(),
            RootCertStore::empty(),
            None,
            SystemClock::shared(),
        );
        let source = Source::File(path.clone());
        // Missing at first.
        let loaded = u.load(std::slice::from_ref(&source)).await;
        let (_tx, rx) = watch::channel(Settings {
            sources: vec![source],
            ..Settings::default()
        });
        let task = tokio::spawn(u.run(loaded, rx));
        // `eventually` sleeps 10 s in total, of paused time.
        fs::write(&path, "one.example\n").unwrap();
        eventually("loaded", || blocks(&lists, "one.example")).await;
        fs::write(&path, "two.example\nthree.example\n").unwrap();
        eventually("reloaded", || blocks(&lists, "three.example")).await;
        assert!(!blocks(&lists, "one.example"));
        fs::remove_file(&path).unwrap();
        sleep(Duration::from_secs(20)).await;
        assert!(blocks(&lists, "two.example"), "deleted: still in use");
        fs::write(&path, "# nothing\n").unwrap();
        eventually("emptied", || lists.names() == 0).await;
        task.abort();
    }

    proptest! {
        #[test]
        fn hostile_header_never_panics(data in prop::collection::vec(any::<u8>(), 0..300)) {
            let _ = parse_header(&data, "https://x.example/");
            let mut with_magic = format!("{HEADER}\n#! url https://x.example/\n").into_bytes();
            with_magic.extend(data);
            prop_assert!(parse_header(&with_magic, "https://x.example/").is_some());
        }
    }
}
