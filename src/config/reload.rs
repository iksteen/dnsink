//! Applying a config to a running server, and reloading it on SIGHUP or
//! when the file changes.
//!
//! The access list, overrides and blocking rules are swapped as one snapshot (queries in
//! flight keep the one they started with), the rate limiter is replaced
//! when its settings change, and a changed cookie secret is rotated in
//! with the old one still accepted. A config that fails to load or
//! validate is logged and the running one stays. Which blocklists to use
//! is passed on to the task that keeps them current.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use tokio::sync::watch;

use super::{Config, ConfigError};
use crate::blocking::update;
use crate::server::tls::{CertStore, load_certified_key};
use crate::server::{Handler, Policy, Resolver};
use crate::sync::MutexExt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reloaded {
    /// The file is byte-for-byte what is running.
    Unchanged,
    /// Applied; these sections changed too but need a restart.
    Applied { restart_needed: Vec<&'static str> },
}

/// Put `new` into effect on `handler`. `old` is the config running so far
/// (`None` at startup).
pub fn apply<R: Resolver>(handler: &Handler<R>, old: Option<&Config>, new: &Config) {
    handler.set_policy(Policy {
        acl: new.acl.clone(),
        overrides: new.overrides.clone(),
        blocking: new.blocking.rules.clone(),
    });
    handler.set_rate_limit(new.server.rate_limit.clone());
    match (old.and_then(|o| o.cookie_secret), new.cookie_secret) {
        (_, None) => {}
        (Some(a), Some(b)) if a == b => {}
        (None, Some(secret)) if old.is_none() => handler.cookies().reset(secret),
        // Changed: clients holding the old cookie keep working until the
        // next rotation.
        (_, Some(secret)) => handler.cookies().rotate(secret),
    }
}

/// The running config, and where it came from.
pub struct Live<R> {
    path: Option<PathBuf>,
    handler: Arc<Handler<R>>,
    /// The certificate the encrypted transports serve, if running.
    certs: Option<Arc<CertStore>>,
    /// Tells the blocklist updater what to keep current.
    blocklists: Option<watch::Sender<update::Settings>>,
    state: Mutex<State>,
}

struct State {
    config: Config,
    text: String,
}

impl<R: Resolver> Live<R> {
    /// Apply `config` (parsed from `text`, read from `path` if any) to
    /// `handler`, which was just created from it.
    pub fn new(
        path: Option<PathBuf>,
        text: String,
        config: Config,
        handler: Arc<Handler<R>>,
    ) -> Live<R> {
        apply(&handler, None, &config);
        Live {
            path,
            handler,
            certs: None,
            blocklists: None,
            state: Mutex::new(State { config, text }),
        }
    }

    /// Reload `certs` along with the config and when its files change.
    pub fn with_certs(mut self, certs: Option<Arc<CertStore>>) -> Live<R> {
        self.certs = certs;
        self
    }

    /// Pass changes of the blocklist settings on to their updater.
    pub fn with_blocklists(mut self, settings: watch::Sender<update::Settings>) -> Live<R> {
        self.blocklists = Some(settings);
        self
    }

    /// Re-read the certificate and key. On error the old ones stay.
    pub fn reload_certs(&self) -> Result<(), String> {
        let (Some(certs), Some((cert, key))) = (&self.certs, self.cert_paths()) else {
            return Ok(());
        };
        certs.set(load_certified_key(&cert, &key)?);
        Ok(())
    }

    fn cert_paths(&self) -> Option<(PathBuf, PathBuf)> {
        let state = self.state.locked();
        state
            .config
            .cert_paths()
            .map(|(c, k)| (c.to_path_buf(), k.to_path_buf()))
    }

    pub fn config(&self) -> Config {
        self.state.locked().config.clone()
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Apply new config text. On error nothing changes.
    pub fn apply_text(&self, text: &str) -> Result<Reloaded, ConfigError> {
        let mut state = self.state.locked();
        if text == state.text {
            return Ok(Reloaded::Unchanged);
        }
        let new = Config::parse(text)?;
        // A new certificate path must load before anything changes.
        if let Some(certs) = &self.certs
            && let Some((cert, key)) = new.cert_paths()
            && state.config.cert_paths() != Some((cert, key))
        {
            let loaded = load_certified_key(cert, key).map_err(|e| ConfigError::Invalid {
                key: "tls.cert".into(),
                msg: e,
            })?;
            certs.set(loaded);
        }
        apply(&self.handler, Some(&state.config), &new);
        if let Some(settings) = &self.blocklists {
            settings.send_if_modified(|s| {
                let changed = *s != new.blocking.lists;
                *s = new.blocking.lists.clone();
                changed
            });
        }
        let restart_needed = state.config.restart_needed(&new);
        // Keep the restart-only parts as they are running, so a later
        // reload still reports them.
        let mut kept = new;
        if !restart_needed.is_empty() {
            kept.keep_restart_only(&state.config);
        }
        state.config = kept;
        state.text = text.to_string();
        Ok(Reloaded::Applied { restart_needed })
    }

    /// Re-read the config file and apply it.
    pub async fn reload(&self) -> Result<Reloaded, ConfigError> {
        let Some(path) = &self.path else {
            return Ok(Reloaded::Unchanged);
        };
        let text = tokio::fs::read_to_string(path)
            .await
            .map_err(|source| ConfigError::Io {
                path: path.clone(),
                source,
            })?;
        self.apply_text(&text)
    }

    async fn reload_and_log(&self, why: &str) {
        match self.reload().await {
            Ok(Reloaded::Unchanged) => tracing::debug!("{why}: config unchanged"),
            Ok(Reloaded::Applied { restart_needed }) => {
                let cfg = self.config();
                tracing::info!(overrides = cfg.overrides.len(), "{why}: config reloaded");
                if !restart_needed.is_empty() {
                    tracing::warn!(
                        "changes to [{}] take effect after a restart",
                        restart_needed.join("], [")
                    );
                }
            }
            Err(e) => tracing::error!("{why}: keeping the running config: {e}"),
        }
    }

    /// Reload on SIGHUP and when the file changes (checked every `poll`),
    /// and rotate a random cookie secret. Runs until the task is dropped.
    pub async fn run(self: Arc<Self>, poll: Duration) {
        let mut hup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::warn!("can't watch SIGHUP: {e}");
                None
            }
        };
        let mut seen = self.file_stamp().await;
        let mut seen_certs = self.cert_stamp().await;
        let mut next_rotation = tokio::time::Instant::now() + self.config().cookie_rotation;
        let mut tick = tokio::time::interval(poll);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                Some(()) = async { match &mut hup { Some(h) => h.recv().await, None => None } } => {
                    self.reload_and_log("SIGHUP").await;
                    seen = self.file_stamp().await;
                }
                _ = tick.tick() => {
                    let stamp = self.file_stamp().await;
                    if stamp != seen {
                        seen = stamp;
                        self.reload_and_log("config file changed").await;
                    }
                    let certs = self.cert_stamp().await;
                    if certs != seen_certs {
                        seen_certs = certs;
                        match self.reload_certs() {
                            Ok(()) => tracing::info!("certificate reloaded"),
                            Err(e) => tracing::error!("keeping the current certificate: {e}"),
                        }
                    }
                }
                _ = tokio::time::sleep_until(next_rotation) => {
                    let cfg = self.config();
                    if cfg.cookie_secret.is_none() {
                        let mut secret = [0u8; 16];
                        rand::fill(&mut secret);
                        self.handler.cookies().rotate(secret);
                        tracing::debug!("rotated the server cookie secret");
                    }
                    next_rotation = tokio::time::Instant::now() + cfg.cookie_rotation;
                }
            }
        }
    }

    /// Modification times and sizes of the certificate and key files.
    async fn cert_stamp(&self) -> Option<[Option<(SystemTime, u64)>; 2]> {
        self.certs.as_ref()?;
        let (cert, key) = self.cert_paths()?;
        Some([stamp(&cert).await, stamp(&key).await])
    }

    /// Modification time and size of the config file, to notice edits
    /// (including editors that replace the file).
    async fn file_stamp(&self) -> Option<(SystemTime, u64)> {
        stamp(self.path.as_ref()?).await
    }
}

async fn stamp(path: &Path) -> Option<(SystemTime, u64)> {
    let meta = tokio::fs::metadata(path).await.ok()?;
    Some((meta.modified().ok()?, meta.len()))
}
