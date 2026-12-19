//! The TOML configuration file.
//!
//! Every key is optional: an empty file gives the defaults described in
//! CLAUDE.md, which live in the `Default` impls of the runtime config
//! types this module fills in. Unknown keys are errors, so a typo never
//! silently falls back to a default.
//!
//! On reload ([`reload`]) the access list, overrides, blocking, rate limits and the
//! cookie secret change in place; other sections need a restart.

pub mod reload;
mod units;

#[cfg(test)]
mod tests;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use thiserror::Error;

use crate::blocking::{BlockAnswer, Rules, Source, update};
use crate::dnssec::encoding::hex_decode;
use crate::dnssec::{DnssecLimits, root_trust_anchors};
use crate::overrides::{Action, Override, OverrideSet, Pattern, parse_rdata};
use crate::recursor::{Limits, RecursorConfig};
use crate::server::ServerConfig;
use crate::server::acl::{AccessList, Cidr, DEFAULT_ALLOW};
use crate::server::doh::DohConfig;
use crate::server::rrl::RateLimitConfig;
use crate::server::tcp::TcpConfig;
use crate::server::tls::EncryptedLimits;
use crate::server::udp::UdpConfig;
use crate::store::StoreConfig;
use crate::upstream::UpstreamConfig;
use crate::wire::rdata::Ds;
pub use units::{Dur, Size, parse_duration, parse_size};

/// Where the binary looks for its config when none is given.
pub const DEFAULT_PATH: &str = "/etc/dnsink/dnsink.toml";

/// Stands for the default allowed networks in `access.allow`.
pub const PRIVATE: &str = "private";

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{0}")]
    Toml(#[from] toml::de::Error),
    #[error("{key}: {msg}")]
    Invalid { key: String, msg: String },
}

fn invalid(key: impl Into<String>, msg: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        key: key.into(),
        msg: msg.into(),
    }
}

// --- the file as written -----------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawConfig {
    pub server: RawServer,
    pub access: RawAccess,
    pub overrides: RawOverrides,
    pub blocking: RawBlocking,
    pub recursor: RawRecursor,
    pub dnssec: RawDnssec,
    pub cache: RawCache,
    pub tls: RawTls,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawServer {
    pub listen: Option<Vec<String>>,
    pub max_udp_payload: Option<u16>,
    pub udp_max_inflight: Option<usize>,
    pub udp_max_inflight_per_client: Option<usize>,
    pub tcp_idle_timeout: Option<Dur>,
    pub tcp_max_connections: Option<usize>,
    pub tcp_max_connections_per_client: Option<usize>,
    pub tcp_max_inflight_per_connection: Option<usize>,
    pub rate_limit: RawRateLimit,
    pub cookies: RawCookies,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawRateLimit {
    pub rate: Option<f64>,
    pub burst: Option<f64>,
    pub ipv4_prefix: Option<u8>,
    pub ipv6_prefix: Option<u8>,
    pub cookie_multiplier: Option<f64>,
    pub slip: Option<u32>,
    pub max_clients: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawCookies {
    /// 32 hex digits. Share it between instances behind one address;
    /// leave it out for a random secret that rotates by itself.
    pub secret: Option<String>,
    pub rotate_every: Option<Dur>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawAccess {
    pub allow: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawOverrides {
    pub ttl: Option<Dur>,
    /// Pattern → records, in file order (the last tie-break).
    pub names: toml::Table,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawBlocking {
    /// `https://` URLs or absolute paths.
    pub lists: Option<Vec<String>>,
    /// Patterns, as in `overrides.names`.
    pub allow: Option<Vec<String>>,
    pub answer: Option<String>,
    pub refresh: Option<Dur>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawRecursor {
    pub qname_minimisation: Option<bool>,
    pub ipv4: Option<bool>,
    pub ipv6: Option<bool>,
    pub max_upstream_queries: Option<usize>,
    pub max_referrals: Option<usize>,
    pub max_cname_chain: Option<usize>,
    pub max_ns_lookups_per_delegation: Option<usize>,
    pub max_subresolution_depth: Option<usize>,
    pub max_servers_per_zone: Option<usize>,
    pub udp_timeout: Option<Dur>,
    pub tcp_timeout: Option<Dur>,
    pub udp_attempts: Option<usize>,
    pub use_0x20: Option<bool>,
    pub use_cookies: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawDnssec {
    pub validate: Option<bool>,
    pub trust_anchors: Option<Vec<String>>,
    pub max_key_tag_collisions: Option<usize>,
    pub max_rrsigs_per_rrset: Option<usize>,
    pub max_validations: Option<usize>,
    pub max_nsec3_hashes: Option<usize>,
    pub max_nsec3_iterations: Option<u16>,
    pub bogus_nameserver_fallback: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawCache {
    pub memory: Option<Size>,
    pub infra_memory: Option<Size>,
    pub max_ttl: Option<Dur>,
    pub max_negative_ttl: Option<Dur>,
    pub min_ttl: Option<Dur>,
    pub dir: Option<PathBuf>,
    pub disk: Option<Size>,
    pub infra_disk: Option<Size>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RawTls {
    /// PEM certificate chain and private key, shared by all transports.
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub dot: Option<Vec<String>>,
    pub doq: Option<Vec<String>>,
    pub doh: Option<Vec<String>>,
    pub doh3: Option<Vec<String>>,
    pub doh_path: Option<String>,
    pub handshake_timeout: Option<Dur>,
    pub idle_timeout: Option<Dur>,
    pub max_connections: Option<usize>,
    pub max_connections_per_client: Option<usize>,
    pub max_streams_per_connection: Option<usize>,
}

/// Blocking: which lists, and what they may not block.
#[derive(Debug, Clone)]
pub struct Blocking {
    pub lists: update::Settings,
    pub rules: Arc<Rules>,
}

/// The encrypted transports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSettings {
    pub cert: PathBuf,
    pub key: PathBuf,
    /// DNS over TLS (TCP).
    pub dot: Vec<SocketAddr>,
    /// DNS over QUIC (UDP).
    pub doq: Vec<SocketAddr>,
    /// DoH over HTTP/1.1 and HTTP/2 (TCP).
    pub doh: Vec<SocketAddr>,
    /// DoH over HTTP/3 (UDP).
    pub doh3: Vec<SocketAddr>,
    pub doh_config: DohConfig,
    pub limits: EncryptedLimits,
}

// --- the checked result ------------------------------------------------------

/// Where plain DNS is served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listen {
    Addr(SocketAddr),
    /// `*:PORT`: each IPv4 address of this machine by itself.
    EachV4(u16),
}

impl Listen {
    /// The addresses this covers, as a (possibly wildcard) address.
    fn covers(&self) -> SocketAddr {
        match *self {
            Listen::Addr(a) => a,
            Listen::EachV4(port) => (Ipv4Addr::UNSPECIFIED, port).into(),
        }
    }
}

impl fmt::Display for Listen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Listen::Addr(a) => a.fmt(f),
            Listen::EachV4(port) => write!(f, "*:{port}"),
        }
    }
}

/// A validated configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Addresses served over UDP and TCP.
    pub listen: Vec<Listen>,
    pub server: ServerConfig,
    pub udp: UdpConfig,
    pub tcp: TcpConfig,
    /// A fixed cookie secret; `None` means random, rotated every
    /// `cookie_rotation`.
    pub cookie_secret: Option<[u8; 16]>,
    pub cookie_rotation: Duration,
    pub acl: AccessList,
    pub overrides: Arc<OverrideSet>,
    pub blocking: Blocking,
    pub recursor: RecursorConfig,
    /// Disk stores for answers and delegations, if a cache dir is set.
    pub stores: Option<(StoreConfig, StoreConfig)>,
    /// Encrypted transports, if any are configured.
    pub tls: Option<TlsSettings>,
    raw: RawConfig,
}

impl Default for Config {
    fn default() -> Config {
        Config::parse("").expect("the empty config is valid")
    }
}

/// Sections whose changes take effect only after a restart.
const RESTART_ONLY: &[&str] = &["server", "recursor", "dnssec", "cache", "tls"];

impl Config {
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Config::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Config, ConfigError> {
        let raw: RawConfig = toml::from_str(text)?;
        Config::build(raw)
    }

    /// The config as written.
    pub fn raw(&self) -> &RawConfig {
        &self.raw
    }

    /// Settings that differ from `self` in `new` but only apply after a
    /// restart.
    pub fn restart_needed(&self, new: &Config) -> Vec<&'static str> {
        let strip = |s: &RawServer| RawServer {
            rate_limit: RawRateLimit::default(),
            cookies: RawCookies::default(),
            ..s.clone()
        };
        let (a, b) = (&self.raw, &new.raw);
        let changed = [
            strip(&a.server) != strip(&b.server),
            a.recursor != b.recursor,
            a.dnssec != b.dnssec,
            a.cache != b.cache,
            strip_tls(&a.tls) != strip_tls(&b.tls),
        ];
        RESTART_ONLY
            .iter()
            .zip(changed)
            .filter(|(_, c)| *c)
            .map(|(s, _)| *s)
            .collect()
    }

    /// Where the certificate and key are read from, if TLS is served.
    pub fn cert_paths(&self) -> Option<(&Path, &Path)> {
        self.tls
            .as_ref()
            .map(|t| (t.cert.as_path(), t.key.as_path()))
    }

    /// Where downloaded blocklists are kept, if a cache dir is set.
    pub fn lists_dir(&self) -> Option<PathBuf> {
        self.raw.cache.dir.as_ref().map(|d| d.join("lists"))
    }

    /// Take the restart-only settings from `running`: after a reload
    /// they describe what is actually in effect.
    pub(crate) fn keep_restart_only(&mut self, running: &Config) {
        self.listen = running.listen.clone();
        self.server.max_udp_payload = running.server.max_udp_payload;
        self.udp = running.udp.clone();
        self.tcp = running.tcp.clone();
        self.recursor = running.recursor.clone();
        self.stores = running.stores.clone();
        // Listeners stay; the certificate paths may change.
        self.tls = running.tls.clone().map(|t| match &self.tls {
            Some(new) => TlsSettings {
                cert: new.cert.clone(),
                key: new.key.clone(),
                ..t
            },
            None => t,
        });
        let r = &running.raw;
        self.raw.server = RawServer {
            rate_limit: self.raw.server.rate_limit.clone(),
            cookies: self.raw.server.cookies.clone(),
            ..r.server.clone()
        };
        self.raw.recursor = r.recursor.clone();
        self.raw.dnssec = r.dnssec.clone();
        self.raw.cache = r.cache.clone();
        self.raw.tls = RawTls {
            cert: self.raw.tls.cert.clone(),
            key: self.raw.tls.key.clone(),
            ..r.tls.clone()
        };
    }

    fn build(raw: RawConfig) -> Result<Config, ConfigError> {
        let listen = listen_addrs(raw.server.listen.as_deref())?;
        let tls = tls_settings(&raw.tls)?;
        check_listeners(&listen, tls.as_ref())?;
        let server = server_config(&raw.server)?;
        let (udp, tcp) = listener_configs(&raw.server)?;
        let cookie_secret = raw
            .server
            .cookies
            .secret
            .as_deref()
            .map(cookie_secret)
            .transpose()?;
        let cookie_rotation = raw
            .server
            .cookies
            .rotate_every
            .map_or(Duration::from_secs(86_400), |d| d.0);
        if cookie_rotation < Duration::from_secs(60) {
            return Err(invalid(
                "server.cookies.rotate_every",
                "must be at least 1m",
            ));
        }
        let acl = access_list(raw.access.allow.as_deref())?;
        let overrides = Arc::new(overrides(&raw.overrides)?);
        let blocking = blocking(&raw.blocking)?;
        let recursor = recursor_config(&raw)?;
        let stores = store_configs(&raw.cache, &recursor)?;
        Ok(Config {
            listen,
            server,
            udp,
            tcp,
            cookie_secret,
            cookie_rotation,
            acl,
            overrides,
            blocking,
            recursor,
            stores,
            tls,
            raw,
        })
    }
}

fn strip_tls(t: &RawTls) -> RawTls {
    RawTls {
        cert: None,
        key: None,
        ..t.clone()
    }
}

fn parse_addrs(key: &str, list: &[String]) -> Result<Vec<SocketAddr>, ConfigError> {
    list.iter()
        .map(|s| {
            let addr: SocketAddr = s.parse().map_err(|_| {
                invalid(
                    key,
                    format!("`{s}` is not an address:port (IPv6 as [::1]:53)"),
                )
            })?;
            if addr.port() == 0 {
                return Err(invalid(key, format!("`{s}` needs a port")));
            }
            Ok(addr)
        })
        .collect()
}

fn listen_addrs(listen: Option<&[String]>) -> Result<Vec<Listen>, ConfigError> {
    let default = ["*:53".to_string(), "[::]:53".to_string()];
    let mut all = Vec::new();
    for s in listen.unwrap_or(&default) {
        let each = s.strip_prefix("*:").and_then(|p| p.parse().ok());
        all.push(match each {
            Some(port) if port != 0 => Listen::EachV4(port),
            _ => Listen::Addr(parse_addrs("server.listen", std::slice::from_ref(s))?[0]),
        });
    }
    Ok(all)
}

/// No two listeners of one protocol may claim the same address and port
/// (counting a wildcard as every address of its family).
fn check_listeners(listen: &[Listen], tls: Option<&TlsSettings>) -> Result<(), ConfigError> {
    let mut tcp: Vec<(&str, Listen)> = listen.iter().map(|a| ("server.listen", *a)).collect();
    let mut udp = tcp.clone();
    if let Some(t) = tls {
        tcp.extend(t.dot.iter().map(|a| ("tls.dot", Listen::Addr(*a))));
        tcp.extend(t.doh.iter().map(|a| ("tls.doh", Listen::Addr(*a))));
        udp.extend(t.doq.iter().map(|a| ("tls.doq", Listen::Addr(*a))));
        udp.extend(t.doh3.iter().map(|a| ("tls.doh3", Listen::Addr(*a))));
    }
    if tcp.len() + udp.len() == 0 {
        return Err(invalid("server.listen", "no addresses to listen on"));
    }
    for (proto, list) in [("TCP", &tcp), ("UDP", &udp)] {
        for (i, (key, listen)) in list.iter().enumerate() {
            for (other_key, other_listen) in &list[..i] {
                let (addr, other) = (listen.covers(), other_listen.covers());
                let same_family = other.is_ipv4() == addr.is_ipv4();
                let overlap = other == addr
                    || (same_family
                        && other.port() == addr.port()
                        && (other.ip().is_unspecified() || addr.ip().is_unspecified()));
                if overlap {
                    return Err(invalid(
                        *key,
                        format!(
                            "`{listen}` conflicts with `{other_listen}` in {other_key} ({proto})"
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn tls_settings(raw: &RawTls) -> Result<Option<TlsSettings>, ConfigError> {
    let list = |key: &str, v: &Option<Vec<String>>| parse_addrs(key, v.as_deref().unwrap_or(&[]));
    let dot = list("tls.dot", &raw.dot)?;
    let doq = list("tls.doq", &raw.doq)?;
    let doh = list("tls.doh", &raw.doh)?;
    let doh3 = list("tls.doh3", &raw.doh3)?;
    let listeners = !(dot.is_empty() && doq.is_empty() && doh.is_empty() && doh3.is_empty());
    let (cert, key) = match (&raw.cert, &raw.key) {
        (Some(c), Some(k)) => (c.clone(), k.clone()),
        (None, None) if !listeners => return Ok(None),
        (None, None) => {
            return Err(invalid(
                "tls",
                "the encrypted listeners need tls.cert and tls.key",
            ));
        }
        (Some(_), None) => return Err(invalid("tls.key", "missing (tls.cert is set)")),
        (None, Some(_)) => return Err(invalid("tls.cert", "missing (tls.key is set)")),
    };
    let path = raw
        .doh_path
        .clone()
        .unwrap_or_else(|| DohConfig::default().path);
    if !path.starts_with('/') || path.contains(['?', '#']) || path.contains(char::is_whitespace) {
        return Err(invalid("tls.doh_path", "must be a path starting with `/`"));
    }
    let alt_svc = (!doh.is_empty())
        .then(|| doh3.first())
        .flatten()
        .map(|a| format!("h3=\":{}\"; ma=86400", a.port()));
    let d = EncryptedLimits::default();
    let limits = EncryptedLimits {
        handshake_timeout: raw.handshake_timeout.map_or(d.handshake_timeout, |t| t.0),
        idle_timeout: raw.idle_timeout.map_or(d.idle_timeout, |t| t.0),
        max_connections: positive(
            "tls.max_connections",
            raw.max_connections.unwrap_or(d.max_connections),
        )?,
        max_connections_per_client: positive(
            "tls.max_connections_per_client",
            raw.max_connections_per_client
                .unwrap_or(d.max_connections_per_client),
        )?,
        max_streams_per_connection: positive(
            "tls.max_streams_per_connection",
            raw.max_streams_per_connection
                .unwrap_or(d.max_streams_per_connection),
        )?,
        ..d
    };
    if limits.handshake_timeout.is_zero() || limits.idle_timeout.is_zero() {
        return Err(invalid(
            "tls.handshake_timeout/idle_timeout",
            "must be positive",
        ));
    }
    Ok(Some(TlsSettings {
        cert,
        key,
        dot,
        doq,
        doh,
        doh3,
        doh_config: DohConfig { path, alt_svc },
        limits,
    }))
}

fn server_config(raw: &RawServer) -> Result<ServerConfig, ConfigError> {
    let d = ServerConfig::default();
    let max_udp_payload = raw.max_udp_payload.unwrap_or(d.max_udp_payload);
    if !(512..=4096).contains(&max_udp_payload) {
        return Err(invalid(
            "server.max_udp_payload",
            "must be between 512 and 4096",
        ));
    }
    let r = &raw.rate_limit;
    let dr = RateLimitConfig::default();
    let rate_limit = RateLimitConfig {
        rate: r.rate.unwrap_or(dr.rate),
        burst: r.burst.unwrap_or(dr.burst),
        ipv4_prefix: r.ipv4_prefix.unwrap_or(dr.ipv4_prefix),
        ipv6_prefix: r.ipv6_prefix.unwrap_or(dr.ipv6_prefix),
        cookie_multiplier: r.cookie_multiplier.unwrap_or(dr.cookie_multiplier),
        slip: r.slip.unwrap_or(dr.slip),
        max_entries: r.max_clients.unwrap_or(dr.max_entries),
    };
    let key = |k: &str| format!("server.rate_limit.{k}");
    if !(rate_limit.rate > 0.0 && rate_limit.rate.is_finite()) {
        return Err(invalid(key("rate"), "must be a positive number"));
    }
    if !(rate_limit.burst >= 1.0 && rate_limit.burst.is_finite()) {
        return Err(invalid(key("burst"), "must be at least 1"));
    }
    if !(rate_limit.cookie_multiplier >= 1.0 && rate_limit.cookie_multiplier.is_finite()) {
        return Err(invalid(key("cookie_multiplier"), "must be at least 1"));
    }
    if rate_limit.ipv4_prefix > 32 {
        return Err(invalid(key("ipv4_prefix"), "must be at most 32"));
    }
    if rate_limit.ipv6_prefix > 128 {
        return Err(invalid(key("ipv6_prefix"), "must be at most 128"));
    }
    positive(&key("max_clients"), rate_limit.max_entries)?;
    Ok(ServerConfig {
        max_udp_payload,
        rate_limit,
    })
}

fn positive(key: &str, n: usize) -> Result<usize, ConfigError> {
    if n == 0 {
        return Err(invalid(key, "must be at least 1"));
    }
    Ok(n)
}

fn listener_configs(raw: &RawServer) -> Result<(UdpConfig, TcpConfig), ConfigError> {
    let du = UdpConfig::default();
    let dt = TcpConfig::default();
    let udp = UdpConfig {
        max_inflight: positive(
            "server.udp_max_inflight",
            raw.udp_max_inflight.unwrap_or(du.max_inflight),
        )?,
        max_inflight_per_client: positive(
            "server.udp_max_inflight_per_client",
            raw.udp_max_inflight_per_client
                .unwrap_or(du.max_inflight_per_client),
        )?,
    };
    let tcp = TcpConfig {
        idle_timeout: raw.tcp_idle_timeout.map_or(dt.idle_timeout, |d| d.0),
        max_connections: positive(
            "server.tcp_max_connections",
            raw.tcp_max_connections.unwrap_or(dt.max_connections),
        )?,
        max_connections_per_client: positive(
            "server.tcp_max_connections_per_client",
            raw.tcp_max_connections_per_client
                .unwrap_or(dt.max_connections_per_client),
        )?,
        max_inflight_per_connection: positive(
            "server.tcp_max_inflight_per_connection",
            raw.tcp_max_inflight_per_connection
                .unwrap_or(dt.max_inflight_per_connection),
        )?,
    };
    if tcp.idle_timeout.is_zero() {
        return Err(invalid("server.tcp_idle_timeout", "must be positive"));
    }
    Ok((udp, tcp))
}

fn cookie_secret(s: &str) -> Result<[u8; 16], ConfigError> {
    hex_decode(s)
        .and_then(|b| <[u8; 16]>::try_from(b).ok())
        .ok_or_else(|| invalid("server.cookies.secret", "must be 32 hex digits (16 bytes)"))
}

fn access_list(allow: Option<&[String]>) -> Result<AccessList, ConfigError> {
    let key = "access.allow";
    let Some(allow) = allow else {
        return Ok(AccessList::default());
    };
    if allow.is_empty() {
        return Err(invalid(
            key,
            format!(
                "is empty, so every client would be refused (use \"{PRIVATE}\" for the default networks)"
            ),
        ));
    }
    let mut nets: Vec<Cidr> = Vec::new();
    for s in allow {
        if s == PRIVATE {
            nets.extend(
                DEFAULT_ALLOW
                    .iter()
                    .map(|d| d.parse::<Cidr>().expect("valid default")),
            );
            continue;
        }
        let cidr: Cidr = s.parse().map_err(|e| invalid(key, format!("{e}")))?;
        nets.push(cidr);
    }
    let everything = nets.iter().any(|c| c.prefix() == 0);
    if everything {
        tracing::warn!(
            "access.allow contains a /0: dnsink is an open resolver for that address family"
        );
    }
    Ok(AccessList::new(nets))
}

fn ttl_secs(key: &str, d: Duration) -> Result<u32, ConfigError> {
    u32::try_from(d.as_secs()).map_err(|_| invalid(key, "too large"))
}

fn overrides(raw: &RawOverrides) -> Result<OverrideSet, ConfigError> {
    let default_ttl = match raw.ttl {
        Some(d) => ttl_secs("overrides.ttl", d.0)?,
        None => crate::overrides::DEFAULT_TTL,
    };
    let mut list = Vec::with_capacity(raw.names.len());
    for (pattern, value) in &raw.names {
        let key = format!("overrides.names.\"{pattern}\"");
        let parsed: Pattern = pattern
            .parse()
            .map_err(|e| invalid(&key, format!("invalid pattern: {e}")))?;
        let (records, ttl) = match value {
            toml::Value::Table(t) => {
                for k in t.keys() {
                    if k != "records" && k != "ttl" {
                        return Err(invalid(
                            &key,
                            format!("unknown key `{k}` (expected records, ttl)"),
                        ));
                    }
                }
                let records = t
                    .get("records")
                    .ok_or_else(|| invalid(&key, "missing `records`"))?;
                let ttl = match t.get("ttl") {
                    None => None,
                    Some(v) => {
                        let d: Dur = v.clone().try_into().map_err(|e: toml::de::Error| {
                            invalid(format!("{key}.ttl"), e.message().to_string())
                        })?;
                        Some(ttl_secs(&key, d.0)?)
                    }
                };
                (records, ttl)
            }
            v => (v, None),
        };
        let texts: Vec<&str> = match records {
            toml::Value::String(s) => vec![s.as_str()],
            toml::Value::Array(a) => a
                .iter()
                .map(|v| {
                    v.as_str()
                        .ok_or_else(|| invalid(&key, "records must be strings"))
                })
                .collect::<Result<_, _>>()?,
            _ => {
                return Err(invalid(
                    &key,
                    "expected a record, a list of records, or a table",
                ));
            }
        };
        let action = if let [t] = texts.as_slice()
            && t.eq_ignore_ascii_case("nxdomain")
        {
            Action::Nxdomain
        } else {
            let rdatas = texts
                .iter()
                .map(|t| parse_rdata(t).map_err(|e| invalid(&key, e.to_string())))
                .collect::<Result<Vec<_>, _>>()?;
            Action::Records(rdatas)
        };
        list.push(Override {
            pattern: parsed,
            action,
            ttl,
        });
    }
    OverrideSet::new(list, default_ttl).map_err(|e| invalid("overrides.names", e.to_string()))
}

fn blocking(raw: &RawBlocking) -> Result<Blocking, ConfigError> {
    let d = update::Settings::default();
    let mut sources: Vec<Source> = Vec::new();
    for s in raw.lists.iter().flatten() {
        let source = s
            .parse()
            .map_err(|e| invalid("blocking.lists", format!("`{s}`: {e}")))?;
        if sources.contains(&source) {
            return Err(invalid("blocking.lists", format!("`{s}` is listed twice")));
        }
        sources.push(source);
    }
    let allow = raw
        .allow
        .iter()
        .flatten()
        .map(|p| {
            p.parse::<Pattern>()
                .map_err(|e| invalid("blocking.allow", format!("`{p}`: {e}")))
        })
        .collect::<Result<_, _>>()?;
    let answer = match raw.answer.as_deref() {
        None => BlockAnswer::default(),
        Some("null") => BlockAnswer::Null,
        Some("nxdomain") => BlockAnswer::Nxdomain,
        Some(_) => {
            return Err(invalid(
                "blocking.answer",
                "must be \"null\" or \"nxdomain\"",
            ));
        }
    };
    let refresh = raw.refresh.map_or(d.refresh, |r| r.0);
    // List servers ban clients that ask too often.
    if refresh < Duration::from_secs(3600) {
        return Err(invalid("blocking.refresh", "must be at least 1h"));
    }
    Ok(Blocking {
        lists: update::Settings { sources, refresh },
        rules: Arc::new(Rules::new(allow, answer)),
    })
}

/// A root trust anchor: `[. [ttl] [IN] DS] tag algorithm digest-type hex`.
pub fn parse_trust_anchor(s: &str) -> Result<Ds, String> {
    let mut f: Vec<&str> = s.split_whitespace().collect();
    if let Some(pos) = f.iter().position(|t| t.eq_ignore_ascii_case("DS")) {
        let prefix = &f[..pos];
        match prefix.first() {
            Some(&".") => {}
            Some(owner) => return Err(format!("only root anchors are supported, not `{owner}`")),
            None => return Err("missing owner before DS".into()),
        }
        let rest_ok = prefix[1..]
            .iter()
            .all(|t| t.eq_ignore_ascii_case("IN") || t.parse::<u32>().is_ok());
        if !rest_ok {
            return Err("expected `. [ttl] [IN] DS ...`".into());
        }
        f.drain(..=pos);
    }
    let [tag, alg, digest_type, hex @ ..] = f.as_slice() else {
        return Err("expected `key-tag algorithm digest-type digest`".into());
    };
    let num = |t: &str, what: &str| t.parse::<u16>().map_err(|_| format!("bad {what} `{t}`"));
    let digest = hex_decode(&hex.concat()).ok_or("digest is not hex")?;
    if digest.is_empty() {
        return Err("missing digest".into());
    }
    Ok(Ds {
        key_tag: num(tag, "key tag")?,
        algorithm: u8::try_from(num(alg, "algorithm")?).map_err(|_| "bad algorithm")?,
        digest_type: u8::try_from(num(digest_type, "digest type")?)
            .map_err(|_| "bad digest type")?,
        digest: digest.into(),
    })
}

fn recursor_config(raw: &RawConfig) -> Result<RecursorConfig, ConfigError> {
    let d = RecursorConfig::default();
    let r = &raw.recursor;
    let dl = Limits::default();
    let lim = |k: &str, v: Option<usize>, def: usize| {
        positive(&format!("recursor.{k}"), v.unwrap_or(def))
    };
    let limits = Limits {
        max_upstream_queries: lim(
            "max_upstream_queries",
            r.max_upstream_queries,
            dl.max_upstream_queries,
        )?,
        max_referrals: lim("max_referrals", r.max_referrals, dl.max_referrals)?,
        max_cname_chain: lim("max_cname_chain", r.max_cname_chain, dl.max_cname_chain)?,
        max_ns_lookups_per_delegation: lim(
            "max_ns_lookups_per_delegation",
            r.max_ns_lookups_per_delegation,
            dl.max_ns_lookups_per_delegation,
        )?,
        max_subresolution_depth: lim(
            "max_subresolution_depth",
            r.max_subresolution_depth,
            dl.max_subresolution_depth,
        )?,
        max_servers_per_zone: lim(
            "max_servers_per_zone",
            r.max_servers_per_zone,
            dl.max_servers_per_zone,
        )?,
        ..dl
    };
    let du = UpstreamConfig::default();
    let upstream = UpstreamConfig {
        udp_timeout: r.udp_timeout.map_or(du.udp_timeout, |d| d.0),
        tcp_timeout: r.tcp_timeout.map_or(du.tcp_timeout, |d| d.0),
        udp_attempts: lim("udp_attempts", r.udp_attempts, du.udp_attempts)?,
        use_0x20: r.use_0x20.unwrap_or(du.use_0x20),
        use_cookies: r.use_cookies.unwrap_or(du.use_cookies),
        ..du
    };
    if upstream.udp_timeout.is_zero() || upstream.tcp_timeout.is_zero() {
        return Err(invalid(
            "recursor.udp_timeout/tcp_timeout",
            "must be positive",
        ));
    }
    let ipv4 = r.ipv4.unwrap_or(d.ipv4);
    let ipv6 = r.ipv6.unwrap_or(d.ipv6);
    if !ipv4 && !ipv6 {
        return Err(invalid("recursor", "ipv4 and ipv6 can't both be off"));
    }

    let s = &raw.dnssec;
    let trust_anchors = if s.validate.unwrap_or(true) {
        match &s.trust_anchors {
            None => root_trust_anchors(),
            Some(list) if list.is_empty() => {
                return Err(invalid(
                    "dnssec.trust_anchors",
                    "is empty; set dnssec.validate = false to turn validation off",
                ));
            }
            Some(list) => list
                .iter()
                .map(|a| {
                    parse_trust_anchor(a)
                        .map_err(|e| invalid("dnssec.trust_anchors", format!("`{a}`: {e}")))
                })
                .collect::<Result<_, _>>()?,
        }
    } else {
        Vec::new()
    };
    let dd = DnssecLimits::default();
    let dlim =
        |k: &str, v: Option<usize>, def: usize| positive(&format!("dnssec.{k}"), v.unwrap_or(def));
    let dnssec_limits = DnssecLimits {
        max_key_tag_collisions: dlim(
            "max_key_tag_collisions",
            s.max_key_tag_collisions,
            dd.max_key_tag_collisions,
        )?,
        max_rrsigs_per_rrset: dlim(
            "max_rrsigs_per_rrset",
            s.max_rrsigs_per_rrset,
            dd.max_rrsigs_per_rrset,
        )?,
        max_validations: dlim("max_validations", s.max_validations, dd.max_validations)?,
        max_nsec3_hashes: dlim("max_nsec3_hashes", s.max_nsec3_hashes, dd.max_nsec3_hashes)?,
        max_nsec3_iterations: s.max_nsec3_iterations.unwrap_or(dd.max_nsec3_iterations),
    };

    let c = &raw.cache;
    let mut cache = d.cache.clone();
    let mut infra_cache = d.infra_cache.clone();
    let mem = |k: &str, v: Option<Size>, def: usize| -> Result<usize, ConfigError> {
        let bytes = v.map_or(def as u64, |s| s.0);
        if bytes < 64 << 10 {
            return Err(invalid(format!("cache.{k}"), "must be at least 64KiB"));
        }
        usize::try_from(bytes).map_err(|_| invalid(format!("cache.{k}"), "too large"))
    };
    cache.max_bytes = mem("memory", c.memory, cache.max_bytes)?;
    infra_cache.max_bytes = mem("infra_memory", c.infra_memory, infra_cache.max_bytes)?;
    if let Some(t) = c.max_ttl {
        cache.max_ttl = ttl_secs("cache.max_ttl", t.0)?;
    }
    if let Some(t) = c.max_negative_ttl {
        cache.max_negative_ttl = ttl_secs("cache.max_negative_ttl", t.0)?;
    }
    if let Some(t) = c.min_ttl {
        cache.min_ttl = ttl_secs("cache.min_ttl", t.0)?;
    }
    if cache.min_ttl > cache.max_ttl {
        return Err(invalid("cache.min_ttl", "is larger than cache.max_ttl"));
    }
    infra_cache.max_ttl = infra_cache.max_ttl.max(cache.max_ttl);

    Ok(RecursorConfig {
        limits,
        qname_minimisation: r.qname_minimisation.unwrap_or(d.qname_minimisation),
        ipv4,
        ipv6,
        cache,
        infra_cache,
        upstream,
        trust_anchors,
        dnssec_limits,
        bogus_nameserver_fallback: s
            .bogus_nameserver_fallback
            .unwrap_or(d.bogus_nameserver_fallback),
        ..d
    })
}

/// A tag naming the validation setup the answers on disk were checked
/// under. A store written under other anchors is discarded on open.
fn validation_tag(anchors: &[Ds]) -> String {
    let mut parts: Vec<String> = anchors
        .iter()
        .map(|d| {
            let hex: String = d.digest.iter().map(|b| format!("{b:02x}")).collect();
            format!("{} {} {} {hex}", d.key_tag, d.algorithm, d.digest_type)
        })
        .collect();
    parts.sort();
    if parts.is_empty() {
        "validation off".into()
    } else {
        format!("anchors: {}", parts.join(", "))
    }
}

fn store_configs(
    raw: &RawCache,
    recursor: &RecursorConfig,
) -> Result<Option<(StoreConfig, StoreConfig)>, ConfigError> {
    let Some(dir) = &raw.dir else {
        if raw.disk.is_some() || raw.infra_disk.is_some() {
            return Err(invalid("cache.disk", "needs cache.dir"));
        }
        return Ok(None);
    };
    let store =
        |sub: &str, key: &str, size: Option<Size>, def: u64| -> Result<StoreConfig, ConfigError> {
            let max_bytes = size.map_or(def, |s| s.0);
            if max_bytes < 1 << 20 {
                return Err(invalid(format!("cache.{key}"), "must be at least 1MiB"));
            }
            let base = StoreConfig::new(dir.join(sub));
            Ok(StoreConfig {
                max_bytes,
                segment_bytes: base.segment_bytes.min(max_bytes / 8).max(64 << 10),
                ..base
            })
        };
    let mut answers = store("answers", "disk", raw.disk, 64 << 20)?;
    answers.tag = Some(validation_tag(&recursor.trust_anchors));
    let infra = store("infra", "infra_disk", raw.infra_disk, 16 << 20)?;
    Ok(Some((answers, infra)))
}

/// Whether binding `addr` failed only because IPv6 isn't available on
/// this host (then the default `[::]` listener is skipped, not fatal).
pub fn family_unavailable(addr: &SocketAddr, err: &std::io::Error) -> bool {
    const EAFNOSUPPORT: i32 = 97;
    addr.ip().is_unspecified()
        && matches!(addr.ip(), IpAddr::V6(_))
        && (matches!(
            err.kind(),
            std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
        ) || err.raw_os_error() == Some(EAFNOSUPPORT))
}
