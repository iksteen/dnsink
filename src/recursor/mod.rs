//! Iterative resolution from the root, hardened against hostile
//! authoritative servers.
//!
//! Every client query gets a [`Limits`]-bounded budget shared by all the
//! work it causes: upstream queries, referrals, CNAME hops and nested
//! resolutions of nameserver addresses. Responses are only trusted for
//! names inside the sending server's zone (see [`classify`]). Delegations
//! and glue live in a separate infrastructure cache, so referral data is
//! never served to clients as an answer.

mod classify;
#[cfg(test)]
mod dnssec_tests;
mod hints;
mod special;
#[cfg(test)]
mod tests;
mod validate;

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::RngExt;
use tokio::sync::broadcast;

pub use classify::{Classified, Referral, Step, classify};
pub use hints::root_hints;

use crate::cache::{Cache, CacheConfig, Validation};
use crate::clock::SharedClock;
use crate::dnssec::{Budget, DnssecLimits, Ede, root_trust_anchors};
use crate::server::{ExtendedError, Resolution, ResolveOptions, Resolver};
use crate::store::Store;
use crate::sync::MutexExt;
use crate::upstream::net::Network;
use crate::upstream::{QueryOptions, UpstreamClient, UpstreamConfig, UpstreamError};
use crate::wire::rdata::Ds;
use crate::wire::{Class, Name, Question, RData, RType, Rcode, Record};

/// Work limits per client query. All of it together, including nested
/// resolutions, must fit; otherwise the client gets SERVFAIL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Upstream queries in total.
    pub max_upstream_queries: usize,
    /// Referrals followed while resolving one name.
    pub max_referrals: usize,
    /// CNAME/DNAME records in one answer chain.
    pub max_cname_chain: usize,
    /// NS names without glue resolved for one delegation (NXNSAttack).
    pub max_ns_lookups_per_delegation: usize,
    /// Nesting of nameserver address resolutions.
    pub max_subresolution_depth: usize,
    /// Servers tried for one step before giving up on the zone.
    pub max_servers_per_zone: usize,
    /// QNAME minimisation steps before sending the full name (RFC 9156).
    pub max_minimise_steps: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_upstream_queries: 96,
            max_referrals: 24,
            max_cname_chain: 12,
            max_ns_lookups_per_delegation: 4,
            max_subresolution_depth: 4,
            max_servers_per_zone: 6,
            max_minimise_steps: 10,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RecursorConfig {
    pub limits: Limits,
    pub root_hints: Vec<(Name, IpAddr)>,
    /// Port authoritative servers listen on (53; tests may change it).
    pub port: u16,
    pub qname_minimisation: bool,
    pub ipv4: bool,
    pub ipv6: bool,
    pub cache: CacheConfig,
    /// Delegations and glue.
    pub infra_cache: CacheConfig,
    pub upstream: UpstreamConfig,
    /// DS records anchoring DNSSEC validation at the root. Empty turns
    /// validation off.
    pub trust_anchors: Vec<Ds>,
    pub dnssec_limits: DnssecLimits,
    /// Use nameserver addresses that fail validation, once every other
    /// address and NS name of the zone is exhausted. Off: a zone whose
    /// nameservers' own zone has broken signatures fails to resolve.
    pub bogus_nameserver_fallback: bool,
}

impl Default for RecursorConfig {
    fn default() -> RecursorConfig {
        RecursorConfig {
            limits: Limits::default(),
            root_hints: root_hints(),
            port: 53,
            qname_minimisation: true,
            ipv4: true,
            ipv6: true,
            cache: CacheConfig::default(),
            infra_cache: CacheConfig {
                max_bytes: 8 << 20,
                ..CacheConfig::default()
            },
            upstream: UpstreamConfig::default(),
            trust_anchors: root_trust_anchors(),
            dnssec_limits: DnssecLimits::default(),
            bogus_nameserver_fallback: false,
        }
    }
}

/// Why a resolution failed (all become SERVFAIL for the client).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fail {
    Budget,
    TooManyReferrals,
    ChainTooLong,
    Loop,
    /// The resolution depends on itself (circular glue).
    Cycle,
    TooDeep,
    /// No server for the zone gave a usable answer.
    NoServers,
}

/// Per-client-query state threaded through all nested work.
struct Ctx {
    queries_left: usize,
    depth: usize,
    /// (name, type) pairs currently being resolved, for cycle detection.
    stack: Vec<(Name, RType)>,
    /// DNSSEC validation work left.
    budget: Budget,
    /// Stop following a chain once it is bogus (the client didn't set CD).
    stop_on_bogus: bool,
}

/// Where to send queries for a zone.
#[derive(Debug, Clone)]
struct Delegation {
    zone: Name,
    ns: Vec<Name>,
    addrs: Vec<(Name, IpAddr)>,
}

impl Delegation {
    fn has_addrs(&self, ns: &Name) -> bool {
        self.addrs.iter().any(|(n, _)| n == ns)
    }
}

/// The next glueless NS name of `deleg` to resolve, within the lookup cap.
/// Names inside the zone itself can't be resolved without the zone
/// (circular), so only out-of-zone names qualify, and no public nameserver
/// has a special name (`localhost` would even point at this machine).
fn next_ns_lookup(deleg: &Delegation, looked_up: &[Name], limits: &Limits) -> Option<Name> {
    if looked_up.len() >= limits.max_ns_lookups_per_delegation {
        return None;
    }
    deleg
        .ns
        .iter()
        .find(|n| {
            !looked_up.contains(n)
                && !deleg.has_addrs(n)
                && !n.is_subdomain_of(&deleg.zone)
                && !special::is_special(n)
        })
        .cloned()
}

type FlightKey = (Name, RType, bool, bool);

/// Consecutive failures in one address family after which its unknown
/// servers rank behind known ones (a broken IPv6 route, for example).
const FAMILY_FAILURE_THRESHOLD: u32 = 3;
/// Other servers of a zone asked after an answer fails validation.
const MAX_BOGUS_RETRIES: usize = 2;

fn family(ip: &IpAddr) -> usize {
    usize::from(ip.is_ipv6())
}

pub struct Recursor<N> {
    cfg: RecursorConfig,
    upstream: UpstreamClient<N>,
    cache: Cache,
    infra: Cache,
    inflight: Mutex<HashMap<FlightKey, broadcast::Sender<Resolution>>>,
    /// Consecutive upstream failures per address family (IPv4, IPv6).
    family_failures: [AtomicU32; 2],
    /// Whether the family has ever produced an answer.
    family_works: [AtomicBool; 2],
    clock: SharedClock,
    /// Signature verifications performed, in total.
    signature_checks: AtomicU64,
}

type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Removes an in-flight entry even if the leading resolution is cancelled,
/// so waiters fall back to resolving themselves instead of hanging.
struct FlightGuard<'a> {
    map: &'a Mutex<HashMap<FlightKey, broadcast::Sender<Resolution>>>,
    key: Option<FlightKey>,
}

impl FlightGuard<'_> {
    fn finish(mut self, res: &Resolution) {
        if let Some(key) = self.key.take()
            && let Some(tx) = self.map.locked().remove(&key)
        {
            let _ = tx.send(res.clone());
        }
    }
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            self.map.locked().remove(&key);
        }
    }
}

fn is_dnssec_type(t: RType) -> bool {
    matches!(
        t,
        RType::RRSIG | RType::NSEC | RType::NSEC3 | RType::DS | RType::DNSKEY
    )
}

fn has_soa(records: &[Record]) -> bool {
    records.iter().any(|r| r.rtype() == RType::SOA)
}

/// Where a cached CNAME chain for `name` stops without data, if it does.
fn chain_end(name: &Name, qtype: RType, answers: &[Record]) -> Option<Name> {
    if answers.is_empty() || qtype == RType::CNAME {
        return None;
    }
    let mut cur = name.clone();
    for _ in 0..=answers.len() {
        if answers.iter().any(|r| r.name == cur && r.rtype() == qtype) {
            return None;
        }
        match answers.iter().find_map(|r| match &r.rdata {
            RData::Cname(t) if r.name == cur => Some(t.clone()),
            _ => None,
        }) {
            Some(t) => cur = t,
            None => break,
        }
    }
    (cur != *name).then_some(cur)
}

impl<N: Network> Recursor<N> {
    pub fn new(cfg: RecursorConfig, net: N, clock: SharedClock) -> Recursor<N> {
        Recursor {
            upstream: UpstreamClient::new(net, cfg.upstream.clone()),
            cache: Cache::new(cfg.cache.clone(), clock.clone()),
            infra: Cache::new(cfg.infra_cache.clone(), clock.clone()),
            inflight: Mutex::new(HashMap::new()),
            family_failures: [AtomicU32::new(0), AtomicU32::new(0)],
            family_works: [AtomicBool::new(false), AtomicBool::new(false)],
            clock,
            signature_checks: AtomicU64::new(0),
            cfg,
        }
    }

    /// A recursor whose answer and infra caches write behind to disk
    /// stores (and read back from them, see [`Recursor::warm_caches`]).
    pub fn with_stores(
        cfg: RecursorConfig,
        net: N,
        clock: SharedClock,
        answers: Arc<Store>,
        infra: Arc<Store>,
    ) -> Recursor<N> {
        let mut cache = Cache::with_store(cfg.cache.clone(), clock.clone(), answers);
        // Delegations are never validated; answers are when validating.
        cache.require_validation_from_store(!cfg.trust_anchors.is_empty());
        Recursor {
            cache,
            infra: Cache::with_store(cfg.infra_cache.clone(), clock.clone(), infra),
            ..Recursor::new(cfg, net, clock)
        }
    }

    /// Load both caches from their disk stores. Blocking: run it on the
    /// blocking pool (or before serving).
    pub fn warm_caches(&self) -> (usize, usize) {
        (self.cache.warm_from_store(), self.infra.warm_from_store())
    }

    pub fn cache(&self) -> &Cache {
        &self.cache
    }

    pub fn infra_cache(&self) -> &Cache {
        &self.infra
    }

    /// DNSSEC signature verifications performed so far.
    pub fn signature_checks(&self) -> u64 {
        self.signature_checks.load(Ordering::Relaxed)
    }

    fn family_ok(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.cfg.ipv4,
            IpAddr::V6(_) => self.cfg.ipv6,
        }
    }

    /// Ask the root for its own NS set and replace the hints with it.
    pub async fn prime(&self) -> bool {
        let root = Name::root();
        let q = Question {
            name: root.clone(),
            qtype: RType::NS,
            qclass: Class::IN,
        };
        let hints: Vec<IpAddr> = self
            .cfg
            .root_hints
            .iter()
            .map(|(_, ip)| *ip)
            .filter(|ip| self.family_ok(ip))
            .collect();
        let n = hints.len().min(self.cfg.limits.max_servers_per_zone);
        for (i, ip) in hints.into_iter().take(n).enumerate() {
            let addr = SocketAddr::new(ip, self.cfg.port);
            let opts = QueryOptions {
                dnssec_ok: true,
                single_attempt: i + 1 < n,
            };
            let result = self.upstream.query(addr, &q, opts).await;
            self.record_family(&ip, result.is_ok());
            let Ok(resp) = result else {
                continue;
            };
            let msg = resp.message;
            let ns: Vec<Record> = msg
                .answers
                .iter()
                .filter(|r| r.rtype() == RType::NS && r.name.is_root())
                .cloned()
                .collect();
            if ns.is_empty() {
                self.upstream.penalize(addr);
                continue;
            }
            let targets: Vec<Name> = ns
                .iter()
                .filter_map(|r| match &r.rdata {
                    RData::Ns(t) => Some(t.clone()),
                    _ => None,
                })
                .collect();
            let glue: Vec<Record> = msg
                .additionals
                .iter()
                .filter(|r| {
                    matches!(r.rtype(), RType::A | RType::AAAA) && targets.contains(&r.name)
                })
                .cloned()
                .collect();
            self.store_referral(&Referral {
                zone: root,
                ns,
                glue,
            });
            tracing::info!("primed root with {} servers", targets.len());
            return true;
        }
        tracing::warn!("root priming failed, using built-in hints");
        false
    }

    fn store_referral(&self, r: &Referral) {
        self.infra.insert(
            &r.zone,
            RType::NS,
            Class::IN,
            Rcode::NOERROR,
            [&r.ns, &[], &r.glue],
            Validation::Indeterminate,
        );
        let mut by_key: HashMap<(Name, RType), Vec<Record>> = HashMap::new();
        for g in &r.glue {
            by_key
                .entry((g.name.clone(), g.rtype()))
                .or_default()
                .push(g.clone());
        }
        for ((name, rtype), recs) in by_key {
            self.infra.insert(
                &name,
                rtype,
                Class::IN,
                Rcode::NOERROR,
                [&recs, &[], &[]],
                Validation::Indeterminate,
            );
        }
    }

    /// Known addresses of a nameserver: authoritative answers first, then glue.
    fn addresses_of(&self, ns: &Name) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for rtype in [RType::A, RType::AAAA] {
            for cache in [&self.cache, &self.infra] {
                if let Some(d) = cache.lookup(ns, rtype, Class::IN, false) {
                    for r in d.answers {
                        match r.rdata {
                            RData::A(a) => out.push(IpAddr::V4(a)),
                            RData::Aaaa(a) => out.push(IpAddr::V6(a)),
                            _ => {}
                        }
                    }
                }
            }
        }
        out.retain(|ip| self.family_ok(ip));
        out.dedup();
        out
    }

    fn delegation_from(&self, zone: Name, ns_records: &[Record]) -> Delegation {
        let ns: Vec<Name> = ns_records
            .iter()
            .filter_map(|r| match &r.rdata {
                RData::Ns(t) => Some(t.clone()),
                _ => None,
            })
            .collect();
        let addrs = ns
            .iter()
            .flat_map(|n| {
                self.addresses_of(n)
                    .into_iter()
                    .map(move |ip| (n.clone(), ip))
            })
            .collect();
        Delegation { zone, ns, addrs }
    }

    fn root_delegation(&self) -> Delegation {
        let root = Name::root();
        if let Some(d) = self.infra.lookup(&root, RType::NS, Class::IN, false) {
            let deleg = self.delegation_from(root.clone(), &d.answers);
            if !deleg.addrs.is_empty() {
                return deleg;
            }
        }
        let mut ns = Vec::new();
        let mut addrs = Vec::new();
        for (name, ip) in &self.cfg.root_hints {
            if !ns.contains(name) {
                ns.push(name.clone());
            }
            if self.family_ok(ip) {
                addrs.push((name.clone(), *ip));
            }
        }
        Delegation {
            zone: root,
            ns,
            addrs,
        }
    }

    /// The deepest known delegation enclosing `name`.
    fn find_delegation(&self, name: &Name) -> Delegation {
        for k in (1..=name.label_count()).rev() {
            let zone = name.suffix(k).expect("k <= label count");
            if let Some(d) = self.infra.lookup(&zone, RType::NS, Class::IN, false) {
                return self.delegation_from(zone, &d.answers);
            }
        }
        self.root_delegation()
    }

    fn record_family(&self, ip: &IpAddr, ok: bool) {
        let counter = &self.family_failures[family(ip)];
        if ok {
            self.family_works[family(ip)].store(true, Ordering::Relaxed);
            counter.store(0, Ordering::Relaxed);
        } else {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Assumed RTT of a server never queried: zero in an address family
    /// that works, a timeout in one that keeps failing or has never
    /// answered (so a broken IPv6 route costs little).
    fn unknown_rtt(&self, ip: &IpAddr) -> Duration {
        let f = family(ip);
        let works = self.family_works[f].load(Ordering::Relaxed);
        let failing = self.family_failures[f].load(Ordering::Relaxed) >= FAMILY_FAILURE_THRESHOLD;
        if works && !failing {
            Duration::ZERO
        } else {
            self.cfg.upstream.udp_timeout
        }
    }

    /// Choose the next server: lowest smoothed RTT, untried ones first
    /// (see [`Self::unknown_rtt`]), random among equals.
    fn pick_server(&self, deleg: &Delegation, tried: &[IpAddr]) -> Option<IpAddr> {
        let mut rng = rand::rng();
        deleg
            .addrs
            .iter()
            .map(|(_, ip)| *ip)
            .filter(|ip| !tried.contains(ip) && self.family_ok(ip))
            .min_by_key(|ip| (self.rtt_estimate(ip), rng.random::<u32>()))
    }

    /// Smoothed RTT of a server, or the assumption for one never queried.
    fn rtt_estimate(&self, ip: &IpAddr) -> Duration {
        self.upstream
            .srtt(SocketAddr::new(*ip, self.cfg.port))
            .unwrap_or_else(|| self.unknown_rtt(ip))
    }

    /// Not known to time out: worth a retry that's only a bonus.
    fn looks_alive(&self, ip: &IpAddr) -> bool {
        self.rtt_estimate(ip) < self.cfg.upstream.udp_timeout
    }

    /// Send one step's query to the zone's servers, except `exclude`, until
    /// one gives a usable (non-lame) response; returns it and the server.
    /// Resolves glueless NS names lazily, a bounded number of them.
    ///
    /// `in_hand`: the caller already has an answer (a bogus one) and this is
    /// only a bonus, so it stays cheap: one attempt per server, only servers
    /// that look alive, and no NS lookups.
    async fn query_zone(
        &self,
        deleg: &mut Delegation,
        qn: &Name,
        qt: RType,
        exclude: &[IpAddr],
        in_hand: bool,
        ctx: &mut Ctx,
    ) -> Result<(Classified, IpAddr), Fail> {
        let limits = &self.cfg.limits;
        let mut tried: Vec<IpAddr> = exclude.to_vec();
        let mut looked_up: Vec<Name> = Vec::new();
        // Looked-up addresses that failed validation, if allowed at all.
        let mut bogus_addrs: Vec<(Name, IpAddr)> = Vec::new();
        let question = Question {
            name: qn.clone(),
            qtype: qt,
            qclass: Class::IN,
        };
        loop {
            if let Some(ip) = self.pick_server(deleg, &tried) {
                // The best server left looks dead, so do all the others.
                if tried.len() >= limits.max_servers_per_zone || in_hand && !self.looks_alive(&ip) {
                    return Err(Fail::NoServers);
                }
                tried.push(ip);
                if ctx.queries_left == 0 {
                    return Err(Fail::Budget);
                }
                ctx.queries_left -= 1;
                let addr = SocketAddr::new(ip, self.cfg.port);
                // With another server to ask (or an NS name still to look
                // up), one timeout is enough: moving on beats waiting on a
                // dead server twice.
                let more = in_hand
                    || tried.len() < limits.max_servers_per_zone
                        && (self.pick_server(deleg, &tried).is_some()
                            || next_ns_lookup(deleg, &looked_up, limits).is_some()
                            || !bogus_addrs.is_empty());
                let opts = QueryOptions {
                    dnssec_ok: true,
                    single_attempt: more,
                };
                let started = tokio::time::Instant::now();
                let result = self.upstream.query(addr, &question, opts).await;
                tracing::trace!(
                    %addr, %qn, %qt, elapsed = ?started.elapsed(),
                    result = ?result.as_ref().map(|r| (r.message.rcode(), r.via_tcp)),
                    "upstream query"
                );
                self.record_family(&ip, result.is_ok());
                match result {
                    Ok(resp) => match classify(&resp.message, &deleg.zone, qn, qt) {
                        Classified::Lame => {
                            let m = &resp.message;
                            tracing::debug!(
                                %addr,
                                zone = %deleg.zone,
                                rcode = ?m.rcode(),
                                aa = m.header.aa,
                                answers = m.answers.len(),
                                authority = m.authorities.len(),
                                tcp = resp.via_tcp,
                                "lame response"
                            );
                            self.upstream.penalize(addr);
                        }
                        c => return Ok((c, ip)),
                    },
                    Err(UpstreamError::Timeout) => {
                        tracing::debug!(%addr, zone = %deleg.zone, "timeout");
                    }
                    Err(e) => {
                        tracing::debug!(%addr, "upstream error: {e}");
                        self.upstream.penalize(addr);
                    }
                }
                continue;
            }

            // No usable address left: resolve one more NS name.
            if in_hand {
                return Err(Fail::NoServers);
            }
            let Some(ns) = next_ns_lookup(deleg, &looked_up, limits) else {
                if bogus_addrs.is_empty() {
                    return Err(Fail::NoServers);
                }
                tracing::debug!(zone = %deleg.zone, "only nameserver addresses that failed validation are left, using them");
                deleg.addrs.append(&mut bogus_addrs);
                continue;
            };
            looked_up.push(ns.clone());
            if ctx.depth >= limits.max_subresolution_depth {
                return Err(Fail::TooDeep);
            }
            let rtype = if self.cfg.ipv4 { RType::A } else { RType::AAAA };
            ctx.depth += 1;
            let res = self.resolve_chain(&ns, rtype, ctx).await;
            ctx.depth -= 1;
            match res {
                Ok(step) => {
                    let bogus = step.validation == Validation::Bogus;
                    if bogus && !self.cfg.bogus_nameserver_fallback {
                        tracing::debug!(%ns, "nameserver address failed validation, not using it");
                        continue;
                    }
                    let found = if bogus {
                        &mut bogus_addrs
                    } else {
                        &mut deleg.addrs
                    };
                    for r in step.answers {
                        let ip = match r.rdata {
                            RData::A(a) => IpAddr::V4(a),
                            RData::Aaaa(a) => IpAddr::V6(a),
                            _ => continue,
                        };
                        found.push((ns.clone(), ip));
                    }
                }
                Err(Fail::Budget) => return Err(Fail::Budget),
                Err(e) => tracing::debug!(%ns, "nameserver address lookup failed: {e:?}"),
            }
        }
    }

    /// Resolve one name iteratively from the closest known delegation.
    async fn iterate(&self, name: &Name, qtype: RType, ctx: &mut Ctx) -> Result<Step, Fail> {
        let limits = &self.cfg.limits;
        // DS records live in the parent zone.
        let start = match (qtype, name.parent()) {
            (RType::DS, Some(parent)) => parent,
            _ => name.clone(),
        };
        let mut deleg = self.find_delegation(&start);
        let mut referrals = 0;
        let mut minimise = self.cfg.qname_minimisation && qtype != RType::DS;
        let mut reveal = deleg.zone.label_count() + 1;
        let mut steps = 0;
        // Servers whose final answer failed validation, and why the first
        // one did (retries see the bogus keys cached without the reason).
        let mut bogus_from: Vec<IpAddr> = Vec::new();
        let mut first_ede = None;
        // The last bogus answer: it stands if asking elsewhere fails.
        let mut bogus: Option<Step> = None;
        loop {
            let minimised =
                minimise && reveal < name.label_count() && steps < limits.max_minimise_steps;
            let (qn, qt) = if minimised {
                (name.suffix(reveal).expect("reveal < label count"), RType::A)
            } else {
                (name.clone(), qtype)
            };
            let exclude = if minimised { &[][..] } else { &bogus_from[..] };
            let in_hand = bogus.is_some();
            let (classified, server) = match self
                .query_zone(&mut deleg, &qn, qt, exclude, in_hand, ctx)
                .await
            {
                Ok(r) => r,
                Err(e) => match bogus.take() {
                    Some(step) => return Ok(self.finish_step(name, qtype, step)),
                    None => return Err(e),
                },
            };
            match classified {
                Classified::Referral(r) => {
                    referrals += 1;
                    if referrals > limits.max_referrals {
                        return Err(Fail::TooManyReferrals);
                    }
                    self.store_referral(&r);
                    deleg = self.delegation_from(r.zone.clone(), &r.ns);
                    for g in &r.glue {
                        let ip = match g.rdata {
                            RData::A(a) => IpAddr::V4(a),
                            RData::Aaaa(a) => IpAddr::V6(a),
                            _ => continue,
                        };
                        if self.family_ok(&ip) && !deleg.addrs.contains(&(g.name.clone(), ip)) {
                            deleg.addrs.push((g.name.clone(), ip));
                        }
                    }
                    reveal = deleg.zone.label_count() + 1;
                    steps = 0;
                }
                Classified::Negative(s) if minimised && s.rcode == Rcode::NXDOMAIN => {
                    // Some servers wrongly deny empty non-terminals: confirm
                    // with the full name before believing it.
                    minimise = false;
                }
                Classified::Answer(_) | Classified::Negative(_) if minimised => {
                    // No zone cut at this label: reveal one more.
                    reveal += 1;
                    steps += 1;
                }
                Classified::Answer(mut step) | Classified::Negative(mut step) => {
                    self.validate_step(name, qtype, &mut step, ctx).await?;
                    if step.validation == Validation::Bogus {
                        first_ede = first_ede.or(step.ede);
                        step.ede = first_ede;
                    }
                    if step.validation == Validation::Bogus && bogus_from.len() < MAX_BOGUS_RETRIES
                    {
                        // One server may serve stale or broken signatures
                        // (sba.gov): ask another before calling it bogus.
                        // Queries and crypto still come out of the budgets.
                        bogus_from.push(server);
                        let next = self.pick_server(&deleg, &bogus_from);
                        if next.is_some_and(|ip| self.looks_alive(&ip)) {
                            tracing::debug!(%server, %name, ?qtype, "bogus answer, asking another server");
                            bogus = Some(step);
                            continue;
                        }
                    }
                    return Ok(self.finish_step(name, qtype, step));
                }
                Classified::Lame => unreachable!("query_zone never returns Lame"),
            }
        }
    }

    /// Cache a validated final step and hand it back.
    fn finish_step(&self, name: &Name, qtype: RType, step: Step) -> Step {
        self.cache.insert(
            name,
            qtype,
            Class::IN,
            step.rcode,
            [&step.answers, &step.authorities, &[]],
            step.validation,
        );
        step
    }

    /// Resolve a single name: special names right here, others from the
    /// cache or iteratively (validated).
    fn resolve_one<'a>(
        &'a self,
        name: &'a Name,
        qtype: RType,
        ctx: &'a mut Ctx,
    ) -> BoxFut<'a, Result<Step, Fail>> {
        Box::pin(async move {
            if let Some(step) = special::answer(name, qtype) {
                return Ok(step);
            }
            let key = (name.to_lowercase(), qtype);
            if ctx.stack.contains(&key) {
                return Err(Fail::Cycle);
            }
            if let Some(d) = self
                .cache
                .lookup_or_load(name, qtype, Class::IN, true)
                .await
            {
                let next = if d.rcode != Rcode::NOERROR || has_soa(&d.authorities) {
                    None
                } else {
                    chain_end(name, qtype, &d.answers)
                };
                let mut step = Step::new(d.rcode, d.answers, d.authorities, next, &Name::root());
                step.validation = d.validation;
                if d.validation == Validation::Bogus {
                    step.ede = Some(Ede::Bogus);
                }
                return Ok(step);
            }
            ctx.stack.push(key);
            let res = self.iterate(name, qtype, ctx).await;
            ctx.stack.pop();
            res
        })
    }

    /// Resolve a name, following CNAME/DNAME chains across zones.
    fn resolve_chain<'a>(
        &'a self,
        name: &'a Name,
        qtype: RType,
        ctx: &'a mut Ctx,
    ) -> BoxFut<'a, Result<Step, Fail>> {
        Box::pin(async move {
            let limits = &self.cfg.limits;
            let mut answers: Vec<Record> = Vec::new();
            let mut cur = name.clone();
            let mut seen: Vec<Name> = Vec::new();
            let mut validation = Validation::Secure;
            let mut ede = None;
            loop {
                if seen.contains(&cur) {
                    return Err(Fail::Loop);
                }
                seen.push(cur.clone());
                let step = self.resolve_one(&cur, qtype, ctx).await?;
                validation = worst(validation, step.validation);
                if ede.is_none() {
                    ede = step.ede;
                }
                answers.extend(step.answers);
                let hops = answers.iter().filter(|r| r.rtype() == RType::CNAME).count();
                if hops > limits.max_cname_chain {
                    return Err(Fail::ChainTooLong);
                }
                let stop = validation == Validation::Bogus && ctx.stop_on_bogus;
                match step.next {
                    Some(next) if !stop => cur = next,
                    _ => {
                        let mut out =
                            Step::new(step.rcode, answers, step.authorities, None, &step.zone);
                        out.validation = validation;
                        out.ede = ede;
                        return Ok(out);
                    }
                }
            }
        })
    }

    async fn resolve_fresh(&self, q: &Question, opts: ResolveOptions) -> Resolution {
        let mut ctx = Ctx {
            queries_left: self.cfg.limits.max_upstream_queries,
            depth: 0,
            stack: Vec::new(),
            budget: Budget::new(&self.cfg.dnssec_limits),
            stop_on_bogus: !opts.checking_disabled,
        };
        let result = self.resolve_chain(&q.name, q.qtype, &mut ctx).await;
        self.signature_checks
            .fetch_add(ctx.budget.validations_done as u64, Ordering::Relaxed);
        let step = match result {
            Ok(step) => step,
            Err(e) => {
                tracing::debug!(name = %q.name, qtype = %q.qtype, "resolution failed: {e:?}");
                return Resolution::rcode(Rcode::SERVFAIL);
            }
        };
        if step.validation == Validation::Bogus && !opts.checking_disabled {
            let ede = step.ede.unwrap_or(Ede::Bogus);
            let mut res = Resolution::rcode(Rcode::SERVFAIL);
            res.extended_error = Some(ExtendedError {
                code: ede.code(),
                text: ede.text(),
            });
            return res;
        }
        let negative = step.rcode != Rcode::NOERROR || has_soa(&step.authorities);
        let mut res = Resolution {
            rcode: step.rcode,
            answers: step.answers,
            // Positive answers carry only wildcard proofs: for DO clients.
            authorities: if negative || opts.dnssec_ok {
                step.authorities
            } else {
                Vec::new()
            },
            additionals: Vec::new(),
            authenticated: step.validation == Validation::Secure,
            extended_error: None,
        };
        if !opts.dnssec_ok {
            let keep = |r: &Record| !is_dnssec_type(r.rtype()) || r.rtype() == q.qtype;
            res.answers.retain(keep);
            res.authorities.retain(keep);
        }
        res
    }
}

/// The weaker of two validation states (bogus is the weakest).
fn worst(a: Validation, b: Validation) -> Validation {
    let rank = |v: Validation| match v {
        Validation::Secure => 0,
        Validation::Indeterminate => 1,
        Validation::Insecure => 2,
        Validation::Bogus => 3,
    };
    if rank(a) >= rank(b) { a } else { b }
}

/// Give records owned by the question name the client's spelling.
fn respell(mut res: Resolution, name: &Name) -> Resolution {
    for r in res.answers.iter_mut().chain(res.authorities.iter_mut()) {
        if r.name == *name {
            r.name = name.clone();
        }
    }
    res
}

impl<N: Network> Resolver for Recursor<N> {
    async fn resolve(&self, q: &Question, opts: ResolveOptions) -> Resolution {
        if q.qclass != Class::IN {
            return Resolution::rcode(Rcode::REFUSED);
        }
        // Identical concurrent queries share one resolution.
        let key = (
            q.name.to_lowercase(),
            q.qtype,
            opts.dnssec_ok,
            opts.checking_disabled,
        );
        let waiter = {
            let mut map = self.inflight.locked();
            match map.get(&key) {
                Some(tx) => Some(tx.subscribe()),
                None => {
                    map.insert(key.clone(), broadcast::channel(1).0);
                    None
                }
            }
        };
        if let Some(mut rx) = waiter {
            if let Ok(res) = rx.recv().await {
                return respell(res, &q.name);
            }
            // The leader went away without an answer: resolve ourselves.
            return self.resolve_fresh(q, opts).await;
        }
        let guard = FlightGuard {
            map: &self.inflight,
            key: Some(key),
        };
        let res = self.resolve_fresh(q, opts).await;
        guard.finish(&res);
        res
    }
}
