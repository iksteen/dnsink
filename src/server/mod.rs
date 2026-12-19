//! The client-facing side: listeners and the query pipeline they share.
//!
//! Pipeline, for every transport:
//! parse → cookies → rate limit (UDP only) → ACL → sanity checks →
//! overrides → blocklists → resolver → response shaping (size limit,
//! truncation).

pub mod acl;
pub mod bind;
pub mod cookies;
pub mod doh;
pub mod doq;
#[cfg(target_os = "linux")]
pub mod interfaces;
pub mod limits;
pub mod pktinfo;
pub mod plain;
pub mod quic;
pub mod rrl;
pub mod tcp;
pub mod tls;
pub mod udp;

use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;

use acl::AccessList;
use arc_swap::ArcSwap;
use cookies::{CookieCheck, CookieStatus, ServerCookies};
use rrl::{RateLimitConfig, RateLimiter, Verdict};

use crate::blocking::{self, Blocklists};
use crate::clock::SharedClock;
use crate::overrides::OverrideSet;
use crate::sync::MutexExt;
use crate::wire::{
    Class, DEFAULT_EDNS_UDP_SIZE, Edns, EdnsOption, Header, MAX_MESSAGE_LEN, Message,
    MessageBuilder, Name, Opcode, Question, RData, RType, Rcode, Record, Section,
};

/// How a query arrived. Only plain UDP can be used for amplification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    /// Any transport with a completed handshake (TCP, TLS, HTTPS, QUIC).
    Stream,
}

/// Options a client query passes on to the resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResolveOptions {
    pub dnssec_ok: bool,
    pub checking_disabled: bool,
}

/// The resolver's answer to one question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolution {
    pub rcode: Rcode,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
    /// Every record was DNSSEC-validated as secure.
    pub authenticated: bool,
    /// Sent to EDNS clients as an Extended DNS Error (RFC 8914).
    pub extended_error: Option<ExtendedError>,
}

/// An Extended DNS Error: INFO-CODE and a short explanation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedError {
    pub code: u16,
    pub text: &'static str,
}

impl ExtendedError {
    pub const OPTION: u16 = 15;

    fn option(&self) -> EdnsOption {
        let mut data = self.code.to_be_bytes().to_vec();
        data.extend_from_slice(self.text.as_bytes());
        EdnsOption {
            code: Self::OPTION,
            data: data.into(),
        }
    }
}

impl Resolution {
    pub fn rcode(rcode: Rcode) -> Resolution {
        Resolution {
            rcode,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            authenticated: false,
            extended_error: None,
        }
    }
}

/// Something that answers questions the overrides don't cover.
pub trait Resolver: Send + Sync + 'static {
    fn resolve(
        &self,
        question: &Question,
        opts: ResolveOptions,
    ) -> impl Future<Output = Resolution> + Send;
}

impl<R: Resolver> Resolver for Arc<R> {
    fn resolve(
        &self,
        question: &Question,
        opts: ResolveOptions,
    ) -> impl Future<Output = Resolution> + Send {
        (**self).resolve(question, opts)
    }
}

/// Placeholder resolver: SERVFAIL for everything.
pub struct ServFail;

impl Resolver for ServFail {
    async fn resolve(&self, _: &Question, _: ResolveOptions) -> Resolution {
        Resolution::rcode(Rcode::SERVFAIL)
    }
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Largest UDP response we send (and advertise), DNS Flag Day 2020.
    pub max_udp_payload: u16,
    pub rate_limit: RateLimitConfig,
}

impl Default for ServerConfig {
    fn default() -> ServerConfig {
        ServerConfig {
            max_udp_payload: DEFAULT_EDNS_UDP_SIZE,
            rate_limit: RateLimitConfig::default(),
        }
    }
}

/// Maximum CNAME hops followed from an override answer.
const MAX_OVERRIDE_CNAMES: usize = 8;
/// Responses to padded queries are padded to a multiple of this many
/// bytes (RFC 8467 §4.1), so their length says little about the name.
const RESPONSE_PAD_BLOCK: usize = 468;
/// TTL of the synthesized RFC 8482 answer to ANY queries.
const ANY_HINFO_TTL: u32 = 3600;

/// Who may use the resolver and what it answers locally: swapped as one
/// unit on reload, so a query never sees the ACL of one config and the
/// overrides of another.
pub struct Policy {
    pub acl: AccessList,
    pub overrides: Arc<OverrideSet>,
    pub blocking: Arc<blocking::Rules>,
}

/// Handles one query from any transport.
pub struct Handler<R> {
    policy: ArcSwap<Policy>,
    cookies: ServerCookies,
    rrl: ArcSwap<RateLimiter>,
    rrl_config: std::sync::Mutex<RateLimitConfig>,
    clock: SharedClock,
    resolver: R,
    blocklists: Arc<Blocklists>,
    max_udp_payload: u16,
}

/// Per-query response context.
struct Reply<'a> {
    req: &'a Message,
    /// EDNS for the response, if the request used EDNS.
    edns: Option<Edns>,
    limit: usize,
    /// Pad to `RESPONSE_PAD_BLOCK` (the query was padded).
    pad: bool,
}

impl<R: Resolver> Handler<R> {
    pub fn new(
        cfg: ServerConfig,
        acl: AccessList,
        overrides: Arc<OverrideSet>,
        resolver: R,
        clock: SharedClock,
    ) -> Handler<R> {
        Handler {
            policy: ArcSwap::from_pointee(Policy {
                acl,
                overrides,
                blocking: Arc::default(),
            }),
            cookies: ServerCookies::random(clock.clone()),
            rrl: ArcSwap::from_pointee(RateLimiter::new(cfg.rate_limit.clone(), clock.clone())),
            rrl_config: std::sync::Mutex::new(cfg.rate_limit),
            clock,
            resolver,
            blocklists: Arc::default(),
            max_udp_payload: cfg.max_udp_payload.max(512),
        }
    }

    /// Block the names on `lists`, which may change while running.
    pub fn with_blocklists(mut self, lists: Arc<Blocklists>) -> Handler<R> {
        self.blocklists = lists;
        self
    }

    pub fn cookies(&self) -> &ServerCookies {
        &self.cookies
    }

    /// Whether `client` may use the resolver at all. The encrypted
    /// transports check this before the handshake.
    pub fn allows(&self, client: IpAddr) -> bool {
        self.policy.load().acl.allows(client)
    }

    /// The current ACL, overrides and blocking rules.
    pub fn policy(&self) -> Arc<Policy> {
        self.policy.load_full()
    }

    /// Swap in a new policy. Queries already being handled
    /// finish with the snapshot they started with.
    pub fn set_policy(&self, policy: Policy) {
        self.policy.store(Arc::new(policy));
    }

    /// Replace the rate limiter if its configuration changed (which resets
    /// the per-client state). Returns whether it was replaced.
    pub fn set_rate_limit(&self, cfg: RateLimitConfig) -> bool {
        let mut current = self.rrl_config.locked();
        if *current == cfg {
            return false;
        }
        self.rrl
            .store(Arc::new(RateLimiter::new(cfg.clone(), self.clock.clone())));
        *current = cfg;
        true
    }

    /// Process one query. `None` means send nothing.
    pub async fn handle(
        &self,
        query: &[u8],
        client: IpAddr,
        transport: Transport,
    ) -> Option<Vec<u8>> {
        let req = match Message::parse(query) {
            Ok(req) => req,
            Err(_) => return self.formerr_unparsed(query, client, transport),
        };
        // Never answer responses: that is how reflection loops start.
        if req.header.qr {
            return None;
        }

        // One snapshot for the whole query.
        let policy = self.policy.load_full();
        let check = self.check_cookie(&req, client);
        let limit = match (transport, &req.edns) {
            (Transport::Stream, _) => MAX_MESSAGE_LEN,
            (Transport::Udp, None) => 512,
            (Transport::Udp, Some(e)) => e.udp_size.clamp(512, self.max_udp_payload) as usize,
        };
        let reply = Reply {
            req: &req,
            edns: req.edns.as_ref().map(|e| Edns {
                udp_size: self.max_udp_payload,
                dnssec_ok: e.dnssec_ok,
                options: check
                    .reply
                    .iter()
                    .map(|c| EdnsOption {
                        code: EdnsOption::COOKIE,
                        data: c.clone(),
                    })
                    .collect(),
                ..Edns::default()
            }),
            limit,
            // RFC 7830 asks for padding in reply to a padded query. Over
            // plain UDP it hides nothing and adds amplification (RFC 8467
            // §3), so only streams; clients pad only encrypted ones.
            pad: transport == Transport::Stream
                && req
                    .edns
                    .as_ref()
                    .is_some_and(|e| e.option(EdnsOption::PADDING).is_some()),
        };

        if transport == Transport::Udp {
            match self
                .rrl
                .load()
                .check(client, check.status == CookieStatus::Valid)
            {
                Verdict::Allow => {}
                Verdict::Slip => return Some(reply.truncated()),
                Verdict::Drop => return None,
            }
        }

        if check.status == CookieStatus::Malformed {
            return Some(reply.error(Rcode::FORMERR));
        }
        if req.edns.as_ref().is_some_and(|e| e.version > 0) {
            return Some(reply.error(Rcode::BADVERS));
        }
        if !policy.acl.allows(client) {
            return Some(reply.error(Rcode::REFUSED));
        }
        if req.header.opcode() != Opcode::QUERY {
            return Some(reply.error(Rcode::NOTIMP));
        }
        let Some(q) = req.question() else {
            return Some(reply.error(Rcode::FORMERR));
        };
        if matches!(q.qtype, RType::AXFR | RType::IXFR) {
            return Some(reply.error(Rcode::REFUSED));
        }
        if q.qtype == RType::OPT {
            return Some(reply.error(Rcode::FORMERR));
        }

        let opts = ResolveOptions {
            dnssec_ok: req.edns.as_ref().is_some_and(|e| e.dnssec_ok),
            checking_disabled: req.header.cd,
        };
        let res = self.answer(&policy, q, opts).await;
        Some(reply.build(&res))
    }

    fn check_cookie(&self, req: &Message, client: IpAddr) -> CookieCheck {
        let option = req.edns.as_ref().and_then(|e| e.option(EdnsOption::COOKIE));
        self.cookies.check(option, client)
    }

    /// FORMERR for a query whose header parses but whose body doesn't.
    fn formerr_unparsed(
        &self,
        query: &[u8],
        client: IpAddr,
        transport: Transport,
    ) -> Option<Vec<u8>> {
        let header = Message::parse_header(query).ok()?;
        if header.qr {
            return None;
        }
        if transport == Transport::Udp && self.rrl.load().check(client, false) == Verdict::Drop {
            return None;
        }
        let header = Header {
            id: header.id,
            qr: true,
            opcode: header.opcode,
            rd: header.rd,
            rcode: Rcode::FORMERR.0 as u8,
            ..Header::default()
        };
        Some(MessageBuilder::new(header, 512, None).finish())
    }

    /// Overrides first, then the blocklists, then the resolver.
    async fn answer(&self, policy: &Policy, q: &Question, opts: ResolveOptions) -> Resolution {
        match self.overridden(&policy.overrides, q, opts).await {
            Some(res) => res,
            None => self.unless_blocked(policy, q, opts).await,
        }
    }

    /// The addresses of `host` for dnsink's own use: overrides count,
    /// blocking doesn't.
    pub async fn addresses(&self, host: &Name) -> Vec<IpAddr> {
        let policy = self.policy.load_full();
        let lookup = async |qtype| {
            let q = Question {
                name: host.clone(),
                qtype,
                qclass: Class::IN,
            };
            let opts = ResolveOptions::default();
            let res = match self.overridden(&policy.overrides, &q, opts).await {
                Some(res) => res,
                None => self.resolver.resolve(&q, opts).await,
            };
            res.answers
        };
        let (a, aaaa) = tokio::join!(lookup(RType::A), lookup(RType::AAAA));
        a.into_iter()
            .chain(aaaa)
            .filter_map(|r| match r.rdata {
                RData::A(ip) => Some(IpAddr::V4(ip)),
                RData::Aaaa(ip) => Some(IpAddr::V6(ip)),
                _ => None,
            })
            .filter(|ip| !ip.is_unspecified())
            .collect()
    }

    /// The answer from the overrides, if one matches. CNAME overrides are
    /// followed; what they point at is the user's choice, so it's never
    /// blocked.
    async fn overridden(
        &self,
        overrides: &OverrideSet,
        q: &Question,
        opts: ResolveOptions,
    ) -> Option<Resolution> {
        let mut answers = Vec::new();
        let mut name = q.name.clone();
        for _ in 0..=MAX_OVERRIDE_CNAMES {
            let current = Question {
                name: name.clone(),
                qtype: q.qtype,
                qclass: q.qclass,
            };
            let Some(ov) = overrides.answer(&current) else {
                if answers.is_empty() {
                    return None;
                }
                let mut res = self.resolver.resolve(&current, opts).await;
                // Override data is never DNSSEC-validated.
                res.authenticated = false;
                answers.append(&mut res.answers);
                res.answers = answers;
                return Some(res);
            };
            answers.extend(ov.answers);
            match ov.cname_target {
                Some(target) => name = target,
                None => {
                    let mut res = Resolution::rcode(ov.rcode);
                    res.answers = answers;
                    return Some(res);
                }
            }
        }
        let mut res = Resolution::rcode(Rcode::SERVFAIL);
        res.answers = answers;
        Some(res)
    }

    /// Resolve `q`, unless it is on a blocklist or turns out to be an alias
    /// for a name that is: trackers hide behind CNAMEs in the domain of the
    /// site that uses them.
    async fn unless_blocked(
        &self,
        policy: &Policy,
        q: &Question,
        opts: ResolveOptions,
    ) -> Resolution {
        let rules = &policy.blocking;
        let check = |name: &Name| match self.blocklists.check(name) {
            blocking::Match::Blocked if rules.allows(name) => blocking::Match::Allowed,
            m => m,
        };
        let blocked = |name: &Name| {
            tracing::debug!("blocked {} ({name} is on a blocklist)", q.name);
            rules.blocked(q, policy.overrides.default_ttl())
        };
        let verdict = check(&q.name);
        if verdict == blocking::Match::Blocked {
            return blocked(&q.name);
        }
        if q.qtype == RType::ANY {
            return any_hinfo(&q.name);
        }
        let res = self.resolver.resolve(q, opts).await;
        if verdict == blocking::Match::Allowed || rules.allows(&q.name) {
            return res;
        }
        for rec in &res.answers {
            if let RData::Cname(target) = &rec.rdata
                && check(target) == blocking::Match::Blocked
            {
                return blocked(target);
            }
        }
        res
    }
}

/// RFC 8482 §4.2: answer ANY with a synthesized HINFO record instead of
/// every type we know about.
fn any_hinfo(name: &Name) -> Resolution {
    let mut res = Resolution::rcode(Rcode::NOERROR);
    res.answers.push(Record {
        name: name.clone(),
        class: Class::IN,
        ttl: ANY_HINFO_TTL,
        rdata: RData::Unknown {
            rtype: RType::HINFO,
            data: b"\x07RFC8482\x00"[..].into(),
        },
    });
    res
}

impl Reply<'_> {
    fn header(&self, rcode: Rcode) -> Header {
        let req = &self.req.header;
        Header {
            id: req.id,
            qr: true,
            opcode: req.opcode,
            rd: req.rd,
            cd: req.cd,
            ra: true,
            rcode: (rcode.0 & 0xf) as u8,
            ..Header::default()
        }
    }

    fn builder(&self, rcode: Rcode) -> Option<MessageBuilder> {
        self.builder_with(rcode, None)
    }

    fn builder_with(&self, rcode: Rcode, ede: Option<&ExtendedError>) -> Option<MessageBuilder> {
        let mut edns = self.edns.clone();
        if let (Some(e), Some(ede)) = (edns.as_mut(), ede) {
            e.options.push(ede.option());
        }
        if rcode.0 > 0xf {
            // Extended rcodes only exist with EDNS.
            edns.as_mut()?.ext_rcode = (rcode.0 >> 4) as u8;
        }
        let mut b = MessageBuilder::new(self.header(rcode), self.limit, edns);
        if self.pad {
            b.pad_to(RESPONSE_PAD_BLOCK);
        }
        // Echo the question exactly as received (keeps the client's 0x20 case).
        if let Some(q) = self.req.question() {
            b.question(q).ok()?;
        }
        Some(b)
    }

    fn error(&self, rcode: Rcode) -> Vec<u8> {
        match self.builder(rcode) {
            Some(b) => b.finish(),
            None => self
                .builder(Rcode::SERVFAIL)
                .map(MessageBuilder::finish)
                .unwrap_or_default(),
        }
    }

    /// Empty response with TC set: retry over TCP.
    fn truncated(&self) -> Vec<u8> {
        let Some(mut b) = self.builder(Rcode::NOERROR) else {
            return self.error(Rcode::SERVFAIL);
        };
        b.header_mut().tc = true;
        b.finish()
    }

    fn build(&self, res: &Resolution) -> Vec<u8> {
        let Some(mut b) = self.builder_with(res.rcode, res.extended_error.as_ref()) else {
            return self.error(Rcode::SERVFAIL);
        };
        let dnssec_ok = self.req.edns.as_ref().is_some_and(|e| e.dnssec_ok);
        b.header_mut().ad = res.authenticated && (self.req.header.ad || dnssec_ok);
        for (section, records) in [
            (Section::Answer, &res.answers),
            (Section::Authority, &res.authorities),
        ] {
            for rec in records {
                if b.record(section, rec).is_err() {
                    // Partial answers invite misuse; send none and let the
                    // client retry over TCP.
                    return self.truncated();
                }
            }
        }
        for rec in &res.additionals {
            if b.record(Section::Additional, rec).is_err() {
                break;
            }
        }
        b.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocking::BlockAnswer;
    use crate::clock::MockClock;
    use crate::overrides::{Action, Override};
    use crate::wire::Rcode;
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Resolver that answers with many A records and remembers questions.
    #[derive(Default)]
    struct Fixed {
        records: usize,
        seen: Mutex<Vec<Question>>,
    }

    impl Resolver for Arc<Fixed> {
        async fn resolve(&self, q: &Question, _: ResolveOptions) -> Resolution {
            self.seen.locked().push(q.clone());
            let mut res = Resolution::rcode(Rcode::NOERROR);
            for i in 0..self.records {
                res.answers.push(Record {
                    name: q.name.clone(),
                    class: Class::IN,
                    ttl: 300,
                    rdata: RData::A(Ipv4Addr::new(10, 0, (i >> 8) as u8, i as u8)),
                });
            }
            res
        }
    }

    fn overrides() -> Arc<OverrideSet> {
        let ov = |p: &str, r: Vec<RData>| Override {
            pattern: p.parse().unwrap(),
            action: Action::Records(r),
            ttl: None,
        };
        Arc::new(
            OverrideSet::new(
                vec![
                    ov("nas.lan", vec![RData::A(Ipv4Addr::new(192, 168, 1, 2))]),
                    ov("www.lan", vec![RData::Cname(n("nas.lan"))]),
                    ov("ext.lan", vec![RData::Cname(n("example.com"))]),
                    ov("loop1.lan", vec![RData::Cname(n("loop2.lan"))]),
                    ov("loop2.lan", vec![RData::Cname(n("loop1.lan"))]),
                ],
                5,
            )
            .unwrap(),
        )
    }

    fn handler(records: usize, cfg: ServerConfig) -> (Handler<Arc<Fixed>>, Arc<Fixed>) {
        let fixed = Arc::new(Fixed {
            records,
            ..Fixed::default()
        });
        let h = Handler::new(
            cfg,
            AccessList::default(),
            overrides(),
            fixed.clone(),
            MockClock::new(1_700_000_000),
        );
        (h, fixed)
    }

    fn query(name: &str, qtype: RType, edns: Option<Edns>) -> Vec<u8> {
        Message {
            header: Header {
                id: 0x4242,
                rd: true,
                ..Header::default()
            },
            questions: vec![Question {
                name: n(name),
                qtype,
                qclass: Class::IN,
            }],
            edns,
            ..Message::default()
        }
        .to_wire(512)
    }

    async fn ask(h: &Handler<Arc<Fixed>>, q: &[u8], from: &str, t: Transport) -> Option<Message> {
        h.handle(q, ip(from), t)
            .await
            .map(|r| Message::parse(&r).unwrap())
    }

    const LAN: &str = "192.168.1.50";

    #[tokio::test]
    async fn override_answer() {
        let (h, fixed) = handler(1, ServerConfig::default());
        let r = ask(&h, &query("NAS.lan", RType::A, None), LAN, Transport::Udp)
            .await
            .unwrap();
        assert_eq!(r.header.id, 0x4242);
        assert!(r.header.qr && r.header.rd && r.header.ra && !r.header.aa);
        assert_eq!(r.rcode(), Rcode::NOERROR);
        assert!(
            r.questions[0].name.eq_exact(&n("NAS.lan")),
            "question echoed verbatim"
        );
        assert_eq!(r.answers[0].rdata, RData::A(Ipv4Addr::new(192, 168, 1, 2)));
        assert_eq!(r.answers[0].ttl, 5);
        assert!(fixed.seen.locked().is_empty());
    }

    /// A resolver whose answer for `shop.example` is an alias for a
    /// tracker, as in CNAME cloaking.
    struct Cloaked;

    impl Resolver for Cloaked {
        async fn resolve(&self, q: &Question, _: ResolveOptions) -> Resolution {
            let mut res = Resolution::rcode(Rcode::NOERROR);
            let rec = |name: &Name, rdata| Record {
                name: name.clone(),
                class: Class::IN,
                ttl: 300,
                rdata,
            };
            let mut owner = q.name.clone();
            if q.name.is_subdomain_of(&n("shop.example")) {
                for target in ["edge.example", "x.tracker.example"] {
                    res.answers.push(rec(&owner, RData::Cname(n(target))));
                    owner = n(target);
                }
            }
            res.answers
                .push(rec(&owner, RData::A(Ipv4Addr::new(203, 0, 113, 1))));
            res.authenticated = true;
            res
        }
    }

    fn blocking_handler(list: &str, allow: &[&str], answer: BlockAnswer) -> Handler<Cloaked> {
        let lists = Arc::new(Blocklists::default());
        let mut p = lists.parser();
        p.feed(list.as_bytes()).unwrap();
        lists.set(blocking::Source::File("/list".into()), p.finish().unwrap());
        let h = Handler::new(
            ServerConfig::default(),
            AccessList::default(),
            overrides(),
            Cloaked,
            MockClock::new(1_700_000_000),
        )
        .with_blocklists(lists);
        h.set_policy(Policy {
            acl: AccessList::default(),
            overrides: overrides(),
            blocking: Arc::new(blocking::Rules::new(
                allow.iter().map(|p| p.parse().unwrap()).collect(),
                answer,
            )),
        });
        h
    }

    async fn ask_blocking(h: &Handler<Cloaked>, name: &str, qtype: RType) -> Message {
        let edns = Some(Edns::default());
        let r = h
            .handle(&query(name, qtype, edns), ip(LAN), Transport::Udp)
            .await;
        Message::parse(&r.unwrap()).unwrap()
    }

    fn ede(m: &Message) -> Option<u16> {
        let o = m.edns.as_ref()?.option(ExtendedError::OPTION)?;
        Some(u16::from_be_bytes([o[0], o[1]]))
    }

    #[tokio::test]
    async fn blocked_names_get_the_null_address() {
        let h = blocking_handler("||ads.example^\n", &[], BlockAnswer::Null);
        let r = ask_blocking(&h, "X.ads.example", RType::A).await;
        assert_eq!(r.rcode(), Rcode::NOERROR);
        assert_eq!(r.answers.len(), 1);
        assert_eq!(r.answers[0].rdata, RData::A(Ipv4Addr::UNSPECIFIED));
        assert_eq!(r.answers[0].ttl, 5);
        assert!(!r.header.ad);
        assert_eq!(ede(&r), Some(15));
        let r = ask_blocking(&h, "ads.example", RType::AAAA).await;
        assert_eq!(
            r.answers[0].rdata,
            RData::Aaaa(std::net::Ipv6Addr::UNSPECIFIED)
        );
        // Every other type is empty, including HTTPS (65), which could
        // carry address hints.
        for t in [RType(65), RType::TXT, RType::MX] {
            let r = ask_blocking(&h, "ads.example", t).await;
            assert_eq!((r.rcode(), r.answers.len()), (Rcode::NOERROR, 0));
        }
        let r = ask_blocking(&h, "ads.example", RType::ANY).await;
        assert_eq!(r.answers[0].rdata, RData::A(Ipv4Addr::UNSPECIFIED));
        // Others resolve as before.
        let r = ask_blocking(&h, "fine.example", RType::A).await;
        assert_eq!(r.answers[0].ttl, 300);
        assert_eq!(ede(&r), None);
    }

    #[tokio::test]
    async fn blocked_names_can_get_nxdomain() {
        let h = blocking_handler("ads.example\n", &[], BlockAnswer::Nxdomain);
        for t in [RType::A, RType::AAAA, RType::TXT, RType::ANY] {
            let r = ask_blocking(&h, "ads.example", t).await;
            assert_eq!((r.rcode(), r.answers.len()), (Rcode::NXDOMAIN, 0));
        }
    }

    #[tokio::test]
    async fn the_users_own_settings_beat_the_lists() {
        // nas.lan and ext.lan (an alias for example.com) are overrides.
        let h = blocking_handler(
            "nas.lan\next.lan\nexample.com\n||ads.example^\n",
            &["??.good.ads.example"],
            BlockAnswer::Null,
        );
        let r = ask_blocking(&h, "nas.lan", RType::A).await;
        assert_eq!(r.answers[0].rdata, RData::A(Ipv4Addr::new(192, 168, 1, 2)));
        let r = ask_blocking(&h, "ext.lan", RType::A).await;
        assert_eq!(r.answers.len(), 2, "an override's target isn't blocked");
        for name in ["good.ads.example", "x.good.ads.example"] {
            assert_eq!(ede(&ask_blocking(&h, name, RType::A).await), None);
        }
        let r = ask_blocking(&h, "bad.ads.example", RType::A).await;
        assert_eq!(ede(&r), Some(15));
        let r = ask_blocking(&h, "example.com", RType::A).await;
        assert_eq!(ede(&r), Some(15));
    }

    #[tokio::test]
    async fn aliases_for_blocked_names_are_blocked() {
        let list = "||tracker.example^\n";
        let h = blocking_handler(list, &[], BlockAnswer::Null);
        let r = ask_blocking(&h, "shop.example", RType::A).await;
        assert_eq!(ede(&r), Some(15));
        assert_eq!(r.answers.len(), 1, "no trace of the real chain");
        assert_eq!(r.answers[0].rdata, RData::A(Ipv4Addr::UNSPECIFIED));
        assert_eq!(r.answers[0].name, n("shop.example"));
        // Allowed by the user, by the name asked or by the target, or by
        // an exception in a list.
        let exception = format!("{list}@@||shop.example^\n");
        for (list, allow) in [
            (list, vec!["shop.example"]),
            (list, vec!["*.tracker.example"]),
            (exception.as_str(), vec![]),
        ] {
            let h = blocking_handler(list, &allow, BlockAnswer::Null);
            let r = ask_blocking(&h, "shop.example", RType::A).await;
            assert_eq!((ede(&r), r.answers.len()), (None, 3), "{allow:?}");
        }
    }

    #[tokio::test]
    async fn padded_queries_get_padded_responses_on_streams_only() {
        let (h, _) = handler(1, ServerConfig::default());
        let padded = Some(Edns {
            options: vec![EdnsOption {
                code: EdnsOption::PADDING,
                data: vec![0; 100].into(),
            }],
            ..Edns::default()
        });
        for name in ["nas.lan", "nothing.lan", "www.lan"] {
            let q = query(name, RType::A, padded.clone());
            let raw = h.handle(&q, ip(LAN), Transport::Stream).await.unwrap();
            assert_eq!(
                raw.len() % RESPONSE_PAD_BLOCK,
                0,
                "{name}: {} bytes",
                raw.len()
            );
            let r = Message::parse(&raw).unwrap();
            assert!(r.edns.unwrap().option(EdnsOption::PADDING).is_some());
            // Plain UDP: no padding, it would only add amplification.
            let raw = h.handle(&q, ip(LAN), Transport::Udp).await.unwrap();
            let r = Message::parse(&raw).unwrap();
            assert!(
                r.edns.unwrap().option(EdnsOption::PADDING).is_none(),
                "{name}"
            );
        }
        // An unpadded query gets an unpadded response, stream or not.
        let q = query("nas.lan", RType::A, Some(Edns::default()));
        let raw = h.handle(&q, ip(LAN), Transport::Stream).await.unwrap();
        let r = Message::parse(&raw).unwrap();
        assert!(r.edns.unwrap().option(EdnsOption::PADDING).is_none());
    }

    #[tokio::test]
    async fn override_cname_chain_and_resolver_continuation() {
        let (h, fixed) = handler(1, ServerConfig::default());
        let r = ask(&h, &query("www.lan", RType::A, None), LAN, Transport::Udp)
            .await
            .unwrap();
        assert_eq!(r.answers.len(), 2);
        assert_eq!(r.answers[0].rtype(), RType::CNAME);
        assert_eq!(r.answers[1].name, n("nas.lan"));

        let r = ask(&h, &query("ext.lan", RType::A, None), LAN, Transport::Udp)
            .await
            .unwrap();
        assert_eq!(r.answers.len(), 2);
        assert_eq!(fixed.seen.locked()[0].name, n("example.com"));

        let r = ask(&h, &query("loop1.lan", RType::A, None), LAN, Transport::Udp)
            .await
            .unwrap();
        assert_eq!(r.rcode(), Rcode::SERVFAIL);
    }

    #[tokio::test]
    async fn stub_resolver_servfails() {
        let h = Handler::new(
            ServerConfig::default(),
            AccessList::default(),
            overrides(),
            ServFail,
            MockClock::new(0),
        );
        let r = h
            .handle(
                &query("example.com", RType::A, None),
                ip(LAN),
                Transport::Udp,
            )
            .await
            .unwrap();
        assert_eq!(Message::parse(&r).unwrap().rcode(), Rcode::SERVFAIL);
    }

    /// Answers every question as DNSSEC-bogus.
    struct Bogus;

    impl Resolver for Bogus {
        async fn resolve(&self, _: &Question, _: ResolveOptions) -> Resolution {
            let mut res = Resolution::rcode(Rcode::SERVFAIL);
            res.extended_error = Some(ExtendedError {
                code: 7,
                text: "signature expired",
            });
            res
        }
    }

    #[tokio::test]
    async fn extended_dns_errors_reach_edns_clients() {
        let h = Handler::new(
            ServerConfig::default(),
            AccessList::default(),
            overrides(),
            Bogus,
            MockClock::new(0),
        );
        let q = query("example.com", RType::A, Some(Edns::default()));
        let r = Message::parse(&h.handle(&q, ip(LAN), Transport::Udp).await.unwrap()).unwrap();
        assert_eq!(r.rcode(), Rcode::SERVFAIL);
        let ede = r
            .edns
            .unwrap()
            .option(ExtendedError::OPTION)
            .unwrap()
            .to_vec();
        assert_eq!(&ede[..2], &7u16.to_be_bytes());
        assert_eq!(&ede[2..], b"signature expired");
        // Without EDNS there is nowhere to put it.
        let q = query("example.com", RType::A, None);
        let r = Message::parse(&h.handle(&q, ip(LAN), Transport::Udp).await.unwrap()).unwrap();
        assert_eq!(r.rcode(), Rcode::SERVFAIL);
        assert!(r.edns.is_none());
    }

    #[tokio::test]
    async fn amplification_acl_refuses_outsiders() {
        let (h, fixed) = handler(1, ServerConfig::default());
        let r = ask(
            &h,
            &query("example.com", RType::A, None),
            "8.8.8.8",
            Transport::Udp,
        )
        .await
        .unwrap();
        assert_eq!(r.rcode(), Rcode::REFUSED);
        assert!(r.answers.is_empty());
        let r = ask(
            &h,
            &query("nas.lan", RType::A, None),
            "100.64.1.1",
            Transport::Stream,
        )
        .await
        .unwrap();
        assert_eq!(
            r.rcode(),
            Rcode::REFUSED,
            "overrides are not served to outsiders either"
        );
        assert!(fixed.seen.locked().is_empty());
    }

    #[tokio::test]
    async fn amplification_any_is_minimal() {
        let (h, fixed) = handler(50, ServerConfig::default());
        let r = ask(
            &h,
            &query("example.com", RType::ANY, None),
            LAN,
            Transport::Udp,
        )
        .await
        .unwrap();
        assert_eq!(r.answers.len(), 1);
        assert_eq!(r.answers[0].rtype(), RType::HINFO);
        assert!(
            fixed.seen.locked().is_empty(),
            "ANY never reaches the resolver"
        );
    }

    #[tokio::test]
    async fn amplification_udp_size_cap_and_truncation() {
        let (h, _) = handler(200, ServerConfig::default());
        // No EDNS: 512 bytes max.
        let r = h
            .handle(
                &query("big.example", RType::A, None),
                ip(LAN),
                Transport::Udp,
            )
            .await
            .unwrap();
        assert!(r.len() <= 512);
        let m = Message::parse(&r).unwrap();
        assert!(m.header.tc && m.answers.is_empty());

        // Client claims 65535: still capped at 1232.
        let edns = Edns {
            udp_size: 65535,
            ..Edns::default()
        };
        let r = h
            .handle(
                &query("big.example", RType::A, Some(edns)),
                ip(LAN),
                Transport::Udp,
            )
            .await
            .unwrap();
        assert!(r.len() <= 1232, "{} bytes", r.len());
        let m = Message::parse(&r).unwrap();
        assert!(m.header.tc);
        assert_eq!(m.edns.unwrap().udp_size, 1232);

        // A smaller client buffer is honoured.
        let edns = Edns {
            udp_size: 600,
            ..Edns::default()
        };
        let (h, _) = handler(40, ServerConfig::default());
        let r = h
            .handle(
                &query("big.example", RType::A, Some(edns)),
                ip(LAN),
                Transport::Udp,
            )
            .await
            .unwrap();
        assert!(r.len() <= 600);
        assert!(Message::parse(&r).unwrap().header.tc);

        // Over a stream the full answer goes out.
        let (h, _) = handler(200, ServerConfig::default());
        let m = ask(
            &h,
            &query("big.example", RType::A, None),
            LAN,
            Transport::Stream,
        )
        .await
        .unwrap();
        assert!(!m.header.tc);
        assert_eq!(m.answers.len(), 200);
    }

    #[tokio::test]
    async fn amplification_rate_limit_slips_on_udp_only() {
        let cfg = ServerConfig {
            rate_limit: RateLimitConfig {
                rate: 1.0,
                burst: 3.0,
                slip: 2,
                ..RateLimitConfig::default()
            },
            ..ServerConfig::default()
        };
        let (h, _) = handler(1, cfg);
        let q = query("nas.lan", RType::A, None);
        let mut results = Vec::new();
        for _ in 0..7 {
            results.push(ask(&h, &q, LAN, Transport::Udp).await.map(|m| m.header.tc));
        }
        assert_eq!(
            results,
            [
                Some(false),
                Some(false),
                Some(false),
                None,
                Some(true),
                None,
                Some(true)
            ]
        );
        // Streams are never rate limited.
        for _ in 0..10 {
            assert!(ask(&h, &q, LAN, Transport::Stream).await.is_some());
        }
    }

    #[tokio::test]
    async fn amplification_cookie_clients_get_their_own_bucket() {
        let cfg = ServerConfig {
            rate_limit: RateLimitConfig {
                rate: 1.0,
                burst: 2.0,
                cookie_multiplier: 10.0,
                slip: 0,
                ..RateLimitConfig::default()
            },
            ..ServerConfig::default()
        };
        let (h, _) = handler(1, cfg);
        let with_cookie = |data: &[u8]| Edns {
            options: vec![EdnsOption {
                code: EdnsOption::COOKIE,
                data: data.into(),
            }],
            ..Edns::default()
        };
        // Learn a server cookie (uses one plain-bucket token).
        let r = ask(
            &h,
            &query("nas.lan", RType::A, Some(with_cookie(&[9; 8]))),
            LAN,
            Transport::Udp,
        )
        .await
        .unwrap();
        let cookie = r.edns.unwrap().option(EdnsOption::COOKIE).unwrap().to_vec();
        assert_eq!(cookie.len(), 24);
        assert_eq!(&cookie[..8], &[9; 8]);
        // Exhaust the plain bucket, as a spoofer would.
        for _ in 0..5 {
            ask(&h, &query("nas.lan", RType::A, None), LAN, Transport::Udp).await;
        }
        assert!(
            ask(&h, &query("nas.lan", RType::A, None), LAN, Transport::Udp)
                .await
                .is_none()
        );
        // The cookie-bearing client still gets through.
        let q = query("nas.lan", RType::A, Some(with_cookie(&cookie)));
        for _ in 0..15 {
            assert!(ask(&h, &q, LAN, Transport::Udp).await.is_some());
        }
    }

    #[tokio::test]
    async fn malformed_cookie_is_formerr() {
        let (h, _) = handler(1, ServerConfig::default());
        let edns = Edns {
            options: vec![EdnsOption {
                code: EdnsOption::COOKIE,
                data: vec![1; 5].into(),
            }],
            ..Edns::default()
        };
        let r = ask(
            &h,
            &query("nas.lan", RType::A, Some(edns)),
            LAN,
            Transport::Udp,
        )
        .await
        .unwrap();
        assert_eq!(r.rcode(), Rcode::FORMERR);
    }

    #[tokio::test]
    async fn edns_version_and_dnssec_flags() {
        let (h, _) = handler(1, ServerConfig::default());
        let edns = Edns {
            version: 1,
            ..Edns::default()
        };
        let r = ask(
            &h,
            &query("nas.lan", RType::A, Some(edns)),
            LAN,
            Transport::Udp,
        )
        .await
        .unwrap();
        assert_eq!(r.rcode(), Rcode::BADVERS);
        assert_eq!(r.edns.unwrap().version, 0);

        let edns = Edns {
            dnssec_ok: true,
            ..Edns::default()
        };
        let r = ask(
            &h,
            &query("nas.lan", RType::A, Some(edns)),
            LAN,
            Transport::Udp,
        )
        .await
        .unwrap();
        assert!(r.edns.unwrap().dnssec_ok, "DO is echoed");
        assert!(!r.header.ad, "override data is never authenticated");
    }

    #[tokio::test]
    async fn hostile_garbage_and_responses() {
        let (h, _) = handler(1, ServerConfig::default());
        // Too short for a header: silently dropped.
        assert!(
            h.handle(&[1, 2, 3], ip(LAN), Transport::Udp)
                .await
                .is_none()
        );
        // Valid header, garbage body: FORMERR with the same ID.
        let mut q = query("nas.lan", RType::A, None);
        q.truncate(15);
        let r = ask(&h, &q, LAN, Transport::Udp).await.unwrap();
        assert_eq!(r.rcode(), Rcode::FORMERR);
        assert_eq!(r.header.id, 0x4242);
        // A response (QR=1) is never answered, parseable or not.
        let mut q = query("nas.lan", RType::A, None);
        q[2] |= 0x80;
        assert!(h.handle(&q, ip(LAN), Transport::Udp).await.is_none());
        q.truncate(15);
        assert!(h.handle(&q, ip(LAN), Transport::Udp).await.is_none());
    }

    #[tokio::test]
    async fn refused_and_notimp() {
        let (h, _) = handler(1, ServerConfig::default());
        let r = ask(
            &h,
            &query("example.com", RType::AXFR, None),
            LAN,
            Transport::Stream,
        )
        .await
        .unwrap();
        assert_eq!(r.rcode(), Rcode::REFUSED);
        let mut q = query("example.com", RType::A, None);
        q[2] |= Opcode::UPDATE.0 << 3;
        let r = ask(&h, &q, LAN, Transport::Udp).await.unwrap();
        assert_eq!(r.rcode(), Rcode::NOTIMP);
        // Two questions: FORMERR.
        let mut m = Message::parse(&query("a.example", RType::A, None)).unwrap();
        m.questions.push(m.questions[0].clone());
        let r = ask(&h, &m.to_wire(512), LAN, Transport::Udp).await.unwrap();
        assert_eq!(r.rcode(), Rcode::FORMERR);
    }
}
