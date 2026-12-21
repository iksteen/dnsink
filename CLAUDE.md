# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

dnsink is a locally hosted, caching, recursive DNS resolver written in Rust (edition 2024). It resolves names itself, starting from the root servers, rather than forwarding to an upstream resolver. It runs as a DNS server on the local network and replaces the ISP's DNS server for every client there: clients point at it directly, for example through DHCP.

Planned feature set:
- Full iterative recursion from the root hints, with a cache that respects TTLs
- DNSSEC validation
- Client transports: plain UDP/TCP, DNS-over-TLS, DoH (HTTP/2 and HTTP/3) and DNS-over-QUIC
- Local overrides that are easy to configure, including multi-level and greedy wildcard matching
- Blocking from subscribed public blocklists (not a Pi-hole replacement: no dashboard, query log or per-device rules)

Implementation follows the phased plan in `PLAN.md` (test-first, security features tested in the phase that introduces their attack surface). Decisions already made:
- Own DNS wire codec (no hickory): the cache stores raw wire format, and the parser is the main attack surface.
- Disk cache is a custom append-only segment log, not an embedded database.
- Config is TOML.

## Layout

- `src/lib.rs` holds everything; `src/main.rs` only wires it together (CLI, allocator, logging, runtime, listeners). The crate is `#![forbid(unsafe_code)]`.
- `src/config/`: the TOML config. `RawConfig` mirrors the file (every key optional, `deny_unknown_fields` so typos are errors). `Config::build` validates it into the runtime config types, whose `Default` impls stay the only source of defaults. Errors name the key (`overrides.names."fo*o.lan": ...`). Override records are written as text (`overrides::parse_rdata`: a bare address or `TYPE rdata`), and `toml`'s `preserve_order` keeps file order for the last specificity tie-break. `dnsink.example.toml` documents every key; a test uncomments it and checks the documented defaults are the real ones.
  - `reload.rs`: `Live` holds the running config. It reloads on SIGHUP and when the file's mtime or size changes (polled every 2 s). The ACL, overrides and blocking rules swap as one `Policy` snapshot (`arc_swap`), loaded once per query, so queries in flight keep theirs. The rate limiter is rebuilt only when its settings change. A changed cookie secret is rotated in (the old one stays valid); without a configured secret a random one rotates every `rotate_every`. `[server]` (except rate limits and cookies), `[recursor]`, `[dnssec]` and `[cache]` need a restart: a reload warns and keeps their running values. An invalid file is logged and ignored.
  - `[tls]`: certificate, key, listeners per transport, and limits. Conflicts are checked per protocol: plain DNS, DoT and DoH share TCP ports; plain DNS, DoQ and DoH3 share UDP ports. So DoT and DoQ can both use 853, and DoH and DoH3 both 443. Certificate paths reload with the config: a certificate that fails to load refuses the whole reload. The certificate files are also watched for renewals. Listener changes need a restart.
  - The answer store's `TAG` file records the trust anchors (or "validation off"); a store written under others is discarded on open.
- `src/wire/`: the DNS codec. `Reader` is a bounds-checked cursor over a whole message (compression pointers must point strictly backwards, at most 32 per name). `Message::parse` turns bytes into owned types. `MessageBuilder` serializes under a size limit: it compresses names, reserves room for the OPT record, sets TC when the question/answer/authority sections overflow, and supports checkpoint/rollback to drop whole RRsets. `Name` compares case-insensitively; use `eq_exact` for 0x20 checks.
- `src/overrides/`: local overrides. `Pattern` parses and matches whole-label wildcards with a DP matcher (O(tokens × labels), no backtracking). `OverrideSet` indexes exact names in a hash map and wildcard patterns by their rightmost literal label, with each bucket pre-sorted by `Specificity`.
- `src/blocking/`: blocklists. First match wins: overrides, `allow` patterns, `@@` exceptions in any list, block rules in any list. It sits in front of the resolver and cache, so list changes apply at once. Answers with a blocked CNAME target are blocked too, unless the queried name is allowed. CNAME override targets never are.
  - `list.rs`: the streaming parser (untrusted input) and the set: a sorted `Box<[u64]>` per list of SipHashes under a random per-process key, 8 bytes per name, with separate hashes for "this name" and "this name and below". Hosts and bare-domain entries are exact, `||x^` and `*.x` cover the subtree. Rules DNS can't express are skipped and counted. A list without any names is an error, so an error page never replaces a good list.
  - `fetch.rs`: a minimal HTTPS/1.1 client (hyper, Mozilla's roots built in). HTTPS only, also across redirects. Hosts are found through `Handler::addresses` (overrides count, blocking doesn't), never the system's resolver, which may be dnsink itself.
  - `update.rs`: one task per list, for conditional requests, retries with backoff, and local files. With a cache dir, `lists/<sha256 of URL>.list` holds the last good download as received, behind a comment header with its validators; its mtime is when it was last known current. `load` runs before the listeners start, so a restart leaves no gap. List changes reach `run` through a watch channel from `Live`.
- `src/clock.rs`: the `Clock` trait. Anything time-based (rate limits, cookies, TTLs) takes a `SharedClock`, so tests use `MockClock`.
- `src/sync.rs`: poison-tolerant locks (`MutexExt::locked`, `RwLockExt::read_locked`/`write_locked`). `clippy.toml` forbids `Mutex::lock` and `RwLock::read`/`write`: one panic under a shared lock (an RRL clock race, since fixed) once poisoned it, and every later query panicked. Read the clock *after* taking a lock that orders time-based state, and subtract times with `saturating_sub`.
- `src/fdlimit.rs`: raises the soft open-file limit at startup. Every upstream query has its own socket, so the usual soft limits (256 on macOS, 1024 in a Linux shell) run out under load and names get SERVFAIL. `tests/fdlimit.rs` changes its own process's limits: keep it the only test in that file.
- `src/server/`: the client-facing side. `Handler::handle` is the pipeline shared by every transport: parse → cookies → rate limit (UDP only) → ACL → sanity checks → overrides (following CNAME overrides) → blocklists → `Resolver` → response shaping. `Resolver` is the seam to the recursor; `ServFail` is a stub for tests. `udp.rs` and `tcp.rs` are thin listeners, put together by `plain.rs` (which shares one set of limits between all addresses) and bound through `bind.rs` (IPv6 sockets are v6-only, so `0.0.0.0:53` and `[::]:53` coexist); `tcp::serve_connection` works on any `AsyncRead`/`AsyncWrite` pair so TLS can reuse it.
  - The default IPv4 listener is `*:53` (`Listen::EachV4`): `interfaces.rs` binds every IPv4 address separately, so systemd-resolved can keep 127.0.0.53 and libvirt or Podman their bridges. rtnetlink only signals that something changed; `getifaddrs` is then read again. A new address is left alone for 3 s, because whoever added it may be about to start a DNS server there. A taken one is skipped with a warning and retried every 30 s; only having no IPv4 address at all is fatal. IPv6 stays on the `[::]` wildcard (many short-lived addresses, and those servers rarely use it). It falls back to `0.0.0.0` on macOS and where netlink isn't allowed (a `dnsink.service` from before 0.3). tokio's `AsyncFd` constructors are unsafe or deprecated, hence the watcher thread.
  - UDP replies leave from the address the query was sent to (`pktinfo.rs`, `IP_PKTINFO` through `nix`). Left to the kernel, a wildcard socket on a host with several addresses (routine with IPv6) answers from another one, and clients ignore that. `bind::udp` turns it on. If the kernel refuses the address (broadcast), the reply goes out unpinned. quinn does the same for QUIC.
  - Encrypted transports, all feeding the same `Handler::handle` as `Transport::Stream`:
    - `tls.rs`: `CertStore` is the rustls cert resolver for every transport, swapped via `ArcSwap`, so a renewed certificate reaches DoT, DoH and DoQ without a restart. Each transport builds its own rustls config for its ALPN (`dot`, `h2`/`http/1.1`, `h3`, `doq`). QUIC is TLS 1.3 only, with no 0-RTT (replayable). `accept_tls` and `quic::accept` drop clients outside the ACL before the handshake (`Handler::allows`), then apply `limits::ConnectionLimiter` and a handshake timeout. DoT reuses `tcp::serve_connection` over the TLS stream.
    - `doh.rs`: one `respond` for HTTP/1.1 and HTTP/2 (hyper `auto`) and HTTP/3 (h3). It handles GET `?dns=` (unpadded base64url) and POST `application/dns-message`, with 404/400/405/413/415/414 errors. Responses carry `Cache-Control: max-age=<min TTL>` and an `Alt-Svc` header when HTTP/3 is served. Requests time out after the idle timeout; an idle HTTP/2 connection gets a graceful shutdown.
    - `doq.rs` (RFC 9250): one query per bidi stream, length-prefixed, ended by the client's FIN. A non-zero message ID closes the connection with `DOQ_PROTOCOL_ERROR`.
    - Crypto is aws-lc-rs everywhere (rustls, quinn, DNSSEC, the sim signer); ring is not in the tree, and must not come back. rustls's `prefer-post-quantum` makes the hybrid X25519MLKEM768 key exchange the first choice (tests assert it is negotiated), with classical groups kept for older clients.
  - Responses to responses (QR=1) and unparseable headers are dropped silently; a parseable header with a broken body gets FORMERR.
  - `Resolution::extended_error` becomes an EDE option (RFC 8914) for EDNS clients.
  - Outsiders get REFUSED (subject to the rate limiter on UDP). ANY gets a synthesized RFC 8482 HINFO and never reaches the resolver.
  - A response that overflows the size limit is sent empty with TC set, not partially filled.
  - The rate limiter tracks single hosts by default (`/32`, `/128`), not `/24` or `/64`: on a LAN a whole office shares one `/24`, and SLAAC puts every IPv6 client in one `/64`. Clients with a valid server cookie get a separate bucket with a 10× larger limit.
  - UDP queries in flight are capped in total (1024) and per client (64), so one client asking for slow names can't starve the others.
  - EDNS padding (RFC 8467): over encrypted transports, a padded query gets a response padded to a multiple of 468 bytes (`MessageBuilder::pad_to`). Plain UDP/TCP is never padded.
  - QUIC (DoQ, DoH3) sends a Retry to clients that haven't proven their address once `quic_retry_above_handshakes` handshakes (default 16) are in progress, so spoofed Initials can't make it amplify or burn CPU.
- `src/upstream/`: the outgoing query client (`UpstreamClient::query`, iterative, RD=0). `net::Network` is the I/O seam: `RealNetwork` uses real sockets, `sim::SimNetwork` simulates servers. Per-server state (smoothed RTT, 0x20 support, EDNS support, cookies) lives in a bounded table.
  - A wrong 0x20 case over UDP only moves that query to TCP. 0x20 is disabled for a server only when its TCP answer has the wrong case too, so a spoofer can never switch it off.
  - A server that once sent a server cookie and then answers without one is treated the same way: retry over TCP, and re-learn the cookie.
  - Broken servers seen in the wild, each handled without letting a spoofer turn a defence off:
    - BADCOOKIE twice: stop echoing the server cookie.
    - FORMERR to a query with a cookie: drop the cookie option, keep EDNS.
    - Only answers carrying someone else's client cookie (exact case and all), and dead TCP: stop sending cookies to that server. Over UDP such answers are discarded while dnsink waits for the real one.
    - Wrong case and dead TCP: disable 0x20 for that server.
  - Timeouts adapt: the first UDP attempt waits 4× the server's smoothed RTT (400 ms to `udp_timeout`), 800 ms for a server never measured, and a retry the full `udp_timeout`. A timeout doubles the RTT estimate. `QueryOptions::single_attempt` skips the retry; the recursor sets it while the zone has other servers (or glueless NS names) left, so a dead server costs one short timeout.
- `src/cache/`: the in-memory response cache. `entry.rs` is the compact encoding shared with the future disk store: one `Box<[u8]>` of length-prefixed wire records per cached response, owner elided when it equals the query name, `u16` section offsets, bitflags for negative/validation state. Record TTLs are capped to the entry lifetime at encode time and counted down at decode time. `mod.rs` shards entries into slot vectors indexed by a `hashbrown::HashTable<u32>` (one copy of each key), hashed with randomly keyed SipHash, evicted with CLOCK under a byte budget (default 32 MiB). Cache time is monotonic seconds, never wall time.
  - Negative answers are cached for min(SOA TTL, SOA MINIMUM), capped at 1 h, and not at all without a SOA. Bogus answers live at most 60 s. SERVFAIL is never cached.
  - `tests/cache_size.rs` counts real heap bytes per entry with a counting allocator on the Cloudflare benchmark mix and fails above 420 bytes (currently about 260). Keep it the only test in that file.
- `src/store/`: the disk store behind the caches, an append-only segment log. `segment.rs` is the format: a versioned header, then frames of `len | crc32 | payload`, where a payload is the cache key, wall-clock stored/expiry times and the entry's raw parts in the shared encoding. It is parsed like network input: a torn tail is cut off, a CRC mismatch skips the frame, a segment of another version is left alone, and `Entry::from_disk` checks offsets and records before anything is decoded.
  - `Store` keeps an in-memory index (keyed SipHash of the cache key → segment, offset, length, expiry; reads re-check the key, so collisions are misses). One writer thread owns all segment writes: `put` never blocks and drops writes when the queue is full. The writer batches, flushes, then publishes to the index. It also expires entries, rewrites mostly dead segments and deletes the oldest segments over the byte budget. Reads go through `spawn_blocking`.
  - Disk times are unix seconds. Entries are rebased onto the monotonic cache clock on load, with record TTLs counted down in place.
  - `Cache::with_store` writes every insert behind; `lookup_or_load` falls back to disk on a miss and promotes the hit to memory; `warm_from_store` fills memory at startup. The recursor persists answers and the infra cache in separate stores (`Recursor::with_stores`, `warm_caches`). Bogus and short-lived (< 60 s) entries are never written. A validating recursor ignores stored answers that were never validated.
- `src/dnssec/`: pure validation primitives over parsed records (crypto via aws-lc-rs, no I/O).
  - `crypto.rs`: RSA (1024–8192 bits), ECDSA P-256/P-384 and Ed25519, plus key tags and DS digests. Any other algorithm, digest type or key size counts as unsupported, which makes the zone insecure, never bogus.
  - `canonical.rs`: RFC 4034 §6 canonical form and signed data. Names are lowercased per RFC 6840, so NSEC's next name is left alone. Types we keep opaque are used as received.
  - `verify.rs`: verifies one RRset against one zone's keys and caps the TTLs.
  - `denial.rs`: NSEC/NSEC3 proofs for NXDOMAIN, NODATA, wildcard expansion and zone cuts. A parent-side or DNAME record never denies names below it.
  - `anchors.rs`: the IANA root KSKs (20326, 38696).
  - **Work limits (KeyTrap):** `DnssecLimits` caps key-tag collisions tried, RRSIGs per RRset, verifications and NSEC3 hashes per client query. NSEC3 above 50 iterations is insecure (RFC 9276). The `Budget` is threaded through like the recursor's.
  - **Test vectors:** the RFC 8080 Ed25519 RRSIGs are the corrected ones from verified erratum 4935; the printed ones are invalid.
- `src/recursor/`: iterative resolution from the root hints (`hints.rs`, primed at startup), implementing `server::Resolver`. `classify.rs` turns one upstream response into Answer / Negative / Referral / Lame and is the bailiwick boundary: only records owned by names inside the sending server's zone are taken, glue only for the referral's NS names, referrals only strictly downward. A response for a name outside the server's zone is lame. An authoritative empty answer without a SOA is still NODATA (common in the wild); "authoritative" is AA, or no RA and no NS records (an upward referral has NS). `mod.rs` holds the walk:
  - Every client query gets one `Limits` budget (upstream queries, referrals, CNAME hops, NS lookups per delegation, nesting depth) threaded through nested resolutions as `Ctx`. Exhaustion is SERVFAIL.
  - A `(name, type)` already on the resolution stack is a cycle (circular glue). In-zone NS names without glue are never looked up.
  - `special.rs` answers names that only have local meaning (`.local`, `home.arpa`, private reverse zones, `localhost`, ...) without any upstream query, before the cache, for every step of a resolution. So the names of the user's devices don't leak, and a public CNAME or NS record can't point the recursor at them. Only DS queries for the `arpa` zones themselves go out (RFC 8375). `.test` is one of these names, so tests use other domains for simulated zones.
  - Delegations and glue live in a separate infra `Cache`, never served as answers. Answers are cached per hop.
  - QNAME minimisation (RFC 9156) asks for A at each revealed label. NXDOMAIN on a minimised name falls back to the full name.
  - Servers are picked by smoothed RTT. A lame server is penalised. An address family that has never answered, or keeps failing, ranks behind one that works, so a broken IPv6 route costs no timeouts.
  - Upstream queries always set DO. DNSSEC records are stripped for clients without DO. Identical concurrent client queries are coalesced.
  - `validate.rs` validates every step before it is cached. The cache stores the validation state, so cache hits do no crypto.
    - **Finding keys:** walk DS/DNSKEY down from the trust anchor toward the signer, or for unsigned data toward its owner, one label at a time. Every DS/DNSKEY fetch goes through the normal cached, budgeted path. The walk stops as insecure at the first delegation proven to have no DS. Stripped signatures in a secure zone are therefore bogus, not insecure.
    - **DNSKEY sets** are validated against the parent DS, or the anchor for the root.
    - **Bogus answers** are first asked again at up to 2 other servers of the zone, within the budget: one server with stale signatures shouldn't break a zone (sba.gov did this). With a bogus answer in hand a retry is only a bonus, so it's cheap: one attempt per server, only servers that look alive (estimated RTT under `udp_timeout`), no NS lookups. If they're bogus too, or don't answer, the bogus answer stands: SERVFAIL with an Extended DNS Error unless the client set CD.
    - **Bogus nameserver addresses** (looked up by dnsink, so not glue) are refused by default. `bogus_nameserver_fallback` uses them as a last resort, once every other address and NS name is exhausted, as Cloudflare does. Empty `trust_anchors` turns validation off; the unsigned recursor tests rely on that.
    - `dnssec_tests.rs` builds a signed hierarchy with the sim signer and tampers with it.
- `src/sim/`: the simulated DNS network, compiled for unit tests and with the `test-util` feature. Servers are closures `Fn(&Message, Proto) -> Behavior` that can reply, send hostile packets (spoofed source, wrong ID, delays) or stay silent; every query is logged. `Zone` is a tiny authoritative zone (referrals with glue, CNAME/DNAME, NXDOMAIN/NODATA with SOA) and `SimNetwork::serve_zones` builds a hierarchy from them. `Zone::sign` (`sign.rs`) adds Ed25519 or ECDSA keys, an NSEC or NSEC3 (optionally opt-out) chain and RRSIGs. Its answers to DO queries carry signatures and denial proofs, and it synthesizes wildcard answers. Use `#[tokio::test(start_paused = true)]` so timeouts are instant and deterministic.
- `tests/server.rs`: end-to-end tests against real listeners on localhost. `tests/encrypted.rs` does the same for DoT, DoH (HTTP/1.1, /2, /3) and DoQ, with an rcgen certificate and real rustls/hyper/quinn/h3 clients. `tests/upstream_live.rs` (one root server) and `tests/recursor_live.rs` (full resolution and DNSSEC from the real anchors) are `#[ignore]`d; run them with `cargo test --test <name> -- --ignored`.
- `fuzz/`: cargo-fuzz targets, a separate crate excluded from the workspace.
- `examples/bench.rs` (needs `--features test-util`): an open-loop load generator. By default it runs dnsink against a simulated hierarchy (optionally signed, with latency); `--server` targets a running resolver and `--names-file` a list of real names. It reports loss, rcodes, latency percentiles, upstream queries per client query, cache size and RSS. `examples/cache_mem.rs` churns the cache at its byte budget and reports RSS against it.
- `dist/dnsink.service`: a hardened systemd unit (DynamicUser, `CAP_NET_BIND_SERVICE` only, a syscall filter, `MemoryDenyWriteExecute`, `--check` before start, SIGHUP on reload). It sets `MIMALLOC_PURGE_DELAY=0` and `MIMALLOC_ARENA_EAGER_COMMIT=0`: with them, RSS stays near 1.1× the cache budget under churn instead of 1.6×, at no measurable throughput cost.
- `dist/org.thegraveyard.dnsink.plist`: the launchd daemon for macOS, run as the role account `_dnsink`, which `dist/macos-setup.sh` creates along with the cache and log directories. It relies on `*:53` meaning the wildcard there: only root may bind port 53 on a specific address there.
- `HomebrewFormula/dnsink.rb`: the Homebrew formula. The repository is its own tap. It builds the latest final release, whose tag `release.sh` fills in, or with `--HEAD` the tap's clone, so only committed work gets built. CI tests `--HEAD`. Its `service` block mirrors the launchd plist: change both. `brew services` only drops root with `--sudo-service-user _dnsink`.
- `.github/workflows/ci.yml`: runs `ci.sh` on Linux (x86_64, ARM64) and macOS, builds both static binaries and runs each as the real systemd service, installs the Homebrew formula and runs its service as `_dnsink`, collects the licence notices (`dist/third-party.sh`; a dependency whose licence isn't in `about.toml` fails), and fuzzes every target for 20 s (5 min weekly). Actions are pinned by commit hash, zig by checksum.
- `release.sh`: bumps the version (also through `-dev.N` and then `-rc.N` pre-releases, with one counter for both; never back to dev, which sorts before rc), commits, tags and pushes. The tag starts `.github/workflows/release.yml`, which runs all of `ci.yml`, packages the Linux binaries that run tested plus a macOS one, and publishes the GitHub release, with the commit titles since the previous one as notes. Started by hand (`gh workflow run release.yml`) it's a dry run without publishing.
- `README.md`: user documentation, including the install steps and the systemd-resolved and Tailscale setups. Keep it in step with the config, the service files and the listeners' behaviour. It describes HEAD, without notes on which version a feature needs: each tag has its own README.

Every parser of untrusted bytes needs a "never panics" proptest and a fuzz target. Tests for hostile input are named `hostile_*`, amplification defences `amplification_*`, anti-spoofing `spoof_*`.

## Commands

```sh
cargo build                      # debug build
cargo run -- -c dev.toml          # run the resolver (no -c: /etc/dnsink/dnsink.toml, else defaults: port 53 on all addresses)
cargo run -- -c dev.toml --check  # validate a config and exit
cargo test                       # all tests
cargo test <name_substring>      # tests whose path contains the substring
cargo test -- --exact mod::test  # one exact test
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt                        # format (cargo fmt --check in CI)
./release.sh patch|minor|major [dev|rc]   # also dev, rc, release; release from main: publishes to GitHub, so only when asked
./ci.sh                          # fmt check + clippy -D warnings + tests; must pass before a phase is done
cargo +nightly fuzz run parse_message -- -max_total_time=60   # needs cargo-fuzz; targets: parse_message, parse_name, dnssec, segment, config, doh, blocklist
cargo build --release --target x86_64-unknown-linux-musl   # static-pie release build; needs `zig` (see below)
cargo build --release --target aarch64-unknown-linux-musl  # same, for ARM boards; test with qemu-aarch64-static
cargo build --release                                      # glibc build: needs only a host C compiler
cargo run --release --example bench --features test-util -- --clients 500 --rate 40 --duration 20   # load test, simulated upstream
cargo run --release --example cache_mem                    # cache RSS against its budget
RUST_LOG=dnsink::recursor=trace cargo run -- -c dev.toml   # every upstream query with its time and result
```

## Architecture guidelines

- **Target:** static Rust binaries linked against musl, with mimalloc as the `#[global_allocator]`. musl's own malloc is slow under concurrent load, so never drop mimalloc on musl builds. A glibc build is the fallback if the musl build ever breaks; a working, future-proof product comes before static linking.
  - **macOS** (Apple silicon, plain `cargo build --release`) works too: CI, every transport and load were tested on an M4. Tests must not assume Linux: only 127.0.0.1 and ::1 exist on its loopback, and there is no `/proc`.
  - **musl toolchain:** aws-lc and mimalloc are C. For the musl targets, `.cargo/config.toml` compiles them with zig (`tools/zig-cc`, via `zig-cc-<target>` links). Its bundled musl headers keep glibc out, since glibc 2.38+ headers leave `__isoc23_*` symbols that musl lacks. Rust's bundled lld links, with the musl libc and start files that come with the Rust target. It needs no cross toolchain.
    - `tools/zig-cc` drops cc-rs's `--target=` and turns off UBSan: zig enables it at `-O0`, and aws-lc's jitterentropy is built at `-O0`.
    - Don't link with zig: it rejects `--fix-cortex-a53-843419`, the workaround for a CPU bug in the Raspberry Pi 3 and Zero 2 W. Real builds contain code it has to patch.
    - The binaries must stay static PIEs, to keep ASLR. rustc does that by itself only on x86_64; `tools/lld-static-pie` does it for aarch64. Check new builds with `file`: they must say `static-pie linked` (CI does).
    - After changing the wrappers, `cargo clean -p aws-lc-sys -p libmimalloc-sys -p dnsink --target <t>`: cargo doesn't notice a script change.
- **Runtime:** fully async on tokio, multi-threaded. Never block a runtime thread. Disk I/O and CPU-heavy work such as bulk DNSSEC validation go to `spawn_blocking`, or are designed to be non-blocking. Upstream queries, client listeners (UDP, TCP, DoH) and cache maintenance are all tasks.
- **Scale:** one design has to work from a home network (a Raspberry Pi-class box, a handful of clients) up to a small business (hundreds of clients). The defaults should be frugal (memory, threads, disk). Larger deployments use the same code paths with higher limits. There is no separate mode or code path for them.
- **Network service:** dnsink listens on LAN interfaces and serves many clients, not only localhost. It must not become an open resolver: answer only clients from the allowed networks. With no configuration, the allowed networks are loopback (`127.0.0.0/8`, `::1`), RFC 1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IPv6 ULA (`fc00::/7`) and link-local (`169.254.0.0/16`, `fe80::/10`). Any other client is refused. The shared address space `100.64.0.0/10` (carrier-grade NAT, Tailscale) is left out of the defaults on purpose.
- **Amplification defences:** the allow-list is the first line of defence. These layers also protect a resolver that is exposed by misconfiguration:
  - Rate limit responses per client address or prefix. Over the limit, send an occasional truncated (TC=1) response instead of dropping every one, so real clients retry over TCP.
  - Answer `ANY` queries minimally (RFC 8482), never with every cached record type.
  - Cap UDP responses at the EDNS buffer size, 1232 bytes by default. Truncate anything larger so the client retries over TCP.
  - Support DNS cookies (RFC 7873/9018). Clients with a valid server cookie may be rate limited less strictly than clients without one.
  - DoH and DNS over TCP need a completed handshake, so they can't amplify. These limits target plain UDP.
- **Hostile authoritative servers:** treat every upstream response as untrusted. A malicious or broken nameserver must not be able to make dnsink do unbounded work or poison its cache:
  - Bailiwick checks: accept glue and additional records only for names inside the zone of the server that sent them. Out-of-bailiwick data is never cached and never used to steer resolution.
  - Glue that is circular or recursive (nameservers whose addresses depend on resolving each other, or on the zone being resolved) is detected and broken off. It must not loop or recurse without bound.
  - Bound the fan-out from referrals (NXNSAttack): cap how many NS names without glue dnsink resolves for one referral. Resolve them lazily, not all at once.
  - Give every client query a total work budget: upstream queries, referral depth, CNAME/DNAME chain length, and nested sub-resolutions for nameserver addresses. When the budget runs out, return SERVFAIL instead of continuing.
  - Bound the cost of DNSSEC validation (KeyTrap, NSEC3 iterations, CVE-2023-50387/50868): cap the key-tag collisions tried, the signature validations per response, and the NSEC3 iteration counts accepted.
  - All of these limits are configurable, with conservative defaults.
- **Forged upstream responses (off-path cache poisoning):**
  - Take every outgoing query ID from a CSPRNG.
  - Send every outgoing query from a fresh, randomly chosen UDP source port. Don't reuse a shared socket.
  - Use 0x20 case randomization on query names and require the exact case back. Remember the servers that don't preserve case, and fall back to plain queries for those servers only.
  - Accept a response only if it matches the outstanding query on server address, port, ID and question section. Drop unsolicited or mismatched packets.
  - Count mismatched responses for each outstanding query. A burst of them suggests a spoofing attempt, so retry that query over TCP.
  - Send DNS cookies to authoritative servers that support them (RFC 7873, client side).
  - DNSSEC validation is the real fix. Everything above protects zones that aren't signed.
- **Cache:** the hot cache lives in memory. Behind it sits compact disk-based storage, so the cache survives restarts and can grow larger than RAM. The memory and disk structures share one compact encoding, so loading entries back from disk is cheap.
- **Cache entry layout** (memory and disk): follow the techniques in Cloudflare's [How we saved 100 terabytes of memory by optimizing 1.1.1.1's DNS cache](https://blog.cloudflare.com/dns-cache-memory-optimization-1111/) (2026). The post covers only the in-memory cache. Apply its ideas to the disk format too, where they fit. The main points:
  - Cached data is immutable, so use `Box<[T]>`/`Box<str>` instead of `Vec`/`String`.
  - Pack booleans into bitflags.
  - Store the answer, authority and additional sections in one list with `u16` section offsets.
  - Leave out the owner name when it equals the query name, and rebuild it from the cache key.
  - Box large `RecordData` variants and keep A/AAAA inline.
  - Store each entry's records as one `Box<[u8]>` of length-prefixed wire-format records. Parse only the records that contain names (for compression), and copy the rest straight into responses.
  - Serialize into a reusable scratch buffer, then copy into an exactly sized allocation.

## Design notes

- This is a recursor, not a forwarder. The resolution path walks referrals from the root down to the authoritative servers. Don't add any "forward to 8.8.8.8" shortcut unless it is asked for explicitly as an optional mode.
- Wildcards in local overrides match whole labels. They can appear at any position, and more than once in one pattern:
  - `*` matches exactly one label. `foo.*.bar.*.tld` matches `foo.baz.bar.quux.tld` but not `foo.a.b.bar.quux.tld`.
  - `**` (greedy) matches one or more labels. `foo.**.tld` matches `foo.a.tld` and `foo.a.b.c.tld`, but not `foo.tld`.
  - `?` matches zero or one label. `foo.?.tld` matches `foo.tld` and `foo.a.tld`.
  - `??` matches zero or more labels. `foo.??.tld` matches `foo.tld`, `foo.a.tld` and `foo.a.b.c.tld`.
- When several overrides match the same name, the most specific one wins, ranked by these rules in order:
  1. An exact name (no wildcards) beats any wildcard pattern.
  2. Fewer wildcard tokens beats more.
  3. Narrower tokens beat broader ones: `*` before `?` before `**` before `??`. With several tokens, the pattern whose broadest token is narrower wins, then the next broadest, and so on.
  4. More literal (non-wildcard) labels beat fewer: `**.example.com` beats `**.com`.
  5. Any remaining tie goes to the pattern listed first in the config.
- An override owns its names. A query for a type the override has no records for gets NODATA, never an upstream answer, so a blocked name can't be reached through its real AAAA. A CNAME override answers every type, and resolution continues at the target.
- Answers from local overrides carry a very low TTL: 5 seconds by default. A global setting changes the default, and each override can set its own TTL. Clients then re-query soon after a local network change instead of keeping a stale answer cached. Don't reuse upstream-style TTLs or the resolver cache's TTL policy for override answers.
