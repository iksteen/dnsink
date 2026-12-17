# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

dnsink is a locally hosted, caching, recursive DNS resolver written in Rust (edition 2024). It resolves names itself, starting from the root servers, rather than forwarding to an upstream resolver. It runs as a DNS server on the local network and replaces the ISP's DNS server for every client there: clients point at it directly, for example through DHCP.

Planned feature set:
- Full iterative recursion from the root hints, with a cache that respects TTLs
- DNSSEC validation
- Client transports: plain UDP/TCP, DNS-over-TLS, DoH (HTTP/2 and HTTP/3) and DNS-over-QUIC
- Local overrides that are easy to configure, including multi-level and greedy wildcard matching

Implementation follows the phased plan in `PLAN.md` (test-first, security features tested in the phase that introduces their attack surface). Decisions already made:
- Own DNS wire codec (no hickory): the cache stores raw wire format, and the parser is the main attack surface.
- Disk cache is a custom append-only segment log, not an embedded database.
- Config is TOML.

## Layout

- `src/lib.rs` holds everything; `src/main.rs` only wires it together (allocator, logging, runtime). The crate is `#![forbid(unsafe_code)]`.
- `src/wire/`: the DNS codec. `Reader` is a bounds-checked cursor over a whole message (compression pointers must point strictly backwards, at most 32 per name). `Message::parse` turns bytes into owned types. `MessageBuilder` serializes under a size limit: it compresses names, reserves room for the OPT record, sets TC when the question/answer/authority sections overflow, and supports checkpoint/rollback to drop whole RRsets. `Name` compares case-insensitively; use `eq_exact` for 0x20 checks.
- `src/overrides/`: local overrides. `Pattern` parses and matches whole-label wildcards with a DP matcher (O(tokens × labels), no backtracking). `OverrideSet` indexes exact names in a hash map and wildcard patterns by their rightmost literal label, with each bucket pre-sorted by `Specificity`.
- `src/clock.rs`: the `Clock` trait. Anything time-based (rate limits, cookies, TTLs) takes a `SharedClock`, so tests use `MockClock`.
- `src/server/`: the client-facing side. `Handler::handle` is the pipeline shared by every transport: parse → cookies → rate limit (UDP only) → ACL → sanity checks → overrides (following CNAME overrides) → `Resolver` → response shaping. `Resolver` is the seam to the recursor; `ServFail` is a stub for tests. `udp.rs` and `tcp.rs` are thin listeners; `tcp::serve_connection` works on any `AsyncRead`/`AsyncWrite` pair so TLS can reuse it.
  - Responses to responses (QR=1) and unparseable headers are dropped silently; a parseable header with a broken body gets FORMERR.
  - Outsiders get REFUSED (subject to the rate limiter on UDP). ANY gets a synthesized RFC 8482 HINFO and never reaches the resolver.
  - A response that overflows the size limit is sent empty with TC set, not partially filled.
  - The rate limiter tracks single hosts by default (`/32`, `/64`), not `/24`: on a LAN a whole office shares one `/24`. Clients with a valid server cookie get a separate bucket with a 10× larger limit.
- `src/upstream/`: the outgoing query client (`UpstreamClient::query`, iterative, RD=0). `net::Network` is the I/O seam: `RealNetwork` uses real sockets, `sim::SimNetwork` simulates servers. Per-server state (smoothed RTT, 0x20 support, EDNS support, cookies) lives in a bounded table.
  - A wrong 0x20 case over UDP only moves that query to TCP. 0x20 is disabled for a server only when its TCP answer has the wrong case too, so a spoofer can never switch it off.
  - A server that once sent a server cookie and then answers without one is treated the same way: retry over TCP, and re-learn the cookie.
- `src/cache/`: the in-memory response cache. `entry.rs` is the compact encoding shared with the future disk store: one `Box<[u8]>` of length-prefixed wire records per cached response, owner elided when it equals the query name, `u16` section offsets, bitflags for negative/validation state. Record TTLs are capped to the entry lifetime at encode time and counted down at decode time. `mod.rs` shards entries into slot vectors indexed by a `hashbrown::HashTable<u32>` (one copy of each key), hashed with randomly keyed SipHash, evicted with CLOCK under a byte budget (default 32 MiB). Cache time is monotonic seconds, never wall time.
  - Negative answers are cached for min(SOA TTL, SOA MINIMUM), capped at 1 h, and not at all without a SOA. Bogus answers live at most 60 s. SERVFAIL is never cached.
  - `tests/cache_size.rs` counts real heap bytes per entry with a counting allocator on the Cloudflare benchmark mix and fails above 420 bytes (currently about 260). Keep it the only test in that file.
- `src/recursor/`: iterative resolution from the root hints (`hints.rs`, primed at startup), implementing `server::Resolver`. `classify.rs` turns one upstream response into Answer / Negative / Referral / Lame and is the bailiwick boundary: only records owned by names inside the sending server's zone are taken, glue only for the referral's NS names, referrals only strictly downward. `mod.rs` holds the walk:
  - Every client query gets one `Limits` budget (upstream queries, referrals, CNAME hops, NS lookups per delegation, nesting depth) threaded through nested resolutions as `Ctx`. Exhaustion is SERVFAIL.
  - A `(name, type)` already on the resolution stack is a cycle (circular glue). In-zone NS names without glue are never looked up.
  - Delegations and glue live in a separate infra `Cache`, never served as answers. Answers are cached per hop.
  - QNAME minimisation (RFC 9156) asks for A at each revealed label. NXDOMAIN on a minimised name falls back to the full name.
  - Servers are picked by smoothed RTT. A lame server is penalised. An address family that has never answered, or keeps failing, ranks behind one that works, so a broken IPv6 route costs no timeouts.
  - Upstream queries always set DO. DNSSEC records are stripped for clients without DO. Identical concurrent client queries are coalesced.
- `src/sim/`: the simulated DNS network, compiled for unit tests and with the `test-util` feature. Servers are closures `Fn(&Message, Proto) -> Behavior` that can reply, send hostile packets (spoofed source, wrong ID, delays) or stay silent; every query is logged. `Zone` is a tiny authoritative zone (referrals with glue, CNAME/DNAME, NXDOMAIN/NODATA with SOA) and `SimNetwork::serve_zones` builds a hierarchy from them. Use `#[tokio::test(start_paused = true)]` so timeouts are instant and deterministic.
- `tests/server.rs`: end-to-end tests against real listeners on localhost. `tests/upstream_live.rs` talks to a real root server and is `#[ignore]`d; run it with `cargo test --test upstream_live -- --ignored`.
- `fuzz/`: cargo-fuzz targets, a separate crate excluded from the workspace.

Every parser of untrusted bytes needs a "never panics" proptest and a fuzz target. Tests for hostile input are named `hostile_*`, amplification defences `amplification_*`, anti-spoofing `spoof_*`.

## Commands

```sh
cargo build                      # debug build
cargo run -- <args>              # run the resolver
cargo test                       # all tests
cargo test <name_substring>      # tests whose path contains the substring
cargo test -- --exact mod::test  # one exact test
cargo clippy --all-targets -- -D warnings
cargo fmt                        # format (cargo fmt --check in CI)
./ci.sh                          # fmt check + clippy -D warnings + tests; must pass before a phase is done
cargo +nightly fuzz run parse_message -- -max_total_time=60   # needs cargo-fuzz installed
cargo build --release --target x86_64-unknown-linux-musl   # static release build
cargo build --release --target aarch64-unknown-linux-musl  # same, for ARM boards (needs an aarch64 linker)
```

## Architecture guidelines

- **Target:** static Rust binaries linked against musl, with mimalloc as the `#[global_allocator]`. musl's own malloc is slow under concurrent load, so never drop mimalloc on musl builds.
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
