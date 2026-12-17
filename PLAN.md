# dnsink implementation plan

## Context

dnsink is a bare `cargo new` scaffold. `CLAUDE.md` defines what it must become: a caching, recursive DNS resolver for the LAN that replaces the ISP resolver. It needs DNSSEC, encrypted transports, wildcard local overrides, and a compact memory+disk cache, and it must be hardened against amplification, hostile authoritative servers and off-path spoofing. This plan builds it test-first, in phases. Each security feature is designed and tested in the phase that introduces its attack surface, not bolted on at the end.

Decisions taken (record them in `CLAUDE.md` in phase 0):
- Own DNS wire codec (no hickory)
- Custom append-only segment log for the disk cache
- TOML config
- Transports: UDP, TCP, DoT, DoH over h2 and h3, DoQ

## Ground rules (every phase)

- **TDD:** write the failing tests first (unit, table and proptest), then the implementation. Each phase ends green on `cargo test` and on `cargo clippy --all-targets -- -D warnings`.
- **Lib + thin bin:** `src/lib.rs` holds everything and `src/main.rs` only wires it together, so integration tests in `tests/` can drive real components.
- **Injected seams for deterministic tests:**
  - `Clock` trait, for TTLs, rate limiting and cookie timestamps
  - `Rng` source
  - `Transport` trait for upstream I/O, with a real UDP/TCP implementation and a simulated network
- **No unsafe code:** `#![forbid(unsafe_code)]` in the crate.
- **Parsers never panic on input:** every parser of untrusted bytes (wire codec, disk loader, config) gets a proptest "never panics" test, plus a `cargo-fuzz` target under `fuzz/`.
- **Check docs first:** look up current crate APIs with Context7 before using them, especially quinn, h3, hyper, rustls and aws-lc-rs.

## Crate layout (target)

```
src/
  main.rs          CLI, config load, runtime start, mimalloc global allocator
  lib.rs
  wire/            codec: header, name, question, rr, rdata, message builder (compression)
  overrides/       pattern parser, matcher, specificity ranking
  server/          listeners (udp, tcp, dot, doh, doq), acl, rrl, cookies, response shaping
  upstream/        outgoing query client: ids, ports, 0x20, matching, tcp fallback, client cookies
  recursor/        iterative resolution, delegation handling, budget, bailiwick, server selection
  cache/           compact entry encoding, sharded memory cache, eviction, negative cache
  store/           disk segment log, index rebuild, compaction
  dnssec/          trust anchor, canonical form, rrsig/ds/dnskey validation, nsec/nsec3, limits
  config/          TOML schema, validation, hot reload
tests/
  sim/             simulated DNS universe (shared test harness)
fuzz/              cargo-fuzz targets
```

Main dependencies:
- tokio, mimalloc, rand
- aws-lc-rs: all crypto (DNSSEC, TLS, QUIC), replacing ring after phase 10 for post-quantum TLS key exchange (X25519MLKEM768). Ed448 is unsupported, so it is treated as an unknown algorithm, which RFC 4035 says makes the zone insecure.
- rustls with tokio-rustls, quinn, h3 with h3-quinn, hyper with hyper-util
- siphasher (RFC 9018 cookies)
- serde with toml, tracing, thiserror

Dev dependencies: proptest, rcgen (test certificates), tempfile.

## Phases

### 0. Scaffolding
- Add the lib/bin split, the dependencies, the mimalloc `#[global_allocator]`, a tracing subscriber and `forbid(unsafe_code)`.
- Add `fuzz/` with an empty target and a `just`-free `ci.sh` that runs fmt check, clippy and test.
- Add the decisions above to `CLAUDE.md`.

### 1. Wire codec: the first security boundary
Write these tests first:
- RFC 1035 example messages
- Malformed inputs:
  - compression pointer loops, forward pointers and pointers past the end
  - labels over 63 bytes, names over 255 bytes
  - section counts larger than the data
  - truncated RDATA, RDLENGTH mismatch
- Proptest round trip (build, then parse, gives the same message) and a never-panics proptest
- Fuzz targets: `parse_message`, `parse_name`

Then implement:
- Zero-copy reader over `&[u8]`, with a hard cap on compression pointer jumps
- Typed RDATA for A, AAAA, NS, CNAME, DNAME, SOA, MX, TXT, PTR, SRV, OPT, DS, DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM. Any other type stays opaque bytes.
- Message builder with name compression and a size limit, which truncates cleanly and sets TC
- Case-insensitive name comparison and case-preserving 0x20 helpers (randomise, verify exact echo)

### 2. Local override matcher
Write table tests first, built from every example in `CLAUDE.md`:
- `*` matches exactly 1 label, `**` matches 1 or more, `?` matches 0 or 1, `??` matches 0 or more
- Multiple tokens in one pattern, tokens at any position

Specificity tests cover the four ranking rules, with config order as the tiebreak. A proptest checks that an exact name always beats any wildcard pattern that also matches.

Then implement:
- Pattern parser, rejecting tokens inside a label such as `fo*o`
- Label matcher using DP over labels, O(n·m) with no exponential backtracking (a test covers a pathological `??.??.??…` pattern)
- Index: exact-name hash map first, then wildcard patterns grouped by their last fixed label
- Answers use the override TTL (default 5 s, a global setting, per-override value allowed)

### 3. Server front end and amplification defences
Write tests first:
- ACL default allow-list table: every listed range inside and just outside its edges, and `100.64.0.0/10` refused
- Rate limiter driven by a mock clock: token bucket per client prefix (/24 IPv4, /56 IPv6, both configurable), with occasional truncated "slip" responses
- ANY queries get a minimal RFC 8482 answer
- UDP responses are capped at 1232 bytes (or the client's smaller EDNS size) and truncate with TC
- Server cookies (RFC 9018) checked against the test vectors in the RFC's appendix. A valid cookie gets the looser rate limit.
- Integration test: a real UDP and TCP listener on localhost answers override queries. REFUSED for clients outside the ACL, SERVFAIL as the stub for anything else.

Then implement the UDP and TCP listeners (TCP with idle timeout, pipelining and a per-client connection cap), plus the query pipeline:

ACL → parse → cookies/rate limit → overrides → `Resolver` trait → response shaping

### 4. Upstream client and anti-spoofing
Build `tests/sim` first. It is a simulated network of authoritative servers (an IP→zone map) behind the `Transport` trait, and can inject hostile behaviour: spoofed packets, wrong IDs, wrong case, wrong question, delayed real answers. The same harness serves phases 5–7.

Write tests first:
- Responses with a mismatched ID, source, port, question or 0x20 case are rejected
- A burst of mismatched responses triggers a retry over TCP
- A server that doesn't preserve case is remembered and gets plain queries
- Client cookies are sent and remembered per server
- Timeouts and retries are bounded
- Statistical test: query IDs and source ports are not repeated or sequential across N queries

Then implement:
- IDs from a CSPRNG
- A fresh random-port UDP socket per query, behind a small abstraction, so a pre-bound random port pool can replace it later if load requires
- Strict response matching
- TCP fallback on TC or suspected spoofing
- Per-server state: smoothed round-trip time, 0x20 support, cookie

### 5. In-memory cache with the compact encoding
Write tests first:
- Entry encode/decode round trip, owner left out when it equals the query name, section offsets correct
- TTL expiry and decrement with a mock clock, and a TTL cap
- Negative caching (RFC 2308: NXDOMAIN and NODATA with SOA minimum)
- Eviction respects the capacity limit
- A size regression test asserts bytes per entry for the benchmark mix in the Cloudflare post (an A/AAAA/TXT mix), so memory doesn't creep back up unnoticed

Then implement, following the Cloudflare techniques in `CLAUDE.md`:
- Immutable `Box<[u8]>` entries of length-prefixed wire-format records
- Bitflags; a boxed rare owner
- Encoding through a scratch buffer, then copied into an exactly sized allocation
- A sharded concurrent map keyed by (name, type, class, DNSSEC state)
- CLOCK-style eviction
- The entry encoding is shared with `store/`

### 6. Recursor and hostile authoritative servers
Write tests first, all in the simulated network:
- Happy paths: resolution from the root, referral following, CNAME and DNAME chasing, NXDOMAIN, NODATA, lame delegations, fallback to the next server
- Hostile scenarios, each a named test:
  - Out-of-bailiwick glue and additional records are ignored, never cached and never followed
  - Circular glue: NS records for A served by B, and B's by A, or NS names inside the zone being resolved without glue. Resolution terminates with SERVFAIL within the budget.
  - NXNSAttack referral: many NS names without glue. Only up to the cap are resolved, one at a time as needed. The test asserts the upstream query count.
  - Overly long CNAME chains and CNAME loops
  - A referral that loops back up the tree (an upward referral)
  - Budget exhaustion returns SERVFAIL, and the test asserts the total upstream queries per client query never exceed the budget

Then implement:
- Compiled-in root hints, with a priming query at startup
- QNAME minimisation (RFC 9156), following the privacy spirit of resolving everything locally
- Server selection by smoothed round-trip time
- A delegation cache in `cache/`
- A per-query `Budget` threaded through all sub-resolutions
- Requery coalescing: concurrent identical queries share one upstream resolution

### 7. DNSSEC validation
Write tests first:
- Canonical form and RRset ordering (RFC 4034 §6)
- Signature verification against the published RFC test vectors: RFC 5702 (RSA/SHA-256 and SHA-512), RFC 6605 (ECDSA), RFC 8080 (Ed25519)
- Signed test zones generated inside the simulated network (signed with aws-lc-rs in test code). Covers secure, insecure (unsigned delegation), bogus (bad signature, expired signature, missing DS), NSEC and NSEC3 denial, and wildcard expansion proofs.
- KeyTrap and NSEC3 attacks as named tests:
  - Colliding key tags
  - Many RRSIGs per RRset
  - An NSEC3 iteration count above the cap is treated as insecure (RFC 9276 guidance)
  - Each asserts the cap on validation work per response

Then implement:
- The root trust anchor (built-in, plus overridable from config)
- The chain-of-trust walk sharing the recursor's budget
- AD/CD/DO bit semantics
- Bogus answers become SERVFAIL with Extended DNS Errors (RFC 8914)
- Validation state stored in cache entries

RFC 5011 automatic trust anchor rollover is a later follow-up item.

### 8. Disk-backed store
Write tests first:
- Write, restart, reload round trip
- A truncated tail segment and a corrupted record (CRC mismatch) are skipped, never panic
- Unknown segment version is ignored
- Expired entries are dropped on load
- Compaction reclaims space and keeps live entries
- Fuzz target for the segment loader

Then implement:
- Append-only segment files: a versioned header, records of [len | crc32 | entry bytes in the shared encoding | expiry]
- The memory cache writes behind to disk, and entries evicted from memory stay readable from disk
- The index is rebuilt at startup
- Background compaction
- All file I/O through `spawn_blocking`

### 9. Config and hot reload
Write tests first:
- TOML schema parse and validation errors: bad patterns, bad CIDRs, conflicting listeners
- Defaults match `CLAUDE.md`: 5 s override TTL, private-network ACL, 1232 bytes, the limits
- A reload swaps overrides and the ACL atomically, while queries in flight keep the old snapshot

Then implement the `Config` struct (serde), `ArcSwap`-style snapshot swapping, and reload on SIGHUP and on file change. A bad config on reload keeps the old one and logs an error.

### 10. Encrypted transports
Write tests first: integration tests with rcgen self-signed certificates, one per transport:
- DoT
- DoH over HTTP/2: GET with `?dns=` and POST with `application/dns-message`
- DoH over HTTP/3
- DoQ (RFC 9250)

The ACL and the shared pipeline apply to every transport. Plus a certificate reload test.

Then implement:
- rustls with aws-lc-rs as the crypto provider, post-quantum key exchange preferred
- Certificate and key paths from config, reloaded through phase 9
- Per-transport connection and stream limits

### 11. Hardening, scale and release
- Load test with an in-repo `dnsink-bench` example binary or `dnsperf` if installed: small-business scale (hundreds of clients) against the simulated network, then against the real internet
- Profile memory per entry against the phase 5 regression numbers
- Run every fuzz target for a fixed time
- Release builds for x86_64 and aarch64 musl
- Update `CLAUDE.md` with the real module layout and any new commands

Done. Found and fixed along the way:
- A clock race in the rate limiter underflowed, panicked under its lock and poisoned it: every later query panicked. Locks are poison-tolerant now, with a clippy rule.
- One client with slow names could take every UDP in-flight slot: there is now a per-client share.
- IPv6 rate limiting per `/64` lumped a whole SLAAC LAN together: the default is now `/128`.
- Extras: EDNS padding on encrypted transports, QUIC Retry under load, a hardened systemd unit.
- Real-world resolution, tested against the Tranco top 10k next to 1.1.1.1:
  - NODATA without SOA, servers that mangle cookies or reject them, bogus answers from one stale server (retried elsewhere), adaptive timeouts.
  - Result: no timeouts, and as many SERVFAILs as Cloudflare (15 each). The rest differ for reasons outside dnsink: unreachable or geo-filtered servers, expired signatures.

## Verification

- Every phase ends green on `./ci.sh` (fmt check, clippy `-D warnings`, `cargo test`).
- Security features each have a named test, findable with `cargo test hostile_`, `cargo test spoof_` and `cargo test amplification_`.
- End to end, after phase 6:
  - `cargo run -- --config dev.toml`
  - `dig @127.0.0.1 -p 5353 example.com`, including `+dnssec` from phase 7
  - `dig @127.0.0.1 -p 5353 anything.lan` for an override
  - `kdig +tls` and `kdig +https` for DoT and DoH from phase 10
- `cargo +nightly fuzz run <target> -- -max_total_time=60` for each fuzz target before a phase that adds a parser is called done.
- Release: `cargo build --release --target x86_64-unknown-linux-musl`, then run the binary in a minimal container to confirm it is static.
