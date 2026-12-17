//! DNS cookies, server side (RFC 7873, server cookie format of RFC 9018).
//!
//! A client that returns a valid server cookie has proven it can receive
//! traffic at its source address, so it cannot be a spoofed amplification
//! victim. The rate limiter treats such clients less strictly.

use std::hash::Hasher;
use std::net::IpAddr;
use std::sync::RwLock;

use siphasher::sip::SipHasher24;

use super::acl::canonical;
use crate::clock::SharedClock;

pub const CLIENT_COOKIE_LEN: usize = 8;
/// Length of a version 1 server cookie (RFC 9018 §4).
pub const SERVER_COOKIE_LEN: usize = 16;
const VERSION: u8 = 1;
/// Accept cookies up to an hour old and five minutes in the future.
const MAX_AGE: i64 = 3600;
const MAX_FUTURE: i64 = 300;
/// Hand out a fresh cookie once the presented one is older than this.
const REFRESH_AGE: i64 = 1800;

/// Result of checking a request's COOKIE option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CookieStatus {
    /// No COOKIE option.
    Absent,
    /// The option has an impossible length: answer FORMERR.
    Malformed,
    /// Only a client cookie, or a server cookie we cannot verify.
    Unverified,
    /// A server cookie we issued, still within its validity window.
    Valid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieCheck {
    pub status: CookieStatus,
    /// COOKIE option data to put in the response (client cookie followed by
    /// a server cookie), when the request carried a usable client cookie.
    pub reply: Option<Box<[u8]>>,
}

struct Secrets {
    current: [u8; 16],
    /// The secret before the last rotation, still accepted (RFC 9018 §5).
    previous: Option<[u8; 16]>,
}

pub struct ServerCookies {
    secrets: RwLock<Secrets>,
    clock: SharedClock,
}

fn hash(secret: &[u8; 16], client: &[u8], header: &[u8], ip: IpAddr) -> [u8; 8] {
    let mut h = SipHasher24::new_with_key(secret);
    h.write(client);
    h.write(header);
    match canonical(ip) {
        IpAddr::V4(v4) => h.write(&v4.octets()),
        IpAddr::V6(v6) => h.write(&v6.octets()),
    }
    h.finish().to_le_bytes()
}

/// Constant-time comparison: don't leak how many hash bytes matched.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl ServerCookies {
    pub fn new(secret: [u8; 16], clock: SharedClock) -> ServerCookies {
        ServerCookies {
            secrets: RwLock::new(Secrets {
                current: secret,
                previous: None,
            }),
            clock,
        }
    }

    /// With a random secret.
    pub fn random(clock: SharedClock) -> ServerCookies {
        let mut secret = [0u8; 16];
        rand::fill(&mut secret);
        ServerCookies::new(secret, clock)
    }

    /// Use `secret` from now on and forget any earlier one (at startup,
    /// when the configured secret replaces the random initial one).
    pub fn reset(&self, secret: [u8; 16]) {
        let mut s = self.secrets.write().expect("cookie secrets lock");
        *s = Secrets {
            current: secret,
            previous: None,
        };
    }

    /// The secret cookies are issued with.
    pub fn current_secret(&self) -> [u8; 16] {
        self.secrets.read().expect("cookie secrets lock").current
    }

    /// Start issuing cookies with `secret`; the old one stays accepted until
    /// the next rotation.
    pub fn rotate(&self, secret: [u8; 16]) {
        let mut s = self.secrets.write().expect("cookie secrets lock");
        s.previous = Some(std::mem::replace(&mut s.current, secret));
    }

    fn now(&self) -> u32 {
        self.clock.unix_secs() as u32
    }

    /// A new server cookie for this client.
    fn issue(&self, client: &[u8], ip: IpAddr) -> [u8; SERVER_COOKIE_LEN] {
        let mut cookie = [0u8; SERVER_COOKIE_LEN];
        cookie[0] = VERSION;
        cookie[4..8].copy_from_slice(&self.now().to_be_bytes());
        let secret = self.secrets.read().expect("cookie secrets lock").current;
        let h = hash(&secret, client, &cookie[..8], ip);
        cookie[8..].copy_from_slice(&h);
        cookie
    }

    /// Check a request's COOKIE option data from client address `ip`.
    pub fn check(&self, option: Option<&[u8]>, ip: IpAddr) -> CookieCheck {
        let Some(opt) = option else {
            return CookieCheck {
                status: CookieStatus::Absent,
                reply: None,
            };
        };
        if opt.len() != CLIENT_COOKIE_LEN && !(16..=40).contains(&opt.len()) {
            return CookieCheck {
                status: CookieStatus::Malformed,
                reply: None,
            };
        }
        let (client, server) = opt.split_at(CLIENT_COOKIE_LEN);
        let reply = |server: &[u8]| -> Option<Box<[u8]>> { Some([client, server].concat().into()) };

        if server.len() == SERVER_COOKIE_LEN && server[0] == VERSION {
            let ts = u32::from_be_bytes(server[4..8].try_into().expect("4 bytes"));
            let age = self.now().wrapping_sub(ts) as i32 as i64;
            if (-MAX_FUTURE..=MAX_AGE).contains(&age) {
                let secrets = self.secrets.read().expect("cookie secrets lock");
                // The reserved bytes are hashed as received, not forced to zero.
                let ok_current = ct_eq(
                    &hash(&secrets.current, client, &server[..8], ip),
                    &server[8..],
                );
                let ok_previous = !ok_current
                    && secrets
                        .previous
                        .is_some_and(|p| ct_eq(&hash(&p, client, &server[..8], ip), &server[8..]));
                drop(secrets);
                if ok_current || ok_previous {
                    let fresh = ok_current && age <= REFRESH_AGE;
                    return CookieCheck {
                        status: CookieStatus::Valid,
                        reply: if fresh {
                            reply(server)
                        } else {
                            reply(&self.issue(client, ip))
                        },
                    };
                }
            }
        }
        CookieCheck {
            status: CookieStatus::Unverified,
            reply: reply(&self.issue(client, ip)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::MockClock;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn secret(s: &str) -> [u8; 16] {
        hex(s).try_into().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    const SECRET_A: &str = "e5e973e5a6b2a43f48e7dc849e37bfcf";

    #[test]
    fn rfc9018_a1_learning_a_new_cookie() {
        let clock = MockClock::new(1559731985);
        let c = ServerCookies::new(secret(SECRET_A), clock);
        let check = c.check(Some(&hex("2464c4abcf10c957")), ip("198.51.100.100"));
        assert_eq!(check.status, CookieStatus::Unverified);
        assert_eq!(
            check.reply.as_deref(),
            Some(&hex("2464c4abcf10c957010000005cf79f111f8130c3eee29480")[..])
        );
    }

    #[test]
    fn rfc9018_a2_renewed_after_half_an_hour() {
        let clock = MockClock::new(1559734385);
        let c = ServerCookies::new(secret(SECRET_A), clock);
        let req = hex("2464c4abcf10c957010000005cf79f111f8130c3eee29480");
        let check = c.check(Some(&req), ip("198.51.100.100"));
        assert_eq!(check.status, CookieStatus::Valid);
        assert_eq!(
            check.reply.as_deref(),
            Some(&hex("2464c4abcf10c957010000005cf7a871d4a564a1442aca77")[..])
        );
    }

    #[test]
    fn rfc9018_a3_nonzero_reserved_and_expiry() {
        let req = hex("fc93fc62807ddb8601abcdef5cf78f71a314227b6679ebf5");
        let client = ip("203.0.113.203");
        // Within its window the cookie verifies, reserved bytes and all.
        let clock = MockClock::new(1559727985 + 60);
        let c = ServerCookies::new(secret(SECRET_A), clock.clone());
        assert_eq!(c.check(Some(&req), client).status, CookieStatus::Valid);
        // At the RFC's time it is over an hour old: a new cookie is issued.
        clock.set_unix(1559734700);
        let check = c.check(Some(&req), client);
        assert_eq!(check.status, CookieStatus::Unverified);
        assert_eq!(
            check.reply.as_deref(),
            Some(&hex("fc93fc62807ddb86010000005cf7a9acf73a7810aca2381e")[..])
        );
    }

    #[test]
    fn rfc9018_a4_ipv6_rolled_over_secret() {
        let clock = MockClock::new(1559741961);
        let c = ServerCookies::new(secret("dd3bdf9344b678b185a6f5cb60fca715"), clock);
        c.rotate(secret("445536bcd2513298075a5d379663c962"));
        let req = hex("22681ab97d52c298010000005cf7c57926556bd0934c72f8");
        let check = c.check(Some(&req), ip("2001:db8:220:1:59de:d0f4:8769:82b8"));
        assert_eq!(check.status, CookieStatus::Valid);
        assert_eq!(
            check.reply.as_deref(),
            Some(&hex("22681ab97d52c298010000005cf7c609a6bb79d16625507a")[..])
        );
    }

    #[test]
    fn fresh_valid_cookie_is_echoed() {
        let clock = MockClock::new(1_700_000_000);
        let c = ServerCookies::new([7; 16], clock.clone());
        let first = c.check(Some(&[1; 8]), ip("192.168.1.5")).reply.unwrap();
        clock.set_unix(1_700_000_100);
        let second = c.check(Some(&first), ip("192.168.1.5"));
        assert_eq!(second.status, CookieStatus::Valid);
        assert_eq!(second.reply.as_deref(), Some(&first[..]));
    }

    #[test]
    fn hostile_cookie_from_other_address_or_tampered() {
        let clock = MockClock::new(1_700_000_000);
        let c = ServerCookies::new([7; 16], clock);
        let cookie = c.check(Some(&[1; 8]), ip("192.168.1.5")).reply.unwrap();
        assert_eq!(
            c.check(Some(&cookie), ip("192.168.1.6")).status,
            CookieStatus::Unverified
        );
        let mut tampered = cookie.to_vec();
        tampered[23] ^= 1;
        assert_eq!(
            c.check(Some(&tampered), ip("192.168.1.5")).status,
            CookieStatus::Unverified
        );
        let mut other_client = cookie.to_vec();
        other_client[0] ^= 1;
        assert_eq!(
            c.check(Some(&other_client), ip("192.168.1.5")).status,
            CookieStatus::Unverified
        );
    }

    #[test]
    fn hostile_cookie_too_far_in_future() {
        let clock = MockClock::new(1_700_000_000);
        let c = ServerCookies::new([7; 16], clock.clone());
        let cookie = c.check(Some(&[1; 8]), ip("10.0.0.1")).reply.unwrap();
        clock.set_unix(1_700_000_000 - 301);
        assert_eq!(
            c.check(Some(&cookie), ip("10.0.0.1")).status,
            CookieStatus::Unverified
        );
        clock.set_unix(1_700_000_000 - 299);
        assert_eq!(
            c.check(Some(&cookie), ip("10.0.0.1")).status,
            CookieStatus::Valid
        );
    }

    #[test]
    fn secret_dropped_after_two_rotations() {
        let clock = MockClock::new(1_700_000_000);
        let c = ServerCookies::new([1; 16], clock);
        let cookie = c.check(Some(&[1; 8]), ip("10.0.0.1")).reply.unwrap();
        c.rotate([2; 16]);
        assert_eq!(
            c.check(Some(&cookie), ip("10.0.0.1")).status,
            CookieStatus::Valid
        );
        c.rotate([3; 16]);
        assert_eq!(
            c.check(Some(&cookie), ip("10.0.0.1")).status,
            CookieStatus::Unverified
        );
    }

    #[test]
    fn lengths() {
        let c = ServerCookies::new([1; 16], MockClock::new(0));
        let ip = ip("10.0.0.1");
        assert_eq!(c.check(None, ip).status, CookieStatus::Absent);
        for bad in [0usize, 7, 9, 15, 41] {
            assert_eq!(
                c.check(Some(&vec![0; bad]), ip).status,
                CookieStatus::Malformed,
                "{bad}"
            );
        }
        // A 32-byte option is well-formed but not one of ours.
        let check = c.check(Some(&[0; 32]), ip);
        assert_eq!(check.status, CookieStatus::Unverified);
        assert_eq!(check.reply.unwrap().len(), 24);
    }
}
