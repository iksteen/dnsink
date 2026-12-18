//! One blocklist: a streaming parser for the common text formats, and the
//! compact set it produces.
//!
//! Lists hold hundreds of thousands of names, and lookups only ask "is it
//! in there", so a list keeps a 64-bit hash per name instead of the name:
//! 8 bytes each. The hash is keyed with a random secret, so nobody can
//! craft a name that collides with a listed one, and by accident it
//! happens once in 10^13 lookups for a list of a million names.

use std::hash::Hasher;
use std::net::IpAddr;

use siphasher::sip::SipHasher13;
use thiserror::Error;

use crate::wire::{MAX_LABEL_LEN, MAX_NAME_LEN, Name};

/// Names in one list. Real ones stay far below this; it bounds what a
/// broken or hostile list can make us store (40 MB).
pub const MAX_ENTRIES: usize = 5_000_000;
/// Longer lines can't hold a name in any format we read.
const MAX_LINE: usize = 1024;

/// The secret all lists of one process hash names with.
#[derive(Clone, Copy)]
pub struct HashKey(u64, u64);

impl HashKey {
    pub fn random() -> HashKey {
        HashKey(rand::random(), rand::random())
    }

    /// Hash a lowercase name (or suffix of one) in wire format.
    fn hash(self, wire: &[u8], scope: Scope) -> u64 {
        let mut h = SipHasher13::new_with_keys(self.0, self.1);
        h.write(wire);
        h.write_u8(scope as u8);
        h.finish()
    }
}

/// What an entry covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// Only the name itself.
    Exact = 0,
    /// The name and everything below it.
    Subtree = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ListError {
    #[error("no domain names in it")]
    Empty,
    #[error("more than {MAX_ENTRIES} names")]
    TooManyEntries,
}

/// What a list says about a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    /// An exception rule (`@@||name^`) covers it.
    Allowed,
    Blocked,
    None,
}

/// A parsed blocklist.
#[derive(Debug, PartialEq, Eq)]
pub struct List {
    blocked: HashSet64,
    allowed: HashSet64,
    /// Lines that looked like rules but that DNS can't express.
    pub skipped: usize,
}

impl List {
    /// How many names it blocks.
    pub fn len(&self) -> usize {
        self.blocked.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocked.0.is_empty()
    }

    pub fn check(&self, name: &HashedName) -> Match {
        if name.0.iter().any(|&h| self.allowed.contains(h)) {
            Match::Allowed
        } else if name.0.iter().any(|&h| self.blocked.contains(h)) {
            Match::Blocked
        } else {
            Match::None
        }
    }
}

/// The hashes under which a list could cover one name: hash once, then
/// check every list.
pub struct HashedName(Vec<u64>);

impl HashedName {
    pub fn new(key: HashKey, name: &Name) -> HashedName {
        let wire = name.as_wire().to_ascii_lowercase();
        let mut hashes = vec![key.hash(&wire, Scope::Exact)];
        let mut pos = 0;
        while wire[pos] != 0 {
            hashes.push(key.hash(&wire[pos..], Scope::Subtree));
            pos += 1 + wire[pos] as usize;
        }
        HashedName(hashes)
    }
}

/// A sorted array of uniformly distributed hashes.
#[derive(Debug, Default, PartialEq, Eq)]
struct HashSet64(Box<[u64]>);

impl HashSet64 {
    fn new(mut hashes: Vec<u64>) -> HashSet64 {
        hashes.sort_unstable();
        hashes.dedup();
        HashSet64(hashes.into_boxed_slice())
    }

    /// The hashes are uniform, so `h` sits close to its proportional
    /// position: gallop out from there, then search the small window.
    fn contains(&self, h: u64) -> bool {
        let s = &self.0;
        if s.is_empty() {
            return false;
        }
        let guess = ((h as u128 * s.len() as u128) >> 64) as usize;
        let mut step = 16;
        let (mut lo, mut hi) = (guess, guess);
        while lo > 0 && s[lo] > h {
            lo = lo.saturating_sub(step);
            step *= 2;
        }
        step = 16;
        while hi < s.len() && s[hi] < h {
            hi = (hi + step).min(s.len());
            step *= 2;
        }
        s[lo..(hi + 1).min(s.len())].binary_search(&h).is_ok()
    }
}

/// Parses a list fed to it in chunks. Every line may be in any of these
/// formats:
///
/// - hosts file: `0.0.0.0 ads.example` blocks that name
/// - plain domains: `ads.example` blocks that name
/// - wildcard domains: `*.ads.example` blocks it and everything below
/// - Adblock: `||ads.example^` blocks it and everything below,
///   `@@||ads.example^` makes an exception
///
/// Anything else (URL paths, cosmetic rules, regexes, rules with options)
/// is about web pages, not names, and is skipped.
pub struct ListParser {
    key: HashKey,
    /// The start of a line whose end hasn't arrived yet.
    partial: Vec<u8>,
    /// The current line is over `MAX_LINE`: drop the rest of it.
    overlong: bool,
    blocked: Vec<u64>,
    allowed: Vec<u64>,
    skipped: usize,
}

impl ListParser {
    pub fn new(key: HashKey) -> ListParser {
        ListParser {
            key,
            partial: Vec::new(),
            overlong: false,
            blocked: Vec::new(),
            allowed: Vec::new(),
            skipped: 0,
        }
    }

    pub fn feed(&mut self, mut chunk: &[u8]) -> Result<(), ListError> {
        while let Some(end) = chunk.iter().position(|&b| b == b'\n') {
            let (line, rest) = (&chunk[..end], &chunk[end + 1..]);
            if self.overlong || self.partial.len() + line.len() > MAX_LINE {
                self.skipped += 1;
            } else if self.partial.is_empty() {
                self.line(line);
            } else {
                let mut whole = std::mem::take(&mut self.partial);
                whole.extend_from_slice(line);
                self.line(&whole);
                // Keep the allocation for the next partial line.
                self.partial = whole;
            }
            self.partial.clear();
            self.overlong = false;
            chunk = rest;
            if self.blocked.len() + self.allowed.len() > MAX_ENTRIES {
                return Err(ListError::TooManyEntries);
            }
        }
        if self.partial.len() + chunk.len() > MAX_LINE {
            self.overlong = true;
            self.partial.clear();
        } else if !self.overlong {
            self.partial.extend_from_slice(chunk);
        }
        Ok(())
    }

    /// The finished list. One without any names is an error: an error page
    /// or a captive portal, not a blocklist.
    pub fn finish(mut self) -> Result<List, ListError> {
        self.feed(b"\n")?;
        if self.blocked.is_empty() {
            return Err(ListError::Empty);
        }
        Ok(List {
            blocked: HashSet64::new(self.blocked),
            allowed: HashSet64::new(self.allowed),
            skipped: self.skipped,
        })
    }

    fn line(&mut self, line: &[u8]) {
        let line = line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(line);
        let line = line.trim_ascii();
        if matches!(line.first(), None | Some(b'#' | b'!' | b'[')) {
            return;
        }
        if !self.rule(line) {
            self.skipped += 1;
        }
    }

    /// Take one rule. Returns false if it isn't one we understand.
    fn rule(&mut self, line: &[u8]) -> bool {
        if let Some(rule) = line.strip_prefix(b"@@||") {
            return match self.hash(adblock_name(rule), Scope::Subtree, 1) {
                Some(h) => {
                    self.allowed.push(h);
                    true
                }
                None => false,
            };
        }
        if let Some(rule) = line.strip_prefix(b"||") {
            return self.block(adblock_name(rule), Scope::Subtree, 1);
        }
        // Hosts and domain lists may have a comment after the name.
        let mut words = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|w| !w.is_empty())
            .take_while(|w| w[0] != b'#');
        let Some(first) = words.next() else {
            return true;
        };
        if let Some(ip) = std::str::from_utf8(first).ok().and_then(parse_ip) {
            // A real address is a local name, not a blocked one.
            if !ip.is_loopback() && !ip.is_unspecified() {
                return false;
            }
            // `localhost` and friends in the header of hosts files have
            // one label; none of them may be blocked.
            let mut any = false;
            for name in words {
                let local = name.eq_ignore_ascii_case(b"localhost.localdomain");
                any |= !local && self.block(Some(name), Scope::Exact, 2);
            }
            return any;
        }
        if words.next().is_some() {
            return false;
        }
        match first
            .strip_prefix(b"*.")
            .or_else(|| first.strip_prefix(b"."))
        {
            Some(name) => self.block(Some(name), Scope::Subtree, 1),
            None => self.block(Some(first), Scope::Exact, 2),
        }
    }

    fn block(&mut self, name: Option<&[u8]>, scope: Scope, min_labels: usize) -> bool {
        match self.hash(name, scope, min_labels) {
            Some(h) => {
                self.blocked.push(h);
                true
            }
            None => false,
        }
    }

    /// Hash a name in text form, if it is a plausible host name.
    fn hash(&self, name: Option<&[u8]>, scope: Scope, min_labels: usize) -> Option<u64> {
        let name = name?;
        let name = name.strip_suffix(b".").unwrap_or(name);
        // The text form is one byte shorter than the length bytes plus
        // labels, and the root label adds another.
        if name.is_empty() || name.len() + 2 > MAX_NAME_LEN {
            return None;
        }
        let mut wire = [0u8; MAX_NAME_LEN];
        let mut pos = 0;
        let mut labels = 0;
        let mut last_numeric = false;
        for label in name.split(|&b| b == b'.') {
            if label.is_empty() || label.len() > MAX_LABEL_LEN {
                return None;
            }
            wire[pos] = label.len() as u8;
            for (i, &b) in label.iter().enumerate() {
                if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                    return None;
                }
                wire[pos + 1 + i] = b.to_ascii_lowercase();
            }
            last_numeric = label.iter().all(u8::is_ascii_digit);
            pos += 1 + label.len();
            labels += 1;
        }
        // No top-level domain is a number: this is an IP address.
        if labels < min_labels || last_numeric {
            return None;
        }
        Some(self.key.hash(&wire[..=pos], scope))
    }
}

/// The name in an Adblock rule after its `||`, if the rule covers whole
/// names: `ads.example^`, and nothing more specific than that.
fn adblock_name(rule: &[u8]) -> Option<&[u8]> {
    let end = rule.iter().position(|&b| b == b'^');
    let (name, rest) = match end {
        Some(end) => (&rule[..end], &rule[end + 1..]),
        // Without the `^`, `||ads.` would mean "starting with": only take
        // it if it reads as a complete name.
        None if !rule.ends_with(b".") => (rule, &b""[..]),
        None => return None,
    };
    matches!(rest, b"" | b"|" | b"$important").then(|| name.strip_prefix(b"*.").unwrap_or(name))
}

/// An address as hosts files write them, with or without a zone.
fn parse_ip(s: &str) -> Option<IpAddr> {
    s.split('%').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const KEY: HashKey = HashKey(1, 2);

    fn parse(text: &str) -> List {
        let mut p = ListParser::new(KEY);
        p.feed(text.as_bytes()).unwrap();
        p.finish().unwrap()
    }

    fn check(list: &List, name: &str) -> Match {
        list.check(&HashedName::new(KEY, &name.parse().unwrap()))
    }

    fn blocks(list: &List, name: &str) -> bool {
        check(list, name) == Match::Blocked
    }

    #[test]
    fn hosts_format() {
        let l = parse(
            "# comment\n127.0.0.1 localhost\n127.0.0.1 localhost.localdomain\n\
             ::1 ip6-localhost\nfe80::1%lo0 localhost\n255.255.255.255 broadcasthost\n\
             0.0.0.0 0.0.0.0\n0.0.0.0 ads.example\r\n127.0.0.1\tone.example two.example # why\n\
             :: six.example\n192.168.1.5 nas.home.example\n",
        );
        for name in ["ads.example", "ADS.example", "one.example", "two.example"] {
            assert!(blocks(&l, name), "{name}");
        }
        assert!(blocks(&l, "six.example"));
        // Exactly those names, and nothing from the header.
        for name in [
            "x.ads.example",
            "example",
            "localhost",
            "localhost.localdomain",
            "nas.home.example",
            "why",
        ] {
            assert_eq!(check(&l, name), Match::None, "{name}");
        }
        assert_eq!(l.len(), 4);
    }

    #[test]
    fn domain_formats() {
        let l = parse("ads.example\n  trailing.example.  # note\n*.tree.example\n.dot.example\n");
        assert!(blocks(&l, "ads.example") && !blocks(&l, "x.ads.example"));
        assert!(blocks(&l, "trailing.example"));
        for name in ["tree.example", "a.b.tree.example", "x.dot.example"] {
            assert!(blocks(&l, name), "{name}");
        }
        // Whole labels only.
        assert!(!blocks(&l, "nottree.example"));
        assert!(!blocks(&l, "example"));
    }

    #[test]
    fn adblock_format() {
        let l = parse(
            "[Adblock Plus]\n! Title: x\n||ads.example^\n||bare.example\n||zip^\n\
             ||top.example^$important\n@@||good.ads.example^\n@@||fine.example^|\n",
        );
        for name in ["ads.example", "x.y.ads.example", "bare.example", "a.zip"] {
            assert!(blocks(&l, name), "{name}");
        }
        assert!(blocks(&l, "top.example"));
        assert_eq!(check(&l, "good.ads.example"), Match::Allowed);
        assert_eq!(check(&l, "x.good.ads.example"), Match::Allowed);
        assert_eq!(check(&l, "fine.example"), Match::Allowed);
        assert_eq!(l.skipped, 0);
    }

    #[test]
    fn rules_dns_cant_express_are_skipped() {
        let l = parse(
            "||ok.example^\n||cdn.example/ads/\n||third.example^$third-party\n\
             ||rewrite.example^$dnsrewrite=1.2.3.4\n||ads*.example^\n||a.*.example^\n\
             site.example##.banner\n/^ad[0-9]/\n||prefix.\n|https://x.example/\n\
             two words\n139.45.197.2\n||10.0.0.1^\nintranet\nb\u{fc}cher.example\n<html>\n",
        );
        assert_eq!(l.len(), 1);
        assert_eq!(l.skipped, 15);
        for name in ["cdn.example", "third.example", "site.example", "intranet"] {
            assert_eq!(check(&l, name), Match::None, "{name}");
        }
    }

    #[test]
    fn hostile_lists() {
        let finish = |text: &str| {
            let mut p = ListParser::new(KEY);
            p.feed(text.as_bytes()).and_then(|()| p.finish())
        };
        // Error pages are refused, so they never replace a good list.
        for page in [
            "",
            "# only comments\n",
            "404: Not Found",
            "<html><body>Log in to the hotel wifi</body></html>\n",
        ] {
            assert_eq!(finish(page), Err(ListError::Empty), "{page}");
        }
        // Nothing can block the root or everything.
        for rule in ["||^", "||.^", "*.", ".", "*", "||*^", "*.*", "0.0.0.0 ."] {
            assert_eq!(finish(rule), Err(ListError::Empty), "{rule}");
        }
        // An endless line is dropped without buffering it.
        let mut p = ListParser::new(KEY);
        for _ in 0..10_000 {
            p.feed(&[b'a'; 1000]).unwrap();
            assert!(p.partial.capacity() <= 4 * MAX_LINE);
        }
        p.feed(b".example\nafter.example\n").unwrap();
        let l = p.finish().unwrap();
        assert_eq!((l.len(), l.skipped), (1, 1));
        assert!(blocks(&l, "after.example"));
        // Too many names.
        let mut p = ListParser::new(KEY);
        let chunk = "a.b\n".repeat(100_000);
        let r = (0..=MAX_ENTRIES / 100_000).try_for_each(|_| p.feed(chunk.as_bytes()));
        assert_eq!(r, Err(ListError::TooManyEntries));
    }

    #[test]
    fn name_length_limits() {
        let l63 = "a".repeat(63);
        // 253 characters is the longest name there is.
        let longest = format!("{l63}.{l63}.{l63}.{}", "b".repeat(61));
        assert_eq!(longest.len(), 253);
        assert!(blocks(&parse(&longest), &longest));
        for bad in [format!("{longest}b"), format!("{l63}a.example")] {
            let mut p = ListParser::new(KEY);
            p.feed(bad.as_bytes()).unwrap();
            assert_eq!(p.finish(), Err(ListError::Empty));
        }
    }

    proptest! {
        #[test]
        fn hostile_parser_never_panics(data in prop::collection::vec(any::<u8>(), 0..2000), cut in 1usize..50) {
            let mut p = ListParser::new(KEY);
            for c in data.chunks(cut) {
                p.feed(c).unwrap();
            }
            let _ = p.finish();
        }

        #[test]
        fn hostile_rules_never_panic(text in r"(\|\||@@\|\||\*\.|\.|0\.0\.0\.0 |)[a-zA-Z0-9.*^$|%:# -]{0,40}\n{0,2}") {
            let mut p = ListParser::new(KEY);
            p.feed(text.as_bytes()).unwrap();
            let _ = p.finish();
        }

        #[test]
        fn chunking_makes_no_difference(
            lines in prop::collection::vec(r"(\|\||\*\.|)[a-c]{1,3}\.[a-c]{1,3}", 1..40),
            cut in 1usize..30,
        ) {
            let text = lines.join("\n");
            let mut p = ListParser::new(KEY);
            for c in text.as_bytes().chunks(cut) {
                p.feed(c).unwrap();
            }
            prop_assert_eq!(p.finish().unwrap(), parse(&text));
        }

        #[test]
        fn set_agrees_with_a_plain_search(
            mut hashes in prop::collection::vec(prop_oneof![any::<u64>(), 0u64..50, (u64::MAX - 50)..=u64::MAX], 0..300),
            probes in prop::collection::vec(prop_oneof![any::<u64>(), 0u64..60, (u64::MAX - 60)..=u64::MAX], 0..100),
        ) {
            let set = HashSet64::new(hashes.clone());
            for h in hashes.iter().chain(&probes) {
                prop_assert_eq!(set.contains(*h), hashes.contains(h));
            }
            hashes.clear();
            prop_assert!(!HashSet64::new(hashes).contains(0));
        }
    }
}
