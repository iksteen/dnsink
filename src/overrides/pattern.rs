use std::cmp::{Ordering, Reverse};
use std::fmt;
use std::str::FromStr;

use thiserror::Error;

use crate::wire::{MAX_LABEL_LEN, Name};

/// One label position in a [`Pattern`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    /// A literal label, stored lowercased.
    Label(Box<[u8]>),
    /// `*`: exactly one label.
    One,
    /// `?`: zero or one label.
    ZeroOrOne,
    /// `**`: one or more labels.
    OneOrMore,
    /// `??`: zero or more labels.
    ZeroOrMore,
}

impl Token {
    /// Broadness rank used for specificity: lower is narrower.
    fn broadness(&self) -> Option<u8> {
        match self {
            Token::Label(_) => None,
            Token::One => Some(0),
            Token::ZeroOrOne => Some(1),
            Token::OneOrMore => Some(2),
            Token::ZeroOrMore => Some(3),
        }
    }
}

/// A local override name pattern, e.g. `foo.*.bar.??.lan`.
///
/// Wildcards always cover whole labels. A literal `*` or `?` label is
/// written escaped (`\*`, `\?`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    tokens: Box<[Token]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PatternError {
    #[error("empty label")]
    EmptyLabel,
    #[error("label longer than 63 bytes")]
    LabelTooLong,
    #[error("invalid escape sequence")]
    BadEscape,
    #[error("wildcard `{0}` must be a whole label (escape a literal with `\\`)")]
    PartialWildcard(String),
}

/// Sort key for "most specific wins". Smaller is more specific.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Specificity {
    /// Rule 1: exact names beat any wildcard pattern.
    has_wildcard: bool,
    /// Rule 2: fewer wildcard tokens beat more.
    wildcards: usize,
    /// Rule 3: narrower tokens beat broader ones. Broadness ranks sorted
    /// broadest first and compared lexicographically, so the pattern whose
    /// broadest token is narrower wins.
    broadness: Vec<u8>,
    /// Rule 4: more literal labels beat fewer.
    literals: Reverse<usize>,
}

impl Pattern {
    pub fn tokens(&self) -> &[Token] {
        &self.tokens
    }

    pub fn is_exact(&self) -> bool {
        self.tokens.iter().all(|t| matches!(t, Token::Label(_)))
    }

    /// For an exact pattern, the name it denotes.
    pub fn as_name(&self) -> Option<Name> {
        if !self.is_exact() {
            return None;
        }
        Name::from_labels(self.tokens.iter().map(|t| match t {
            Token::Label(l) => &**l,
            _ => unreachable!(),
        }))
        .ok()
    }

    /// The rightmost token if it is a literal label: used to index patterns.
    pub fn last_label(&self) -> Option<&[u8]> {
        match self.tokens.last() {
            Some(Token::Label(l)) => Some(l),
            _ => None,
        }
    }

    pub fn specificity(&self) -> Specificity {
        let mut broadness: Vec<u8> = self.tokens.iter().filter_map(Token::broadness).collect();
        broadness.sort_unstable_by(|a, b| b.cmp(a));
        Specificity {
            has_wildcard: !broadness.is_empty(),
            wildcards: broadness.len(),
            literals: Reverse(self.tokens.len() - broadness.len()),
            broadness,
        }
    }

    /// Whether `name` matches, comparing labels case-insensitively.
    ///
    /// Dynamic programming over (tokens × labels): O(tokens · labels) time,
    /// so no pattern can trigger exponential backtracking.
    pub fn matches(&self, name: &Name) -> bool {
        let labels: Vec<&[u8]> = name.labels().collect();
        let n = labels.len();
        // prev[j]: the tokens processed so far match exactly labels[..j].
        let mut prev = vec![false; n + 1];
        let mut cur = vec![false; n + 1];
        prev[0] = true;
        for token in self.tokens.iter() {
            cur.fill(false);
            match token {
                Token::Label(want) => {
                    for j in 0..n {
                        cur[j + 1] = prev[j] && labels[j].eq_ignore_ascii_case(want);
                    }
                }
                Token::One => {
                    cur[1..].copy_from_slice(&prev[..n]);
                }
                Token::ZeroOrOne => {
                    cur[0] = prev[0];
                    for j in 0..n {
                        cur[j + 1] = prev[j + 1] || prev[j];
                    }
                }
                Token::OneOrMore => {
                    for j in 0..n {
                        cur[j + 1] = prev[j] || cur[j];
                    }
                }
                Token::ZeroOrMore => {
                    cur[0] = prev[0];
                    for j in 0..n {
                        cur[j + 1] = prev[j + 1] || cur[j];
                    }
                }
            }
            std::mem::swap(&mut prev, &mut cur);
            if !prev.contains(&true) {
                return false;
            }
        }
        prev[n]
    }
}

impl FromStr for Pattern {
    type Err = PatternError;

    fn from_str(s: &str) -> Result<Pattern, PatternError> {
        if s == "." {
            return Ok(Pattern {
                tokens: Box::new([]),
            });
        }
        let s = s
            .strip_suffix('.')
            .filter(|r| !r.ends_with('\\') || r.ends_with("\\\\"))
            .unwrap_or(s);
        let mut tokens = Vec::new();
        for part in split_unescaped(s)? {
            let token = match part {
                "*" => Token::One,
                "**" => Token::OneOrMore,
                "?" => Token::ZeroOrOne,
                "??" => Token::ZeroOrMore,
                _ => Token::Label(parse_label(part)?),
            };
            tokens.push(token);
        }
        Ok(Pattern {
            tokens: tokens.into_boxed_slice(),
        })
    }
}

/// Split on dots that are not escaped.
fn split_unescaped(s: &str) -> Result<Vec<&str>, PatternError> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '.' => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    Ok(parts)
}

/// Parse one literal label, resolving `\X` and `\DDD` escapes and
/// rejecting unescaped wildcard characters.
fn parse_label(part: &str) -> Result<Box<[u8]>, PatternError> {
    if part.is_empty() {
        return Err(PatternError::EmptyLabel);
    }
    let b = part.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => match &b[i + 1..] {
                [d1, d2, d3, ..] if d1.is_ascii_digit() => {
                    if !d2.is_ascii_digit() || !d3.is_ascii_digit() {
                        return Err(PatternError::BadEscape);
                    }
                    let v = (d1 - b'0') as u32 * 100 + (d2 - b'0') as u32 * 10 + (d3 - b'0') as u32;
                    out.push(u8::try_from(v).map_err(|_| PatternError::BadEscape)?);
                    i += 4;
                }
                [c, ..] if !c.is_ascii_digit() => {
                    out.push(*c);
                    i += 2;
                }
                _ => return Err(PatternError::BadEscape),
            },
            b'*' | b'?' => return Err(PatternError::PartialWildcard(part.to_owned())),
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    if out.len() > MAX_LABEL_LEN {
        return Err(PatternError::LabelTooLong);
    }
    out.make_ascii_lowercase();
    Ok(out.into_boxed_slice())
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.tokens.is_empty() {
            return f.write_str(".");
        }
        for (i, token) in self.tokens.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            match token {
                Token::One => f.write_str("*")?,
                Token::OneOrMore => f.write_str("**")?,
                Token::ZeroOrOne => f.write_str("?")?,
                Token::ZeroOrMore => f.write_str("??")?,
                Token::Label(l) => {
                    for &b in l.iter() {
                        match b {
                            b'.' | b'\\' | b'*' | b'?' => write!(f, "\\{}", b as char)?,
                            0x21..=0x7e => write!(f, "{}", b as char)?,
                            _ => write!(f, "\\{b:03}")?,
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// Compare two patterns by specificity, then by config position.
pub fn rank(a: (&Specificity, usize), b: (&Specificity, usize)) -> Ordering {
    a.0.cmp(b.0).then(a.1.cmp(&b.1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn p(s: &str) -> Pattern {
        s.parse().unwrap()
    }

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    #[track_caller]
    fn check(pattern: &str, yes: &[&str], no: &[&str]) {
        let pat = p(pattern);
        for name in yes {
            assert!(pat.matches(&n(name)), "{pattern} should match {name}");
        }
        for name in no {
            assert!(!pat.matches(&n(name)), "{pattern} should not match {name}");
        }
    }

    // The examples from CLAUDE.md, verbatim.
    #[test]
    fn claude_md_single() {
        check(
            "foo.*.bar.*.tld",
            &["foo.baz.bar.quux.tld"],
            &["foo.a.b.bar.quux.tld"],
        );
    }

    #[test]
    fn claude_md_one_or_more() {
        check("foo.**.tld", &["foo.a.tld", "foo.a.b.c.tld"], &["foo.tld"]);
    }

    #[test]
    fn claude_md_zero_or_one() {
        check("foo.?.tld", &["foo.tld", "foo.a.tld"], &["foo.a.b.tld"]);
    }

    #[test]
    fn claude_md_zero_or_more() {
        check(
            "foo.??.tld",
            &["foo.tld", "foo.a.tld", "foo.a.b.c.tld"],
            &["bar.tld", "foo.tld.x"],
        );
    }

    #[test]
    fn exact_and_case() {
        check(
            "NAS.Lan",
            &["nas.lan", "NAS.LAN"],
            &["nas.lan.example", "x.nas.lan", "lan"],
        );
    }

    #[test]
    fn leading_and_trailing_wildcards() {
        check("*.lan", &["a.lan"], &["lan", "a.b.lan"]);
        check("**.lan", &["a.lan", "a.b.lan"], &["lan"]);
        check("??.lan", &["lan", "a.lan", "a.b.lan"], &["lan.x"]);
        check("?.lan", &["lan", "a.lan"], &["a.b.lan"]);
        check("example.*", &["example.com"], &["example", "example.co.uk"]);
        check("example.??", &["example", "example.co.uk"], &["x.example"]);
        check("**", &["a", "a.b.c"], &["."]);
        check("??", &[".", "a", "a.b.c"], &[]);
        check(".", &["."], &["a"]);
    }

    #[test]
    fn multiple_greedy_tokens() {
        check(
            "a.**.b.**.c",
            &["a.x.b.y.c", "a.x.y.b.b.z.c"],
            &["a.b.c", "a.x.b.c", "a.b.y.c"],
        );
        check(
            "a.??.b.??.c",
            &["a.b.c", "a.x.b.c", "a.b.y.c", "a.b.b.b.c"],
            &["a.c", "a.x.c"],
        );
        check("?.?.x", &["x", "a.x", "a.b.x"], &["a.b.c.x"]);
        check("*.??.*", &["a.b", "a.b.c", "a.b.c.d"], &["a"]);
    }

    #[test]
    fn hostile_pathological_pattern_is_fast() {
        // A classic exponential case for backtracking matchers.
        let pattern = vec!["??"; 60].join(".") + ".nomatch";
        let pat = p(&pattern);
        let name = n(&vec!["a"; 120].join("."));
        let start = std::time::Instant::now();
        for _ in 0..100 {
            assert!(!pat.matches(&name));
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn parse_errors() {
        assert_eq!(
            "fo*o.lan".parse::<Pattern>(),
            Err(PatternError::PartialWildcard("fo*o".into()))
        );
        assert_eq!(
            "***.lan".parse::<Pattern>(),
            Err(PatternError::PartialWildcard("***".into()))
        );
        assert_eq!(
            "a?.lan".parse::<Pattern>(),
            Err(PatternError::PartialWildcard("a?".into()))
        );
        assert_eq!("a..lan".parse::<Pattern>(), Err(PatternError::EmptyLabel));
        assert_eq!("".parse::<Pattern>(), Err(PatternError::EmptyLabel));
        assert_eq!("a\\".parse::<Pattern>(), Err(PatternError::BadEscape));
        assert_eq!(
            "x".repeat(64).parse::<Pattern>(),
            Err(PatternError::LabelTooLong)
        );
    }

    #[test]
    fn escaped_literals() {
        check(r"\*.lan", &["*.lan"], &["a.lan"]);
        check(r"a\.b.lan", &[r"a\.b.lan"], &["a.b.lan"]);
        assert_eq!(p(r"\*.a\.b.**.lan.").to_string(), r"\*.a\.b.**.lan");
    }

    fn spec(s: &str) -> Specificity {
        p(s).specificity()
    }

    #[test]
    fn specificity_rules() {
        // 1. Exact beats wildcard.
        assert!(spec("a.b.lan") < spec("*.b.lan"));
        assert!(spec("x.lan") < spec("a.b.c.d.*.lan"));
        // 2. Fewer wildcards beat more.
        assert!(spec("**.lan") < spec("*.*.lan"));
        assert!(spec("??.lan") < spec("*.*.lan"));
        // 3. Narrower tokens: * before ? before ** before ??.
        assert!(spec("*.lan") < spec("?.lan"));
        assert!(spec("?.lan") < spec("**.lan"));
        assert!(spec("**.lan") < spec("??.lan"));
        // Mixed: broadest token decides first.
        assert!(spec("*.?.lan") < spec("?.?.lan"));
        assert!(spec("*.*.**.lan") > spec("?.?.?.lan"));
        // 4. More literal labels.
        assert!(spec("**.example.com") < spec("**.com"));
        // 5. Otherwise equal: config order decides (see rank()).
        assert_eq!(spec("*.a.lan"), spec("a.*.lan"));
        assert_eq!(
            rank((&spec("*.a.lan"), 0), (&spec("a.*.lan"), 1)),
            Ordering::Less
        );
    }

    fn arb_label() -> impl Strategy<Value = String> {
        prop::sample::select(vec!["a", "b", "c"]).prop_map(str::to_owned)
    }

    fn arb_token() -> impl Strategy<Value = String> {
        prop_oneof![
            4 => arb_label(),
            1 => Just("*".to_owned()),
            1 => Just("?".to_owned()),
            1 => Just("**".to_owned()),
            1 => Just("??".to_owned()),
        ]
    }

    /// Reference matcher: plain recursion, exponential but obviously right.
    fn reference(tokens: &[&str], labels: &[&str]) -> bool {
        match tokens.split_first() {
            None => labels.is_empty(),
            Some((&t, rest)) => {
                let (min, max) = match t {
                    "*" => (1, 1),
                    "?" => (0, 1),
                    "**" => (1, labels.len()),
                    "??" => (0, labels.len()),
                    lit => {
                        return labels.first() == Some(&lit) && reference(rest, &labels[1..]);
                    }
                };
                (min..=max.min(labels.len())).any(|k| reference(rest, &labels[k..]))
            }
        }
    }

    proptest! {
        #[test]
        fn matcher_agrees_with_reference(
            tokens in prop::collection::vec(arb_token(), 1..7),
            labels in prop::collection::vec(arb_label(), 0..7),
        ) {
            let pat = p(&tokens.join("."));
            let name = if labels.is_empty() { Name::root() } else { n(&labels.join(".")) };
            let toks: Vec<&str> = tokens.iter().map(String::as_str).collect();
            let labs: Vec<&str> = labels.iter().map(String::as_str).collect();
            prop_assert_eq!(pat.matches(&name), reference(&toks, &labs));
        }

        #[test]
        fn exact_beats_every_matching_wildcard(
            labels in prop::collection::vec(arb_label(), 1..7),
            // Per label: 0 keeps it literal, 1-4 replace it with a token that
            // matches exactly that label.
            choices in prop::collection::vec(0u8..5, 7),
            forced in 0usize..7,
            // Zero-width `?`/`??` tokens inserted before label i.
            extra in prop::collection::vec(0u8..3, 7),
        ) {
            let mut tokens = Vec::new();
            for (i, label) in labels.iter().enumerate() {
                match extra[i] {
                    1 => tokens.push("?".to_owned()),
                    2 => tokens.push("??".to_owned()),
                    _ => {}
                }
                let choice = if i == forced % labels.len() { choices[i].max(1) } else { choices[i] };
                tokens.push(match choice {
                    0 => label.clone(),
                    1 => "*".to_owned(),
                    2 => "?".to_owned(),
                    3 => "**".to_owned(),
                    _ => "??".to_owned(),
                });
            }
            let name = n(&labels.join("."));
            let wild = p(&tokens.join("."));
            prop_assert!(!wild.is_exact());
            prop_assert!(wild.matches(&name));
            let exact = p(&labels.join("."));
            prop_assert!(exact.specificity() < wild.specificity());
        }

        #[test]
        fn parse_never_panics(s in ".{0,80}") {
            let _ = s.parse::<Pattern>();
        }
    }
}
