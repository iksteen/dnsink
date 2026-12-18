//! Changes the limits of its own process, so it's the only test here.

use dnsink::fdlimit::{ENOUGH, WANTED, raise};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

#[test]
fn soft_limit_is_raised_within_the_hard_limit() {
    let maximum = getrlimit(Resource::Nofile).maximum;
    let set = |current, maximum| {
        let current = Some(current);
        setrlimit(Resource::Nofile, Rlimit { current, maximum }).unwrap();
    };

    // The macOS default.
    set(256, maximum);
    let now = raise(WANTED).unwrap();
    assert!(now >= ENOUGH.min(maximum.unwrap_or(ENOUGH)), "{now}");
    assert_eq!(getrlimit(Resource::Nofile).current, Some(now));
    assert_eq!(raise(512), Some(now), "never lowered");

    // A low hard limit is respected. (Lowering it can't be undone.)
    set(256, Some(1000));
    assert_eq!(raise(WANTED), Some(1000));
}
