//! The open-file limit. Every upstream query gets its own socket (a fresh
//! random port, against spoofing), next to the client connections, so the
//! usual soft limits (256 on macOS, 1024 in a Linux shell) run out under
//! load, and then names fail for no visible reason. The hard limit is far
//! higher, and a process may raise its soft limit up to it.

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// Enough for the default in-flight and connection limits many times over.
pub const WANTED: u64 = 65_536;
/// Below this, the default limits (1024 UDP queries in flight, plus client
/// connections) can exhaust the descriptors.
pub const ENOUGH: u64 = 4096;

/// Raise the soft limit to `wanted`, or as near as the system allows; never
/// lowers it. Returns the limit now in force (`None`: unlimited).
pub fn raise(wanted: u64) -> Option<u64> {
    let Rlimit { current, maximum } = getrlimit(Resource::Nofile);
    let before = current?;
    let mut target = maximum.map_or(wanted, |max| wanted.min(max));
    // macOS reports an unlimited hard limit, but may refuse values over
    // kern.maxfilesperproc: step down until one is accepted.
    while target > before {
        let new = Rlimit {
            current: Some(target),
            maximum,
        };
        if setrlimit(Resource::Nofile, new).is_ok() {
            break;
        }
        target /= 2;
    }
    getrlimit(Resource::Nofile).current
}
