//! dnsink: a caching, validating, recursive DNS resolver for the local network.
#![forbid(unsafe_code)]

pub mod blocking;
pub mod cache;
pub mod clock;
pub mod config;
pub mod dnssec;
pub mod fdlimit;
pub mod overrides;
pub mod recursor;
pub mod server;
#[cfg(any(test, feature = "test-util"))]
pub mod sim;
pub mod store;
pub mod sync;
pub mod upstream;
pub mod wire;
