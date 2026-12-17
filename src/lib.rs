//! dnsink: a caching, validating, recursive DNS resolver for the local network.
#![forbid(unsafe_code)]

pub mod clock;
pub mod overrides;
pub mod server;
pub mod wire;
