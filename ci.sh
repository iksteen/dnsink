#!/bin/sh
# Local CI: formatting, lints, tests.
set -eu
cd "$(dirname "$0")"
cargo fmt --check
# --all-features also lints the examples that need the simulator (bench).
cargo clippy --all-targets --all-features -- -D warnings
cargo test
