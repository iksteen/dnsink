#!/bin/sh
# Write the licence notices that go with the binaries into a directory:
# THIRD-PARTY.txt for the crates and RUST-LIBRARY.html for Rust's standard
# library and musl. Needs cargo-about and jq.
set -eu
out=$(mkdir -p "${1:?usage: third-party.sh DIRECTORY}" && cd "$1" && pwd)
cd "$(dirname "$0")/.."
txt=$out/THIRD-PARTY.txt

cargo about generate --locked --fail -o "$txt" dist/third-party.hbs

# Where cargo-about can't find a crate's own licence text it fills in a
# blank template, without the copyright notice that has to be passed on. It
# does so for these, so add their files, which have all of them.
by_hand="aws-lc-rs aws-lc-sys"
awk -v by_hand="$by_hand" '
    function check() {
        if (blank) for (c in crates) if (!(c in known)) {
            print "no copyright notice found for " c > "/dev/stderr"
            bad = 1
        }
        blank = 0
        split("", crates)
    }
    BEGIN { n = split(by_hand, a, " "); while (n) known[a[n--]] }
    /^=====/ { check() }
    /^  - / { crates[$2] }
    /Copyright.*<(year|owner|copyright holders?)>/ { blank = 1 }
    END { check(); exit bad }
' "$txt"
for crate in $by_hand; do
    manifest=$(cargo metadata --locked --format-version 1 |
        jq -r --arg c "$crate" '.packages[] | select(.name == $c) | .manifest_path')
    printf '\n================================================================================\n' >>"$txt"
    printf 'Notices of %s\n\n' "$crate" >>"$txt"
    cat "${manifest%/*}/LICENSE" >>"$txt"
done

cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" "$out/RUST-LIBRARY.html"
