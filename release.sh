#!/bin/sh
# Make a release: bump the version, commit, tag and push. The tag starts
# .github/workflows/release.yml, which tests, builds and publishes it.
set -eu
cd "$(dirname "$0")"

die() {
    echo "release.sh: $*" >&2
    exit 1
}

usage() {
    cat >&2 <<'EOF'
usage: ./release.sh patch|minor|major [dev|rc]
       ./release.sh dev|rc
       ./release.sh release

  patch, minor, major   raise that part of the version and release it, or
                        with dev or rc, start a line of pre-releases for it
  dev, rc               the next pre-release of the current line; rc also
                        takes a dev line on to release candidates, and keeps
                        counting. There is no way back from rc to dev.
  release               the current pre-release line becomes the release

  0.1.0 --minor dev--> 0.2.0-dev.1 --dev--> 0.2.0-dev.2 --rc--> 0.2.0-rc.3
        --release--> 0.2.0
EOF
    exit 2
}

[ $# -ge 1 ] || usage
part=$1
shift
pre=
case "$part" in
    patch | minor | major)
        case "${1-}" in dev | rc) pre=$1 && shift ;; esac
        ;;
    dev | rc | release) ;;
    *) usage ;;
esac
[ $# -eq 0 ] || usage

[ "$(git branch --show-current)" = main ] || die "not on branch main"
[ -z "$(git status --porcelain)" ] || die "there are uncommitted changes"
git fetch --quiet --tags origin main
[ "$(git rev-parse HEAD)" = "$(git rev-parse FETCH_HEAD)" ] ||
    die "main differs from origin/main; pull or push first"

# The first `version` in Cargo.toml is the package's own.
old=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
# Split 1.2.3-rc.4 into its numbers and the kind of pre-release, if any.
echo "$old" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+(-(dev|rc)\.[0-9]+)?' ||
    die "can't work with the version in Cargo.toml: \`$old\`"
base=${old%%-*}
case "$old" in
    *-*) count=${old##*.} ;;
    *) count= ;;
esac
case "$part" in
    dev | rc)
        [ -n "$count" ] || die "$old is not a pre-release; start one with: patch|minor|major $part"
        # Versions sort dev before rc, whatever the number.
        case "$part $old" in
            "dev "*-rc.*) die "$old is already a release candidate; a dev build would sort before it" ;;
        esac
        new=$base-$part.$((count + 1))
        ;;
    release)
        [ -n "$count" ] || die "$old is not a pre-release; use patch, minor or major"
        new=$base
        ;;
    *)
        [ -z "$count" ] || [ -n "$pre" ] ||
            die "$old is a pre-release; use \`release\` to release $base"
        new=$(echo "$base" | awk -F. -v part="$part" '
            part == "major" { print $1 + 1 ".0.0" }
            part == "minor" { print $1 "." $2 + 1 ".0" }
            part == "patch" { print $1 "." $2 "." $3 + 1 }
        ')${pre:+-$pre.1}
        ;;
esac
tag=v$new
! git rev-parse --quiet --verify "refs/tags/$tag" >/dev/null || die "tag $tag already exists"

# Until the commit is made, put the files back if anything fails.
files="Cargo.toml Cargo.lock fuzz/Cargo.lock HomebrewFormula/dnsink.rb"
trap 'git checkout --quiet HEAD -- $files' EXIT
# sed's -i differs between Linux and macOS.
replace() {
    sed "$2" "$1" >"$1.new"
    cat "$1.new" >"$1"
    rm "$1.new"
    grep -q "$3" "$1" || die "couldn't set the version in $1"
}
replace Cargo.toml "s/^version = \"$old\"\$/version = \"$new\"/" "^version = \"$new\"\$"
# Homebrew installs real releases only.
case "$new" in
    *-*) ;;
    *) replace HomebrewFormula/dnsink.rb "s/tag: \"v[^\"]*\"/tag: \"$tag\"/" "tag: \"$tag\"" ;;
esac
# Reading the metadata brings the lock files in line with the new version
# and changes nothing else in them.
cargo metadata --quiet --format-version 1 >/dev/null
cargo metadata --quiet --format-version 1 --manifest-path fuzz/Cargo.toml >/dev/null
cargo metadata --quiet --format-version 1 --locked >/dev/null

# shellcheck disable=SC2086 # a list of files
git commit --quiet -m "Release $new" -- $files
trap - EXIT
git tag --annotate -m "dnsink $new" "$tag"

git push --quiet --atomic origin main "refs/tags/$tag" || die "the push failed. The commit and tag $tag exist here only.
Retry with:  git push --atomic origin main $tag
Or undo:     git tag -d $tag && git reset --hard HEAD~1"
echo "released $old -> $new: pushed $tag, GitHub builds and publishes it now"
