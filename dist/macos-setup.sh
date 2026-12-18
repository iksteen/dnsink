#!/bin/sh
# Creates the unprivileged account dnsink runs as on macOS, and its cache
# and log directories. Safe to run again: existing accounts are kept.
#
#   sudo dist/macos-setup.sh [CACHE_DIR [LOG_DIR]]
#
# The Homebrew formula installs this as `dnsink-setup`, with its own
# directories filled in.
set -eu

account=_dnsink
cache=${1:-/var/db/dnsink}
logs=${2:-/var/log/dnsink}

if [ "$(uname)" != Darwin ]; then
    echo "this is for macOS; on Linux use dist/dnsink.service" >&2
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "run this with sudo: it creates the system account $account" >&2
    exit 1
fi

# The numeric ID in record $1, attribute $2; empty if there is no such record.
id_of() {
    dscl . -read "$1" "$2" 2>/dev/null | awk '{ print $2 }'
}

uid=$(id_of "/Users/$account" UniqueID)
gid=$(id_of "/Groups/$account" PrimaryGroupID)

if [ -z "$uid" ] || [ -z "$gid" ]; then
    # macOS sets 450-499 aside for role accounts.
    used=$(dscl . -list /Users UniqueID; dscl . -list /Groups PrimaryGroupID)
    free=450
    while echo "$used" | awk '{ print $NF }' | grep -qx "$free"; do
        free=$((free + 1))
    done
    if [ "$free" -gt 499 ]; then
        echo "no free ID between 450 and 499 for $account" >&2
        exit 1
    fi
fi

if [ -z "$gid" ]; then
    gid=$free
    dscl . -create "/Groups/$account" PrimaryGroupID "$gid"
    echo "created group $account ($gid)"
fi
if [ -z "$uid" ]; then
    uid=$free
    dscl . -create "/Users/$account" UniqueID "$uid"
    dscl . -create "/Users/$account" PrimaryGroupID "$gid"
    dscl . -create "/Users/$account" UserShell /usr/bin/false
    dscl . -create "/Users/$account" NFSHomeDirectory /var/empty
    dscl . -create "/Users/$account" IsHidden 1
    echo "created user $account ($uid)"
fi

mkdir -p "$cache" "$logs"
chown -R "$uid:$gid" "$cache" "$logs"
chmod 700 "$cache"
chmod 755 "$logs"
echo "$account owns $cache and $logs"
