# dnsink

[![CI](https://github.com/iksteen/dnsink/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/iksteen/dnsink/actions/workflows/ci.yml)

dnsink is a caching, recursive DNS resolver for your own network. It looks names up itself, starting at the root servers, so no ISP or public resolver sees all your queries. Run it on one machine and let DHCP point your other devices at it.

- **Full recursion** with QNAME minimisation: each server is told only the part of the name it needs.
- **DNSSEC validation**, on by default. Forged or broken answers become SERVFAIL, with the reason attached.
- **Local names** with whole-label wildcards at any position.
- **Ad and tracker blocking** with the same public blocklists Pi-hole uses.
- **Encrypted DNS** for clients: DNS over TLS, HTTPS (HTTP/1.1, 2 and 3) and QUIC, with post-quantum key exchange.
- **A compact cache** in memory, and optionally on disk so it survives restarts.
- **Safe defaults**: it answers only private networks, limits response rates, and caps the work a hostile nameserver can cause.

It runs on Linux (x86_64 and ARM64) and on macOS.

## Quick start

You need a current stable Rust toolchain and a C compiler.

```sh
git clone https://github.com/iksteen/dnsink
cd dnsink
cargo build --release
cat > dev.toml <<'EOF'
[server]
listen = ["127.0.0.1:5300"]

[overrides.names]
"nas.home.lan" = "192.168.1.10"
EOF
target/release/dnsink -c dev.toml
```

Then, in another terminal:

```sh
dig @127.0.0.1 -p 5300 example.com +dnssec    # look for "ad" in the flags: validated
dig @127.0.0.1 -p 5300 nas.home.lan +short    # 192.168.1.10
```

## Configuration

Every setting has a default, so an empty file works. [`dnsink.example.toml`](dnsink.example.toml) documents them all. A typical home setup:

```toml
[cache]
dir = "/var/cache/dnsink"          # on macOS, see the install steps

[overrides.names]
"nas.home.lan" = "192.168.1.10"
"git.home.lan" = "CNAME nas.home.lan"
"*.dev.home.lan" = "192.168.1.40"
"??.ads.example" = "nxdomain"      # ads.example and everything below it
```

| Wildcard | Matches |
|---|---|
| `*` | exactly one label |
| `**` | one or more labels |
| `?` | zero or one label |
| `??` | zero or more labels |

If several patterns match, the most specific one wins. An overridden name never falls through to the internet: record types you didn't define get an empty answer. Override answers have a TTL of 5 seconds, so clients notice changes quickly.

Check a file with `dnsink -c FILE --check`. dnsink reloads its config when the file changes. Access rules, overrides, blocking, rate limits and cookies apply at once; everything else needs a restart. If the new file has errors, dnsink logs them and keeps the running config.

**Who may use it:** by default only loopback, private (RFC 1918, IPv6 ULA) and link-local addresses. Add other networks under `[access] allow`. Don't open dnsink to the whole internet.

## Blocking ads and trackers

Subscribe to one or more blocklists:

```toml
[blocking]
lists = ["https://big.oisd.nl/"]
allow = ["??.needed.example"]      # never block this name or anything below it
```

dnsink downloads the lists at once and checks for new versions daily. Hosts files, plain domain lists and Adblock-style lists (`||ads.example^`) all work, so most lists made for Pi-hole or AdGuard Home will do. A list can also be a local file, given as an absolute path, which is reread when you change it.

- **What devices see:** the address `0.0.0.0` (or `::`), so the connection fails at once. Set `answer = "nxdomain"` to say the name doesn't exist instead.
- **Hosts files and plain domain lists block exactly the names in them.** Adblock-style and `*.` entries also cover everything below the name.
- **Your own settings win.** Overrides and `allow` patterns are never blocked. If a site breaks, `dig` its names and look for `EDE: 15 (Blocked)`, then add the culprit to `allow`.
- **Trackers hiding behind an alias** (a CNAME from the site's own domain to the tracker's) are blocked too.
- **Keep the lists across restarts** by setting `dir` under `[cache]`. Without it, dnsink downloads them again at every start and blocks nothing until that's done. If an update fails, the previous version stays in use.

Lists are cheap: 550,000 names take about 8 MB of memory. There's no dashboard, query log or per-device setting; if you want those, Pi-hole is the better choice. DNS blocking also can't remove ads served from the same name as the content, such as YouTube's.

## Install

| System | How |
|---|---|
| Arch Linux | [from the AUR](#install-on-arch-linux) |
| Other Linux, x86_64 or ARM64 | [download the binary](#install-on-linux-systemd) |
| macOS | [with Homebrew](#install-on-macos-homebrew) or [without](#install-on-macos-without-homebrew) |

## Install on Arch Linux

Install [`dnsink`](https://aur.archlinux.org/packages/dnsink) from the AUR, with your AUR helper or by hand:

```sh
git clone https://aur.archlinux.org/dnsink.git
cd dnsink
makepkg -si
```

If the machine runs systemd-resolved, [set that up first](#systemd-resolved). Then edit the config and start the service:

```sh
sudoedit /etc/dnsink/dnsink.toml
sudo systemctl enable --now dnsink
```

The package turns the disk cache on. Continue with step 5 below.

## Install on Linux (systemd)

1. Download the [latest release](https://github.com/iksteen/dnsink/releases/latest), check it and install the binary. It's static, so it runs on any distribution:

   ```sh
   repo=https://github.com/iksteen/dnsink
   version=$(curl -fsSLo /dev/null -w '%{url_effective}' $repo/releases/latest | sed 's|.*/v||')
   name=dnsink-$version-$(uname -m)-linux
   curl -fLO $repo/releases/download/v$version/$name.tar.gz
   curl -fsSL $repo/releases/download/v$version/SHA256SUMS | sha256sum -c --ignore-missing
   tar xzf $name.tar.gz
   cd $name
   sudo install -Dm755 dnsink /usr/local/bin/dnsink
   ```

   To build it yourself instead, see [Building from source](#building-from-source).

2. Install the config. The service runs as an unprivileged user, so the file must be world-readable:

   ```sh
   sudo install -Dm644 dnsink.example.toml /etc/dnsink/dnsink.toml
   sudoedit /etc/dnsink/dnsink.toml
   ```

   For the disk cache, set `[cache] dir = "/var/cache/dnsink"`; the service creates that directory.

3. If the machine runs systemd-resolved, as Ubuntu and Fedora do, [set that up first](#systemd-resolved). Otherwise port 53 is taken and dnsink won't start.

4. Install and start the service:

   ```sh
   sudo install -m644 dnsink.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now dnsink
   journalctl -u dnsink
   ```

5. Allow UDP and TCP port 53 from your LAN in the firewall, if there is one.

6. Test from another machine with `dig @192.168.1.10 example.com`, using the server's address. Then set that address as the DNS server in your router's DHCP settings. Don't list a public resolver as the second server: clients would use it at random and miss your local names.

To upgrade, repeat step 1 and run `sudo systemctl restart dnsink`.

## Install on macOS (Homebrew)

This repository is its own Homebrew tap. Homebrew builds dnsink from source, then one command creates the unprivileged account it runs as:

```sh
brew tap iksteen/dnsink https://github.com/iksteen/dnsink
brew install iksteen/dnsink/dnsink
sudo dnsink-setup
```

Edit the config, `$(brew --prefix)/etc/dnsink/dnsink.toml`, and start the service. It also starts at every boot (with FileVault on, only [once the disk is unlocked](#notes-for-macos)):

```sh
dnsink -c "$(brew --prefix)/etc/dnsink/dnsink.toml" --check
sudo brew services start dnsink --sudo-service-user _dnsink
sudo cat "$(brew --prefix)/var/log/dnsink/dnsink.log"
```

Always pass `--sudo-service-user _dnsink`: without it, dnsink runs as root.

Test it from another machine, then point DHCP at it, as in step 6 for Linux. For the Mac itself: `sudo networksetup -setdnsservers Ethernet 127.0.0.1`.

- **Restart:** `sudo brew services restart dnsink --sudo-service-user _dnsink`
- **Upgrade:** `brew update && brew upgrade dnsink`, then restart. Your config is kept; a changed default appears next to it as `dnsink.toml.default`.
- **Unreleased changes:** to run the latest `main`, `brew uninstall --force dnsink` and then `brew install --HEAD iksteen/dnsink/dnsink`. Your config is kept. Upgrade it with `brew upgrade --fetch-HEAD dnsink`. To go back to releases, uninstall it the same way and install without `--HEAD`.
- **Uninstall:** `sudo brew services stop dnsink && brew uninstall dnsink`. This leaves the config, cache, log and account. To remove the account: `sudo dscl . -delete /Users/_dnsink; sudo dscl . -delete /Groups/_dnsink`.

The [notes for macOS](#notes-for-macos) below also apply.

## Install on macOS without Homebrew

1. On Apple silicon, download the [latest release](https://github.com/iksteen/dnsink/releases/latest) and check it. Use `curl` as shown: the binary isn't signed, and macOS blocks it when it comes from a browser. On an Intel Mac, [build it from source](#building-from-source).

   ```sh
   repo=https://github.com/iksteen/dnsink
   version=$(curl -fsSLo /dev/null -w '%{url_effective}' $repo/releases/latest | sed 's|.*/v||')
   name=dnsink-$version-aarch64-macos
   curl -fLO $repo/releases/download/v$version/$name.tar.gz
   curl -fsSL $repo/releases/download/v$version/SHA256SUMS | grep $name | shasum -a 256 -c
   tar xzf $name.tar.gz
   cd $name
   ```

   Install the binary and config. `/usr/local/bin` may not exist yet:

   ```sh
   sudo mkdir -p /usr/local/bin /etc/dnsink
   sudo install -m 755 dnsink /usr/local/bin/dnsink
   sudo install -m 644 dnsink.example.toml /etc/dnsink/dnsink.toml
   ```

2. Create the unprivileged account it runs as, `_dnsink`, and its directories `/var/db/dnsink` and `/var/log/dnsink`:

   ```sh
   sudo ./macos-setup.sh
   ```

   For the disk cache, set `[cache] dir = "/var/db/dnsink"` in the config.

3. Check the config, then start the service. It also starts at every boot (with FileVault on, only [once the disk is unlocked](#notes-for-macos)):

   ```sh
   dnsink -c /etc/dnsink/dnsink.toml --check
   sudo install -m 644 org.thegraveyard.dnsink.plist /Library/LaunchDaemons/
   sudo launchctl bootstrap system /Library/LaunchDaemons/org.thegraveyard.dnsink.plist
   sudo cat /var/log/dnsink/dnsink.log
   ```

4. Test it from another machine, then point DHCP at it, as in step 6 for Linux.

To manage it:

- **Restart:** `sudo launchctl kickstart -k system/org.thegraveyard.dnsink`
- **Stop and unload:** `sudo launchctl bootout system/org.thegraveyard.dnsink`

### Notes for macOS

- **Listen addresses:** keep the default wildcard addresses. Binding port 53 on a specific address needs root on macOS.
- **The Mac gets answers but other devices don't:** if the macOS firewall is on, allow dnsink:

  ```sh
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add "$(which dnsink)"
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp "$(which dnsink)"
  ```

  If that isn't it, macOS's local network privacy may be blocking the unprivileged account. Run dnsink as root instead. With Homebrew, stop the service and start it without `--sudo-service-user`. Otherwise, remove `UserName` and `GroupName` from the plist, then unload and bootstrap it again.
- **FileVault:** after a power cut or a normal restart, nothing runs until someone unlocks the disk, so your network has no DNS until then. From macOS 26 you can do that over SSH if Remote Login is on. Use the Mac's IP address and your password, because keys don't work at that point: `ssh -o PubkeyAuthentication=no you@192.168.1.10`. The connection drops while the Mac finishes starting. For a planned restart, `sudo fdesetup authrestart` skips the unlock.
- **Logs:** the log file isn't rotated. At the default level it only gets startup, reload and problem messages.

## Building from source

You need a current stable Rust toolchain and a C compiler. From a checkout:

```sh
cargo build --release
```

The binary is `target/release/dnsink`. In the install steps above, use that instead of the downloaded one. The service files and `macos-setup.sh` are in `dist/`.

For a static Linux binary, as in the releases, install [zig](https://ziglang.org) and build for musl. This also cross-compiles for ARM boards (`aarch64-unknown-linux-musl`):

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

## systemd-resolved

### On the machine running dnsink

systemd-resolved keeps a small DNS server on `127.0.0.53`, port 53. That conflicts with dnsink's default of listening on every address: dnsink exits with `can't listen on 0.0.0.0:53: Address in use`. There are two ways to run both.

**Option 1: keep both (recommended, and best with Tailscale).** Give dnsink specific addresses, including the server's fixed LAN address:

```toml
[server]
listen = ["127.0.0.1:53", "[::1]:53", "192.168.1.10:53"]
```

Then send the machine's own lookups to dnsink. Create `/etc/systemd/resolved.conf.d/dnsink.conf` (and the directory, if needed):

```ini
[Resolve]
DNS=127.0.0.1
Domains=~.
```

`Domains=~.` makes dnsink the preferred server for all names, over the one your network hands out. VPNs that claim their own domains keep working.

**Option 2: free port 53.** This suits a dedicated server: dnsink can keep its default listeners. Turn resolved's own DNS server off in the same file:

```ini
[Resolve]
DNS=127.0.0.1
Domains=~.
DNSStubListener=no
```

`/etc/resolv.conf` usually points programs at `127.0.0.53`, which is now gone, so switch it to resolved's list of real servers:

```sh
sudo ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
```

Either way, apply it in this order:

```sh
sudo systemctl restart systemd-resolved
sudo systemctl restart dnsink
resolvectl query example.com
```

dnsink never uses the system's resolver for its own lookups, so the two can't end up in a loop.

### On your other Linux machines

You normally don't have to do anything: they get dnsink's address from your router through DHCP, and resolved uses it.

Set it by hand only on a machine that should use dnsink no matter what DHCP says. On that machine, create `/etc/systemd/resolved.conf.d/dnsink.conf`, with the address of your dnsink server:

```ini
[Resolve]
DNS=192.168.1.10
Domains=~.
```

Then apply and check it:

```sh
sudo systemctl restart systemd-resolved
resolvectl query example.com
```

### Encrypting lookups between a client and dnsink

This is optional. It uses DNS over TLS, and needs a certificate for a name you own, such as `dns.example.com`.

**On the dnsink server**, add this to `dnsink.toml`, restart dnsink, and allow TCP port 853 in the firewall:

```toml
[tls]
cert = "/etc/dnsink/tls/fullchain.pem"
key = "/etc/dnsink/tls/privkey.pem"
dot = ["0.0.0.0:853", "[::]:853"]
```

dnsink runs as an unprivileged user, so it must be able to read the key. The comments in [`dist/dnsink.service`](dist/dnsink.service) show how to arrange that.

**On the client**, use this as `/etc/systemd/resolved.conf.d/dnsink.conf`. The part after `#` is the name on the certificate:

```ini
[Resolve]
DNS=192.168.1.10#dns.example.com
Domains=~.
DNSOverTLS=yes
```

Then restart resolved as above. With `DNSOverTLS=yes`, lookups fail rather than fall back to unencrypted DNS.

### Things to watch for

- Leave `DNSSEC=` in resolved at `no`. dnsink already validates, and your local names aren't signed, so resolved would reject them.
- Don't use `.local` for local names: resolved looks those up with multicast DNS instead. `home.lan` or a subdomain of a domain you own works.

## Tailscale

### Keeping `ts.net` names working

On devices that run Tailscale with MagicDNS, there's nothing to set up. Tailscale answers `ts.net` names on the device itself and leaves all other names to the normal DNS server, so that server can be dnsink. You don't need to change anything in dnsink or in the Tailscale admin console.

| Device | How names are split |
|---|---|
| Linux with systemd-resolved | resolved sends `ts.net` names to Tailscale and the rest to dnsink |
| Linux without it | Tailscale puts itself in `/etc/resolv.conf` and passes the rest on to dnsink |
| macOS | the system sends `ts.net` names to Tailscale and the rest to dnsink |

To check, look up one of your own machines and an ordinary name:

```sh
resolvectl query nas.your-tailnet.ts.net                  # Linux with systemd-resolved
dscacheutil -q host -a name nas.your-tailnet.ts.net       # macOS
```

Don't check with `dig` on macOS, because it skips this split and asks dnsink directly. dnsink doesn't know your tailnet, so it answers that the name doesn't exist.

If `ts.net` names don't resolve, the lookup is going straight to dnsink. Common causes:

- **Tailscale's DNS is turned off on that device.** Turn it on with `sudo tailscale set --accept-dns=true`.
- **`/etc/resolv.conf` points directly at dnsink** on a machine with systemd-resolved, as in [option 2](#systemd-resolved) above. Use option 1 on machines that run Tailscale.

Devices without Tailscale can't look up `ts.net` names. If one needs to reach a machine on your LAN by that name, add it to dnsink with its LAN address. Devices with Tailscale keep using the Tailscale address:

```toml
[overrides.names]
"nas.your-tailnet.ts.net" = "192.168.1.20"
```

### Using dnsink away from home

This is optional. It lets your devices use dnsink, including your local names, over Tailscale. `ts.net` names keep working here too.

1. **Allow Tailscale clients.** Their IPv4 range, `100.64.0.0/10`, is also used by ISPs, so it's off by default. Tailscale's IPv6 addresses are already allowed.

   ```toml
   [access]
   allow = ["private", "100.64.0.0/10"]
   ```

2. **Listen on the Tailscale address.** The default listeners already do. If you list addresses, add the output of `tailscale ip -4`:

   ```toml
   [server]
   listen = ["127.0.0.1:53", "[::1]:53", "192.168.1.10:53", "100.101.2.3:53"]
   ```

   dnsink can't start until that address exists. The service retries every 2 seconds, but it's tidier to start it after Tailscale. Run `sudo systemctl edit dnsink` and add:

   ```ini
   [Unit]
   After=tailscaled.service
   ```

3. **Test it** from another Tailscale device: `dig @100.101.2.3 example.com`. If you've restricted access between devices in Tailscale, allow TCP and UDP port 53 to this machine.

4. **Point your tailnet at it.** On the [DNS page](https://console.tailscale.com/admin/dns) of the admin console, choose **Add nameserver**, then **Custom**, and enter the Tailscale address. Then pick one:
   - **All lookups:** turn on **Override DNS servers**. When dnsink is down, lookups on those devices fail, unless you add a second nameserver.
   - **Local names only:** restrict the nameserver to your own domain, such as `home.lan` (split DNS). Everything else keeps using the device's normal DNS.

Good to know:

- **Use the Tailscale address, not the LAN address through a subnet router.** A subnet router hides devices behind its own address, so dnsink would see them as one client sharing one rate limit.
- **On Linux clients**, names under a search domain handed out by the local network still go to that network's DNS server, even with the override on. [Tailscale's Linux DNS page](https://tailscale.com/docs/reference/linux-dns) has the fix.

## How it works

```
 clients ── UDP · TCP · DoT · DoH · DoQ
                      │
            ┌─────────▼─────────┐
            │ server            │  access list, rate limits, DNS cookies
            └─────────┬─────────┘
            ┌─────────▼─────────┐
            │ overrides         │  local names: answered here
            └─────────┬─────────┘
            ┌─────────▼─────────┐
            │ blocking          │  names on a blocklist: answered here
            └─────────┬─────────┘
            ┌─────────▼─────────┐     ┌──────────────────────┐
            │ recursor          │◄───►│ cache (memory)       │
            │  + DNSSEC         │     │  └─ store (disk log) │
            └─────────┬─────────┘     └──────────────────────┘
            ┌─────────▼─────────┐
            │ upstream          │  one fresh socket and random ID per query
            └─────────┬─────────┘
                      ▼
      root servers → TLD servers → the domain's own servers
```

- **Server** (`src/server`): every transport feeds the same pipeline, so the same access rules and overrides apply to all of them.
- **Blocking** (`src/blocking`): downloads the blocklists and keeps them as 8-byte hashes. It sits in front of the cache, so list changes apply at once.
- **Recursor** (`src/recursor`): walks from the root down to the servers responsible for a name. Each client query has a fixed work budget, so a hostile nameserver can't send it in circles.
- **DNSSEC** (`src/dnssec`): checks the chain of signatures from the built-in root keys, before anything is cached.
- **Upstream** (`src/upstream`): sends the actual queries. Random ports, IDs and letter case, plus DNS cookies, make answers hard to forge.
- **Cache and store** (`src/cache`, `src/store`): both use the same compact encoding, so loading from disk is cheap.
- **Wire** (`src/wire`): dnsink's own DNS message parser, fuzzed and free of `unsafe` code like the rest of the crate.

It's a single async process (tokio). [`CLAUDE.md`](CLAUDE.md) describes the design in detail.

## Known limitations

- Root key rollovers aren't picked up automatically (RFC 5011). The 2017 and 2024 root keys are built in; a later one needs an update or the `trust_anchors` setting.

## Development

```sh
./ci.sh                                          # formatting, lints and tests
cargo test --test recursor_live -- --ignored     # resolve real names from the root servers
RUST_LOG=dnsink::recursor=trace cargo run -- -c dev.toml   # log every upstream query
```

To make a release, run `release.sh` on an up-to-date `main`. It raises the version, tags it and pushes; GitHub then runs all checks, builds the binaries and publishes the release, listing the titles of the commits since the previous one. Final releases also become what Homebrew installs; the AUR package is updated by hand.

```sh
./release.sh minor         # 0.1.0       -> 0.2.0         also patch and major
./release.sh minor dev     # 0.1.0       -> 0.2.0-dev.1   start a line of pre-releases
./release.sh dev           # 0.2.0-dev.1 -> 0.2.0-dev.2   the next one
./release.sh rc            # 0.2.0-dev.2 -> 0.2.0-rc.3    on to release candidates
./release.sh release       # 0.2.0-rc.3  -> 0.2.0         the final release
```

## Licence

[MIT](LICENSE). The release packages include the notices of the software dnsink is built with.
