# Prohod

[Русский](README.ru.md)

**Prohod** (Russian: «Проход») is a domain-routing app for OpenWrt. One program written in Go
with sing-box built in as a library routes traffic of selected domains, subnets, devices and
BitTorrent clients through proxies or interfaces, while the rest of the network uses the
router's normal connection. The LuCI page is included (`Services → Prohod`).

> Prohod is an independent fork and rebrand. It is derived from
> [podkop-experimental](https://github.com/podkop-net/podkop-experimental) (itself based on
> [podkop](https://github.com/itdoginfo/podkop)), with protocol work originating from
> [Forkop / sing-box-forkop](https://github.com/ushan0v/sing-box-forkop) and upstream
> [sing-box](https://github.com/SagerNet/sing-box). Prohod is not an official release of any of
> those projects. See [NOTICE](NOTICE) and [LICENSE](LICENSE).

## Prohod feature set (on top of podkop-experimental 0.8.30)

In addition to upstream podkop-experimental features (single Go daemon with embedded sing-box, DNS crash recovery, block detection and server cures, `fastest`/`loss`/`balance` selection), Prohod adds:

- **Subscriptions**: Clash/mihomo YAML and SIP008 alongside links/base64/Xray JSON/sing-box JSON; local subscription files in `/etc/prohod/` and `/etc/subscriptions/` watched without restarting open connections; per-source regex/protocol filters, rename/prefix/suffix and JSON-patch validated by the engine; TrustTunnel (`tt://`) and Mieru (`mieru://`, `mierus://`) links.
- **Rule ports**: destination port/range conditions AND-ed with domains/devices plus nftables capture for ports-only rules.
- **DNS**: `udp`/`tcp`/`tls`/`https` with custom ports/paths, DNS detour through a routing section, multiple bootstrap IPs, static hosts, loop-safe direct unmatched DNS and standalone `dns_rule` sections.
- **Kernel tunnels**: WireGuard and AmneziaWG `.conf` profiles as in-process sing-box endpoints (usable in rules, URLTest and cascades), alongside netifd interfaces.
- **In-router VPN server**: VLESS (TLS/Reality/VLESS Encryption/Flow), Trojan, Shadowsocks, Hysteria2, TUIC, VMess, AnyTLS, Mixed/HTTP/SOCKS, TrustTunnel and Mieru with per-client credentials, generated keys/certs, per-server/per-client routing, fw4 port includes and share-link export (see `docs/SERVER.md`).
- **Backup & migrations**: **Backup** LuCI tab with export, mandatory preview before import, Podkop 0.7 / Forkop import and automatic rollback on failed apply.

## Packages and protocols

Prohod is shipped as **one backend package `prohod`** for OpenWrt 25.12 (`apk`), plus its LuCI
packages:

| Package | What it contains |
|---|---|
| `prohod` | `/usr/bin/prohod`, init scripts, default UCI config `/etc/config/prohod`, nftables/fw4 includes and the built-in YACD dashboard (`/usr/share/prohod/yacd`) |
| `luci-app-prohod` | LuCI page (`view/prohod/...`), menu entry `admin/services/prohod` and rpcd ACL `luci-app-prohod` |
| `luci-i18n-prohod-ru` | Russian translation of the page (optional; English is built in) |

One `prohod` package includes the full protocol tag set: VLESS, Trojan, Shadowsocks, Hysteria2,
TUIC, SOCKS and HTTP, plus VMess, ShadowTLS, AnyTLS, Snell, SSH, Tor and Hysteria (1) for links and
outbound JSON, WireGuard and network interfaces. The binary is pure Go (`CGO_ENABLED=0`) and does
not build or link Chromium's cronet: **NaiveProxy is not included** in the current build. Tor
outbound links/JSON are left out until you permit them in settings and install `tor` on the router.

The package conflicts with `podkop`, `podkop-exp`, `podkop-engine` and the old LuCI apps so two
backends cannot take over dnsmasq, nftables and routing marks at the same time. Prohod never owns
or deletes `/etc/config/podkop`.

## Install

Build and release CI runs on GitHub Actions across **two repositories** (`prohod` and the `prohod-engine` core fork). Step-by-step publishing, tagging and Routerich BE7200 instructions: **[docs/RELEASE.ru.md](docs/RELEASE.ru.md)** (Russian). Runtime verification of the compiled APKs runs on an OpenWrt 25.12 x86_64 rootfs container in CI.

**Requirements:** OpenWrt **25.12.x with `apk`** (OpenWrt 23.05/24.10 and `opkg`/`.ipk` are refused
cleanly), at least 80 MB of RAM and enough free flash for the package, page and translation
(a few tens of MB). Architecture of the router (for manual downloads): `. /etc/openwrt_release;
echo "$DISTRIB_ARCH" | tr '_' '-'`.

### With the installer script

Set the GitHub repository with releases via `PROHOD_REPO` (or replace the placeholder
`lBlickl/prohod` inside `install.sh` with `sed -i 's|lBlickl/prohod|yourorg/prohod|g' install.sh`):

```sh
PROHOD_REPO=yourorg/prohod sh <(wget -O - https://raw.githubusercontent.com/yourorg/prohod/main/install.sh)
```

Or download first (works in shells that reject process substitution):

```sh
wget -O /tmp/install.sh https://raw.githubusercontent.com/yourorg/prohod/main/install.sh
PROHOD_REPO=yourorg/prohod sh /tmp/install.sh
```

What the installer does before changing anything:

1. Checks OpenWrt 25.x and `apk`, and that `apk` can read its database.
2. Downloads release metadata and `.apk` assets **over HTTPS only**, from GitHub releases of
   `PROHOD_REPO`. Every asset is checked against its SHA-256 from the GitHub API asset digest or
   from the release's `SHA256SUMS` file. A missing digest is refused unless you explicitly pass
   `--allow-unverified`; a **digest mismatch always fails**.
3. Lists the conflicting Podkop packages (`podkop`, `podkop-exp`, their LuCI apps, translations and
   engines) and any DNS-forwarding takeovers (`https-dns-proxy`, `nextdns`, `luci-app-xray`) it
   proposes to remove, and asks first. With `-y`/`--yes` the answer is yes non-interactively.
4. Backs up `/etc/config/podkop` before package removal (and restores it byte-for-byte if a
   removal script ever removed it). It **never deletes `/etc/config/podkop`**. If you decline
   conflict removal, nothing is removed or installed.
5. Installs required kernel modules (`kmod-nft-tproxy`, `kmod-nf-conntrack-netlink`) from OpenWrt's
   signed feeds with normal `apk` signature checks, then installs the downloaded local APK files.

   Because custom release APKs are unsigned unless CI signs them, local files are installed with
   `apk add --allow-untrusted`. That flag is only used for local APK files that have already been
   verified by SHA-256 as described above (unless explicitly overridden with `--allow-unverified`
   for local test builds). The backend APK is installed first, the page and translation in a
   second step, then `sync` runs.
6. On a fresh install, when `/etc/config/prohod` does not exist yet and `/etc/config/podkop` does,
   Prohod imports the old settings once before starting the service (see
   [Migration and rollback](#migration-and-rollback)). Logs carry tag `prohod`; the install log
   is kept at `/tmp/prohod-install.log` until reboot.

After installation or upgrade, clear the browser cache (or open LuCI in a private window) and
open **Services → Prohod**. The installer also prints the version of `/usr/bin/prohod` and points
out that your original `/etc/config/podkop` is still there.

#### Installer options

| Option | Effect |
|---|---|
| `-y`, `--yes` | non-interactive confirmation for removing conflicting packages and installing an older release |
| `--ru` / `--no-ru` | install or skip `luci-i18n-prohod-ru` (by default kept if already installed, otherwise asked/not installed) |
| `--release X.Y.Z` | install a specific Prohod release tag `vX.Y.Z` (strict `x.y.z`) instead of the latest release |
| `--from DIR` | install local `.apk` files from `DIR` instead of downloading from GitHub |
| `--allow-unverified` | explicit opt-in for packages missing a SHA-256 digest/SHA256SUMS entry (never allows a digest mismatch) |
| `-h`, `--help` | print help and exit |

### Install without GitHub's API

When GitHub's API rate limit (60 requests per hour per IP) is exhausted, download the files on a
computer from your Prohod release page and copy them to the router:

- `prohod-<version>-<dashed-arch>.apk`, e.g. `prohod-0.1.0-aarch64-cortex-a53.apk` (or built by
  `sdk/build.sh`), for the architecture of your router (`aarch64-cortex-a53` for
  `aarch64_cortex-a53` on Routerich BE7200);
- `luci-app-prohod-<version>.apk`;
- optional `luci-i18n-prohod-ru-<version>.apk`;
- `SHA256SUMS` (published with the release or written by `sdk/build.sh`).

Copy them together into `/tmp/prohod-pkgs` on the router (`scp -O` for dropbear without SFTP):

```sh
ssh root@192.168.1.1 mkdir -p /tmp/prohod-pkgs
scp -O *.apk SHA256SUMS root@192.168.1.1:/tmp/prohod-pkgs/
```

Then run the installer with `--from`. When `SHA256SUMS` is present in `DIR`, every package is
verified against it and mismatches fail. If you copy only `.apk` files without `SHA256SUMS`, add
`--allow-unverified` explicitly to confirm you trust those local files:

```sh
sh install.sh --from /tmp/prohod-pkgs --yes --ru
# or, without SHA256SUMS for local unsigned test builds:
# sh install.sh --from /tmp/prohod-pkgs --yes --allow-unverified
```

### Building `.apk` locally

`sdk/build.sh` builds inside official OpenWrt 25.12 `apk` SDK images (it refuses SDKs without
`CONFIG_USE_APK=y`). It compiles against a local checkout of the **`prohod-engine`** repository
mounted at `/engine` inside the container (pass `ENGINE_SRC` if mounting elsewhere). From a parent
folder containing both `prohod/` and `prohod-engine/` checkouts, for the Routerich BE7200 target:

```sh
mkdir -p out && chmod 777 out
docker run --rm --user root -e PROHOD_VERSION=0.1.0 \
  -v "$PWD/prohod:/src:ro" -v "$PWD/prohod-engine:/engine:ro" -v "$PWD/out:/out" \
  openwrt/sdk:mediatek-filogic-v25.12.6 sh /src/sdk/build.sh
```

`sdk/gen-matrix.py` outputs an `apk`-only 25.12.6 matrix whose default targets are
`aarch64_cortex-a53` (`mediatek/filogic`, Routerich BE7200) and `x86_64`. Each build of
`sdk/build.sh` writes normalized `.apk` names and `SHA256SUMS`. See also
[docs/RELEASE.ru.md](docs/RELEASE.ru.md) and [the backend README](src/backend/README.md).

## Migration and rollback

### Moving settings from Podkop / podkop-exp to Prohod

Podkop used `/etc/config/podkop`; Prohod uses `/etc/config/prohod` (UCI package name `prohod`,
format `config_version '2'`). The two services must not run together over the same dnsmasq and
nftables configuration.

On a fresh install of `prohod` (or from its `uci-defaults` script), if `/etc/config/prohod` does
not exist or is empty and `/etc/config/podkop` exists, Prohod runs its importer once **before**
starting the service and logs the fact under tag `prohod`.

You can also import by hand in the router shell:

```sh
# Default source /etc/config/podkop, default destination /etc/config/prohod:
prohod import_podkop

# Or an explicit source file; --force allows replacing an existing non-empty /etc/config/prohod:
prohod import_podkop /path/to/old-config --force
```

What `prohod import_podkop [path]` guarantees:

- The source file is read in place and **never modified** (bytes, mode and mtime stay as they were):
  it remains a full backup of your Podkop settings. No `.pre-0.8.8` copy of the source is created
  for import because the source itself is preserved.
- Conversion runs **in memory**: legacy 0.7 options and server sections are migrated to format 2
  (the same `migrate` steps and conversion as upgrades), obsolete options are dropped, and
  `cache_path` values pointing into Podkop or sing-box package directories are redirected to
  Prohod's own directories (`/usr/share/prohod/cache.db`, `/var/run/prohod/...`) without moving or
  deleting Podkop's cache files.
- The result is validated by Prohod's `model` settings reader before writing. It is written
  atomically (write beside + rename) to `/etc/config/prohod` with **mode `0600`** (proxy passwords
  and keys are protected).
- An already-existing non-empty `/etc/config/prohod` is **not overwritten** unless `--force` is
  given. Errors go to stderr and exit status is 1; success prints a short summary (rules, sources
  and member rows) and the notes of what the migration decided.

Subscription lists cached by Podkop are not copied; Prohod downloads them into its own
`/usr/share/prohod/subscriptions` and generates its own hardware identifier in `/etc/prohod/hwid`.

### Rollback / going back to Podkop

`/etc/config/podkop` was left untouched by the import, so after removing Prohod you can reinstall
Podkop (for example from its own upstream repository) and it finds its original settings. To
remove Prohod without touching `/etc/config/podkop`:

```sh
apk del luci-i18n-prohod-ru luci-app-prohod prohod
```

If you also want to erase Prohod's own settings and cached data afterwards:

```sh
rm -f /etc/config/prohod
rm -rf /usr/share/prohod /var/run/prohod
```

Full removal steps (including optional dnsmasq and kmod cleanup) are in the
[guide](docs/GUIDE.md#remove-prohod-completely). For step-by-step upgrade and troubleshooting help
see the guide below.

## Runtime identifiers

| Item | Value |
|---|---|
| Binary | `/usr/bin/prohod` |
| UCI config | `/etc/config/prohod` (package `prohod`, mode `0600`) |
| Init scripts | `/etc/init.d/prohod` (`START=99`), `/etc/init.d/prohod-early` (`START=18`) |
| procd service name | `prohod` (instance `main`) |
| ubus object | `prohod` (`run` for read-class commands, `run_write` for write-class in-process commands; separate read/write methods also on the object) |
| Control socket | `/var/run/prohod/ctl.sock` (mode `0600`, root only) |
| Runtime dir | `/var/run/prohod` (running config, rule sets, state — files written `0600`) |
| Persistent data | `/usr/share/prohod` (cache, subscription lists, YACD in `/usr/share/prohod/yacd` and served copy `/usr/share/prohod/ui`) |
| State / HWID | `/etc/prohod/hwid` |
| nftables | `inet ProhodTable` (and temporary check table `inet ProhodTrace`) |
| Routing table | `105 prohod` in `/etc/iproute2/rt_tables` (removed by exact name on `prerm`) |
| fw4 include | `/usr/share/nftables.d/chain-pre/input/30-prohod.nft` and script include `/usr/share/prohod/fw4-include.sh` (`firewall.prohod`) |
| LuCI | menu `admin/services/prohod`, view namespace `view/prohod/...`, ACL group `luci-app-prohod` |
| Logs | `logread -e prohod` or `prohod check_logs` |

The FakeIP self-check probe domain ends in `fakeipchecker.prohod.invalid` (RFC 2606 `.invalid`,
answered locally from sing-box's FakeIP store; no outside DNS name or upstream server is queried).
Settings and secrets in diagnostics are masked.

## Documentation and source layout

| | |
|---|---|
| [User guide](docs/GUIDE.md) | first start, tabs of the page, protocols, [troubleshooting](docs/GUIDE.md#when-something-does-not-work) |
| [Backend (Go)](src/backend/README.md) | package layout, build tags, tests, engine module |
| [Changelog](CHANGELOG.md) / [CHANGELOG.ru](CHANGELOG.ru.md) | history inherited from upstream (historical entries mention podkop-exp) |
| [Link examples](String-example.md) | proxy link formats (`String-example.md` is reference material from upstream) |
| [LICENSE](LICENSE) / [NOTICE](NOTICE) | licensing and attribution |

## License and attribution

- Backend source: **GPL-2.0-or-later** ([LICENSE](LICENSE)).
- The binary links sing-box (**GPL-3.0-or-later**); therefore the combined binary is distributed
  under terms compatible with GPL-3.0. On 32-bit little-endian MIPS, notices for ChaCha20/Poly1305
  assembly are installed alongside the package licences.
- Bundled YACD dashboard is MIT-licensed (license text kept inside `/usr/share/prohod/yacd`).

Prohod originates from upstream Podkop / podkop-experimental (by itdoginfo and contributors) and
incorporates protocol support originally developed in Forkop (`ushan0v/sing-box-forkop`) and
sing-box. Historical attribution to those projects is factual and does not imply endorsement or
official status.
