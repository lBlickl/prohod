# The Prohod backend (Go)

One program, `/usr/bin/prohod`: the Prohod domain-routing backend with sing-box inside it.
sing-box is a Go module built into the binary, not a separate daemon or `/usr/bin/sing-box`.
It does not use `/etc/config/sing-box`, `/etc/sing-box` or `/usr/share/sing-box`.

- Settings file: `/etc/config/prohod` (UCI package name `prohod`), format `config_version '2'`.
  LuCI and scripts run `prohod <command>` (or `prohod ctl <command>`).
- Runtime directory: `/var/run/prohod` (RAM): running sing-box config, rule-set files, state and
  the root-only control socket `/var/run/prohod/ctl.sock` (`0600`).
- Persistent data: `/usr/share/prohod` (cache, subscription lists, YACD in `yacd/` and `ui/`),
  hardware identifier `/etc/prohod/hwid`.
- ubus object: `prohod`. Method `run` answers only `Class: Read` in-process commands; method
  `run_write` answers only `Class: Write` in-process commands. Other bus methods sit directly on
  the object under their read/write classes in `luci-app-prohod`'s rpcd ACL.

## Packages

| Package | What it is |
|---|---|
| `.` (`package prohod`) | `Version`, `EngineRelease`, `Engine()`, `Build`/`Naive` tags constants, the `compat.go` list of compatibility marks for Podkop 0.7 remnants, and the repository layout/door/ACL contract tests |
| `cmd/podkop` | The binary command (installed as `/usr/bin/prohod`): `daemon`, `release`, `migrate`, `import_podkop`, `boot-dns`, `ctl <command>` (and commands directly without `ctl`), and the object `prohod` published on ubus; with tag `lab` also `render`, `check-dns`, `dnsmasq`, `nft`, `parse-list` |
| `supervisor` | The running backend: start, apply, stop, restart state, subscription and mask-list downloads, server cures |
| `model` | Format-2 settings reader (`model.Load`) with defaults and types |
| `uci` | UCI file parser/writer; `Edit` under flock, `WriteAtomic` for explicit-mode atomic writes (e.g. import at `0600`) |
| `migrate` | Format 0.7/early-0.8 to format-2 conversion, install steps (`Install`), and in-memory `ConvertImport`/`ImportPodkop` used by `import_podkop` (source file left untouched) |
| `plan`, `render` | Turning `model` settings into a sing-box config and nftables/routing plan; atomic `0600` writes (`render.WriteFile`) |
| `engine` | The only package importing sing-box (plus `engine/bittorrent` and `cmd/podkop`): instances, links, rule sets, probes |
| `dataplane` | Shared ports, marks, FakeIP range, `RoutingTableName = "prohod"`, `FirewallTable = "ProhodTable"`, `RunDir`, `DataDir` |
| `firewall`, `netcfg`, `dnsmasq` | nftables table over netlink, routing rules/tables, dnsmasq take-over/give-back (Prohod `prohod_*` backup options with safe adopt/restore of legacy `podkop_*` keys) |
| `probe` | FakeIP-local check names under `probe.Suffix = "fakeipchecker.prohod.invalid"` and dead-end listener |
| `ctl` | Single `Methods` table driving CLI help, `Run`, and ubus `BusObject` (`run`/`run_write` dispatch by class) |
| `api`, `ubus` | Local HTTP-over-unix-socket API for the running backend and the ubus protocol implementation |
| `diag`, `notice`, `logbuf` | Global checks and secret masking, notice codes/texts, in-memory log ring |
| `yacd` | Dashboard YACD lifecycle and `.prohod-builtin` build marker handling |

## Build tags

The OpenWrt package (`prohod/Makefile`) compiles **one** package `prohod` with these canonical
tags (`CGO_ENABLED=0`):

```
TAGS=with_quic,with_utls,with_clash_api,with_wireguard,with_gvisor,with_trusttunnel,with_mieru,prohod_servers,podkop_slim,podkop_full,badlinkname,tfogo_checklinkname0
```

Notes on those tags while our own engine repository is wired up:

- `podkop_slim` together with `podkop_full` selects the engine's rich (`pfull`) protocol set
  (`Build = "full"`, `Naive = false` because `with_naive_outbound` is intentionally absent).
  Keeping `podkop_full` in tag lists does not build NaiveProxy or download Chromium.
- `prohod_servers`, `with_trusttunnel` and `with_mieru` are tags for our Prohod engine fork and
  are ignored by the baseline sing-box fork pinned in `go.mod` until that fork lands.
- `badlinkname`, `tfogo_checklinkname0` and `-ldflags=-checklinkname=0` are required by the
  engine/dependency linkname directives.
- Tag `lab` adds test-stand CLI commands and is not part of the package build.

## Test and cross-compile

```sh
TAGS='with_quic,with_utls,with_clash_api,with_wireguard,with_gvisor,with_trusttunnel,with_mieru,prohod_servers,podkop_slim,podkop_full,badlinkname,tfogo_checklinkname0'

# Linux host (all packages and tests):
CGO_ENABLED=0 go vet -tags "$TAGS" ./...
CGO_ENABLED=0 go test -tags "$TAGS" -ldflags=-checklinkname=0 ./...

# On a non-Linux development host, run pure/platform-independent packages directly
# (root layout tests, detect, notice, serverid, logbuf, ubus when supported) and
# cross-check Linux-only packages with vet / go test -c:
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet -tags "$TAGS" ./...

# Daemon cross-builds (the Go command directory is still ./cmd/podkop):
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags "$TAGS" \
  -ldflags="-s -w -checklinkname=0" -o /tmp/prohod-arm64 ./cmd/podkop
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -tags "$TAGS" \
  -ldflags="-s -w -checklinkname=0" -o /tmp/prohod-amd64 ./cmd/podkop
```

Layout and contract tests in the root package (`imports_test.go`, `edges_test.go`,
`doors_test.go`, `settings_door_test.go`, `compat_test.go`, `flash_test.go`, `security_test.go`)
enforce package edges, sing-box import boundaries, single-writer UCI settings access and the
rpcd ACL / `run` / `run_write` / frontend `WRITE_COMMANDS` contract.

## OpenWrt SDK build and engine release pin

`prohod/Makefile` and `luci-app-prohod/Makefile` build the OpenWrt 25.12 `apk` packages
(`prohod`, `luci-app-prohod` and `luci-i18n-prohod-ru`). `sdk/build.sh` runs inside official
`openwrt/sdk` 25.12 images; `sdk/golang-feed.sh` replaces `lang/golang` with a pinned Go 1.26
packages-feed commit because the SDK's stock Go is older than `go.mod` (`go 1.26.0`) and applies
`sdk/golang-patches`.

`go.mod` pins `github.com/sagernet/sing-box` and the engine's library `replace` directives
(`quic-go`, `sing-quic`, `utls`, `crypto`, `sing-vmess`) to the upstream `podkop-net` fork state
(`ENGINE_RELEASE:=r36` in `prohod/Makefile`, checked against the `go.mod` replace comment by
`version_test.go`). Keep those replaces unchanged until the Prohod engine repository is wired in.
Version stamping uses `GO_PKG_LDFLAGS_X` (`github.com/prohod/prohod/src/backend.Version` and
`.EngineRelease`).
