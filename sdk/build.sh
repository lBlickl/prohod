#!/bin/sh
# Builds Prohod .apk packages for OpenWrt 25.12 (apk only, single backend package svoboda
# plus optional LuCI packages luci-app-svoboda and luci-i18n-svoboda-ru) for one architecture
# inside an official image openwrt/sdk (architectures come from sdk/gen-matrix.py):
#
#   docker run --rm --user root -e PROHOD_VERSION=0.1.0 -v <repo>:/src:ro -v <out>:/out \
#     [-v <dl-cache>:/builder/dl] openwrt/sdk:mediatek-filogic-v25.12.5 sh /src/sdk/build.sh
#
# Environment:
#   SRC         source checkout mount (default /src)
#   OUT         output directory (default /out)
#   PROHOD_VERSION  strict version x.y.z (default 0.1.0; a leading v is stripped)
#   BUILD_LUCI  1 (default) builds luci-app-svoboda and luci-i18n-svoboda-ru alongside svoboda
#   ENGINE_SRC  path of our prohod-engine source checkout inside the container (default /engine)
#   PROHOD_ENGINE_COMMIT  short commit id embedded in version metadata (optional)
#
# Output in OUT:
#   svoboda-<version>-<dashed-pkgarch>.apk
#   luci-app-svoboda-<version>.apk            (when BUILD_LUCI=1)
#   luci-i18n-svoboda-ru-<version>.apk        (when BUILD_LUCI=1 and catalog enabled)
#   SHA256SUMS                               (sha256 of the .apk files written above)
#   build.log
set -eu
SRC=${SRC:-/src}
OUT=${OUT:-/out}
BUILD_LUCI=${BUILD_LUCI:-1}
version=${PROHOD_VERSION:-0.1.0}
version=${version#v}
if ! echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
	echo "PROHOD_VERSION must be strict x.y.z (got '$version')" >&2
	exit 1
fi

ENGINE_SRC=${ENGINE_SRC:-/engine}
if [ ! -f "$ENGINE_SRC/go.mod" ]; then
	echo "prohod-engine source checkout not found at $ENGINE_SRC (mount it read-only at /engine or pass ENGINE_SRC)" >&2
	exit 1
fi

if [ "$(id -u)" = 0 ] && [ -z "${PROHOD_SDK_REEXEC:-}" ]; then
	engine_commit=${PROHOD_ENGINE_COMMIT:-}
	[ -n "$engine_commit" ] || engine_commit=$(git -C "$ENGINE_SRC" rev-parse --short=12 HEAD 2>/dev/null || echo local)
	[ -d /builder/dl ] && chown -R buildbot:buildbot /builder/dl
	mkdir -p "$OUT"
	chown -R buildbot:buildbot "$OUT" 2>/dev/null || chown buildbot:buildbot "$OUT"
	rm -rf /builder/prohod-engine-src
	mkdir -p /builder/prohod-engine-src
	cp -a "$ENGINE_SRC/." /builder/prohod-engine-src/
	rm -rf /builder/prohod-engine-src/.git
	chown -R buildbot:buildbot /builder/prohod-engine-src
	exec runuser -u buildbot -- env HOME=/builder SRC="$SRC" OUT="$OUT" PROHOD_VERSION="$version" BUILD_LUCI="$BUILD_LUCI" PROHOD_ENGINE_SRC=/builder/prohod-engine-src PROHOD_ENGINE_COMMIT="$engine_commit" PROHOD_SDK_REEXEC=1 sh "$0" "$@"
fi

export HOME=${HOME:-/builder}
cd /builder

# feeds base (ca-bundle) and packages (Go); luci too when the page is built
# SDK's base feed line carries options before the feed name: "src-git --root=package base <url>"
if [ "$BUILD_LUCI" = "1" ]; then
	grep -E '^src-git(-full)?( --root=[^ ]+)* (base|packages|luci) ' feeds.conf.default | sed 's/^src-git-full /src-git /' > feeds.conf
else
	grep -E '^src-git(-full)?( --root=[^ ]+)* (base|packages) ' feeds.conf.default | sed 's/^src-git-full /src-git /' > feeds.conf
fi
if [ "$BUILD_LUCI" = "1" ]; then
	set -- base packages luci
else
	set -- base packages
fi
n=0
until ./scripts/feeds update "$@" > /dev/null 2>&1; do
	n=$((n + 1))
	[ $n -lt 5 ] || { echo "feeds update failed $n times" >&2; exit 1; }
	echo "feeds update failed, once more in 20 s" >&2
	sleep 20
done
# Keep Go 1.26 lang/golang replacement: OpenWrt 25.12 SDK's default Go is older than go.mod (go 1.26.0).
sh "$SRC/sdk/golang-feed.sh"
# no -p: core/base libraries live in the base feed (package/ of openwrt.git), and feeds install
# with -p looks for them in one feed only
if [ "$BUILD_LUCI" = "1" ]; then
	./scripts/feeds install ca-certificates ca-bundle libnl-tiny liblua libucode luci-base rpcd-mod-file > /dev/null
else
	./scripts/feeds install ca-certificates ca-bundle > /dev/null
fi

rm -f .config
make defconfig > /dev/null 2>&1
grep -q '^CONFIG_USE_APK=y' .config || {
	echo "This SDK does not build apk packages (CONFIG_USE_APK is not y): Prohod builds only OpenWrt 25.12 apk packages" >&2
	exit 1
}

mkdir -p package/feeds/utilities
rm -rf package/feeds/utilities/svoboda
cp -a "$SRC/svoboda" package/feeds/utilities/svoboda
mkdir -p package/feeds/utilities/svoboda/src
cp -a "$SRC/src/backend" package/feeds/utilities/svoboda/src/backend

if [ "$BUILD_LUCI" = "1" ]; then
	mkdir -p package/feeds/luci
	rm -rf package/feeds/luci/luci-app-svoboda
	cp -a "$SRC/luci-app-svoboda" package/feeds/luci/luci-app-svoboda
fi

rm -f .config
make defconfig > /dev/null 2>&1
printf '%s\n' 'CONFIG_PACKAGE_svoboda=m' >> .config
if [ "$BUILD_LUCI" = "1" ]; then
	printf '%s\n' 'CONFIG_PACKAGE_luci-app-svoboda=m' 'CONFIG_PACKAGE_luci-i18n-svoboda-ru=m' >> .config
fi
make defconfig > /dev/null 2>&1
set -- svoboda
[ "$BUILD_LUCI" != "1" ] || set -- "$@" luci-app-svoboda luci-i18n-svoboda-ru
for package do
	grep -q "^CONFIG_PACKAGE_$package=m" .config || { echo "$package is not selected: a dependency is missing in the feeds" >&2; exit 1; }
done

pkgarch=$(sed -n 's/^CONFIG_TARGET_ARCH_PACKAGES="\(.*\)"$/\1/p' .config)
[ -n "$pkgarch" ] || { echo "CONFIG_TARGET_ARCH_PACKAGES is not in .config" >&2; exit 1; }
dashed=$(echo "$pkgarch" | tr '_' '-')

rm -rf bin/packages
if ! make package/svoboda/compile -j"$(nproc)" V=s PROHOD_VERSION="$version" PROHOD_ENGINE_SRC="$PROHOD_ENGINE_SRC" PROHOD_ENGINE_COMMIT="$PROHOD_ENGINE_COMMIT" > "$OUT/build.log" 2>&1; then
	echo "BUILD FAILED (svoboda, $pkgarch)"
	tail -40 "$OUT/build.log"
	grep 'Patch failed!' "$OUT/build.log" || :
	exit 1
fi
if [ "$BUILD_LUCI" = "1" ]; then
	# luci-i18n-svoboda-ru is a subpackage of luci-app-svoboda (luci.mk), built by this one target
	if ! make package/luci-app-svoboda/compile -j"$(nproc)" V=s PROHOD_VERSION="$version" >> "$OUT/build.log" 2>&1; then
		echo "LUCI BUILD FAILED ($pkgarch)"
		tail -40 "$OUT/build.log"
		exit 1
	fi
fi

# The binary's Go build info keeps -tags=: check our canonical full feature build was compiled.
bin=$(find build_dir -path '*/svoboda/usr/bin/svoboda' -type f | head -n 1)
tags_line=$([ -n "$bin" ] && grep -ao -- '-tags=[a-z0-9_,]*' "$bin" | head -n 1 || true)
for want_tag in podkop_full prohod_servers with_trusttunnel with_mieru with_wireguard; do
	if ! echo "$tags_line" | grep -q "$want_tag"; then
		echo "built binary '$bin' lacks build tag $want_tag (tags line: $tags_line)" >&2
		exit 1
	fi
done

mkdir -p "$OUT"
main_out="$OUT/svoboda-$version-$dashed.apk"
page_out="$OUT/luci-app-svoboda-$version.apk"
ru_out="$OUT/luci-i18n-svoboda-ru-$version.apk"
rm -f "$main_out" "$page_out" "$ru_out"

tmpd=$(mktemp -d)
trap 'rm -rf "$tmpd"' EXIT

find bin/packages -type f -name 'svoboda*.apk' ! -name 'svoboda-full*' > "$tmpd/main.list"
found_main=$(wc -l < "$tmpd/main.list" | tr -d ' ')
[ "$found_main" = "1" ] || { echo "expected 1 main svoboda .apk in bin/packages, found $found_main" >&2; exit 1; }
cp "$(cat "$tmpd/main.list")" "$main_out"

if [ "$BUILD_LUCI" = "1" ]; then
	find bin/packages -type f -name 'luci-app-svoboda*.apk' > "$tmpd/page.list"
	found_page=$(wc -l < "$tmpd/page.list" | tr -d ' ')
	[ "$found_page" = "1" ] || { echo "expected 1 luci-app-svoboda .apk, found $found_page" >&2; exit 1; }
	cp "$(cat "$tmpd/page.list")" "$page_out"

	find bin/packages -type f -name 'luci-i18n-svoboda-ru*.apk' > "$tmpd/ru.list"
	found_ru=$(wc -l < "$tmpd/ru.list" | tr -d ' ')
	[ "$found_ru" -le 1 ] || { echo "expected at most 1 luci-i18n-svoboda-ru .apk, found $found_ru" >&2; exit 1; }
	[ "$found_ru" = "0" ] || cp "$(cat "$tmpd/ru.list")" "$ru_out"
fi

# Verify package contents when the APK is tar-based (v2); non-tar formats were already
# checked via the compiled package output above.
if tar -tf "$main_out" > "$tmpd/list.txt" 2>/dev/null; then
	grep -Eq '(^\./)?usr/bin/svoboda$' "$tmpd/list.txt" || { echo "$main_out does not contain usr/bin/svoboda" >&2; exit 1; }
	if tar -xf "$main_out" -C "$tmpd" .PKGINFO 2>/dev/null && [ -f "$tmpd/.PKGINFO" ]; then
		grep -q '^pkgname = svoboda$' "$tmpd/.PKGINFO" || { echo "$main_out is not package svoboda" >&2; exit 1; }
	fi
fi

cp "$SRC/install.sh" "$OUT/install.sh"

: > "$OUT/SHA256SUMS.new"
set -- "$main_out"
if [ "$BUILD_LUCI" = "1" ]; then
	set -- "$@" "$page_out"
fi
[ ! -f "$ru_out" ] || set -- "$@" "$ru_out"
for f do
	(cd "$OUT" && sha256sum "$(basename "$f")") >> "$OUT/SHA256SUMS.new"
done
mv "$OUT/SHA256SUMS.new" "$OUT/SHA256SUMS"

ls -l "$main_out" "$OUT/SHA256SUMS"
[ ! -f "$page_out" ] || ls -l "$page_out"
[ ! -f "$ru_out" ] || ls -l "$ru_out"
