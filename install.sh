#!/bin/sh
# shellcheck shell=dash
#
# install.sh: install or upgrade Svoboda (packages svoboda, luci-app-svoboda and optional
# luci-i18n-svoboda-ru) on OpenWrt 25.12+ with apk. OpenWrt 23.05/24.10 and opkg/IPK are NOT
# supported and are refused before anything is changed.
#
# Releases: https://github.com/lBlickl/svoboda/releases (placeholder lBlickl/svoboda).
# Set the repository WITHOUT editing the script with the environment variable PROHOD_REPO:
#     PROHOD_REPO=myorg/svoboda sh install.sh ...
# Or replace lBlickl/svoboda in this script once:
#     sed -i 's|lBlickl/svoboda|myorg/svoboda|g' install.sh
# PROHOD_REPO accepts "owner/repo" or "https://github.com/owner/repo". All downloads use
# HTTPS only.
#
# Package integrity: custom Svoboda APKs are unsigned unless CI signs them, so local APK files
# are installed with `apk add --allow-untrusted`. That trust bypass of apk's signature check
# is paired here with MANDATORY SHA-256 verification BEFORE apk runs:
#   - from a GitHub release: the GitHub API asset `digest` (sha256:...) or the release's
#     SHA256SUMS file (fetched over HTTPS from the release). A release without either fails
#     unless --allow-unverified is explicitly given.
#   - from --from DIR: verified against DIR/SHA256SUMS when present; a DIR without
#     SHA256SUMS is refused unless --allow-unverified is given.
#
# Migration and conflicts: Svoboda conflicts with podkop / podkop-exp / podkop-full and their
# LuCI apps and engines, which must be removed so the old service cannot fight Svoboda over
# dnsmasq, nftables and routing. Removal is listed and asked (or automatic with --yes).
# /etc/config/podkop is NEVER deleted and is backed up around package removal; on a fresh
# Svoboda install the package imports it once into /etc/config/svoboda (mode 0600) and leaves
# the original file in place. An existing /etc/config/prohod is carried over to
# /etc/config/svoboda and the old prohod/luci-app-prohod packages are removed after install.
#
# Exit status: 0 installed or already installed; 1 failure (nothing changed on early checks);
# 2 invalid command line option. Options: install.sh -h.

PLACEHOLDER_REPO='OWNER/svoboda'
REPO=${PROHOD_REPO:-lBlickl/svoboda}
REPO=${REPO#https://github.com/}
REPO=${REPO%/}

D=/tmp/svoboda-install
SV_CFG=/etc/config/svoboda
LOGFILE=/tmp/svoboda-install.log
LOG=

YES=0
RU=auto
REL=
FROM=
ALLOW_UNVERIFIED=0

msg() { printf '\033[32;1m%s\033[0m\n' "$*"; [ -z "$LOG" ] || printf '%s\n' "$*" >>"$LOG"; }
note() { printf '\033[33;1m%s\033[0m\n' "$*"; [ -z "$LOG" ] || printf '%s\n' "$*" >>"$LOG"; }
red() { printf '\033[31;1m%s\033[0m\n' "$*" >&2; [ -z "$LOG" ] || printf '%s\n' "$*" >>"$LOG"; }
bad() {
    red "$*"
    red "Run install.sh -h for options."
    exit 2
}
die() {
    red "ERROR: $*"
    red "Nothing further was changed by this step. Log: $LOGFILE (or stdout above)."
    cleanup_dir
    exit 1
}
cleanup_dir() { [ -z "$D" ] || rm -rf "$D"; }
trap cleanup_dir EXIT INT TERM HUP

log_start() {
    rm -f "$LOGFILE"
    (umask 077 && echo "svoboda install.sh $(date '+%Y-%m-%d %H:%M:%S')" >"$LOGFILE") 2>/dev/null && LOG=$LOGFILE
    return 0
}

# run CMD...: run a command, show its output as it finishes and append the last 40 lines to the log
run() {
    "$@" >"$D/last.out" 2>&1
    rc=$?
    cat "$D/last.out"
    if [ -n "$LOG" ]; then tail -n 40 "$D/last.out" | sed 's/^/    /' >>"$LOG"; fi
    return $rc
}

usage() {
    cat <<EOF
install.sh [options]: install or upgrade Svoboda (OpenWrt 25.12+ apk only) from $REPO
  -y, --yes            non-interactive: answer yes to removal of conflicting Podkop/Tachyon/DNS
                       packages listed below and to installing an older release
  --ru                 install the Russian translation luci-i18n-svoboda-ru
  --no-ru              do not install luci-i18n-svoboda-ru
  --release X.Y.Z      install release X.Y.Z (vX.Y.Z also accepted) instead of the latest
  --from DIR           install local .apk files from DIR instead of downloading a release;
                       verified against DIR/SHA256SUMS when present, otherwise requires
                       --allow-unverified
  --allow-unverified   explicitly allow packages whose SHA-256 digest/SHA256SUMS entry is
                       missing (local builds). Digest mismatches ALWAYS fail
  -h, --help           show this help

Environment:
  PROHOD_REPO          GitHub owner/repo for Svoboda releases (default lBlickl/svoboda; also
                       settable by sed on the REPO= line above)
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
    -y | --yes) YES=1 ;;
    --ru) RU=yes ;;
    --no-ru) RU=no ;;
    --allow-unverified) ALLOW_UNVERIFIED=1 ;;
    --release)
        [ $# -ge 2 ] || bad "--release needs a version X.Y.Z"
        shift
        REL=${1#v}
        ;;
    --from)
        [ $# -ge 2 ] || bad "--from needs a directory"
        shift
        FROM=$1
        ;;
    -h | --help)
        usage
        exit 0
        ;;
    *) bad "Unknown option: $1" ;;
    esac
    shift
done

if [ -n "$REL" ]; then
    printf '%s\n' "$REL" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || bad "--release must be X.Y.Z (got $REL)"
fi

# 0. Router checks before any change
if [ ! -f /etc/openwrt_release ]; then
    red "Svoboda install: /etc/openwrt_release is missing. Only OpenWrt 25.12+ (apk) is supported."
    exit 1
fi
# shellcheck disable=SC1091
. /etc/openwrt_release
case "${DISTRIB_RELEASE:-}" in
25.*) ;;
*)
    red "Svoboda supports OpenWrt 25.x with apk only (this router reports DISTRIB_RELEASE='${DISTRIB_RELEASE:-unknown}')."
    red "Refusing to install. Nothing was changed."
    exit 1
    ;;
esac
command -v apk >/dev/null 2>&1 || { red "Svoboda requires apk (OpenWrt 25.12+); apk was not found."; exit 1; }
command -v jsonfilter >/dev/null 2>&1 || { red "jsonfilter is required on OpenWrt."; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { red "sha256sum is required on OpenWrt."; exit 1; }
command -v wget >/dev/null 2>&1 || command -v curl >/dev/null 2>&1 || { red "Neither wget nor curl is available."; exit 1; }

log_start
mkdir -p "$D" || { red "Cannot create $D in /tmp"; exit 1; }
apk info >/dev/null 2>"$D/apk-err" || die "apk cannot read its database: $(tail -n 2 "$D/apk-err" | tr '\n' ' ')"

PKGARCH=$(cat /etc/apk/arch 2>/dev/null)
[ -n "$PKGARCH" ] || PKGARCH=${DISTRIB_ARCH:-}
[ -n "$PKGARCH" ] || die "Cannot determine package architecture (/etc/apk/arch and DISTRIB_ARCH are empty)"
DASHED=$(echo "$PKGARCH" | tr '_' '-')

# Package database helpers (installed packages are lines "P:<name>" in /lib/apk/db/installed).
installed() { sed -n 's/^P://p' /lib/apk/db/installed 2>/dev/null; }
has() { [ -n "$(installed | grep -x "$1" | head -n 1)" ]; }
version_of() {
    awk -v p="P:$1" '$0 == p { f = 1; next } f && /^V:/ { sub(/^V:/, ""); print; exit }' /lib/apk/db/installed
}

# fetch URL OUT: HTTPS download only
fetch() {
    case "$1" in
    https://*) ;;
    *) die "Refusing non-HTTPS download URL: $1" ;;
    esac
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 15 --retry 2 -o "$2" "$1"
    else
        wget -q -O "$2" "$1" || wget -O "$2" "$1"
    fi
}

fetch_api_asset() {
    # URL, optional header value, OUT
    if command -v curl >/dev/null 2>&1; then
        if [ -n "${2:-}" ]; then curl -fsSL --connect-timeout 15 --retry 2 -H "$2" -o "$3" "$1"; else curl -fsSL --connect-timeout 15 --retry 2 -o "$3" "$1"; fi
    else
        if [ -n "${2:-}" ]; then wget -q --header="$2" -O "$3" "$1" || wget --header="$2" -O "$3" "$1"; else wget -q -O "$3" "$1" || wget -O "$3" "$1"; fi
    fi
}

# digest_of NAME: expected sha256 hex from API asset digest or SHA256SUMS (empty when absent)
digest_of() {
    want=$(jsonfilter -i "$D/release.json" -e "@.assets[@.name=\"$1\"].digest" 2>/dev/null | head -n 1)
    case "$want" in
    sha256:*) want=${want#sha256:} ;;
    *) want= ;;
    esac
    if [ -z "$want" ] && [ -s "$D/SHA256SUMS" ]; then
        want=$(awk -v f="$1" '{ n=$2; sub(/^\*/, "", n); if (n == f) print $1 }' "$D/SHA256SUMS" | head -n 1)
    fi
    if printf '%s' "$want" | grep -Eq '^[0-9a-fA-F]{64}$'; then
        printf '%s' "$want" | tr 'A-F' 'a-f'
    fi
}

verify_file_sha256() {
    # FILE, EXPECTED_HEX, LABEL
    got=$(sha256sum "$1" | awk '{print $1}' | tr 'A-F' 'a-f')
    [ "$got" = "$2" ]
}

# download_asset NAME: downloads the release asset NAME to $D/NAME with digest verification
download_asset() {
    api_url=$(jsonfilter -i "$D/release.json" -e "@.assets[@.name=\"$1\"].url" 2>/dev/null | head -n 1)
    dl_url=$(jsonfilter -i "$D/release.json" -e "@.assets[@.name=\"$1\"].browser_download_url" 2>/dev/null | head -n 1)
    [ -n "$api_url" ] || [ -n "$dl_url" ] || die "Release asset $1 was not found in GitHub metadata"
    want=$(digest_of "$1")
    if [ -z "$want" ] && [ "$ALLOW_UNVERIFIED" != 1 ]; then
        die "GitHub release gives no SHA-256 digest for $1 and no SHA256SUMS entry. Refusing unverified install (use --allow-unverified only for test builds)."
    fi
    try=1
    while [ "$try" -le 3 ]; do
        note "Downloading $1 over HTTPS (attempt $try of 3)..."
        ok=
        if [ -n "$dl_url" ]; then
            if fetch "$dl_url" "$D/$1"; then ok=1; fi
        fi
        if [ -z "$ok" ] && [ -n "$api_url" ]; then
            if fetch_api_asset "$api_url" "Accept: application/octet-stream" "$D/$1"; then ok=1; fi
        fi
        if [ -n "$ok" ] && [ -s "$D/$1" ]; then
            if [ -z "$want" ]; then
                note "WARNING: $1 installed without SHA-256 digest (--allow-unverified)"
                return 0
            fi
            if verify_file_sha256 "$D/$1" "$want" "$1"; then return 0; fi
            red "SHA-256 mismatch for $1 (expected $want, got $(sha256sum "$D/$1" | awk '{print $1}'))"
        else
            note "Download of $1 failed on attempt $try"
        fi
        try=$((try + 1))
        sleep 2
    done
    die "$1 could not be downloaded and verified from $REPO"
}

# local_sha256_check FILE: check a local --from package against SHA256SUMS if present
local_sha256_check() {
    f=$1
    if [ -s "$FROM/SHA256SUMS" ]; then
        base=${f##*/}
        want=$(awk -v n="$base" '{ k=$2; sub(/^\*/, "", k); if (k == n) print $1 }' "$FROM/SHA256SUMS" | head -n 1)
        if ! printf '%s' "$want" | grep -Eq '^[0-9a-fA-F]{64}$'; then
            [ "$ALLOW_UNVERIFIED" = 1 ] || die "SHA256SUMS in $FROM has no valid entry for $base (use --allow-unverified to override)"
            note "WARNING: $base not listed in SHA256SUMS (--allow-unverified)"
            return 0
        fi
        want=$(printf '%s' "$want" | tr 'A-F' 'a-f')
        verify_file_sha256 "$f" "$want" "$base" || die "Local SHA-256 mismatch for $f (expected $want, got $(sha256sum "$f" | awk '{print $1}'))"
        msg "SHA-256 verified: $base"
        return 0
    fi
    [ "$ALLOW_UNVERIFIED" = 1 ] || die "$FROM has no SHA256SUMS file. Local APKs without SHA256SUMS need explicit --allow-unverified."
    note "WARNING: $f is not checked against SHA256SUMS (--allow-untrusted apk + --allow-unverified)"
    return 0
}

# pick_one EXPANDED_PATHS...: caller passes glob patterns (unquoted at the call site so the
# shell expands them); succeeds and sets LAST_PICK iff exactly one distinct regular file matched.
pick_one() {
    NL='
'
    seen=
    count=0
    LAST_PICK=
    for x do
        case "$x" in *'*'* | *'['*) continue ;; esac
        [ -f "$x" ] || continue
        case "$NL$seen$NL" in
        *"$NL$x$NL"*) continue ;;
        esac
        seen="${seen:+$seen$NL}$x"
        count=$((count + 1))
        LAST_PICK=$x
    done
    [ "$count" -eq 1 ]
}

# ask QUESTION: 0 for yes; -y answers yes non-interactively
ask() {
    if [ "$YES" = 1 ]; then
        msg "$1 (y/N) y (-y)"
        return 0
    fi
    printf '%s (y/N): ' "$1"
    if [ ! -t 0 ] && [ ! -r /dev/tty ]; then
        note "No terminal to read an answer from: assuming no (pass -y for non-interactive runs)"
        return 1
    fi
    if [ -r /dev/tty ] && [ -w /dev/tty ]; then
        read -r answer </dev/tty || return 1
    else
        read -r answer || return 1
    fi
    case "$answer" in y | Y | yes | YES) return 0 ;; esac
    return 1
}

size_kb() {
    # approximate installed size in KB of an installed package
    v=$(apk info -s "$1" 2>/dev/null | awk '/[0-9]+ (B|kB|KB|MB|MiB)/ { for (i=1;i<=NF;i++) if ($i ~ /^[0-9]+$/) { n=$i; u=$(i+1); if (u ~ /kB|KB/) { print int(n); found=1 } else if (u ~ /MB|MiB/) { print int(n*1024); found=1 } else { print int(n/1024); found=1 } ; exit } }')
    printf '%s' "${v:-0}"
}
free_kb() {
    df -k /overlay 2>/dev/null | awk 'NR==2 { print $4 }' | grep -E '^[0-9]+$' || df -k / 2>/dev/null | awk 'NR==2 { print $4 }'
}
UNPACKED=0
size_kb_new() {
    # bytes of the apk as conservative lower estimate when adbdump has no installed-size
    sz=$(wc -c <"$1" 2>/dev/null || echo 0)
    echo $(((sz / 1024) * 2))
}

in_place() {
    [ -z "$SWAP" ] && has "$WANT" || return 1
    more=$((UNPACKED - $(size_kb "$WANT")))
    [ "$more" -gt 0 ] || more=0
    [ "$(free_kb)" -ge $((more * SHARE / 100 + RESERVE_KB)) ]
}

RESERVE_KB=1024
SHARE=115
SWAP=
WANT=svoboda
LAST_PICK=

# Locate packages from GitHub release or --from DIR
PKGF=
PAGEF=
RUF=

if [ -n "$FROM" ]; then
    [ -d "$FROM" ] || die "--from directory $FROM does not exist"
    if pick_one "$FROM"/svoboda-[0-9]*-"$DASHED".apk "$FROM"/svoboda-[0-9]*-"$PKGARCH".apk; then
        PKGF=$LAST_PICK
    else
        die "Expected exactly one Svoboda package svoboda-<version>-$DASHED.apk in $FROM"
    fi
    if pick_one "$FROM"/luci-app-svoboda-*.apk; then
        PAGEF=$LAST_PICK
    else
        die "Expected exactly one luci-app-svoboda-*.apk in $FROM"
    fi
    RUF=
    if pick_one "$FROM"/luci-i18n-svoboda-ru-*.apk; then RUF=$LAST_PICK; fi

    local_sha256_check "$PKGF"
    local_sha256_check "$PAGEF"
    if [ -n "$RUF" ] && [ "$RU" != no ]; then local_sha256_check "$RUF"; fi
    b=${PKGF##*/}
    VER=${b#svoboda-}
    VER=${VER%-"$DASHED".apk}
    TAG="v$VER"
else
    case "$REPO" in
    "$PLACEHOLDER_REPO")
        die "Release repository is the placeholder lBlickl/svoboda. Set PROHOD_REPO=owner/repo (or run sdk/set-github-owner.sh OWNER) to your Svoboda releases repository, or use --from DIR."
        ;;
    */?*) ;;
    *) die "PROHOD_REPO must be owner/repo (got $REPO)" ;;
    esac
    APIBASE="https://api.github.com/repos/$REPO"
    if [ -n "$REL" ]; then
        MSG_URL="$APIBASE/releases/tags/v$REL"
        TAG="v$REL"
    else
        MSG_URL="$APIBASE/releases/latest"
    fi
    msg "Asking GitHub for Svoboda release metadata: $MSG_URL"
    if ! fetch "$MSG_URL" "$D/release.json"; then
        die "Could not fetch release metadata over HTTPS from $MSG_URL (check internet/DNS, repository name and release tag)"
    fi
    TAG=$(jsonfilter -i "$D/release.json" -e '@.tag_name' 2>/dev/null | head -n 1)
    [ -n "$TAG" ] || die "GitHub release metadata has no tag_name"
    VER=${TAG#v}

    # Optional SHA256SUMS asset of the release (fallback for assets without API digest)
    SUM_URL=$(jsonfilter -i "$D/release.json" -e '@.assets[@.name="SHA256SUMS"].browser_download_url' 2>/dev/null | head -n 1)
    if [ -n "$SUM_URL" ]; then
        fetch "$SUM_URL" "$D/SHA256SUMS" || note "Could not download optional SHA256SUMS; using API asset digests"
    fi

    ASSET_NAMES=$(jsonfilter -i "$D/release.json" -e '@.assets[*].name' 2>/dev/null)
    PKG_ASSET=$(printf '%s\n' "$ASSET_NAMES" | grep -E "^svoboda-${VER}(-r[0-9]+)?-${DASHED}\.apk$" | head -n 1)
    [ -n "$PKG_ASSET" ] || PKG_ASSET=$(printf '%s\n' "$ASSET_NAMES" | grep -E "^svoboda-.*-${DASHED}\.apk$" | head -n 1)
    [ -n "$PKG_ASSET" ] || die "Release $TAG has no svoboda backend APK for architecture $PKGARCH ($DASHED.apk)"
    PAGE_ASSET=$(printf '%s\n' "$ASSET_NAMES" | grep -E "^luci-app-svoboda-.*\.apk$" | head -n 1)
    [ -n "$PAGE_ASSET" ] || die "Release $TAG has no luci-app-svoboda APK"
    RU_ASSET=$(printf '%s\n' "$ASSET_NAMES" | grep -E "^luci-i18n-svoboda-ru-.*\.apk$" | head -n 1)

    download_asset "$PKG_ASSET"
    PKGF=$D/$PKG_ASSET
    download_asset "$PAGE_ASSET"
    PAGEF=$D/$PAGE_ASSET
    RUF=
    if [ "$RU" != no ] && [ -n "$RU_ASSET" ]; then
        download_asset "$RU_ASSET"
        RUF=$D/$RU_ASSET
    elif [ "$RU" = yes ] && [ -z "$RU_ASSET" ]; then
        die "Release $TAG has no luci-i18n-svoboda-ru APK although --ru was given"
    fi
fi

# Check if the requested main package version is already installed and complete
INST_VER=$(version_of svoboda)
WANT_VER=${VER:-0.1.0}
if [ -z "$FROM" ] && [ -n "$INST_VER" ] && [ "${INST_VER%%-*}" = "$WANT_VER" ] && [ -x /usr/bin/svoboda ] && has luci-app-svoboda; then
    msg "Svoboda $WANT_VER is already installed. Reinstalling from the verified package anyway."
fi

# Installed size / space estimate before any removal
UNPACKED=$(size_kb_new "$PKGF")
if [ -n "$PKGF" ]; then
    [ -s "$PKGF" ] || die "Package file $PKGF is missing or empty"
fi
if [ -z "$SWAP" ] && has svoboda && ! in_place; then
    note "Overlay space is tight for replacing svoboda in place (free $(free_kb) KB); removing conflicting old packages first."
fi

# Packages that must go so the old service cannot fight Svoboda over DNS/nft
CONFLICT_RE='^(podkop|podkop-exp|podkop-exp-full|podkop-engine|podkop-engine-full|luci-app-podkop|luci-app-podkop-exp|luci-i18n-podkop-ru|luci-i18n-podkop-exp-ru)$'
DNS_CONFLICT_RE='^(https-dns-proxy|nextdns|luci-app-xray)$'
OLD_PKGS=$(installed | grep -E "$CONFLICT_RE" | tr '\n' ' ')
OLD_PKGS=$(echo "$OLD_PKGS" | sed 's/[[:space:]]*$//')
DNS_PKGS=$(installed | grep -E "$DNS_CONFLICT_RE" | tr '\n' ' ')
DNS_PKGS=$(echo "$DNS_PKGS" | sed 's/[[:space:]]*$//')

if [ -n "$OLD_PKGS" ] || [ -n "$DNS_PKGS" ]; then
    if [ -n "$OLD_PKGS" ]; then
        msg "Packages of Podkop that conflict with Svoboda and must be removed: $OLD_PKGS"
        msg "Their removal stops the old service and frees its DNS/nft tables. Svoboda's own settings go to /etc/config/svoboda."
    fi
    if [ -n "$DNS_PKGS" ]; then
        note "Packages that also take over dnsmasq DNS forwarding: $DNS_PKGS"
    fi
    ALL_REMOVE="$OLD_PKGS${DNS_PKGS:+ $DNS_PKGS}"
    if ! ask "Remove these conflicting packages now (your /etc/config/podkop file is NOT deleted)?"; then
        die "Conflict removal declined; nothing was removed or installed"
    fi
    # Back up the user's old Podkop config before any package removal and restore it byte-for-byte
    # if a package script or apk ever removed it.
    HAD_OLD_CONFIG=0
    if [ -f /etc/config/podkop ]; then
        cp -p /etc/config/podkop "$D/podkop.config" 2>/dev/null && HAD_OLD_CONFIG=1
    fi
    set --
    for p in $ALL_REMOVE; do set -- "$@" "$p"; done
    run apk del "$@" || die "apk del failed for: $ALL_REMOVE"
    if [ "$HAD_OLD_CONFIG" = 1 ] && [ ! -f /etc/config/podkop ]; then
        cp -p "$D/podkop.config" /etc/config/podkop && chmod 0600 /etc/config/podkop
        note "Restored /etc/config/podkop backup (original file preserved)."
    fi
fi

# Tachyon takes the same tproxy/DNS ports (1602, 1603, 127.0.0.42:53). It is NOT in the
# package's hard CONFLICTS; ask separately here so a user who needs Tachyon right now can
# keep it installed and switch manually later.
TACHYON_PKGS=$(installed | grep -E '^(tachyon|luci-app-tachyon)$' | tr '\n' ' ' | sed 's/[[:space:]]*$//')
if [ -n "$TACHYON_PKGS" ]; then
    note "Tachyon takes the same ports and DNS address as Svoboda (only one of them can route): $TACHYON_PKGS"
    if ask "Remove Tachyon packages now (their UCI configs are backed up; answer No to keep them)?"; then
        for cfg in /etc/config/tachyon /etc/config/tachyon-core; do
            [ ! -f "$cfg" ] || cp -p "$cfg" "$D/$(basename "$cfg").bak" 2>/dev/null || true
        done
        set --
        for p in $TACHYON_PKGS; do set -- "$@" "$p"; done
        run apk del "$@" || die "apk del failed for: $TACHYON_PKGS"
        note "Tachyon packages removed (UCI configs backed up under $D; Svoboda's service is unaffected until you add servers)."
    else
        note "Tachyon kept installed. Stop it (/etc/init.d/tachyon stop) before enabling Svoboda rules, or use Svoboda's Dashboard conflict banner."
    fi
fi

# Kernel modules from OpenWrt's own signed feeds (no --allow-untrusted here)
if ! has kmod-nft-tproxy || ! has kmod-nf-conntrack-netlink; then
    msg "Installing required kernel modules from OpenWrt feeds (kmod-nft-tproxy, kmod-nf-conntrack-netlink)..."
    run apk update || note "apk update reported an error; trying cached indexes"
    run apk add kmod-nft-tproxy kmod-nf-conntrack-netlink || die "Could not install required kernel modules from OpenWrt feeds"
fi

# Carry over settings from an installed Prohod, stop its services and remove its packages
# before Svoboda is installed: old prohod and new svoboda ship the same helper paths under
# /usr/share/prohod, and old prohod's prerm deletes /usr/share/prohod/subscriptions.
MIGRATED_FROM_PROHOD=0
if [ -s /etc/config/prohod ] && [ ! -s "$SV_CFG" ]; then
    cp -p /etc/config/prohod "$D/prohod.config" 2>/dev/null || note "WARNING: could not back up /etc/config/prohod under $D"
    if cp -p /etc/config/prohod "$SV_CFG"; then
        chmod 0600 "$SV_CFG"
        MIGRATED_FROM_PROHOD=1
        msg "Copied Prohod settings from /etc/config/prohod to /etc/config/svoboda (mode 0600)."
    else
        note "WARNING: could not copy /etc/config/prohod to /etc/config/svoboda"
    fi
elif [ -f /etc/config/prohod ]; then
    cp -p /etc/config/prohod "$D/prohod.config" 2>/dev/null || true
fi
for old_init in /etc/init.d/prohod /etc/init.d/prohod-early; do
    if [ -x "$old_init" ]; then
        "$old_init" stop >/dev/null 2>&1 || true
        "$old_init" disable >/dev/null 2>&1 || true
    fi
done

OLD_PROHOD_REMOVE=""
has luci-i18n-prohod-ru && OLD_PROHOD_REMOVE="$OLD_PROHOD_REMOVE luci-i18n-prohod-ru"
has luci-app-prohod && OLD_PROHOD_REMOVE="$OLD_PROHOD_REMOVE luci-app-prohod"
has prohod && OLD_PROHOD_REMOVE="$OLD_PROHOD_REMOVE prohod"
if [ -n "$OLD_PROHOD_REMOVE" ]; then
    if [ -f /etc/config/prohod ] && [ ! -s "$SV_CFG" ]; then
        die "Could not copy /etc/config/prohod to /etc/config/svoboda; Prohod packages were not removed"
    fi
    cp -p "$SV_CFG" "$D/svoboda.config.keep" 2>/dev/null || true
    note "Removing old Prohod packages before installing Svoboda:$OLD_PROHOD_REMOVE"
    # shellcheck disable=SC2086
    run apk del $OLD_PROHOD_REMOVE || die "apk del failed for old Prohod packages:$OLD_PROHOD_REMOVE"
    if [ ! -s "$SV_CFG" ] && [ -s "$D/svoboda.config.keep" ]; then
        cp -p "$D/svoboda.config.keep" "$SV_CFG"
        chmod 0600 "$SV_CFG"
        note "Restored /etc/config/svoboda after removal of the old prohod package."
    fi
fi

# Install our verified local APK files. apk's signature check is bypassed (--allow-untrusted)
# ONLY for these local files because custom release APKs are unsigned unless CI signs them;
# every one of them was SHA-256 verified above (unless explicitly opted out with
# --allow-unverified). Feed packages above were installed with normal signature checks.
add() {
    apk add --allow-untrusted "$@"
}

# no-network keeps apk from fetching anything else during local file install
DOWN="--no-network"

msg "Installing Svoboda backend package..."
# shellcheck disable=SC2086
run add $DOWN "$PKGF" || die "apk failed to install $PKGF"

install_page() {
    # shellcheck disable=SC2086
    run add $DOWN "$@" || return 1
}

set -- "$PAGEF"
if [ -n "$RUF" ] && [ "$RU" != no ]; then
    set -- "$@" "$RUF"
fi
msg "Installing Svoboda LuCI page${RUF:+ and translation}..."
install_page "$@" || die "apk failed to install the LuCI page package(s)"

[ -f /etc/config/svoboda ] && chmod 0600 /etc/config/svoboda
rm -f /tmp/luci-indexcache.* 2>/dev/null
rm -rf /tmp/luci-modulecache/ 2>/dev/null
/etc/init.d/rpcd reload >/dev/null 2>&1 || true
sync

if [ "$MIGRATED_FROM_PROHOD" = 1 ] || [ -n "$OLD_PROHOD_REMOVE" ]; then
    if [ ! -s "$SV_CFG" ] && [ -s "$D/svoboda.config.keep" ]; then
        cp -p "$D/svoboda.config.keep" "$SV_CFG"
        chmod 0600 "$SV_CFG"
        note "Restored /etc/config/svoboda from its saved copy."
    fi
    /usr/bin/svoboda migrate 2>&1 | logger -t svoboda || true
    if /etc/init.d/svoboda running; then /etc/init.d/svoboda restart >/dev/null 2>&1 || true; else /etc/init.d/svoboda start >/dev/null 2>&1 || true; fi
    /usr/bin/svoboda restore_routing >/dev/null 2>&1 || true
    msg "Migration from prohod finished: settings are in /etc/config/svoboda. Package, command and LuCI menu are now Svoboda / svoboda (Services -> Svoboda, admin/services/svoboda, /usr/bin/svoboda)."
fi
sync

if [ -x /usr/bin/svoboda ] && /usr/bin/svoboda show_version >/dev/null 2>&1; then
    PV=$(/usr/bin/svoboda show_version 2>/dev/null | head -n 1)
    msg "Svoboda $PV ($TAG) is installed. Clear the browser's cache (or use a private window) before opening Services → Svoboda."
else
    red "Package installed, but /usr/bin/svoboda show_version did not succeed; check 'logread -e svoboda'."
fi
if [ -f /etc/config/podkop ]; then
    msg "Your old Podkop settings file was left untouched at /etc/config/podkop. Svoboda settings are in /etc/config/svoboda."
fi
if [ "$MIGRATED_FROM_PROHOD" = 1 ]; then
    note "Your settings were carried over from /etc/config/prohod. Open Services -> Svoboda (admin/services/svoboda); CLI command: /usr/bin/svoboda."
fi
exit 0
