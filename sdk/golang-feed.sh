#!/bin/sh
# The Go of the OpenWrt 25.12 SDK is older than Go 1.26.0 required by src/backend/go.mod:
# lang/golang of the packages feed is replaced at a pinned Go 1.26 commit of the OpenWrt
# packages feed (Go 1.26.x). Run in the directory of the SDK (called by sdk/build.sh).
set -e
REPO=https://github.com/openwrt/packages.git
COMMIT=c1d96c2087d9e9f8ac0178c38626f2ed159e098b
tmp=$(mktemp -d)
git -C "$tmp" init -q
git -C "$tmp" remote add origin "$REPO"
git -C "$tmp" sparse-checkout set lang/golang
n=0
until git -C "$tmp" fetch -q --depth 1 --filter=blob:none origin "$COMMIT"; do
	n=$((n + 1))
	[ $n -lt 5 ] || { echo "the fetch of lang/golang failed $n times" >&2; exit 1; }
	sleep 20
done
git -C "$tmp" checkout -q FETCH_HEAD
rm -rf feeds/packages/lang/golang
cp -a "$tmp/lang/golang" feeds/packages/lang/golang
rm -rf "$tmp"
# Our changes of Go (golang-patches beside this script): into the folder of the version the feed builds
# with, where OpenWrt applies them to Go's sources before it builds Go. A patch that does not apply,
# because a later Go has the repair in it, ends the build with "Patch failed!".
go_dir=feeds/packages/lang/golang/golang$(sed -n 's/^GO_DEFAULT_VERSION:=//p' feeds/packages/lang/golang/golang-values.mk)
[ -f "$go_dir/Makefile" ] || { echo "lang/golang: no $go_dir for the patches of Go" >&2; exit 1; }
mkdir -p "$go_dir/patches"
cp "$(dirname "$0")"/golang-patches/*.patch "$go_dir/patches/"
./scripts/feeds update -i packages > /dev/null
./scripts/feeds install -p packages golang > /dev/null
