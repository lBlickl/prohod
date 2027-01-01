#!/usr/bin/env python3
"""The OpenWrt 25.12 (apk only) build matrix of the Prohod packages.

By default the matrix prioritizes the two target architectures Prohod cares about:
  1. aarch64_cortex-a53 (Routerich BE7200, target mediatek/filogic)
  2. x86_64 (for CI runtime tests)

Only .apk SDK images for OpenWrt 25.12 are emitted (no ipk / OpenWrt 24.10 entries).
Each matrix row carries: pkgarch, target, subtarget, release, image, format ("apk").

Examples:
  python3 sdk/gen-matrix.py > matrix.json
  python3 sdk/gen-matrix.py --only x86_64 > matrix.json
  python3 sdk/gen-matrix.py --release 25.12.6 --all > matrix.json
"""
import argparse
import json
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor

DL = "https://downloads.openwrt.org"
HUB = "https://hub.docker.com/v2/repositories/openwrt/sdk/tags/"

DEFAULT_ARCHES = ["aarch64_cortex-a53", "x86_64"]
PREFERRED_TARGETS = {
    "aarch64_cortex-a53": ("mediatek", "filogic"),
    "x86_64": ("x86", "64"),
}


def get(url, tries=3):
    for i in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                return r.read().decode()
        except Exception:
            if i == tries - 1:
                raise


def subdirs(url):
    return sorted(set(re.findall(r'href="([a-z0-9_.-]+)/"', get(url))) - {"..", "."})


def image_exists(tag):
    try:
        urllib.request.urlopen(HUB + tag, timeout=30)
        return True
    except Exception:
        return False


def pkgarch_targets(release):
    """pkgarch -> [(target, subtarget)], from profiles.json of each subtarget (apk index fallback)."""
    root = f"{DL}/releases/{release}/targets"
    pairs = [(t, s) for t in subdirs(root + "/") for s in subdirs(f"{root}/{t}/")]

    def arch(pair):
        t, s = pair
        d = f"{root}/{t}/{s}"
        try:
            return pair, json.loads(get(f"{d}/profiles.json"))["arch_packages"]
        except Exception:
            pass
        try:
            return pair, json.loads(get(f"{d}/packages/index.json"))["architecture"]
        except Exception:
            return pair, None

    out = {}
    with ThreadPoolExecutor(16) as ex:
        for pair, a in ex.map(arch, pairs):
            if a:
                out.setdefault(a, []).append(pair)
    return {a: sorted(v) for a, v in out.items()}


def pick(release, ordered_arches, targets):
    rows = []
    for a in ordered_arches:
        candidates = list(targets.get(a, []))
        pref = PREFERRED_TARGETS.get(a)
        if pref and pref in candidates:
            candidates = [pref] + [c for c in candidates if c != pref]
        for t, s in candidates:
            tag = f"{t}-{s}-v{release}"
            if image_exists(tag):
                rows.append({
                    "pkgarch": a,
                    "target": t,
                    "subtarget": s,
                    "release": release,
                    "image": f"openwrt/sdk:{tag}",
                    "format": "apk",
                })
                break
        else:
            print(f"warning: no 25.12 apk SDK image for {a} in {release}", file=sys.stderr)
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--release", "--apk-release", dest="release", default="25.12.6",
                    help="OpenWrt 25.12 release version (default: 25.12.6)")
    ap.add_argument("--only", help="comma-separated pkgarchs to build (overrides default priority pair)")
    ap.add_argument("--all", action="store_true",
                    help="build every package architecture of the release, priority pair first")
    args = ap.parse_args()

    if not args.release.startswith("25."):
        sys.exit(f"Prohod packages are built only for OpenWrt 25.12 apk (got release {args.release})")

    targets = pkgarch_targets(args.release)
    if args.only:
        ordered = [a.strip() for a in args.only.split(",") if a.strip()]
        known = set(targets.keys())
        unknown = [a for a in ordered if a not in known]
        if unknown:
            sys.exit(f"unknown package architectures in {args.release}: {', '.join(unknown)}")
    elif args.all:
        rest = sorted(a for a in targets.keys() if a not in DEFAULT_ARCHES)
        ordered = [a for a in DEFAULT_ARCHES if a in targets] + rest
    else:
        ordered = list(DEFAULT_ARCHES)

    matrix = pick(args.release, ordered, targets)
    if not matrix:
        sys.exit(f"no architecture with an OpenWrt {args.release} SDK image to build")
    json.dump({"include": matrix}, sys.stdout, indent=1)
    print(f"{len(matrix)} jobs (OpenWrt {args.release} apk only)", file=sys.stderr)


if __name__ == "__main__":
    main()
