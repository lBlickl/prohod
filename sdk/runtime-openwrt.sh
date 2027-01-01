#!/bin/sh
# Host-side runner for the OpenWrt 25.12 x86_64 rootfs smoke test. Run on a Linux Docker host
# with PKGS_DIR pointing at a directory containing the built .apk files.
set -eu

ROOT=$(cd -- "$(dirname "$0")/.." && pwd)
PKGS_DIR=${PKGS_DIR:-./runtime-apks}
IMAGE=${RUNTIME_IMAGE:-openwrt/rootfs:x86-64-25.12.6}
NAME="prohod-runtime-$$"

for json_file in \
	"$ROOT/luci-app-prohod/root/usr/share/rpcd/acl.d/luci-app-prohod.json" \
	"$ROOT/luci-app-prohod/root/usr/share/luci/menu.d/luci-app-prohod.json"; do
	python3 -m json.tool "$json_file" >/dev/null
done

[ -d "$PKGS_DIR" ] || { echo "PKGS_DIR $PKGS_DIR does not exist" >&2; exit 1; }
count=$(find "$PKGS_DIR" -maxdepth 1 -name '*.apk' | wc -l | tr -d ' ')
[ "$count" -ge 2 ] || { echo "expected Prohod APK files in $PKGS_DIR (found $count)" >&2; exit 1; }

# Host kernel modules used by TPROXY/nftables inside the container network namespace.
for mod in nf_tables nft_tproxy nft_nat nf_conntrack nft_fib nft_fib_inet nft_fib_ipv4 nft_fib_ipv6; do
	if [ "$(id -u)" = 0 ]; then modprobe "$mod" 2>/dev/null || true
	else sudo modprobe "$mod" 2>/dev/null || true; fi
done

cleanup() {
	docker rm -fv "$NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

docker pull "$IMAGE"
docker run -d --name "$NAME" --privileged "$IMAGE" /sbin/init >/dev/null

i=0
until docker exec "$NAME" ubus list >/dev/null 2>&1; do
	i=$((i + 1))
	if [ $i -ge 40 ]; then
		echo "OpenWrt container ubus did not start within 40s" >&2
		docker logs "$NAME" >&2 || true
		exit 1
	fi
	sleep 1
done

docker exec "$NAME" mkdir -p /tmp/prohod-pkgs
docker cp "$PKGS_DIR"/. "$NAME":/tmp/prohod-pkgs/
docker cp "$ROOT/sdk/runtime-container.sh" "$NAME":/tmp/runtime-container.sh

if ! docker exec "$NAME" sh /tmp/runtime-container.sh; then
	echo "=== runtime failure diagnostics ===" >&2
	docker exec "$NAME" sh -c 'logread 2>/dev/null | tail -120; ls -la /var/run/prohod /etc/prohod 2>/dev/null' >&2 || true
	docker logs "$NAME" >&2 || true
	exit 1
fi
