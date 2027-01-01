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
# Keep Docker's eth0 out of netifd's lan bridge so the container keeps its IP and default route
# (stock network config enslaves eth0 into br-lan and drops Docker's routing). br-lan itself is
# still created with 192.168.1.1 for Prohod's source_network_interfaces.
docker run -d --name "$NAME" --privileged "$IMAGE" sh -c 'cat > /etc/config/network <<EOF
config interface "loopback"
	option device "lo"
	option proto "static"
	option ipaddr "127.0.0.1"
	option netmask "255.0.0.0"

config interface "lan"
	option device "br-lan"
	option proto "static"
	option ipaddr "192.168.1.1"
	option netmask "255.255.255.0"

config device "br-lan"
	option type "bridge"
	option name "br-lan"
EOF
exec /sbin/init' >/dev/null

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

# /tmp is mounted by procd's own tmpfs over Docker's volume, so host docker cp into /tmp is
# hidden from processes inside the container. Use /root (overlayfs) and write the script inside.
docker exec "$NAME" mkdir -p /root/prohod-pkgs
docker cp "$PKGS_DIR"/. "$NAME":/root/prohod-pkgs/
docker exec -i "$NAME" sh -c 'cat > /root/runtime-container.sh && chmod 0755 /root/runtime-container.sh' < "$ROOT/sdk/runtime-container.sh"

if ! docker exec -e PROHOD_PKGS=/root/prohod-pkgs "$NAME" sh /root/runtime-container.sh; then
	echo "=== runtime failure diagnostics ===" >&2
	docker exec "$NAME" sh -c 'logread 2>/dev/null | tail -120; ls -la /var/run/prohod /etc/prohod 2>/dev/null' >&2 || true
	docker logs "$NAME" >&2 || true
	exit 1
fi
