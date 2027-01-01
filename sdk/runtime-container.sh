#!/bin/sh
# Runs INSIDE an OpenWrt 25.12 x86_64 rootfs container (apk tools and OpenWrt userland).
# Prohod APK files are in /tmp/prohod-pkgs/. Checks package install, LuCI layout, CLI
# export/import preview, invalid-config refusal, real daemon start on nftables, live import
# apply through the daemon socket, and clean service stop.
set -eu

say() { echo "RUNTIME-TEST: $*"; }
fail() { echo "RUNTIME-TEST FAILED: $*" >&2; exit 1; }

say "container release: $(cat /etc/openwrt_release)"
grep -q "DISTRIB_RELEASE='25\." /etc/openwrt_release || grep -q 'DISTRIB_RELEASE=25\.' /etc/openwrt_release || fail "expected OpenWrt 25.12"
command -v apk >/dev/null || fail "apk is missing"

# rootfs image already ships rpcd/uhttpd/luci-base; network is isolated, so do not apk update

PKGS=${PROHOD_PKGS:-/root/prohod-pkgs}
main_apk=''
page_apk=''
ru_apk=''
for candidate in "$PKGS"/prohod-*.apk; do
	case "$(basename "$candidate")" in luci-*) continue ;; esac
	if [ -f "$candidate" ]; then main_apk=$candidate; break; fi
done
for candidate in "$PKGS"/luci-app-prohod-*.apk; do
	if [ -f "$candidate" ]; then page_apk=$candidate; break; fi
done
for candidate in "$PKGS"/luci-i18n-prohod-ru-*.apk; do
	if [ -f "$candidate" ]; then ru_apk=$candidate; break; fi
done
[ -n "$main_apk" ] && [ -n "$page_apk" ] || fail "expected Prohod and LuCI APKs in $PKGS"

say "installing local Prohod APKs (unsigned custom build, verified by host SHA256SUMS before copy)"
# kmod dependencies have target vermagic rather than runner kernel vermagic; nft modules are
# preloaded on the host kernel and used by the container's network namespace
if apk add --help 2>&1 | grep -q -- '--no-deps'; then
	apk add --allow-untrusted --no-deps "$main_apk" "$page_apk" ${ru_apk:+"$ru_apk"} >/dev/null
else
	apk add --allow-untrusted --force-depends "$main_apk" "$page_apk" ${ru_apk:+"$ru_apk"} >/dev/null
fi

for f in /usr/bin/prohod /etc/init.d/prohod /etc/init.d/prohod-early /etc/config/prohod /usr/share/rpcd/acl.d/luci-app-prohod.json; do
	[ -f "$f" ] || fail "missing installed file $f"
done
[ -x /usr/bin/prohod ] || fail "/usr/bin/prohod is not executable"
mode=$(stat -c '%a' /etc/config/prohod)
[ "$mode" = "600" ] || fail "/etc/config/prohod mode is $mode, expected 600"
main_js=$(find /www /usr/share -type f -path '*/view/prohod/main.js' 2>/dev/null | head -n 1 || true)
[ -n "$main_js" ] && [ -s "$main_js" ] || fail "LuCI main.js bundle not installed"
view_dir=$(dirname "$main_js")
for js in prohod.js backup.js tunnels.js dnsrules.js servers.js; do
	[ -f "$view_dir/$js" ] || fail "missing LuCI view module $js"
done
say "package files and modes OK (LuCI views at $view_dir)"

# Finish any deferred uci-defaults if the container package hook did not run it.
if [ -x /etc/uci-defaults/99-prohod ]; then
	/etc/uci-defaults/99-prohod || true
fi
chmod 600 /etc/config/prohod
prohod migrate >/dev/null || fail "prohod migrate failed on default settings"

exported=$(prohod export_config)
echo "$exported" | grep -q 'config settings' || fail "export_config output does not contain settings"

cat > /tmp/candidate.uci <<'EOF'
config settings 'settings'
	option config_version '2'
	option dns_type 'udp'
	option dns_server '1.1.1.1'
	option bootstrap_dns_server '1.1.1.1'

config source 'testsrc'
	option type 'links'
	list link 'socks5://testuser:testpass@127.0.0.1:10808'

config section 'testrule'
	option label 'PreviewLabel'
	option enabled '1'
	list user_domains 'example.com'
	option user_domain_list_type 'text'
	list ports '443'

config member 'm1'
	option section 'testrule'
	option role 'server'
	option source 'testsrc'
EOF

before_hash=$(sha256sum /etc/config/prohod | awk '{print $1}')
preview_out=$(prohod import_config --source prohod < /tmp/candidate.uci)
echo "$preview_out" | grep -q '"ok":true' || fail "preview did not return ok:true: $preview_out"
after_hash=$(sha256sum /etc/config/prohod | awk '{print $1}')
[ "$before_hash" = "$after_hash" ] || fail "preview changed /etc/config/prohod on disk"
say "preview validates without writing settings"

cat > /tmp/bad.uci <<'EOF'
config settings 'settings'
	option config_version '2'

config section 'badports'
	option enabled '1'
	list ports '99999'
EOF
if prohod import_config --source prohod --apply --no-reload < /tmp/bad.uci >/tmp/bad.out 2>/tmp/bad.err; then
	fail "invalid ports import unexpectedly succeeded"
fi
after_bad_hash=$(sha256sum /etc/config/prohod | awk '{print $1}')
[ "$before_hash" = "$after_bad_hash" ] || fail "refused import still modified settings file"
say "invalid import refused with settings bytes unchanged"

prohod import_config --source prohod --apply --no-reload < /tmp/candidate.uci > /tmp/apply-offline.json || fail "offline import --apply failed"
grep -q '"ok":true' /tmp/apply-offline.json || fail "offline import did not report ok:true"
grep -q 'PreviewLabel' /etc/config/prohod || fail "imported label missing from /etc/config/prohod"
backup_count=$(ls /etc/prohod/backups/*.uci 2>/dev/null | wc -l | tr -d ' ')
[ "$backup_count" -ge 1 ] || fail "no backup file created under /etc/prohod/backups"
say "offline import and pre-apply backup OK ($backup_count backup files)"

# With --network none the namespace has lo and whatever netifd made of br-lan; make both usable
ip link set lo up 2>/dev/null || true
ip link show br-lan >/dev/null 2>&1 || ip link add name br-lan type bridge 2>/dev/null || true
ip link set br-lan up 2>/dev/null || true
ip addr add 192.168.1.1/24 dev br-lan 2>/dev/null || true

/etc/init.d/prohod-early enable || true
/etc/init.d/prohod enable || true
/etc/init.d/prohod start || fail "/etc/init.d/prohod start failed"

ready=0
i=0
while [ $i -lt 45 ]; do
	if [ -S /var/run/prohod/ctl.sock ] && ubus list prohod >/dev/null 2>&1; then
		ready=1
		break
	fi
	sleep 1
	i=$((i + 1))
done
if [ "$ready" != "1" ]; then
	logread | tail -100 || true
	ls -la /var/run/prohod /etc/prohod 2>/dev/null || true
	fail "daemon did not become ready on ubus within 45s"
fi
say "daemon running and ubus object prohod registered"

status_json=$(ubus call prohod run '{"command":"get_status","params":[]}')
[ -n "$status_json" ] || fail "ubus prohod.run get_status returned nothing"
nft list table inet ProhodTable >/dev/null 2>&1 || fail "inet ProhodTable is missing in nftables"
say "ubus get_status and nftables ProhodTable OK"

sed 's/PreviewLabel/LiveAppliedLabel/g' /tmp/candidate.uci > /tmp/candidate-live.uci
if ! prohod import_config --source prohod --apply < /tmp/candidate-live.uci > /tmp/live-import.json 2>/tmp/live-import.err; then
	cat /tmp/live-import.json /tmp/live-import.err || true
	logread | tail -60 || true
	fail "live import --apply via daemon socket failed"
fi
grep -q '"applied":true' /tmp/live-import.json || fail "live import did not report applied:true: $(cat /tmp/live-import.json)"
grep -q 'LiveAppliedLabel' /etc/config/prohod || fail "live imported label missing on disk"
say "live import apply through daemon socket OK"

/etc/init.d/prohod stop || fail "/etc/init.d/prohod stop failed"
sleep 2
say "service stop OK"

/etc/init.d/firewall reload >/dev/null 2>&1 || true
say "ALL RUNTIME CHECKS PASSED"
