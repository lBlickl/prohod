#!/bin/sh
# Runs INSIDE an OpenWrt 25.12 x86_64 rootfs container (apk tools and OpenWrt userland).
# Svoboda APK files are in /root/svoboda-pkgs/. Checks package install, LuCI layout, CLI
# export/import preview, invalid-config refusal, real daemon start on nftables, live import
# apply through the daemon socket, and clean service stop.
set -eu

say() { echo "RUNTIME-TEST: $*"; }
fail() { echo "RUNTIME-TEST FAILED: $*" >&2; exit 1; }

say "container release: $(cat /etc/openwrt_release)"
grep -q "DISTRIB_RELEASE='25\." /etc/openwrt_release || grep -q 'DISTRIB_RELEASE=25\.' /etc/openwrt_release || fail "expected OpenWrt 25.12"
command -v apk >/dev/null || fail "apk is missing"

# rootfs image already ships rpcd/uhttpd/luci-base; network is isolated and kmod vermagic is
# not the runner kernel's, so unpack the verified tar-format .apk files without apk dependency resolution

PKGS=${PROHOD_PKGS:-/root/prohod-pkgs}
main_apk=''
page_apk=''
ru_apk=''
for candidate in "$PKGS"/svoboda-*.apk; do
	case "$(basename "$candidate")" in luci-*) continue ;; esac
	if [ -f "$candidate" ]; then main_apk=$candidate; break; fi
done
for candidate in "$PKGS"/luci-app-svoboda-*.apk; do
	if [ -f "$candidate" ]; then page_apk=$candidate; break; fi
done
for candidate in "$PKGS"/luci-i18n-svoboda-ru-*.apk; do
	if [ -f "$candidate" ]; then ru_apk=$candidate; break; fi
done
[ -n "$main_apk" ] && [ -n "$page_apk" ] || fail "expected Prohod and LuCI APKs in $PKGS"

say "extracting local Prohod APKs via apk extract (verified by host SHA256SUMS; no dependency resolution)"
apk --allow-untrusted extract --force-overwrite --destination / "$main_apk" "$page_apk" ${ru_apk:+"$ru_apk"}

for f in /usr/bin/svoboda /etc/init.d/svoboda /etc/init.d/svoboda-early /etc/config/svoboda /usr/share/rpcd/acl.d/luci-app-svoboda.json; do
	[ -f "$f" ] || fail "missing installed file $f"
done
[ -x /usr/bin/svoboda ] || fail "/usr/bin/svoboda is not executable"
mode=$(ls -ld /etc/config/svoboda | awk '{print $1}')
[ "$mode" = "-rw-------" ] || fail "/etc/config/svoboda permissions are $mode, expected -rw------- (0600)"
main_js=$(find /www /usr/share -type f -path '*/view/svoboda/main.js' 2>/dev/null | head -n 1 || true)
[ -n "$main_js" ] && [ -s "$main_js" ] || fail "LuCI main.js bundle not installed"
view_dir=$(dirname "$main_js")
for js in svoboda.js backup.js tunnels.js dnsrules.js servers.js; do
	[ -f "$view_dir/$js" ] || fail "missing LuCI view module $js"
done
say "package files and modes OK (LuCI views at $view_dir)"

# Finish any deferred uci-defaults if the container package hook did not run it.
if [ -x /etc/uci-defaults/99-svoboda ]; then
	/etc/uci-defaults/99-svoboda || true
fi
chmod 600 /etc/config/svoboda
svoboda migrate >/dev/null || fail "svoboda migrate failed on default settings"

exported=$(svoboda export_config)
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

before_hash=$(sha256sum /etc/config/svoboda | awk '{print $1}')
preview_out=$(svoboda import_config --source prohod < /tmp/candidate.uci)
echo "$preview_out" | grep -q '"ok":true' || fail "preview did not return ok:true: $preview_out"
after_hash=$(sha256sum /etc/config/svoboda | awk '{print $1}')
[ "$before_hash" = "$after_hash" ] || fail "preview changed /etc/config/svoboda on disk"
say "preview validates without writing settings"

cat > /tmp/bad.uci <<'EOF'
config settings 'settings'
	option config_version '2'

config section 'badports'
	option enabled '1'
	list ports '99999'
EOF
if svoboda import_config --source prohod --apply --no-reload < /tmp/bad.uci >/tmp/bad.out 2>/tmp/bad.err; then
	fail "invalid ports import unexpectedly succeeded"
fi
after_bad_hash=$(sha256sum /etc/config/svoboda | awk '{print $1}')
[ "$before_hash" = "$after_bad_hash" ] || fail "refused import still modified settings file"
say "invalid import refused with settings bytes unchanged"

svoboda import_config --source prohod --apply --no-reload < /tmp/candidate.uci > /tmp/apply-offline.json || fail "offline import --apply failed"
grep -q '"ok":true' /tmp/apply-offline.json || fail "offline import did not report ok:true"
grep -q 'PreviewLabel' /etc/config/svoboda || fail "imported label missing from /etc/config/svoboda"
backup_count=$(ls /etc/svoboda/backups/*.uci 2>/dev/null | wc -l | tr -d ' ')
[ "$backup_count" -ge 1 ] || fail "no backup file created under /etc/svoboda/backups"
say "offline import and pre-apply backup OK ($backup_count backup files)"

# With --network none the namespace has lo and whatever netifd made of br-lan; make both usable
ip link set lo up 2>/dev/null || true
ip link show br-lan >/dev/null 2>&1 || ip link add name br-lan type bridge 2>/dev/null || true
ip link set br-lan up 2>/dev/null || true
ip addr add 192.168.1.1/24 dev br-lan 2>/dev/null || true

/etc/init.d/svoboda-early enable || true
/etc/init.d/svoboda enable || true
/etc/init.d/svoboda start || fail "/etc/init.d/svoboda start failed"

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
	ls -la /var/run/prohod /etc/prohod /etc/svoboda 2>/dev/null || true
	fail "daemon did not become ready on ubus within 45s"
fi
say "daemon running and ubus object prohod registered"

status_json=$(ubus call prohod run '{"command":"get_status","params":[]}')
[ -n "$status_json" ] || fail "ubus prohod.run get_status returned nothing"
nft list table inet ProhodTable >/dev/null 2>&1 || fail "inet ProhodTable is missing in nftables"
say "ubus get_status and nftables ProhodTable OK"

sed 's/PreviewLabel/LiveAppliedLabel/g' /tmp/candidate.uci > /tmp/candidate-live.uci
if ! svoboda import_config --source prohod --apply < /tmp/candidate-live.uci > /tmp/live-import.json 2>/tmp/live-import.err; then
	cat /tmp/live-import.json /tmp/live-import.err || true
	logread | tail -60 || true
	fail "live import --apply via daemon socket failed"
fi
grep -q '"applied":true' /tmp/live-import.json || fail "live import did not report applied:true: $(cat /tmp/live-import.json)"
grep -q 'LiveAppliedLabel' /etc/config/svoboda || fail "live imported label missing on disk"
say "live import apply through daemon socket OK"

/etc/init.d/svoboda stop || fail "/etc/init.d/svoboda stop failed"
sleep 2
say "service stop OK"

/etc/init.d/firewall reload >/dev/null 2>&1 || true
say "ALL RUNTIME CHECKS PASSED"
