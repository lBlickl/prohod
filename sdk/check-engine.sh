#!/bin/sh
# Verify that the Prohod engine checkout matches the protocol tags and fork dependency
# replaces of the Prohod application (both repos are built together by CI).
# Usage: sdk/check-engine.sh [path-to-prohod-engine]   (default: ../prohod-engine or prohod-engine)
set -eu

ROOT=$(cd -- "$(dirname "$0")/.." && pwd)
ENGINE_DIR=${1:-}
if [ -z "$ENGINE_DIR" ]; then
	for candidate in "$ROOT/../prohod-engine" "$ROOT/prohod-engine" /engine; do
		if [ -f "$candidate/go.mod" ]; then ENGINE_DIR=$candidate; break; fi
	done
fi
ENGINE_DIR=${ENGINE_DIR:-$ROOT/../prohod-engine}
if [ ! -f "$ENGINE_DIR/go.mod" ]; then
	echo "check-engine: prohod-engine checkout with go.mod not found (tried '$ENGINE_DIR')" >&2
	exit 1
fi

APP_GO_MOD="$ROOT/src/backend/go.mod"
grep -q '^module github.com/sagernet/sing-box$' "$ENGINE_DIR/go.mod" || {
	echo "check-engine: $ENGINE_DIR is not the sing-box module" >&2
	exit 1
}

for path in \
	include/prohod_servers.go \
	option/trusttunnel.go \
	option/mieru.go \
	internal/wireguardgo \
	protocol/vless/encryption/server.go; do
	if [ ! -e "$ENGINE_DIR/$path" ]; then
		echo "check-engine: engine checkout lacks Prohod port file $path" >&2
		exit 1
	fi
done

# Local replaces in the engine module's go.mod are ignored by Go in a main module, so app
# go.mod must carry the same fork versions explicitly. Compare the ones Prohod compiles with.
for module in \
	github.com/sagernet/sing-vmess \
	github.com/sagernet/quic-go \
	github.com/sagernet/sing-quic \
	github.com/metacubex/utls \
	golang.org/x/crypto; do
	app_line=$(grep -E "^replace ${module} => " "$APP_GO_MOD" || true)
	eng_line=$(grep -E "^replace ${module} => " "$ENGINE_DIR/go.mod" || true)
	if [ -z "$app_line" ] || [ "$app_line" != "$eng_line" ]; then
		echo "check-engine: fork replace mismatch for $module:" >&2
		echo "  app:    $app_line" >&2
		echo "  engine: $eng_line" >&2
		exit 1
	fi
done

echo "check-engine: Prohod engine checkout $ENGINE_DIR has the required ports and matching fork replaces"
