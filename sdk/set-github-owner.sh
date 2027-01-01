#!/bin/sh
# Replace the OWNER/svoboda placeholders of release URLs with a GitHub owner and app repo name
# before publishing. Leaves the PLACEHOLDER_REPO guard constant in install.sh intact so the
# installer still rejects an unconfigured placeholder build.
# Usage: sdk/set-github-owner.sh <github-owner> [app-repo-name]
set -eu

OWNER=${1:-}
REPO_NAME=${2:-svoboda}
case "$OWNER" in
	"" | *[!A-Za-z0-9-]* | -* | *-) echo "Invalid GitHub owner '$OWNER'" >&2; exit 1 ;;
esac
case "$REPO_NAME" in
	"" | *[!A-Za-z0-9_.-]*) echo "Invalid repo name '$REPO_NAME'" >&2; exit 1 ;;
esac

ROOT=$(cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
command -v git >/dev/null || { echo "git is required" >&2; exit 1; }

git ls-files | while IFS= read -r f; do
	case "$f" in
		sdk/set-github-owner.sh | svoboda/files/usr/share/svoboda/yacd/* | luci-app-svoboda/htdocs/luci-static/resources/view/svoboda/main.js)
			continue ;;
	esac
	if grep -qI 'OWNER/svoboda' "$f" 2>/dev/null; then
		sed -i "/PLACEHOLDER_REPO=/!s|OWNER/svoboda|$OWNER/$REPO_NAME|g" "$f"
	fi
done

if [ -f svoboda/Makefile ]; then
	sed -i "s|\$(or \$(PROHOD_GITHUB_OWNER),OWNER)/svoboda|$OWNER/$REPO_NAME|g; s|github.com/OWNER/svoboda|github.com/$OWNER/$REPO_NAME|g" svoboda/Makefile
fi

echo "Updated release URL placeholders to $OWNER/$REPO_NAME."
echo "Rebuild the frontend bundle (cd fe-app-prohod && yarn build) so main.js uses the new release API URL."
