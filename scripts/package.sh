#!/usr/bin/env bash
# Build dist/acs_allowlist-<version>.tgz ready for AppInspect / ACS private app install.
set -euo pipefail
cd "$(dirname "$0")/.."
APP=acs_allowlist
VERSION=$(awk -F' *= *' '/^\[id\]/{f=1} f&&$1=="version"{print $2; exit}' $APP/default/app.conf)
mkdir -p dist
OUT="dist/${APP}-${VERSION}.tgz"
find $APP -name __pycache__ -type d -prune -exec rm -rf {} +
find $APP -name '*.pyc' -delete
[ -d $APP/local ] && { echo "refusing to package: $APP/local exists" >&2; exit 1; }
chmod 755 $APP/bin/*.py
COPYFILE_DISABLE=1 tar --exclude='.*' --owner=0 --group=0 -czf "$OUT" $APP
echo "$OUT"
