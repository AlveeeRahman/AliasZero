#!/usr/bin/env bash
# Builds aliaszero-contact.zip, the WordPress plugin with the PHP client in
# lib/, ready for Plugins > Add New > Upload Plugin. Nothing is published.
set -euo pipefail
cd "$(dirname "$0")/.."
out="${1:-dist}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp -r integrations/wordpress/aliaszero-contact "$work/"
mkdir -p "$work/aliaszero-contact/lib/aliaszero"
cp -r clients/php/src/. "$work/aliaszero-contact/lib/aliaszero/"
cp LICENSE "$work/aliaszero-contact/LICENSE"
mkdir -p "$out"
( cd "$work" && find aliaszero-contact -exec touch -d @0 {} + && find aliaszero-contact -print | LC_ALL=C sort | zip -qX -@ - ) > "$out/aliaszero-contact.zip"
echo "$out/aliaszero-contact.zip"
