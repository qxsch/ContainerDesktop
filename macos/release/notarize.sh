#!/bin/bash
# Notarizes a .dmg, .zip or .pkg with Apple and staples the ticket to a .dmg or .pkg, so Gatekeeper accepts it offline.
# A .zip cannot carry a ticket: Gatekeeper looks its signed contents up online. Every executable inside must already be
# signed with a Developer ID, the hardened runtime and a secure timestamp.
#
# Credentials: an App Store Connect API key, APPLE_API_KEY (key ID), APPLE_API_ISSUER (issuer ID) and
# APPLE_API_KEY_PATH (the .p8 file), as the apple-signing action sets them.
#
# Usage: macos/release/notarize.sh FILE
set -euo pipefail
[ $# -eq 1 ] && [ -f "$1" ] || { echo "usage: $0 FILE" >&2; exit 2; }
: "${APPLE_API_KEY:?set APPLE_API_KEY}" "${APPLE_API_ISSUER:?set APPLE_API_ISSUER}" "${APPLE_API_KEY_PATH:?set APPLE_API_KEY_PATH}"
file=$1
auth=(--key "$APPLE_API_KEY_PATH" --key-id "$APPLE_API_KEY" --issuer "$APPLE_API_ISSUER")
echo "Notarizing $(basename "$file")"
result=$(xcrun notarytool submit "$file" "${auth[@]}" --wait --timeout 1h --output-format json)
field() { python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get(sys.argv[2], ""))' "$result" "$1"; }
if [ "$(field status)" != Accepted ]; then
    echo "notarization of $(basename "$file"): $(field status) $(field message)" >&2
    id=$(field id)
    [ -z "$id" ] || xcrun notarytool log "$id" "${auth[@]}" >&2 || true
    exit 1
fi
case $file in
    *.dmg | *.pkg) xcrun stapler staple "$file" && xcrun stapler validate "$file" ;;
esac
echo "Notarized $(basename "$file")"
