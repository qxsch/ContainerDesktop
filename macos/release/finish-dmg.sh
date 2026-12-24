#!/bin/bash
# Takes the one disk image that Tauri left in a bundle folder, signs and notarizes it when an identity is given, and
# moves it to dist-release under its release name with a SHA-256 checksum. The app inside is signed and notarized by
# Tauri already; the disk image too, so that it opens without a network check.
#
# Usage: macos/release/finish-dmg.sh BUNDLE_DMG_FOLDER VERSION ARCH EDITION IDENTITY    (IDENTITY "-": ad hoc, not signed)
set -euo pipefail
[ $# -eq 5 ] || { echo "usage: $0 BUNDLE_DMG_FOLDER VERSION ARCH EDITION IDENTITY" >&2; exit 2; }
folder=$1 version=$2 arch=$3 edition=$4 identity=$5
built=("$folder"/*.dmg)
[ ${#built[@]} -eq 1 ] && [ -f "${built[0]}" ] || { echo "Expected one disk image in $folder, found: ${built[*]}" >&2; exit 1; }
if [ "$identity" != - ]; then
    codesign --force --timestamp --sign "$identity" "${built[0]}"
    if [ -n "${APPLE_API_KEY_PATH:-}" ]; then "$(dirname "$0")/notarize.sh" "${built[0]}"; fi
fi
name="ContainerDesktop-$version-macos-$arch-$edition.dmg"
mkdir -p dist-release
# Moved, so that the next edition's image is again the only one in the folder.
mv "${built[0]}" "dist-release/$name"
(cd dist-release && printf '%s  %s' "$(shasum -a 256 "$name" | cut -d' ' -f1)" "$name" > "$name.sha256")
echo "$name ($(du -h "dist-release/$name" | cut -f1)) sha256 $(cut -d' ' -f1 "dist-release/$name.sha256")"
