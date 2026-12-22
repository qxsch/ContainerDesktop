#!/bin/bash
# Signs every Mach-O executable under a folder with a Developer ID, the hardened runtime and a secure timestamp, keeping
# each one's entitlements (limactl's virtualization entitlement, for example). The full edition bundles the docker CLI,
# Compose, Buildx, the credential helper and Lima as resources, which Tauri does not sign; Apple only notarizes an app
# whose every executable carries such a signature. Run it before `cargo tauri build`.
#
# Usage: macos/release/sign-tools.sh FOLDER IDENTITY    (IDENTITY "-" leaves the files as they are)
set -euo pipefail
[ $# -eq 2 ] && [ -d "$1" ] || { echo "usage: $0 FOLDER IDENTITY" >&2; exit 2; }
folder=$1 identity=$2
if [ "$identity" = - ]; then
    echo "Ad hoc build: the bundled tools keep their own signatures"
    exit 0
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
count=0
while IFS= read -r -d '' file; do
    file -b "$file" | grep -q '^Mach-O' || continue
    entitlements=()
    if codesign -d --entitlements - --xml "$file" > "$work/entitlements.plist" 2>/dev/null && [ -s "$work/entitlements.plist" ]; then
        entitlements=(--entitlements "$work/entitlements.plist")
    fi
    codesign --force --options runtime --timestamp --sign "$identity" ${entitlements[@]+"${entitlements[@]}"} "$file"
    codesign --verify --strict "$file"
    echo "Signed ${file#"$folder"/}${entitlements:+ (entitlements kept)}"
    count=$((count + 1))
done < <(find "$folder" -type f -perm -u+x -print0)
echo "Signed $count executables in $folder"
