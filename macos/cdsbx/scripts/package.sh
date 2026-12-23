#!/bin/bash
# Packs a built cdsbx for macOS (build.sh -Licenses) into target/cdsbx-macos/dist/cdsbx-VERSION-macos-arm64.tar.gz with
# its SHA-256 checksum, after checking the signatures that build.sh made, and notarizes it when credentials are set.
#
#   cdsbx-VERSION-macos-arm64/
#     cdsbx            the CLI
#     cdsbx-runtime/   cdsbx-vmm, the kernels, initramfs, images and runtime.json
#     licenses/        third-party notices (notices.sh), LICENSE  the project's license, README.md
#
# Signing: build with CDSBX_SIGN_IDENTITY="Developer ID Application: NAME (TEAM)" for a release; without it the files are
# signed ad hoc, which runs on the building Mac and wherever no quarantine flag is set (Homebrew formulae, for example).
# Notarization needs an App Store Connect API key: APPLE_API_KEY (key ID), APPLE_API_ISSUER (issuer ID) and
# APPLE_API_KEY_PATH (the .p8 file). Apple then knows the signed files, and Gatekeeper accepts them when downloaded.
#
# Usage: macos/cdsbx/scripts/package.sh VERSION
set -euo pipefail
cd "$(dirname "$0")/../../.."
[ $# -eq 1 ] && [[ $1 =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || { echo "usage: $0 VERSION (for example 1.0.0)" >&2; exit 2; }
version=$1
cache=target/cdsbx-macos
release=$cache/release
dist=$cache/dist
name=cdsbx-$version-macos-arm64
[ -x "$release/cdsbx" ] && [ -f "$release/cdsbx-runtime/runtime.json" ] || { echo "run macos/cdsbx/scripts/build.sh -Licenses first" >&2; exit 1; }
[ -f "$cache/licenses/sources.txt" ] || { echo "no notices: run macos/cdsbx/scripts/build.sh -Licenses" >&2; exit 1; }

identity=${CDSBX_SIGN_IDENTITY:--}
check() { # file, then whether it needs the virtualization entitlement
    codesign --verify --strict "$1"
    local info
    info=$(codesign -dvv "$1" 2>&1)
    grep -q 'flags=.*runtime' <<<"$info" || { echo "$1 lacks the hardened runtime" >&2; exit 1; }
    if [ "$identity" = - ]; then
        grep -q 'Signature=adhoc' <<<"$info" || { echo "$1 is not signed ad hoc" >&2; exit 1; }
    else
        grep -qF "Authority=$identity" <<<"$info" || { echo "$1 is not signed by $identity; build with CDSBX_SIGN_IDENTITY" >&2; exit 1; }
        grep -q '^Timestamp=' <<<"$info" || { echo "$1 has no secure timestamp" >&2; exit 1; }
    fi
    if [ "${2:-}" = vm ]; then
        codesign -d --entitlements - --xml "$1" 2>/dev/null | grep -q com.apple.security.virtualization \
            || { echo "$1 lacks the virtualization entitlement" >&2; exit 1; }
    fi
}
check "$release/cdsbx"
check "$release/cdsbx-runtime/cdsbx-vmm" vm

stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage/$name" "$dist"
cp -R "$release/cdsbx" "$release/cdsbx-runtime" "$stage/$name/"
cp -R "$cache/licenses" "$stage/$name/licenses"
cp LICENSE "$stage/$name/LICENSE"
cp macos/cdsbx/README.md "$stage/$name/README.md"

if [ -n "${APPLE_API_KEY:-}" ] && [ -n "${APPLE_API_ISSUER:-}" ] && [ -n "${APPLE_API_KEY_PATH:-}" ]; then
    [ "$identity" != - ] || { echo "notarization needs a Developer ID signature: set CDSBX_SIGN_IDENTITY" >&2; exit 1; }
    ditto -c -k --keepParent "$stage/$name" "$stage/$name.zip"
    macos/release/notarize.sh "$stage/$name.zip"
elif [ "$identity" != - ]; then
    echo "warning: $name is signed but not notarized; set APPLE_API_KEY, APPLE_API_ISSUER and APPLE_API_KEY_PATH" >&2
fi

tar -C "$stage" -czf "$dist/$name.tar.gz" "$name"
(cd "$dist" && printf '%s  %s\n' "$(shasum -a 256 "$name.tar.gz" | cut -d' ' -f1)" "$name.tar.gz" > "$name.tar.gz.sha256")
echo "Packed $dist/$name.tar.gz ($(du -h "$dist/$name.tar.gz" | cut -f1)), sha256 $(cut -d' ' -f1 "$dist/$name.tar.gz.sha256")"
