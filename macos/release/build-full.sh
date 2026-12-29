#!/bin/bash
# Builds the full edition for Apple silicon with its Sandboxes pages.
#
# The app links the cdsbx library, whose macOS version exists only as a patched copy (macos/cdsbx). So this assembles
# the whole workspace in target/macos-app/src, with the crates of target/cdsbx-macos/src in place of crates/cdsbx*,
# adds cdsbx and its runtime to the bundled tools, and builds the app there with the `sandbox` feature. The repository's
# own files are never changed. The app runs on macOS 13, its sandboxes need macOS 14. On Intel Macs, where cdsbx does not run, build the full edition without it, as usual:
# cargo tauri build --config src-tauri/tauri.macos.full.conf.json
#
# First run scripts/fetch-macos-tools.sh and macos/cdsbx/scripts/build.sh -Licenses.
#
# Usage: macos/release/build-full.sh [arguments for cargo tauri build]
# Output: target/macos-app/cargo/aarch64-apple-darwin/release/bundle
#
# CD_APP_TARGET_DIR  another target folder, such as the repository's own, to reuse the dependencies compiled there
# CD_PREBUILT_UI=1   embed the UI that is in ui/dist already instead of compiling it
set -euo pipefail
cd "$(dirname "$0")/../.."
repo=$PWD
cdsbx=$repo/target/cdsbx-macos
app=$repo/target/macos-app
src=$app/src
[ -f backend/dist-macos/backend/manifest.json ] || { echo "run scripts/fetch-macos-tools.sh first" >&2; exit 1; }
for file in release/cdsbx release/cdsbx-runtime/runtime.json licenses/sources.txt src/crates/cdsbx/src/vz/mod.rs; do
    [ -e "$cdsbx/$file" ] || { echo "run macos/cdsbx/scripts/build.sh -Licenses first (no $file)" >&2; exit 1; }
done

rm -rf "$src"
mkdir -p "$src"
git ls-files -z --cached --others --exclude-standard -- . ':!dist-release' ':!crates/cdsbx' ':!crates/cdsbx-init' ':!crates/cdsbx-protocol' |
    while IFS= read -r -d '' file; do [ ! -e "$file" ] || printf '%s\0' "$file"; done | xargs -0 tar -cf - | tar -xf - -C "$src"
cp -R "$cdsbx/src/crates/cdsbx" "$cdsbx/src/crates/cdsbx-init" "$cdsbx/src/crates/cdsbx-protocol" "$src/crates/"

# What the full edition bundles, plus cdsbx. The runtime is signed already, before runtime.json recorded its digests.
cp -cR backend/dist-macos "$src/backend/dist-macos"
tools=$src/backend/dist-macos
rm -rf "$tools/bin/cdsbx-runtime" "$tools/licenses/cdsbx"
cp "$cdsbx/release/cdsbx" "$tools/bin/cdsbx"
cp -cR "$cdsbx/release/cdsbx-runtime" "$tools/bin/cdsbx-runtime"
mkdir -p "$tools/licenses/cdsbx"
cp -R "$cdsbx/licenses/linux" "$cdsbx/licenses/packages.txt" "$tools/licenses/cdsbx/"
{ echo; cat "$cdsbx/licenses/sources.txt"; } >> "$tools/licenses/sources.txt"

prebuilt=()
if [ "${CD_PREBUILT_UI:-}" = 1 ]; then
    [ -s ui/dist/index.html ] || { echo "CD_PREBUILT_UI is set, but ui/dist is empty" >&2; exit 1; }
    cp -R ui/dist "$src/ui/dist"
    prebuilt=(--config '{"build":{"beforeBuildCommand":null}}')
fi

export CARGO_TARGET_DIR=${CD_APP_TARGET_DIR:-$app/cargo}
cd "$src"
cargo tauri build --ci --target aarch64-apple-darwin --config src-tauri/tauri.macos.full.conf.json \
    --config '{"build":{"features":["sandbox"]}}' ${prebuilt[@]+"${prebuilt[@]}"} "$@"
