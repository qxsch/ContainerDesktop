#!/bin/bash
# Builds the MCP adapter cd-mcp for the app bundle: Tauri runs it before bundling on macOS (tauri.macos.conf.json) and
# copies target/macos-bundle/cd-mcp next to the app's executable. Tauri does not sign such files, so this does, ad hoc
# or with the Developer ID in CD_SIGN_IDENTITY.
set -euo pipefail
cd "$(dirname "$0")/../.."
target=${TAURI_ENV_TARGET_TRIPLE:-$(rustc -vV | sed -n 's/^host: //p')}
out=${CARGO_TARGET_DIR:-$PWD/target}
identity=${CD_SIGN_IDENTITY:--}
cargo build --release -p cd-mcp --target "$target" --target-dir "$out"
mkdir -p target/macos-bundle
cp "$out/$target/release/cd-mcp" target/macos-bundle/cd-mcp
timestamp=--timestamp
[ "$identity" != - ] || timestamp=--timestamp=none
codesign --force --options runtime "$timestamp" --sign "$identity" target/macos-bundle/cd-mcp
