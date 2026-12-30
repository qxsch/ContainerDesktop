#!/usr/bin/env bash
# Runs the real-VM tests of crates/cdsbx (tests/whp.rs), written for Windows, against the macOS build.
#
# They run on a copy of the patched sources with three changes: they are enabled on macOS, the one that needs Windows
# Credential Manager is left out, and fixtures use the arm64 names. Some need the internet, including registry.npmjs.org
# (CDSBX_TEST_NPM_REGISTRY names a mirror).
#
# First run macos/cdsbx/scripts/build.sh. Usage: macos/cdsbx/scripts/vm-tests.sh [test name ...]
set -euo pipefail
cd "$(dirname "$0")/../../.."
cache=$PWD/target/cdsbx-macos
[ -x "$cache/release/cdsbx" ] || { echo "run macos/cdsbx/scripts/build.sh first" >&2; exit 1; }

src=$cache/vm-tests
rm -rf "$src"
cp -cR "$cache/src" "$src"
python3 - "$src/crates/cdsbx/tests/whp.rs" <<'EOF'
import sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()


def replace(old, new):
    global text
    if old not in text:
        sys.exit(f"tests/whp.rs has no {old!r} any more; update vm-tests.sh")
    text = text.replace(old, new)


replace("#![cfg(windows)]", '#![cfg(any(windows, target_os = "macos"))]')
replace("ld-musl-x86_64", "ld-musl-aarch64")
name = "fn hybrid_authenticated_peer_reaches_only_the_named_publication"
replace(name, "#[cfg(windows)]\n" + name)
open(path, "w", encoding="utf-8").write(text)
EOF

# Sockets of a VM live below its state folder, and macOS allows only short paths for them.
work=$(mktemp -d /tmp/cdsbx-vm.XXXXXX)
trap 'rm -rf "$work" "$src"' EXIT
export TMPDIR=$work CDSBX_RUNTIME=$cache/release/cdsbx-runtime CARGO_TARGET_DIR=$cache/cargo
cargo test --manifest-path "$src/Cargo.toml" -p cdsbx --test whp -- --ignored --test-threads=1 "$@"
