#!/bin/bash
# Packs the macOS initramfs of cdsbx: the static arm64 cdsbx-init (the path in $1) as /init, with Alpine left on the
# read-only disk as on Windows (scripts/cdsbx/initramfs.sh). macOS needs no exit helper: init powers the VM off.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out="$PWD/target/cdsbx-macos"
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
install -m 0755 "$1" "$root/init"
cd "$root"
mkdir dev proc sys run tmp
for dir in bin etc lib usr; do ln -s "/lower/$dir" "$dir"; done
find . -exec touch -h -t 197001010000.00 {} +
find . | LC_ALL=C sort | cpio --quiet -o -H newc -R 0:0 | gzip -n -1 > "$out/initramfs.gz"
