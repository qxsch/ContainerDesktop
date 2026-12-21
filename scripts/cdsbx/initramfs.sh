#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
out="$PWD/target/cdsbx"
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
install target/x86_64-unknown-linux-musl/release/cdsbx-init "$root/init"
cd "$root"
# Leave Alpine on the read-only disk. Capture needs only the static agent and exit helper.
gzip -dc "$out/nvx-0.1.0-windows-whp/guest/initramfs.cpio.gz" | cpio --quiet -idm sbin/nvx-exit
mkdir dev proc sys run tmp
for dir in bin etc lib usr; do ln -s "/lower/$dir" "$dir"; done
find . -exec touch -h -d @0 {} +
find . -print0 | LC_ALL=C sort -z | cpio --quiet --null --reproducible --owner=0:0 -o -H newc | gzip -n -1 > "$out/initramfs.gz"
