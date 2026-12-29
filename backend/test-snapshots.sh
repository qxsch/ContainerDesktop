#!/bin/sh
# Run as root on Linux with unshare, loop devices and btrfs-progs. Never mount over the host's Docker directory.
set -eu
cd "$(dirname "$0")"
unshare --mount --propagation private sh -eu <<'TEST'
helper=$PWD/rootfs/usr/local/sbin/cd-snapshot
disk=$(mktemp /var/tmp/cd-snapshot.XXXXXXXX)
trap 'rm -f "$disk"' EXIT
mount -t tmpfs tmpfs /var/lib
root=/var/lib/docker
mkdir "$root" /var/lib/data
truncate -s 512M "$disk"
mkfs.btrfs -q -K "$disk"
mount -o loop "$disk" /var/lib/data
mkdir /var/lib/data/docker
mount --bind /var/lib/data/docker "$root"
sh "$helper" init
first=0123456789abcdef
second=123456789abcdef0
src=$root/volumes/db/_data
shots=$root/.cd-snapshots
frozen=$shots/job-$first/db/_data
mkdir -p "$src"
echo before > "$src/value"
dd if=/dev/urandom of="$src/file" bs=1M count=1 status=none
key=$(sh "$helper" probe "$first" db)
sh "$helper" create "$first" db "$key"
echo after > "$src/value"
if touch "$frozen/writable" 2>/dev/null; then exit 1; fi
cp -a --reflink=always "$frozen/." "$root/copy"
tar -C "$frozen" -cf "$root/backup.tar" .
test "$(cat "$root/copy/value")" = before
test "$(tar -xOf "$root/backup.tar" ./value)" = before
sh "$helper" create "$second" db "$key"
sh "$helper" delete "$first"
test ! -e "$frozen"
test "$(cat "$shots/job-$second/db/_data/value")" = after
sh "$helper" init
test ! -e "$shots/job-$second"
test "$(cat "$src/value")" = after
cmp "$root/copy/file" "$src/file"

# The app keeps the snapshots of its running jobs and removes the rest, including one that a stale helper still mounts.
sh "$helper" create "$first" db "$key"
sh "$helper" create "$second" db "$key"
mkdir "$root/helper"
mount --bind "$shots/job-$second/db/_data" "$root/helper"
if sh "$helper" reap not-a-job 2>/dev/null; then exit 1; fi
sh "$helper" reap "$first"
test -e "$shots/job-$first/db/_data/value"
test ! -e "$shots/job-$second"
umount "$root/helper"
sh "$helper" reap
test ! -e "$shots/job-$first"

# A before-hook can replace a directory or add a mount between the probe and the actual snapshot.
mv "$src" "$src.old"
mkdir "$src"
if sh "$helper" create "$first" db "$key" 2>/dev/null; then exit 1; fi
mount --bind "$src.old" "$src"
test "$(sh "$helper" probe "$first" db)" = unsupported
umount "$src"
btrfs subvolume create "$src/nested"
test "$(sh "$helper" probe "$first" db)" = unsupported
umount "$root"
umount /var/lib/data

# No conversion, deletion or snapshot attempts on a pre-existing ext4 data disk.
rm -f "$disk"
disk=$(mktemp /var/tmp/cd-ext4.XXXXXXXX)
truncate -s 128M "$disk"
mkfs.ext4 -q "$disk"
mount -o loop "$disk" "$root"
mkdir -p "$src"
echo legacy > "$src/value"
sh "$helper" init
test "$(sh "$helper" probe "$first" db)" = unsupported
test "$(cat "$src/value")" = legacy
test ! -e "$shots"
umount "$root"
TEST
