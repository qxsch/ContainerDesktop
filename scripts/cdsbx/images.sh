#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
out="$PWD/target/cdsbx"
guest="$out/nvx-0.1.0-windows-whp/guest"
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
cd "$root"
gzip -dc "$guest/initramfs.cpio.gz" | cpio -idm --quiet --no-absolute-filenames
mkdir -p workspace home/user run tmp dev/pts sys proc var/lib/docker usr/local/lib/docker/cli-plugins
chmod 1777 tmp
chown 1000:1000 workspace home/user
echo 'user:x:1000:1000:Sandbox:/home/user:/bin/sh' >> etc/passwd
echo 'user:x:1000:' >> etc/group
image() {
    mkfs.erofs -T 0 -U 11111111-1111-1111-1111-111111111111 \
        -z lzma,level=109,dictsize=8388608 -C 1048576 -d0 "$out/$1.erofs" .
    # notices.sh lists the packages of each image.
    cp lib/apk/db/installed "$out/$1.apk-installed"
}
sed -i 's|^http://|https://|' etc/apk/repositories
cp -L /etc/resolv.conf etc/resolv.conf
chroot . /sbin/apk add --no-cache erofs-utils nftables openssl
: > etc/resolv.conf
image base
cp -L /etc/resolv.conf etc/resolv.conf
chroot . /sbin/apk add --no-cache git curl
: > etc/resolv.conf
image dev
cp -L /etc/resolv.conf etc/resolv.conf
chroot . /sbin/apk add --no-cache iptables ip6tables
: > etc/resolv.conf
tar xzf "$out/docker.tgz" -C usr/local/bin --strip-components=1
install "$out/docker-compose" "$out/docker-buildx" usr/local/lib/docker/cli-plugins/
image docker
