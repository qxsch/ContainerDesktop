#!/bin/bash
# Builds the arm64 guest images of cdsbx on macOS as root in a Linux arm64 build container: base, dev and docker,
# the same layers as scripts/cdsbx/images.sh on Windows, from the pinned Alpine arm64 minirootfs instead of NVX's
# x86_64 guest initramfs. Writes target/cdsbx-macos/<profile>.erofs and <profile>.apk-installed.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out="$PWD/target/cdsbx-macos"
. "$out/pins.sh"
echo "$ALPINE_SHA256  $out/alpine.tar.gz" | sha256sum -c - >/dev/null
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
cd "$root"
tar -xzf "$out/alpine.tar.gz"
mkdir -p workspace home/user run tmp dev/pts sys proc var/lib/docker usr/local/lib/docker/cli-plugins
chmod 1777 tmp
chown 1000:1000 workspace home/user
echo 'user:x:1000:1000:Sandbox:/home/user:/bin/sh' >> etc/passwd
echo 'user:x:1000:' >> etc/group
image() {
    mkfs.erofs -T 0 -U 11111111-1111-1111-1111-111111111111 \
        -z lzma,level=109,dictsize=8388608 -C 1048576 -d0 "$out/$1.erofs" .
    cp lib/apk/db/installed "$out/$1.apk-installed"
}
apk_add() {
    cp -L /etc/resolv.conf etc/resolv.conf
    chroot . /sbin/apk add --no-cache "$@"
    : > etc/resolv.conf
}
# Use the mirror that cdsbx recipes and docs allow (dl-cdn), over HTTPS.
sed -i -E 's#^https?://[^/]+/#https://dl-cdn.alpinelinux.org/#' etc/apk/repositories
# cdsbx-init needs ip, mkfs.ext4, nft and openssl in every profile; mkfs.erofs seals builder images. NVX's guest on
# Windows also has busybox-extras (httpd) and util-linux.
apk_add e2fsprogs erofs-utils nftables openssl iproute2 ca-certificates busybox-extras util-linux
image base
apk_add git curl
image dev
apk_add iptables ip6tables
tar xzf "$out/docker.tgz" -C usr/local/bin --strip-components=1
install -m 0755 "$out/docker-compose" "$out/docker-buildx" usr/local/lib/docker/cli-plugins/
image docker
