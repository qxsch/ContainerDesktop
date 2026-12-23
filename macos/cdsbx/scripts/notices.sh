#!/bin/bash
# Third-party notices of cdsbx for macOS and its runtime. build.sh -Licenses runs it as root in an arm64 Linux container
# after the kernels and images, and it writes target/cdsbx-macos/licenses:
#
#   linux/        the kernel's license and the configurations that built vmlinux and vmlinux-docker;
#   packages.txt  every Alpine package in the guest images with its version, origin, aports commit, license and images;
#   sources.txt   where to download the source code of all of it.
#
# The Alpine source links come from the repository's scripts/cdsbx/sources.sh, unchanged, run in an Alpine root.
set -euo pipefail
cd "$(dirname "$0")/../../.."
repo=$PWD
cache=$repo/target/cdsbx-macos
out=$cache/licenses
. "$cache/pins.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
rm -rf "$out"
mkdir -p "$out/linux"

cp "$cache/vmlinux.config" "$cache/vmlinux-docker.config" "$out/linux/"
tar -xJf "$cache/linux.tar.xz" -C "$out/linux" --strip-components=1 "linux-$LINUX_VERSION/COPYING" \
    "linux-$LINUX_VERSION/LICENSES/preferred/GPL-2.0" "linux-$LINUX_VERSION/LICENSES/exceptions/Linux-syscall-note"

# One line per package of an apk database: name, version, origin, aports commit, license (tab separated).
packages() {
    awk '
        /^P:/ { p = substr($0, 3) } /^V:/ { v = substr($0, 3) } /^L:/ { l = substr($0, 3) }
        /^o:/ { o = substr($0, 3) } /^c:/ { c = substr($0, 3) }
        /^$/ { if (p != "") printf "%s\t%s\t%s\t%s\t%s\n", p, v, o, c, l; p = v = l = o = c = "" }
        END { if (p != "") printf "%s\t%s\t%s\t%s\t%s\n", p, v, o, c, l }
    ' "$1"
}
{
    echo "# The Alpine Linux packages in the guest images of cdsbx for macOS (cdsbx-runtime/*.erofs). base starts from the"
    echo "# Alpine $ALPINE_VERSION aarch64 minimal root file system, dev adds Git and curl, docker adds iptables. Each package"
    echo "# is built from aports (https://github.com/alpinelinux/aports, a mirror of https://gitlab.alpinelinux.org/alpine/aports)"
    echo "# at the commit shown, in main/<origin> or community/<origin>. Where to download their source code: sources.txt."
    printf 'package\tversion\torigin\taports commit\tlicense\timages\n'
    for image in base dev docker; do
        packages "$cache/$image.apk-installed" | sed "s/\$/\t$image/"
    done | LC_ALL=C sort | awk -F'\t' -v OFS='\t' '
        { key = $1 OFS $2 OFS $3 OFS $4 OFS $5 }
        key != last { if (last != "") print last, images; last = key; images = $6; next }
        { images = images "," $6 }
        END { if (last != "") print last, images }
    '
} > "$out/packages.txt"

tar -xzf "$cache/docker.tgz" -C "$work"
containerd=$("$work/docker/containerd" --version | awk '{ print $3 }')
runc=$("$work/docker/runc" --version | awk 'NR == 1 { print $3 }')
tini=$("$work/docker/docker-init" --version | awk '{ print $3 }')
entry() { printf '\n%s\n' "$1"; }
link() { printf '  %-8s  %s\n' "$1" "$2"; }
{
    echo "== cdsbx for macOS and its runtime (cdsbx, cdsbx-runtime)"
    entry "container-desktop $REPO_COMMIT: cdsbx, cdsbx-vmm, cdsbx-init in initramfs.gz and the recipes of the kernels and images (macos/cdsbx)"
    link source "https://github.com/qxsch/ContainerDesktop/archive/$REPO_COMMIT.tar.gz"
    entry "linux $LINUX_VERSION (GPL-2.0 WITH Linux-syscall-note): vmlinux and vmlinux-docker, with the configurations in licenses/linux, based on Apple's Containerization configuration"
    link upstream "https://cdn.kernel.org/pub/linux/kernel/v${LINUX_VERSION%%.*}.x/linux-$LINUX_VERSION.tar.xz"
    link config "https://github.com/apple/containerization/blob/$APPLE_KERNEL_CONFIG_COMMIT/kernel/config-arm64"
    entry "Docker Engine $DOCKER_VERSION (the static build from download.docker.com), Compose ${COMPOSE_VERSION#v} and Buildx ${BUILDX_VERSION#v} for Linux: the docker image"
    link upstream "https://github.com/moby/moby/archive/refs/tags/docker-v$DOCKER_VERSION.tar.gz"
    link upstream "https://github.com/docker/cli/archive/refs/tags/v$DOCKER_VERSION.tar.gz"
    link upstream "https://github.com/containerd/containerd/archive/refs/tags/v${containerd#v}.tar.gz"
    link upstream "https://github.com/opencontainers/runc/archive/refs/tags/v${runc#v}.tar.gz"
    link upstream "https://github.com/krallin/tini/archive/refs/tags/v${tini#v}.tar.gz"
    link upstream "https://github.com/docker/compose/archive/refs/tags/v${COMPOSE_VERSION#v}.tar.gz"
    link upstream "https://github.com/docker/buildx/archive/refs/tags/v${BUILDX_VERSION#v}.tar.gz"
} > "$out/sources.txt"

# The Alpine links need abuild to read each recipe, so they come from an Alpine root. The few device nodes that apk and
# git need are created in it; the container allows that.
root=$work/alpine
mkdir -p "$root"
tar -xzf "$cache/alpine.tar.gz" -C "$root"
mkdir -p "$root/dev" "$root/tmp"
for node in null:1:3 zero:1:5 random:1:8 urandom:1:9; do
    IFS=: read -r name major minor <<<"$node"
    rm -f "$root/dev/$name"
    mknod -m 666 "$root/dev/$name" c "$major" "$minor"
done
cp -L /etc/resolv.conf "$root/etc/resolv.conf"
sed -i -E 's#^https?://[^/]+/#https://dl-cdn.alpinelinux.org/#' "$root/etc/apk/repositories"
chroot "$root" /sbin/apk add --no-cache --quiet abuild git
cp "$out/packages.txt" "$root/packages.txt"
cp "$repo/scripts/cdsbx/sources.sh" "$root/sources.sh"
chroot "$root" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root /bin/sh /sources.sh /packages.txt >> "$out/sources.txt"
echo "Wrote the notices in $out"
