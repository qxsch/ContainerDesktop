#!/bin/bash
# Third-party notices of the experimental cdsbx runtime, which only the full installer bundles (bin\cdsbx-runtime).
# build.ps1 -Licenses runs it as root after the build, and it writes <licenses>/cdsbx:
#
#   nvx/          NVX's license, third-party notices, source manifest, package list and provenance: openvmm.exe,
#                 vmlinux and the Alpine guest that the base image starts from;
#   linux/        the kernel's license and the configurations that built vmlinux and vmlinux-docker;
#   packages.txt  every Alpine package in the guest images with its version, origin, aports commit, license and images;
#   sources.txt   where to download the source code of all of it; stage.ps1 appends it to licenses\sources.txt.
#
# The docker image carries the Docker Engine, Compose and Buildx releases that the full installer bundles anyway; their
# license files are in licenses\system and licenses\windows.
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 <licenses>" >&2; exit 2; }
out=$(realpath -m "$1")/cdsbx
cd "$(dirname "$0")/../.."
repo=$PWD
cache=$repo/target/cdsbx
nvx=$cache/nvx-0.1.0-windows-whp
. "$cache/pins.sh"
work=$(mktemp -d)
root=$work/alpine
mounts=()
cleanup() {
    # A chroot helper can still hold /dev/null open. Detach our temporary binds before removing the tree.
    for target in "${mounts[@]}"; do
        umount --lazy -- "$target"
    done
    rm -rf --one-file-system -- "$work"
}
trap cleanup EXIT
rm -rf "$out"
mkdir -p "$out/nvx" "$out/linux"

cp -r "$nvx/LICENSE" "$nvx/THIRD_PARTY_NOTICES.md" "$nvx/SOURCE-MANIFEST.json" "$nvx/licenses" "$nvx/provenance" \
    "$nvx/guest/initramfs.cpio.gz.packages.json" "$out/nvx/"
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
    echo "# The Alpine Linux packages in the guest images of cdsbx (bin\\cdsbx-runtime\\*.erofs), the experimental microVM"
    echo "# CLI of Container Desktop's full edition. base starts from the NVX $NVX_RELEASE guest, dev adds Git and curl,"
    echo "# docker adds iptables. Each package is built from aports (https://github.com/alpinelinux/aports, a mirror of"
    echo "# https://gitlab.alpinelinux.org/alpine/aports) at the commit shown, in main/<origin> or community/<origin>."
    echo "# Where to download their source code: sources.txt in the licenses folder."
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
    echo
    echo "== cdsbx, the experimental microVM CLI of the full edition (bin\\cdsbx.exe and bin\\cdsbx-runtime)"
    entry "container-desktop $REPO_COMMIT: cdsbx.exe, cdsbx-init in initramfs.gz and the recipes of vmlinux-docker and the guest images (scripts/cdsbx)"
    link source "https://github.com/qxsch/ContainerDesktop/archive/$REPO_COMMIT.tar.gz"
    entry "nvx $NVX_RELEASE: the NVX library in cdsbx.exe, nvx-exit and the Alpine guest in the images, the kernel patches and configuration (kernel/)"
    link source "https://github.com/microsoft/nvx/archive/$NVX_COMMIT.tar.gz"
    entry "openvmm $OPENVMM_COMMIT: openvmm.exe"
    link source "https://github.com/microsoft/openvmm/archive/$OPENVMM_COMMIT.tar.gz"
    entry "linux $LINUX_VERSION (GPL-2.0 WITH Linux-syscall-note): vmlinux and vmlinux-docker, with the patches in nvx kernel/patches and the configurations in licenses\\cdsbx\\linux"
    link upstream "https://cdn.kernel.org/pub/linux/kernel/v${LINUX_VERSION%%.*}.x/linux-$LINUX_VERSION.tar.xz"
    entry "Docker Engine $DOCKER_VERSION (the static build from download.docker.com), Compose ${COMPOSE_VERSION#v} and Buildx ${BUILDX_VERSION#v} for Linux: the docker image"
    link upstream "https://github.com/moby/moby/archive/refs/tags/docker-v$DOCKER_VERSION.tar.gz"
    link upstream "https://github.com/docker/cli/archive/refs/tags/v$DOCKER_VERSION.tar.gz"
    link upstream "https://github.com/containerd/containerd/archive/refs/tags/v${containerd#v}.tar.gz"
    link upstream "https://github.com/opencontainers/runc/archive/refs/tags/v${runc#v}.tar.gz"
    link upstream "https://github.com/krallin/tini/archive/refs/tags/v${tini#v}.tar.gz"
    link upstream "https://github.com/docker/compose/archive/refs/tags/v${COMPOSE_VERSION#v}.tar.gz"
    link upstream "https://github.com/docker/buildx/archive/refs/tags/v${BUILDX_VERSION#v}.tar.gz"
} > "$out/sources.txt"

# The Alpine links need abuild to read each recipe, so they come from an Alpine root: the NVX guest itself. Temporary
# directories may not allow device nodes, so the few that apk and git need are bind mounts of the host's.
mkdir -p "$root"
gzip -dc "$nvx/guest/initramfs.cpio.gz" | (cd "$root" && cpio -idm --quiet --no-absolute-filenames)
mkdir -p "$root/dev" "$root/tmp"
for node in null zero random urandom; do
    rm -f "$root/dev/$node"
    touch "$root/dev/$node"
    mount --bind "/dev/$node" "$root/dev/$node"
    mounts+=("$root/dev/$node")
done
cp -L /etc/resolv.conf "$root/etc/resolv.conf"
chroot "$root" /sbin/apk add --no-cache --quiet abuild git
cp "$out/packages.txt" "$root/packages.txt"
cp "$repo/scripts/cdsbx/sources.sh" "$root/sources.sh"
chroot "$root" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root /bin/sh /sources.sh /packages.txt >> "$out/sources.txt"
