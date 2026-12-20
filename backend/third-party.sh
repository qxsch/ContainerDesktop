#!/bin/sh
# Third-party notices and sources of the system disk. The Dockerfile runs it on the finished root file system:
#
#   third-party.sh notices <root> <out>  the license and NOTICE files of the engine components, and packages.txt:
#                                        every Alpine package with its version, license and aports commit.
#                                        The full installer ships them in licenses\system.
#   third-party.sh sources <root> <out>  the source code of everything in the disk that is not the engine's own
#                                        Apache-2.0 code: Alpine's source package of every Alpine package (APKBUILD,
#                                        patches and upstream sources, as Alpine built it) and the QEMU release and
#                                        binfmt revision of the emulators. Each release attaches it as
#                                        ContainerDesktop-<version>-system-sources.tar.
#
# The versions come from the root file system itself: the apk database, the engine's version file and the binaries.
set -eu

[ $# -eq 3 ] || { echo "usage: $0 notices|sources <root> <out>" >&2; exit 2; }
mode=$1
root=$2
out=$3
db=$root/lib/apk/db/installed
alpine=$(cut -d. -f1,2 "$root/etc/alpine-release")
docker=$(cat "$root/etc/container-desktop-engine-version")
# "binfmt/e29e7d7 qemu/v10.2.3 go/1.26.4"
binfmt_version=$("$root/usr/local/libexec/container-desktop/binfmt" --version 2>&1)
binfmt_rev=$(echo "$binfmt_version" | sed -n 's|.*binfmt/\([0-9a-f]\{7,\}\).*|\1|p')
qemu=$(echo "$binfmt_version" | sed -n 's|.*qemu/v\([0-9][0-9.]*\).*|\1|p')
[ -n "$binfmt_rev" ] && [ -n "$qemu" ] || { echo "cannot tell the binfmt and QEMU versions from: $binfmt_version" >&2; exit 1; }
mkdir -p "$out"

get() {
  echo "fetching $1"
  wget -q -O "$2" "$1" || { echo "could not fetch $1" >&2; exit 1; }
}

# One line per installed package: name, version, origin, aports commit, license (tab separated).
packages() {
  awk '
    /^P:/ { p = substr($0, 3) } /^V:/ { v = substr($0, 3) } /^L:/ { l = substr($0, 3) }
    /^o:/ { o = substr($0, 3) } /^c:/ { c = substr($0, 3) }
    /^$/ { if (p != "") printf "%s\t%s\t%s\t%s\t%s\n", p, v, o, c, l; p = v = l = o = c = "" }
    END { if (p != "") printf "%s\t%s\t%s\t%s\t%s\n", p, v, o, c, l }
  ' "$db" | sort
}

write_packages() {
  {
    echo "# The Alpine Linux $alpine packages in the system disk of Container Desktop."
    echo "# Each package is built from aports (https://github.com/alpinelinux/aports, a mirror of"
    echo "# https://gitlab.alpinelinux.org/alpine/aports) at the commit shown, in main/<origin> or community/<origin>."
    echo "# Their source code is in the release's ContainerDesktop-<version>-system-sources.tar."
    printf 'package\tversion\torigin\taports commit\tlicense\n'
    packages
  } > "$1"
}

notices() {
  write_packages "$out/packages.txt"
  containerd=$("$root/usr/local/bin/containerd" --version | awk '{ print $3 }')
  runc=$("$root/usr/local/bin/runc" --version | awk 'NR == 1 { print $3 }')
  tini=$("$root/usr/local/bin/docker-init" --version | awk '{ print $3 }')
  # name, where its files are, the files
  while read -r name base files; do
    mkdir -p "$out/$name"
    for f in $files; do get "$base/$f" "$out/$name/$f"; done
  done <<EOF
moby https://raw.githubusercontent.com/moby/moby/docker-v$docker LICENSE NOTICE
docker-cli https://raw.githubusercontent.com/docker/cli/v$docker LICENSE NOTICE
containerd https://raw.githubusercontent.com/containerd/containerd/$containerd LICENSE NOTICE
runc https://raw.githubusercontent.com/opencontainers/runc/v$runc LICENSE NOTICE
tini https://raw.githubusercontent.com/krallin/tini/v$tini LICENSE
binfmt https://raw.githubusercontent.com/tonistiigi/binfmt/$binfmt_rev LICENSE
qemu https://raw.githubusercontent.com/qemu/qemu/v$qemu COPYING LICENSE
EOF
  {
    echo "Engine components of the system disk (Docker $docker):"
    echo "  moby (dockerd, docker-proxy)  docker-v$docker"
    echo "  docker-cli (docker)           v$docker"
    echo "  containerd (containerd, ctr, containerd-shim-runc-v2)  $containerd"
    echo "  runc                          v$runc"
    echo "  tini (docker-init)            v$tini"
    echo "  binfmt (emulator installer)   $binfmt_rev"
    echo "  qemu (qemu-* user emulators)  v$qemu, built by binfmt $binfmt_rev"
  } > "$out/versions.txt"
}

sources() {
  mkdir -p "$out/alpine" "$out/qemu"
  write_packages "$out/packages.txt"
  work=$(mktemp -d)
  # Only the trees of the commits the packages were built from, and only the blobs that are read.
  git init -q "$work/aports"
  git -C "$work/aports" remote add origin https://github.com/alpinelinux/aports.git
  pairs=$(packages | awk -F'\t' '{ print $3, $4 }' | sort -u)
  # shellcheck disable=SC2086
  git -C "$work/aports" fetch -q --depth 1 --filter=blob:none origin $(echo "$pairs" | awk '{ print $2 }' | sort -u)
  echo "$pairs" | while read -r origin commit; do
    version=$(packages | awk -F'\t' -v o="$origin" '$3 == o { print $2; exit }')
    expected="$origin-${version%-r*}-${version##*-r}.src.tar.gz"
    repo=""
    for r in main community; do
      if git -C "$work/aports" cat-file -e "$commit:$r/$origin/APKBUILD" 2>/dev/null; then repo=$r; break; fi
    done
    [ -n "$repo" ] || { echo "aports $commit has no APKBUILD for $origin" >&2; exit 1; }
    echo "source package of $origin $version ($repo, aports $commit)"
    mkdir -p "$work/tree"
    git -C "$work/aports" archive "$commit" "$repo/$origin" | tar -x -C "$work/tree"
    (
      cd "$work/tree/$repo/$origin"
      SRCDEST=$work/distfiles DISTFILES_MIRROR=https://distfiles.alpinelinux.org/distfiles/v$alpine \
        abuild -F -q -P "$work/repo" fetch verify srcpkg > "$work/abuild.log" 2>&1
    ) || { cat "$work/abuild.log" >&2; echo "could not make the source package of $origin" >&2; exit 1; }
    [ -f "$work/repo/src/$expected" ] || { echo "abuild made no $expected:" >&2; ls "$work/repo/src" >&2; exit 1; }
    mv "$work/repo/src/$expected" "$out/alpine/"
    rm -rf "$work/tree"
  done
  get "https://download.qemu.org/qemu-$qemu.tar.xz" "$out/qemu/qemu-$qemu.tar.xz"
  get "https://github.com/tonistiigi/binfmt/archive/$binfmt_rev.tar.gz" "$out/qemu/binfmt-$binfmt_rev.tar.gz"
  rm -rf "$work"
  cat > "$out/README.md" <<EOF
# Source code of the Container Desktop system disk

The full installer of Container Desktop ships a system disk: Alpine Linux $alpine with the Docker Engine $docker and
QEMU user emulators. This archive holds the source code of the software in it:

- \`alpine/\`: Alpine's source package of every Alpine package in the disk, as made by \`abuild srcpkg\` from aports at
  the commit the package was built from (see \`packages.txt\`). Each holds the APKBUILD, Alpine's patches and the
  upstream sources.
- \`qemu/qemu-$qemu.tar.xz\`: the QEMU release of the emulators (\`/usr/bin/qemu-*\`), and
  \`qemu/binfmt-$binfmt_rev.tar.gz\`: the tonistiigi/binfmt revision that built them, with the patches it applies
  to QEMU and its build scripts, and the source of the \`binfmt\` installer.

The Docker Engine, containerd, runc and tini are the official static build from download.docker.com; their source
is at https://github.com/moby/moby (tag docker-v$docker), https://github.com/docker/cli (tag v$docker),
https://github.com/containerd/containerd, https://github.com/opencontainers/runc and https://github.com/krallin/tini.
The installer's licenses\\system folder has their license and NOTICE files and versions.
EOF
  (cd "$out" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | sort | xargs sha256sum > SHA256SUMS)
}

case $mode in
  notices) notices ;;
  sources) sources ;;
  *) echo "unknown mode $mode" >&2; exit 2 ;;
esac
