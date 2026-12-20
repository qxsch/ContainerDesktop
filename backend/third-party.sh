#!/bin/sh
# Third-party notices of the system disk. The Dockerfile runs it on the finished root file system, and the full
# installer ships what it writes in its licenses folder:
#
#   packages.txt  every Alpine package with its version, license, origin and aports commit;
#   versions.txt  the versions of the engine components and the emulators;
#   <component>/  the license and NOTICE files of the engine components and the emulators;
#   sources.txt   where to download the source code of everything in the full installer, pinned to the versions in
#                 it: the engine, the emulators, the Windows command line tools and, for every Alpine package, its
#                 recipe, upstream sources (and Alpine's copies of them) and Alpine's patches. Each release also
#                 attaches it as ContainerDesktop-<version>-sources.txt.
#
# The versions come from the root file system itself (the apk database, the engine's version file and the
# binaries), those of the Windows command line tools from COMPOSE_VERSION, BUILDX_VERSION and
# CREDENTIAL_HELPER_VERSION, which build-rootfs.ps1 takes from versions.json.
set -eu

[ $# -eq 2 ] || { echo "usage: $0 <root> <out>" >&2; exit 2; }
root=$1
out=$2
: "${COMPOSE_VERSION:?}" "${BUILDX_VERSION:?}" "${CREDENTIAL_HELPER_VERSION:?}"
db=$root/lib/apk/db/installed
alpine=$(cut -d. -f1,2 "$root/etc/alpine-release")
docker=$(cat "$root/etc/container-desktop-engine-version")
containerd=$("$root/usr/local/bin/containerd" --version | awk '{ print $3 }')
runc=$("$root/usr/local/bin/runc" --version | awk 'NR == 1 { print $3 }')
tini=$("$root/usr/local/bin/docker-init" --version | awk '{ print $3 }')
# "binfmt/e29e7d7 qemu/v10.2.3 go/1.26.4"
binfmt_version=$("$root/usr/local/libexec/container-desktop/binfmt" --version 2>&1)
binfmt_rev=$(echo "$binfmt_version" | sed -n 's|.*binfmt/\([0-9a-f]\{7,\}\).*|\1|p')
qemu=$(echo "$binfmt_version" | sed -n 's|.*qemu/v\([0-9][0-9.]*\).*|\1|p')
[ -n "$binfmt_rev" ] && [ -n "$qemu" ] || { echo "cannot tell the binfmt and QEMU versions from: $binfmt_version" >&2; exit 1; }
aports=https://github.com/alpinelinux/aports
distfiles=https://distfiles.alpinelinux.org/distfiles/v$alpine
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
    echo "# Where to download their source code: sources.txt in the licenses folder."
    printf 'package\tversion\torigin\taports commit\tlicense\n'
    packages
  } > "$1"
}

notices() {
  write_packages "$out/packages.txt"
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

# The files an APKBUILD builds from, one per line: its "source" variable as abuild reads it on this architecture.
recipe_sources() {
  (
    set +eu
    cd "$1"
    startdir=$1
    srcdir=$1/src
    pkgdir=$1/pkg
    . /usr/share/abuild/functions.sh
    [ -n "$CARCH" ] || { echo "abuild did not set CARCH" >&2; exit 1; }
    . ./APKBUILD > /dev/null
    for s in $source; do echo "$s"; done
  )
}

# A component ("name version: what it is") and the links under it.
entry() { printf '\n%s\n' "$1"; }
link() { printf '  %-8s  %s\n' "$1" "$2"; }

sources() {
  work=$(mktemp -d)
  # Only the trees of the commits the packages were built from, and only the recipes in them.
  git init -q "$work/aports"
  git -C "$work/aports" remote add origin "$aports.git"
  pairs=$(packages | awk -F'\t' '{ print $3, $4 }' | sort -u)
  # shellcheck disable=SC2086
  git -C "$work/aports" fetch -q --depth 1 --filter=blob:none origin $(echo "$pairs" | awk '{ print $2 }' | sort -u)
  emulators=$(cd "$root/usr/bin" && ls qemu-* | paste -sd, - | sed 's/,/, /g')
  {
    echo "If you are interested in the sources that were used to create the packages, you can find them here to download:"
    echo
    echo "Container Desktop, full installer: the system disk (Alpine Linux $alpine with Docker $docker) and the Windows command line tools."
    echo "Collected on $(date -u '+%Y-%m-%d %H:%M') UTC. Every link points to the version or commit that is in the installer."
    echo
    echo "== Docker Engine in the system disk, the static build from download.docker.com"
    entry "moby $docker: dockerd, docker-proxy"
    link upstream "https://github.com/moby/moby/archive/refs/tags/docker-v$docker.tar.gz"
    entry "docker-cli $docker: docker"
    link upstream "https://github.com/docker/cli/archive/refs/tags/v$docker.tar.gz"
    entry "containerd ${containerd#v}: containerd, ctr, containerd-shim-runc-v2"
    link upstream "https://github.com/containerd/containerd/archive/refs/tags/v${containerd#v}.tar.gz"
    entry "runc $runc"
    link upstream "https://github.com/opencontainers/runc/archive/refs/tags/v$runc.tar.gz"
    entry "tini $tini: docker-init"
    link upstream "https://github.com/krallin/tini/archive/refs/tags/v$tini.tar.gz"
    echo
    echo "== QEMU user emulators in the system disk"
    entry "qemu $qemu: $emulators"
    link upstream "https://download.qemu.org/qemu-$qemu.tar.xz"
    entry "binfmt $binfmt_rev: the binfmt installer, and the patches and build scripts that made the QEMU emulators"
    link upstream "https://github.com/tonistiigi/binfmt/archive/$binfmt_rev.tar.gz"
    echo
    echo "== Windows command line tools (bin), the unmodified release binaries"
    entry "docker-cli $docker: docker.exe"
    link upstream "https://github.com/docker/cli/archive/refs/tags/v$docker.tar.gz"
    entry "compose ${COMPOSE_VERSION#v}: docker-compose.exe"
    link upstream "https://github.com/docker/compose/archive/refs/tags/v${COMPOSE_VERSION#v}.tar.gz"
    entry "buildx ${BUILDX_VERSION#v}: docker-buildx.exe"
    link upstream "https://github.com/docker/buildx/archive/refs/tags/v${BUILDX_VERSION#v}.tar.gz"
    entry "docker-credential-helpers ${CREDENTIAL_HELPER_VERSION#v}: docker-credential-wincred.exe"
    link upstream "https://github.com/docker/docker-credential-helpers/archive/refs/tags/v${CREDENTIAL_HELPER_VERSION#v}.tar.gz"
    echo
    echo "== Alpine Linux $alpine packages in the system disk"
    echo
    echo "Each is built by its recipe (APKBUILD) in Alpine's aports repository, https://gitlab.alpinelinux.org/alpine/aports, at the commit shown; the links use its GitHub mirror. \"upstream\" is a source archive of the project, \"mirror\" Alpine's copy of it, and \"alpine\" a patch or file that the recipe adds."
    echo "$pairs" | while read -r origin commit; do
      version=$(packages | awk -F'\t' -v o="$origin" '$3 == o { print $2; exit }')
      names=$(packages | awk -F'\t' -v o="$origin" '$3 == o { print $1 }' | paste -sd, - | sed 's/,/, /g')
      licenses=$(packages | awk -F'\t' -v o="$origin" '$3 == o { print $5 }' | sort -u | paste -sd';' - | sed 's/;/; /g')
      repo=""
      for r in main community; do
        if git -C "$work/aports" cat-file -e "$commit:$r/$origin/APKBUILD" 2>/dev/null; then repo=$r; break; fi
      done
      [ -n "$repo" ] || { echo "aports $commit has no APKBUILD for $origin" >&2; exit 1; }
      mkdir -p "$work/recipe/$origin"
      git -C "$work/aports" show "$commit:$repo/$origin/APKBUILD" > "$work/recipe/$origin/APKBUILD"
      entry "$origin $version ($licenses): $names"
      link recipe "$aports/tree/$commit/$repo/$origin"
      recipe_sources "$work/recipe/$origin" | while read -r s; do
        uri=${s#*::}
        case $uri in
          http://*|https://*|ftp://*)
            link upstream "$uri"
            # Alpine's copy, under the file name abuild gives it, when the mirror has one.
            case $s in *::*) file=${s%%::*} ;; *) file=${uri##*/} ;; esac
            if wget -q --spider "$distfiles/$file" 2>/dev/null; then link mirror "$distfiles/$file"; fi
            ;;
          *) link alpine "https://raw.githubusercontent.com/alpinelinux/aports/$commit/$repo/$origin/$uri" ;;
        esac
      done
    done
  } > "$out/sources.txt"
  rm -rf "$work"
}

notices
sources
