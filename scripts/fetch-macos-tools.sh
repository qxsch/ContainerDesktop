#!/bin/bash
# Downloads what the macOS full edition bundles and writes it to <output> (backend/dist-macos):
#
#   backend/manifest.json            what the app reads to find and check the rest
#   backend/guest/cd-provision       the guest's setup script (backend/macos/cd-provision)
#   backend/guest/cd-snapshot, *.deb the snapshot helper and Debian data disk tools
#   backend/guest/cd-imds            the managed identity endpoint, built from crates/imds-agent (needs rustup)
#   backend/guest/docker-<v>.tgz     Docker's static Linux engine, installed in the VM at every boot
#   backend/<image>.qcow2            the VM's system, only with --bundle-image (otherwise the app downloads it once
#                                    and checks it against the SHA-512 in the manifest)
#   bin/docker, bin/docker-credential-osxkeychain, bin/cli-plugins/docker-{compose,buildx}
#   lima/bin/limactl, lima/share/lima/lima-guestagent.Linux-<arch>.gz
#   licenses/                        the app's license, THIRD-PARTY.md, the license and NOTICE files of every tool at
#                                    the version shipped, and sources.txt with links to the source code of all of it
#
# Versions and checksums come from backend/versions.json; a download that does not match is rejected.
#
# Usage: scripts/fetch-macos-tools.sh [--arch arm64|x64] [--output DIR] [--bundle-image]
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
output="$root/backend/dist-macos"
arch=$( [ "$(uname -m)" = arm64 ] && echo arm64 || echo x64 )
bundle_image=0
while [ $# -gt 0 ]; do
  case $1 in
    --arch) arch=$2; shift 2 ;;
    --output) output=$2; shift 2 ;;
    --bundle-image) bundle_image=1; shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done
case $arch in
  arm64) linux=aarch64; debian=arm64; lima_arch=arm64; go=arm64; compose_arch=aarch64; docker_mac=aarch64 ;;
  x64) linux=x86_64; debian=amd64; lima_arch=x86_64; go=amd64; compose_arch=x86_64; docker_mac=x86_64 ;;
  *) echo "--arch must be arm64 or x64" >&2; exit 2 ;;
esac

v() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): d=d[k]
print(d)' "$root/backend/versions.json" "$1"; }

docker=$(v docker.version)
if [ "$arch" = arm64 ]; then engine_sha=$(v docker.linuxArm64TgzSha256); else engine_sha=$(v docker.linuxTgzSha256); fi
compose=$(v compose.version)
buildx=$(v buildx.version)
helper=$(v credentialHelper.version)
lima=$(v macos.lima.version)
image_release=$(v macos.image.release)
image_name="$(v macos.image.name)-$debian-$image_release.qcow2"
image_url="https://cloud.debian.org/images/cloud/trixie/$image_release/$image_name"
image_sha512=$(v "macos.image.${arch}Sha512")

work=$(mktemp -d "${TMPDIR:-/tmp}/cd-macos.XXXXXX")
trap 'rm -rf "$work"' EXIT

# Retries for about four minutes: hosted runners share addresses, so a server may answer 429 for a while.
get() { # url path [curl options]
  local url=$1 path=$2
  shift 2
  curl -fsSL --retry 8 --retry-all-errors "$@" -o "$path" "$url"
}

fetch() { # url sha path [algorithm]
  local url=$1 sum=$2 path=$3 algo=${4:-256}
  echo "Downloading $url"
  get "$url" "$path"
  local actual
  actual=$(shasum -a "$algo" "$path" | cut -d' ' -f1)
  if [ "$actual" != "$sum" ]; then
    rm -f "$path"
    echo "Checksum mismatch for $url" >&2
    echo "  expected $sum" >&2
    echo "  actual   $actual" >&2
    exit 1
  fi
}

rm -rf "$output"
mkdir -p "$output"/{backend/guest,bin/cli-plugins,lima/bin,lima/share/lima,licenses/macos}

# ---- the engine for the VM ----
engine="docker-$docker.tgz"
fetch "https://download.docker.com/linux/static/stable/$linux/docker-$docker.tgz" "$engine_sha" "$output/backend/guest/$engine"
install -m 0755 "$root/backend/macos/cd-provision" "$output/backend/guest/cd-provision"
install -m 0755 "$root/backend/rootfs/usr/local/sbin/cd-snapshot" "$output/backend/guest/cd-snapshot"
# The managed identity endpoint, a static Linux binary for the VM's processor.
rustup target add "$linux-unknown-linux-musl"
rustc --edition 2021 --crate-name cd_imds --target "$linux-unknown-linux-musl" -C linker=rust-lld \
  -C opt-level=s -C panic=abort -C strip=symbols -o "$output/backend/guest/cd-imds" "$root/crates/imds-agent/src/main.rs"
for pkg in btrfs-progs liblzo2-2 libreiserfscore0t64; do
  path=$(v "macos.dataTools.$pkg.path")
  fetch "https://deb.debian.org/debian/pool/main/${path}_${debian}.deb" "$(v "macos.dataTools.$pkg.${arch}Sha256")" "$output/backend/guest/$pkg.deb"
done

image_file=null
if [ "$bundle_image" = 1 ]; then
  fetch "$image_url" "$image_sha512" "$output/backend/$image_name" 512
  image_file="\"$image_name\""
fi

cat > "$output/backend/manifest.json" <<EOF
{
  "format": 1,
  "platform": "macos",
  "docker": "$docker",
  "lima": "$lima",
  "engine": "$engine",
  "engineSha256": "$engine_sha",
  "image": {
    "arch": "$linux",
    "url": "$image_url",
    "sha512": "$image_sha512",
    "file": $image_file
  }
}
EOF

# ---- the CLI on the Mac ----
fetch "https://download.docker.com/mac/static/stable/$docker_mac/docker-$docker.tgz" "$(v "macos.dockerCli.${arch}Sha256")" "$work/cli.tgz"
tar -xzf "$work/cli.tgz" -C "$work" docker/docker
install -m 0755 "$work/docker/docker" "$output/bin/docker"
fetch "https://github.com/docker/compose/releases/download/$compose/docker-compose-darwin-$compose_arch" "$(v "macos.compose.${arch}Sha256")" "$output/bin/cli-plugins/docker-compose"
fetch "https://github.com/docker/buildx/releases/download/$buildx/buildx-$buildx.darwin-$go" "$(v "macos.buildx.${arch}Sha256")" "$output/bin/cli-plugins/docker-buildx"
fetch "https://github.com/docker/docker-credential-helpers/releases/download/$helper/docker-credential-osxkeychain-$helper.darwin-$go" "$(v "macos.credentialHelper.${arch}Sha256")" "$output/bin/docker-credential-osxkeychain"
chmod 0755 "$output"/bin/cli-plugins/* "$output/bin/docker-credential-osxkeychain"

# ---- Lima: only limactl and the guest agent for the VM's processor ----
fetch "https://github.com/lima-vm/lima/releases/download/v$lima/lima-$lima-Darwin-$lima_arch.tar.gz" "$(v "macos.lima.${arch}Sha256")" "$work/lima.tgz"
mkdir -p "$work/lima"
tar -xzf "$work/lima.tgz" -C "$work/lima"
install -m 0755 "$work/lima/bin/limactl" "$output/lima/bin/limactl"
cp "$work/lima/share/lima/lima-guestagent.Linux-$linux.gz" "$output/lima/share/lima/"

# ---- licenses and sources ----
cp "$root/LICENSE" "$root/backend/THIRD-PARTY.md" "$output/licenses/"
# A file of a GitHub repository. raw.githubusercontent.com limits requests per address; with GITHUB_TOKEN set, as in the
# workflows, the API delivers the same file under that token's own limit instead.
github_file() { # raw url, path
  local url=$1 path=$2 owner repo ref file
  if [ -z "${GITHUB_TOKEN:-}" ]; then
    get "$url" "$path"
    return
  fi
  if curl -fsSL -o "$path" "$url" 2>/dev/null; then return; fi
  IFS=/ read -r owner repo ref file <<<"${url#https://raw.githubusercontent.com/}"
  echo "raw.githubusercontent.com refused it, asking the GitHub API"
  get "https://api.github.com/repos/$owner/$repo/contents/$file?ref=$ref" "$path" \
    -H "Authorization: Bearer $GITHUB_TOKEN" -H "Accept: application/vnd.github.raw+json"
}

notice() { # name base files...
  local name=$1 base=$2; shift 2
  mkdir -p "$output/licenses/macos/$name"
  for file in "$@"; do
    echo "Downloading $base/$file"
    github_file "$base/$file" "$output/licenses/macos/$name/$file"
  done
}
notice docker-cli "https://raw.githubusercontent.com/docker/cli/v$docker" LICENSE NOTICE
notice moby "https://raw.githubusercontent.com/moby/moby/docker-v$docker" LICENSE NOTICE
notice compose "https://raw.githubusercontent.com/docker/compose/$compose" LICENSE NOTICE
notice buildx "https://raw.githubusercontent.com/docker/buildx/$buildx" LICENSE
notice docker-credential-helpers "https://raw.githubusercontent.com/docker/docker-credential-helpers/$helper" LICENSE
notice lima "https://raw.githubusercontent.com/lima-vm/lima/v$lima" LICENSE

cat > "$output/licenses/sources.txt" <<EOF
If you are interested in the sources of what the macOS full edition of Container Desktop bundles or downloads, these
are the links to the source code at the versions it uses.

Docker Engine $docker (static Linux binaries: dockerd, containerd, runc, docker-init, docker-proxy)
  upstream  https://github.com/moby/moby/archive/refs/tags/docker-v$docker.tar.gz
  binaries  https://download.docker.com/linux/static/stable/$linux/docker-$docker.tgz
docker CLI $docker
  upstream  https://github.com/docker/cli/archive/refs/tags/v$docker.tar.gz
Docker Compose $compose
  upstream  https://github.com/docker/compose/archive/refs/tags/$compose.tar.gz
Docker Buildx $buildx
  upstream  https://github.com/docker/buildx/archive/refs/tags/$buildx.tar.gz
docker-credential-helpers $helper
  upstream  https://github.com/docker/docker-credential-helpers/archive/refs/tags/$helper.tar.gz
Lima $lima
  upstream  https://github.com/lima-vm/lima/archive/refs/tags/v$lima.tar.gz
Debian 13 cloud image $image_release ($debian)
  image     $image_url
  sources   https://snapshot.debian.org/
  manifest  https://cloud.debian.org/images/cloud/trixie/$image_release/$(basename "$image_name" .qcow2).json
Debian 13 data disk utilities and libraries (copyright files inside each package under /usr/share/doc)
  https://sources.debian.org/src/btrfs-progs/6.14-1/
  https://sources.debian.org/src/lzo2/2.10-3/
  https://sources.debian.org/src/reiserfsprogs/1%3A3.6.27-9/
EOF

( cd "$output" && find . -type f | sort | while read -r f; do printf '%-70s %8s\n' "$f" "$(du -h "$f" | cut -f1)"; done )
