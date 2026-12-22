#!/bin/bash
# Builds cdsbx for macOS (Apple silicon), without touching the Windows sources:
#
# * assembles target/cdsbx-macos/src: an unmodified copy of crates/cdsbx, cdsbx-init and cdsbx-protocol, plus the
#   macOS-only files in macos/cdsbx/overlay, with macos/cdsbx/patches/macos.patch applied to the copy. When the
#   Windows sources change in a way the patch no longer fits, this script stops and says so;
# * builds the arm64 guest kernels and Alpine images (in an arm64 Linux container through Apple's `container` tool),
#   the guest agent cdsbx-init, the initramfs, and cdsbx-vmm, the VMM on Apple's Virtualization framework;
# * builds the macOS cdsbx CLI and writes target/cdsbx-macos/release/cdsbx with its runtime pack in cdsbx-runtime.
#
# Pins come from macos/cdsbx/versions.json and, for the Linux release and the Docker tools, from
# backend/versions.json (read only); a download that does not match its checksum is rejected.
#
# Usage: macos/cdsbx/scripts/build.sh [-RebuildKernel] [-RebuildImages]
set -euo pipefail
cd "$(dirname "$0")/../../.."
repo=$PWD
mac="$repo/macos/cdsbx"
cache="$repo/target/cdsbx-macos"
release="$cache/release"
runtime="$release/cdsbx-runtime"
mkdir -p "$cache" "$runtime"
rebuild_kernel=0 rebuild_images=0
for arg in "$@"; do
    case $arg in
        -RebuildKernel) rebuild_kernel=1 ;;
        -RebuildImages) rebuild_images=1 ;;
        *) echo "unknown option $arg" >&2; exit 2 ;;
    esac
done
[ "$(uname -s)-$(uname -m)" = Darwin-arm64 ] || { echo "build cdsbx for macOS on an Apple silicon Mac" >&2; exit 1; }

pin() { # file key
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): d=d[k]
print(d)' "$1" "$2"
}
shared() { pin backend/versions.json "$1"; }
own() { pin "$mac/versions.json" "$1"; }

fetch() { # url sha256 path
    if [ -f "$3" ] && [ "$(shasum -a 256 "$3" | cut -d' ' -f1)" = "$2" ]; then return; fi
    echo "Downloading $1"
    curl -fsSL --retry 3 -o "$3.partial" "$1"
    local actual
    actual=$(shasum -a 256 "$3.partial" | cut -d' ' -f1)
    [ "$actual" = "$2" ] || { rm -f "$3.partial"; echo "digest mismatch for $1: $actual" >&2; exit 1; }
    mv "$3.partial" "$3"
}

# ---- the sources: the Windows crates as they are, plus macOS wording, the macOS overlay and patch ----
src="$cache/src"
rm -rf "$src"
mkdir -p "$src/crates"
cp -R crates/cdsbx crates/cdsbx-init crates/cdsbx-protocol "$src/crates/"
# The tests read the documentation's examples.
cp -R docs "$src/docs"
cp Cargo.lock "$src/Cargo.lock"
python3 - Cargo.toml "$src/Cargo.toml" <<'EOF'
import re, sys
text = open(sys.argv[1]).read()
members = '["crates/cdsbx", "crates/cdsbx-protocol", "crates/cdsbx-init"]'
text = re.sub(r'^members = \[.*?\]$', f'members = {members}', text, count=1, flags=re.M)
text = re.sub(r'^default-members = \[.*?\]$', 'default-members = ["crates/cdsbx"]', text, count=1, flags=re.M)
open(sys.argv[2], "w").write(text)
EOF
# Messages name macOS instead of Windows; the patch is relative to this wording.
python3 "$mac/scripts/wording.py" "$src"
cp -R "$mac/overlay/." "$src/"
# target/ is inside the repository: stop git at the copy, so that the patch applies there and nowhere else.
if ! (cd "$src" && GIT_CEILING_DIRECTORIES="$cache" git apply --whitespace=nowarn "$mac/patches/macos.patch"); then
    echo "macos/cdsbx/patches/macos.patch no longer fits crates/cdsbx or crates/cdsbx-init; update the patch" >&2
    exit 1
fi

# ---- pinned downloads ----
linux=$(shared cdsbx.linux)
alpine=$(own alpine)
docker=$(shared docker.version)
compose=$(shared compose.version)
buildx=$(shared buildx.version)
cat > "$cache/pins.sh" <<EOF
LINUX_VERSION=$linux
LINUX_SHA256=$(shared cdsbx.linuxTarSha256)
APPLE_KERNEL_CONFIG_SHA256=$(own appleKernelConfigSha256)
ALPINE_VERSION=$alpine
ALPINE_SHA256=$(own alpineMinirootfsSha256)
DOCKER_VERSION=$docker
EOF
fetch "https://cdn.kernel.org/pub/linux/kernel/v${linux%%.*}.x/linux-$linux.tar.xz" "$(shared cdsbx.linuxTarSha256)" "$cache/linux.tar.xz"
fetch "https://raw.githubusercontent.com/apple/containerization/$(own appleKernelConfigCommit)/kernel/config-arm64" \
    "$(own appleKernelConfigSha256)" "$cache/apple-config-arm64"
fetch "https://dl-cdn.alpinelinux.org/alpine/v${alpine%.*}/releases/aarch64/alpine-minirootfs-$alpine-aarch64.tar.gz" \
    "$(own alpineMinirootfsSha256)" "$cache/alpine.tar.gz"
fetch "https://download.docker.com/linux/static/stable/aarch64/docker-$docker.tgz" "$(own dockerLinuxSha256)" "$cache/docker.tgz"
fetch "https://github.com/docker/compose/releases/download/$compose/docker-compose-linux-aarch64" "$(own composeLinuxSha256)" "$cache/docker-compose"
fetch "https://github.com/docker/buildx/releases/download/$buildx/buildx-$buildx.linux-arm64" "$(own buildxLinuxSha256)" "$cache/docker-buildx"

# ---- kernels and images, in an arm64 Linux container ----
# A recipe change rebuilds what it makes; the stamps record which recipe made the cached files.
stamp() { shasum -a 256 "$@" "$mac/versions.json" | shasum -a 256 | cut -d' ' -f1; }
linux_step() { # script, then the packages the build container needs
    local script=$1; shift
    command -v container >/dev/null || { echo "Apple's container tool is required: https://github.com/apple/container" >&2; exit 1; }
    container system status >/dev/null 2>&1 || container system start --enable-kernel-install
    container run --rm --cpus "$(sysctl -n hw.ncpu)" --memory 8g --volume "$repo:/src" --workdir /src docker.io/library/debian:trixie \
        bash -ec "apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y --no-install-recommends $* >/dev/null && $script"
}
kernel_stamp=$(stamp "$mac/scripts/kernel.sh")
if [ $rebuild_kernel = 1 ] || [ "$(cat "$cache/kernel.stamp" 2>/dev/null)" != "$kernel_stamp" ] || [ ! -f "$cache/vmlinux-docker" ]; then
    linux_step macos/cdsbx/scripts/kernel.sh build-essential bc bison flex libssl-dev libelf-dev xz-utils python3 cpio
    echo "$kernel_stamp" > "$cache/kernel.stamp"
fi
images_stamp=$(stamp "$mac/scripts/images.sh")
if [ $rebuild_images = 1 ] || [ "$(cat "$cache/images.stamp" 2>/dev/null)" != "$images_stamp" ] || [ ! -f "$cache/docker.erofs" ]; then
    linux_step macos/cdsbx/scripts/images.sh erofs-utils ca-certificates
    echo "$images_stamp" > "$cache/images.stamp"
fi

# ---- the guest agent (a static arm64 Linux binary linked by rust-lld) and the CLI ----
export CARGO_TARGET_DIR="$cache/cargo"
rustup target add aarch64-unknown-linux-musl >/dev/null
RUSTFLAGS="-C linker=rust-lld -C target-feature=+crt-static" \
    cargo build --release --manifest-path "$src/Cargo.toml" -p cdsbx-init --target aarch64-unknown-linux-musl
"$mac/scripts/initramfs.sh" "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/cdsbx-init"
cargo build --release --manifest-path "$src/Cargo.toml" -p cdsbx --bin cdsbx
cp "$CARGO_TARGET_DIR/release/cdsbx" "$release/cdsbx"

# ---- the VMM, signed (ad hoc unless CDSBX_SIGN_IDENTITY names a certificate) with the virtualization entitlement ----
swiftc -O -swift-version 5 "$mac"/vmm/*.swift -o "$cache/cdsbx-vmm"
codesign --force --options runtime --sign "${CDSBX_SIGN_IDENTITY:--}" --entitlements "$mac/vmm/entitlements.plist" "$cache/cdsbx-vmm"

for file in cdsbx-vmm vmlinux vmlinux-docker initramfs.gz base.erofs dev.erofs docker.erofs; do
    cp "$cache/$file" "$runtime/$file"
done
python3 - "$runtime" <<'EOF'
import hashlib, json, os, sys
root = sys.argv[1]
names = ["cdsbx-vmm", "vmlinux", "vmlinux-docker", "initramfs.gz", "base.erofs", "dev.erofs", "docker.erofs"]
sums = {n: hashlib.sha256(open(os.path.join(root, n), "rb").read()).hexdigest() for n in names}
json.dump(sums, open(os.path.join(root, "runtime.json"), "w"), indent=2, sort_keys=True)
EOF
echo "Built $release/cdsbx with its runtime in $runtime"
