#!/bin/bash
# Builds cdsbx for macOS (Apple silicon), without touching the Windows sources:
#
# * assembles target/cdsbx-macos/src: an unmodified copy of crates/cdsbx, cdsbx-init, cdsbx-protocol and cdsbx-spec, plus the
#   macOS-only files in macos/cdsbx/overlay, with macos/cdsbx/patches/macos.patch applied to the copy. When the
#   Windows sources change in a way the patch no longer fits, this script stops and says so;
# * builds the arm64 guest kernels and Alpine images (in an arm64 Linux container through Apple's `container` tool),
#   the guest agent cdsbx-init, the initramfs, and cdsbx-vmm, the VMM on Apple's Virtualization framework;
# * builds the macOS cdsbx CLI and writes target/cdsbx-macos/release/cdsbx with its runtime pack in cdsbx-runtime.
#
# Pins come from macos/cdsbx/versions.json and, for the Linux release and the Docker tools, from
# backend/versions.json (read only); a download that does not match its checksum is rejected.
#
# Usage: macos/cdsbx/scripts/build.sh [-RebuildKernel] [-RebuildImages] [-Licenses] [-LinuxParts] [-Sources] [-KernelKey]
#
#   -Licenses    also write the third-party notices to target/cdsbx-macos/licenses (scripts/notices.sh)
#   -LinuxParts  only the downloads, kernels and images (and with -Licenses the notices), then stop. This part also runs
#                on arm64 Linux with Docker, as the release workflow does; a later run on a Mac reuses its output.
#   -Sources     only assemble the patched sources in target/cdsbx-macos/src, to check that the patch fits and test them.
#   -KernelKey   only print the key of the kernels: it changes with their recipe and pinned sources. The workflows keep
#                finished kernels under it, since compiling them takes most of the Linux parts' time.
set -euo pipefail
cd "$(dirname "$0")/../../.."
repo=$PWD
mac="$repo/macos/cdsbx"
cache="$repo/target/cdsbx-macos"
release="$cache/release"
runtime="$release/cdsbx-runtime"
mkdir -p "$cache" "$runtime"
rebuild_kernel=0 rebuild_images=0 licenses=0 linux_only=0 sources_only=0 key_only=0
for arg in "$@"; do
    case $arg in
        -RebuildKernel) rebuild_kernel=1 ;;
        -RebuildImages) rebuild_images=1 ;;
        -Licenses) licenses=1 ;;
        -LinuxParts) linux_only=1 ;;
        -Sources) sources_only=1 ;;
        -KernelKey) key_only=1 ;;
        *) echo "unknown option $arg" >&2; exit 2 ;;
    esac
done
host="$(uname -s)-$(uname -m)"
if [ $linux_only = 1 ] || [ $key_only = 1 ]; then
    case $host in Darwin-arm64 | Linux-aarch64) ;; *) echo "build the Linux parts on an Apple silicon Mac or arm64 Linux" >&2; exit 1 ;; esac
else
    # An Intel Mac can compile it for Apple silicon, from Linux parts that were built elsewhere.
    case $host in Darwin-*) ;; *) echo "build cdsbx for macOS on a Mac" >&2; exit 1 ;; esac
fi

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
    curl -fsSL --retry 8 --retry-all-errors -o "$3.partial" "$1"
    local actual
    actual=$(shasum -a 256 "$3.partial" | cut -d' ' -f1)
    [ "$actual" = "$2" ] || { rm -f "$3.partial"; echo "digest mismatch for $1: $actual" >&2; exit 1; }
    mv "$3.partial" "$3"
}

# ---- the sources: the Windows crates as they are, plus macOS wording, the macOS overlay and patch ----
src="$cache/src"
rm -rf "$src"
mkdir -p "$src/crates"
cp -R crates/cdsbx crates/cdsbx-init crates/cdsbx-protocol crates/cdsbx-spec "$src/crates/"
# The tests read the documentation's examples.
cp -R docs "$src/docs"
cp Cargo.lock "$src/Cargo.lock"
python3 - Cargo.toml "$src/Cargo.toml" <<'EOF'
import re, sys
text = open(sys.argv[1]).read()
members = '["crates/cdsbx", "crates/cdsbx-spec", "crates/cdsbx-protocol", "crates/cdsbx-init"]'
text = re.sub(r'^members = \[.*?\]$', f'members = {members}', text, count=1, flags=re.M)
text = re.sub(r'^default-members = \[.*?\]$', 'default-members = ["crates/cdsbx"]', text, count=1, flags=re.M)
# Cargo warns about a field of [workspace.package] that no member inherits. Only src-tauri, which is not copied, uses this one.
text = re.sub(r'^repository = .*\n', '', text, count=1, flags=re.M)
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
if [ $sources_only = 1 ]; then
    echo "Assembled the patched sources in $src"
    exit 0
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
COMPOSE_VERSION=$compose
BUILDX_VERSION=$buildx
APPLE_KERNEL_CONFIG_COMMIT=$(own appleKernelConfigCommit)
REPO_COMMIT=$(git rev-parse HEAD 2>/dev/null || echo unknown)
EOF
# Only the Linux steps need these; a Mac that reuses kernels and images built elsewhere downloads nothing.
downloaded=0
download_inputs() {
    [ $downloaded = 0 ] || return 0
    downloaded=1
    fetch "https://cdn.kernel.org/pub/linux/kernel/v${linux%%.*}.x/linux-$linux.tar.xz" "$(shared cdsbx.linuxTarSha256)" "$cache/linux.tar.xz"
    fetch "https://raw.githubusercontent.com/apple/containerization/$(own appleKernelConfigCommit)/kernel/config-arm64" \
        "$(own appleKernelConfigSha256)" "$cache/apple-config-arm64"
    fetch "https://dl-cdn.alpinelinux.org/alpine/v${alpine%.*}/releases/aarch64/alpine-minirootfs-$alpine-aarch64.tar.gz" \
        "$(own alpineMinirootfsSha256)" "$cache/alpine.tar.gz"
    fetch "https://download.docker.com/linux/static/stable/aarch64/docker-$docker.tgz" "$(own dockerLinuxSha256)" "$cache/docker.tgz"
    fetch "https://github.com/docker/compose/releases/download/$compose/docker-compose-linux-aarch64" "$(own composeLinuxSha256)" "$cache/docker-compose"
    fetch "https://github.com/docker/buildx/releases/download/$buildx/buildx-$buildx.linux-arm64" "$(own buildxLinuxSha256)" "$cache/docker-buildx"
}

# ---- kernels and images, in an arm64 Linux container ----
# A recipe change rebuilds what it makes; the stamps record which recipe made the cached files. They hash contents, not
# paths, so a Mac can reuse what an arm64 Linux runner built.
stamp() { # recipe, then the names of the pins it uses
    local recipe=$1; shift
    { cat "$recipe"; for name in "$@"; do grep "^$name=" "$cache/pins.sh"; done; } | shasum -a 256 | cut -d' ' -f1
}
linux_step() { # script, then the packages the build container needs
    local script=$1; shift
    download_inputs
    local setup="apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y --no-install-recommends $* >/dev/null"
    if [ "$host" = Linux-aarch64 ]; then
        # The container runs as root; hand the outputs back to the user who runs this script.
        docker run --rm --volume "$repo:/src" --workdir /src docker.io/library/debian:trixie \
            bash -ec "$setup && $script && chown -R $(id -u):$(id -g) /src/target/cdsbx-macos"
        return
    fi
    command -v container >/dev/null || { echo "Apple's container tool is required: https://github.com/apple/container" >&2; exit 1; }
    container system status >/dev/null 2>&1 || container system start --enable-kernel-install
    container run --rm --cpus "$(sysctl -n hw.ncpu)" --memory 8g --volume "$repo:/src" --workdir /src docker.io/library/debian:trixie \
        bash -ec "$setup && $script"
}
kernel_stamp=$(stamp "$mac/scripts/kernel.sh" LINUX_VERSION LINUX_SHA256 APPLE_KERNEL_CONFIG_SHA256)
if [ $key_only = 1 ]; then
    echo "$kernel_stamp"
    exit 0
fi
if [ $rebuild_kernel = 1 ] || [ "$(cat "$cache/kernel.stamp" 2>/dev/null)" != "$kernel_stamp" ] || [ ! -f "$cache/vmlinux" ] || [ ! -f "$cache/vmlinux-docker" ]; then
    linux_step macos/cdsbx/scripts/kernel.sh build-essential bc bison flex libssl-dev libelf-dev xz-utils python3 cpio
    echo "$kernel_stamp" > "$cache/kernel.stamp"
fi
images_stamp=$(stamp "$mac/scripts/images.sh" ALPINE_VERSION ALPINE_SHA256 DOCKER_VERSION COMPOSE_VERSION BUILDX_VERSION)
if [ $rebuild_images = 1 ] || [ "$(cat "$cache/images.stamp" 2>/dev/null)" != "$images_stamp" ] || [ ! -f "$cache/docker.erofs" ]; then
    linux_step macos/cdsbx/scripts/images.sh erofs-utils ca-certificates
    echo "$images_stamp" > "$cache/images.stamp"
fi
if [ $licenses = 1 ]; then
    linux_step macos/cdsbx/scripts/notices.sh ca-certificates xz-utils
fi
if [ $linux_only = 1 ]; then
    echo "Built the kernels and images in $cache"
    exit 0
fi

# ---- the guest agent (a static arm64 Linux binary linked by rust-lld) and the CLI ----
export CARGO_TARGET_DIR="$cache/cargo"
rustup target add aarch64-unknown-linux-musl >/dev/null
RUSTFLAGS="-C linker=rust-lld -C target-feature=+crt-static" \
    cargo build --release --manifest-path "$src/Cargo.toml" -p cdsbx-init --target aarch64-unknown-linux-musl
"$mac/scripts/initramfs.sh" "$CARGO_TARGET_DIR/aarch64-unknown-linux-musl/release/cdsbx-init"
rustup target add aarch64-apple-darwin >/dev/null
cargo build --release --manifest-path "$src/Cargo.toml" -p cdsbx --bin cdsbx --target aarch64-apple-darwin
cp "$CARGO_TARGET_DIR/aarch64-apple-darwin/release/cdsbx" "$release/cdsbx"

# ---- the VMM, signed (ad hoc unless CDSBX_SIGN_IDENTITY names a certificate) with the virtualization entitlement ----
# It is signed before runtime.json records its digest, so a release signs here, not when packaging.
# Without a target, swiftc would require the macOS version of the building Mac. Saved VM state needs macOS 14.
swiftc -O -swift-version 5 -target arm64-apple-macos14.0 "$mac"/vmm/*.swift -o "$cache/cdsbx-vmm"
identity=${CDSBX_SIGN_IDENTITY:--}
timestamp=()
[ "$identity" = - ] || timestamp=(--timestamp)
codesign --force --options runtime ${timestamp[@]+"${timestamp[@]}"} --sign "$identity" --entitlements "$mac/vmm/entitlements.plist" "$cache/cdsbx-vmm"
# The CLI too, with the hardened runtime, which notarization requires. Neither needs another entitlement.
codesign --force --options runtime ${timestamp[@]+"${timestamp[@]}"} --sign "$identity" "$release/cdsbx"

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
