#!/bin/bash
# Builds the arm64 guest kernels of cdsbx on macOS (Apple's Virtualization framework) inside a Linux arm64 build
# container: Linux $LINUX_VERSION, configured from Apple Containerization's kernel config for Virtualization.framework,
# with the features cdsbx needs. Writes target/cdsbx-macos/vmlinux and vmlinux-docker (uncompressed arm64 Images,
# which Virtualization.framework boots) and their .config files.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out="$PWD/target/cdsbx-macos"
. "$out/pins.sh"
echo "$LINUX_SHA256  $out/linux.tar.xz" | sha256sum -c - >/dev/null
echo "$APPLE_KERNEL_CONFIG_SHA256  $out/apple-config-arm64" | sha256sum -c - >/dev/null
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
tar -xf "$out/linux.tar.xz" --strip-components=1 -C "$build"
cd "$build"
cp "$out/apple-config-arm64" .config

need() {
    for feature in "$@"; do
        grep -qx "CONFIG_$feature=y" .config || { echo "missing CONFIG_$feature" >&2; exit 1; }
    done
}

# What every profile's guest needs: the read-only system image (EROFS, LZMA as on Windows), the private disk (ext4),
# overlay, folder grants (virtio-fs), the host channel (vsock), a virtual console, entropy, cgroup v2 with the freezer,
# and the nftables NAT and TPROXY rules of the guest's network redirection. Init disables module loading at boot.
base=(EROFS_FS EROFS_FS_ZIP EROFS_FS_ZIP_LZMA EXT4_FS OVERLAY_FS FUSE_FS VIRTIO_FS
    VSOCKETS VIRTIO_VSOCKETS VIRTIO_CONSOLE HW_RANDOM_VIRTIO VIRTIO_PCI VIRTIO_BLK VIRTIO_BALLOON BLK_DEV_INITRD
    CGROUPS CGROUP_FREEZER CGROUP_PIDS MEMCG CGROUP_SCHED DEVTMPFS TMPFS UNIX98_PTYS DUMMY TUN
    NETFILTER NETFILTER_ADVANCED NF_CONNTRACK NF_NAT NF_TABLES NF_TABLES_INET NF_TABLES_IPV4 NFT_NAT NFT_REDIR
    NFT_CT NFT_SOCKET NFT_TPROXY NF_TPROXY_IPV4 NFT_QUEUE NETFILTER_NETLINK_QUEUE NFT_REJECT NFT_REJECT_INET)
for feature in "${base[@]}"; do scripts/config --enable "$feature"; done
scripts/config --set-val EROFS_FS_ZIP_LZMA_DEFAULT_MAX_STREAMS 1
# Apple's config has no module support; cdsbx-init turns module loading off at boot through
# /proc/sys/kernel/modules_disabled, which exists only with it. No modules are built or shipped.
scripts/config --enable MODULES
make -s olddefconfig
need "${base[@]}" NF_NAT_REDIRECT MODULES NFT_FIB NFT_FIB_IPV4
grep -qx 'CONFIG_EROFS_FS_ZIP_LZMA_DEFAULT_MAX_STREAMS=1' .config || { echo "EROFS LZMA stream count is not capped at one" >&2; exit 1; }
make -s -j"$(nproc)" Image
cp arch/arm64/boot/Image "$out/vmlinux"
cp .config "$out/vmlinux.config"

# Docker inside the guest: the same feature list as the Windows docker kernel (scripts/cdsbx/kernel.sh).
for feature in POSIX_MQUEUE IPC_NS USER_NS UTS_NS KEYS CPUSETS CGROUP_SCHED CFS_BANDWIDTH CGROUP_DEVICE CGROUP_FREEZER CGROUP_CPUACCT \
    BPF_JIT BLK_DEV_THROTTLING DUMMY VXLAN NET_SCHED NET_CLS_ACT VETH \
    BRIDGE NETFILTER NETFILTER_ADVANCED BRIDGE_NETFILTER NF_CONNTRACK NF_NAT NF_TABLES NF_TABLES_INET \
    NF_TABLES_IPV4 NF_TABLES_IPV6 NF_TABLES_BRIDGE NF_CT_NETLINK NFT_CT NFT_NAT NFT_MASQ NFT_COMPAT \
    NFT_FIB NFT_FIB_IPV4 NFT_FIB_IPV6 NFT_FIB_INET NFT_REJECT NFT_REJECT_IPV4 NFT_REJECT_IPV6 NFT_REJECT_INET \
    NFT_LOG NFT_COUNTER NFT_LIMIT NFT_NUMGEN NFT_REDIR NFT_HASH NETFILTER_XTABLES NETFILTER_XT_NAT NETFILTER_XT_MATCH_ADDRTYPE \
    NETFILTER_XT_MATCH_CONNTRACK NETFILTER_XT_MATCH_COMMENT NETFILTER_XT_MATCH_MULTIPORT NETFILTER_XT_MATCH_PHYSDEV \
    NETFILTER_XT_MATCH_TCPMSS NETFILTER_XT_TARGET_MASQUERADE NETFILTER_XT_TARGET_TCPMSS NETFILTER_XT_TARGET_REDIRECT \
    IP_NF_IPTABLES IP_NF_FILTER IP_NF_TARGET_REJECT IP_NF_NAT IP_NF_TARGET_MASQUERADE \
    IP6_NF_IPTABLES IP6_NF_FILTER IP6_NF_TARGET_REJECT IP6_NF_NAT IP6_NF_TARGET_MASQUERADE; do
    scripts/config --enable "$feature"
done
make -s olddefconfig
need "${base[@]}" IPC_NS UTS_NS KEYS BRIDGE NF_NAT_REDIRECT NFT_MASQ NETFILTER_XT_NAT VETH
make -s -j"$(nproc)" Image
cp arch/arm64/boot/Image "$out/vmlinux-docker"
cp .config "$out/vmlinux-docker.config"
