#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
out="$PWD/target/cdsbx"
src="$PWD/target/nvx-src/kernel"
. "$out/pins.sh"
echo "$LINUX_SHA256  $out/linux.tar.xz" | sha256sum -c -
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
tar -xf "$out/linux.tar.xz" --strip-components=1 -C "$build"
cd "$build"
for patch in "$src"/patches/*.patch; do patch -s -p1 < "$patch"; done
cp "$src/config-microvm" .config
scripts/config --enable EROFS_FS_ZIP_LZMA
scripts/config --set-val EROFS_FS_ZIP_LZMA_DEFAULT_MAX_STREAMS 1
# Transparent TCP uses a guest-only nftables redirect, including on non-Docker profiles.
redirect=(NETFILTER NETFILTER_ADVANCED NF_CONNTRACK NF_NAT NF_TABLES NF_TABLES_IPV4 NFT_NAT NFT_REDIR)
for feature in "${redirect[@]}"; do scripts/config --enable "$feature"; done
make -s olddefconfig
for feature in EROFS_FS EROFS_FS_ZIP EROFS_FS_ZIP_LZMA "${redirect[@]}" NF_NAT_REDIRECT; do
    grep -qx "CONFIG_$feature=y" .config || { echo "missing CONFIG_$feature" >&2; exit 1; }
done
grep -qx 'CONFIG_EROFS_FS_ZIP_LZMA_DEFAULT_MAX_STREAMS=1' .config || {
    echo "EROFS LZMA stream count is not capped at one" >&2
    exit 1
}
make -s -j"$(nproc)" vmlinux
objcopy --strip-debug vmlinux "$out/vmlinux"
cp .config "$out/vmlinux.config"
for feature in POSIX_MQUEUE IPC_NS USER_NS UTS_NS KEYS CPUSETS CGROUP_SCHED CFS_BANDWIDTH CGROUP_DEVICE CGROUP_FREEZER CGROUP_CPUACCT \
    BPF_JIT BLK_DEV_THROTTLING DUMMY VXLAN NET_SCHED NET_CLS_ACT \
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
for feature in IPC_NS UTS_NS KEYS BRIDGE "${redirect[@]}" NF_NAT_REDIRECT NFT_MASQ NETFILTER_XT_NAT VETH CGROUPS OVERLAY_FS \
    EROFS_FS EROFS_FS_ZIP EROFS_FS_ZIP_LZMA; do
    grep -qx "CONFIG_$feature=y" .config || { echo "missing CONFIG_$feature" >&2; exit 1; }
done
grep -qx 'CONFIG_EROFS_FS_ZIP_LZMA_DEFAULT_MAX_STREAMS=1' .config || {
    echo "EROFS LZMA stream count is not capped at one" >&2
    exit 1
}
make -s -j"$(nproc)" vmlinux
objcopy --strip-debug vmlinux "$out/vmlinux-docker"
cp .config "$out/vmlinux-docker.config"
