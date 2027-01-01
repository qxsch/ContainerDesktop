# syntax=docker/dockerfile:1
#
# The Container Desktop backend: a small Alpine root file system with the Docker Engine (moby),
# containerd, runc and QEMU user emulation. The "systemdisk" stage turns it into the system disk that the
# full installer ships: an ext4 file system on a dynamic VHDX, which the app registers as the
# container-desktop distribution with `wsl --import-in-place`. build-rootfs.ps1 exports that stage.
# Every version comes from versions.json, passed in as build arguments by build-rootfs.ps1 (the defaults
# below only keep the Dockerfile valid on its own).

ARG ALPINE_VERSION=3
ARG BINFMT_IMAGE=tonistiigi/binfmt
ARG RUST_IMAGE=rust:1-alpine

FROM ${BINFMT_IMAGE} AS binfmt

# The managed identity endpoint (crates/imds-agent, the build context "imds-agent"): one static binary.
FROM ${RUST_IMAGE} AS imds
COPY --from=imds-agent src/main.rs /src/main.rs
RUN rustc --edition 2021 --crate-name cd_imds -C opt-level=s -C panic=abort -C strip=symbols -o /cd-imds /src/main.rs

FROM alpine:${ALPINE_VERSION} AS engine
ARG TARGETARCH
ARG DOCKER_VERSION
ARG DOCKER_LINUX_SHA256
# Docker's official static build: dockerd, containerd, runc, docker-proxy, docker-init and the CLI.
RUN case "$TARGETARCH" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) exit 1 ;; esac \
 && wget -q -O /tmp/docker.tgz "https://download.docker.com/linux/static/stable/$arch/docker-${DOCKER_VERSION}.tgz" \
 && echo "${DOCKER_LINUX_SHA256}  /tmp/docker.tgz" | sha256sum -c - \
 && mkdir /engine \
 && tar -xzf /tmp/docker.tgz -C /engine --strip-components=1

FROM alpine:${ALPINE_VERSION} AS rootfs
ARG TARGETARCH
ARG ALPINE_VERSION
ARG DOCKER_VERSION
ARG BINFMT_PLATFORMS

# iptables and ip6tables: container networking and published ports. socat: offers the engine socket to Windows on
# a Hyper-V socket. netcat-openbsd: the fallback when that is not possible, `nc -N -U` run through wsl.exe (it
# passes on a closed input, as `docker run -i` needs, and ends as soon as the engine closes the connection).
# git and openssh-client: `docker build` from a Git URL. ca-certificates: image pulls. util-linux blkid probes
# signatures; btrfs-progs handles new data disks and snapshots, e2fsprogs keeps existing ext4 disks working.
RUN apk add --no-cache ca-certificates iptables ip6tables socat netcat-openbsd git openssh-client-default xz pigz blkid btrfs-progs e2fsprogs e2fsprogs-extra

COPY --from=engine /engine/ /usr/local/bin/

# QEMU user emulation for multi-platform builds and `docker run --platform`. Only the emulators for the
# requested platforms are kept; cd-init registers them with the kernel at every start.
COPY --from=binfmt /usr/bin/binfmt /usr/local/libexec/container-desktop/binfmt
COPY --from=binfmt /usr/bin/qemu-* /usr/bin/
RUN set -e; \
    keep=" $(echo "${BINFMT_PLATFORMS}" | sed 's/,/ /g; s/arm64/aarch64/; s/amd64/x86_64/; s/386/i386/') "; \
    for f in /usr/bin/qemu-*; do \
      arch="${f#/usr/bin/qemu-}"; \
      case "$keep" in *" $arch "*) ;; *) rm -f "$f" ;; esac; \
    done; \
    ls /usr/bin/qemu-*

COPY rootfs/ /
COPY --from=imds /cd-imds /usr/local/sbin/cd-imds
# A checkout with CRLF line endings would break the scripts' shebang lines, so normalise them here too.
RUN find /etc/wsl.conf /etc/docker /usr/local/sbin -type f -exec sed -i 's/\r$//' {} + \
 && chmod 0755 /usr/local/sbin/cd-init /usr/local/sbin/cd-stop /usr/local/sbin/cd-snapshot \
 && mkdir -p /var/lib/docker /var/log /run/container-desktop /data \
 && printf 'NAME="Container Desktop Backend"\nID=container-desktop\nID_LIKE=alpine\nVERSION_ID=%s\nPRETTY_NAME="Container Desktop Backend (Alpine Linux %s, Docker %s)"\nHOME_URL="https://github.com/qxsch/ContainerDesktop"\n' \
      "${ALPINE_VERSION}" "${ALPINE_VERSION}" "${DOCKER_VERSION}" > /etc/os-release \
 && printf '%s\n' "${DOCKER_VERSION}" > /etc/container-desktop-engine-version

# What the app and cd-init rely on: the build fails when one of them is missing.
RUN set -e; \
    case "$TARGETARCH" in amd64) emulator=qemu-aarch64 ;; arm64) emulator=qemu-x86_64 ;; esac; \
    for c in cd-init cd-stop cd-snapshot cd-imds dockerd containerd docker socat nc mkfs.btrfs btrfs e2fsck resize2fs blkid "$emulator"; do \
      command -v "$c" > /dev/null || { echo "missing in the root file system: $c"; exit 1; }; \
    done; \
    test -f /etc/wsl.conf; \
    test -f /etc/docker/daemon.json

# The system disk. `wsl --import` would make the distribution's disk 1 TiB, and WSL can shrink a disk only while
# no distribution uses it, so the disk is made here at its final size: SYSTEM_DISK_GIB GiB, of which the system
# takes a few hundred MiB (the engine's data is on the data disk). The bind mount keeps every owner, mode and link.
FROM alpine:${ALPINE_VERSION} AS systemdisk-build
ARG SYSTEM_DISK_GIB=8
RUN apk add --no-cache e2fsprogs qemu-img
# Inode tables are written now (lazy_itable_init=0), so the kernel need not zero them in the guest, which would grow
# the disk file. -G 4096 (as WSL formats its own disks) keeps the group metadata together. qemu-img leaves out the
# blocks that are all zeros, so the VHDX holds only what the system needs; 1 MiB blocks, like the disks WSL makes.
RUN --mount=type=bind,from=rootfs,target=/rootfs \
    set -e; \
    truncate -s "${SYSTEM_DISK_GIB}G" /tmp/system.img; \
    mke2fs -q -t ext4 -d /rootfs -L cd-system -m 0 -G 4096 -E lazy_itable_init=0,lazy_journal_init=0,nodiscard /tmp/system.img; \
    e2fsck -fn /tmp/system.img; \
    mkdir /out; \
    qemu-img convert -f raw -O vhdx -o subformat=dynamic,block_size=1M /tmp/system.img /out/container-desktop-system.vhdx; \
    rm /tmp/system.img; \
    qemu-img info /out/container-desktop-system.vhdx

FROM scratch AS systemdisk
COPY --from=systemdisk-build /out/ /

# Third-party notices of the system disk and where to download the source code of the full installer
# (third-party.sh). build-rootfs.ps1 exports the "notices" stage for the installer's licenses folder. git fetches the
# Alpine recipes and abuild's functions read them; the Windows tools' versions only name their sources.
FROM alpine:${ALPINE_VERSION} AS notices-build
ARG COMPOSE_VERSION
ARG BUILDX_VERSION
ARG CREDENTIAL_HELPER_VERSION
RUN apk add --no-cache abuild git
COPY third-party.sh /usr/local/bin/third-party.sh
RUN --mount=type=bind,from=rootfs,target=/rootfs \
    sed -i 's/\r$//' /usr/local/bin/third-party.sh \
 && sh /usr/local/bin/third-party.sh /rootfs /out

FROM scratch AS notices
COPY --from=notices-build /out/ /
