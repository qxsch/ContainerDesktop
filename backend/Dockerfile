# syntax=docker/dockerfile:1
#
# The Container Desktop backend: a small Alpine root file system with the Docker Engine (moby),
# containerd, runc and QEMU user emulation. build-rootfs.ps1 exports the "rootfs" stage as the tarball
# that the full installer ships and that `wsl --import` turns into the container-desktop distribution.
# Every version comes from versions.json, passed in as build arguments by build-rootfs.ps1 (the defaults
# below only keep the Dockerfile valid on its own).

ARG ALPINE_VERSION=3
ARG BINFMT_IMAGE=tonistiigi/binfmt

FROM ${BINFMT_IMAGE} AS binfmt

FROM alpine:${ALPINE_VERSION} AS engine
ARG DOCKER_VERSION
ARG DOCKER_LINUX_SHA256
# Docker's official static build: dockerd, containerd, runc, docker-proxy, docker-init and the CLI.
RUN wget -q -O /tmp/docker.tgz "https://download.docker.com/linux/static/stable/x86_64/docker-${DOCKER_VERSION}.tgz" \
 && echo "${DOCKER_LINUX_SHA256}  /tmp/docker.tgz" | sha256sum -c - \
 && mkdir /engine \
 && tar -xzf /tmp/docker.tgz -C /engine --strip-components=1

FROM alpine:${ALPINE_VERSION} AS rootfs
ARG ALPINE_VERSION
ARG DOCKER_VERSION
ARG BINFMT_PLATFORMS

# iptables and ip6tables: container networking and published ports. socat: offers the engine socket to Windows on
# a Hyper-V socket. netcat-openbsd: the fallback when that is not possible, `nc -N -U` run through wsl.exe (it
# passes on a closed input, as `docker run -i` needs, and ends as soon as the engine closes the connection).
# git and openssh-client: `docker build` from a Git URL. ca-certificates: image pulls. e2fsprogs: formats and, after
# an unclean shutdown, repairs the data disk.
RUN apk add --no-cache ca-certificates iptables ip6tables socat netcat-openbsd git openssh-client-default xz pigz e2fsprogs

COPY --from=engine /engine/ /usr/local/bin/

# QEMU user emulation for multi-platform builds and `docker run --platform`. Only the emulators for the
# requested platforms are kept; cd-init registers them with the kernel at every start.
COPY --from=binfmt /usr/bin/binfmt /usr/local/libexec/container-desktop/binfmt
COPY --from=binfmt /usr/bin/qemu-* /usr/bin/
RUN set -e; \
    keep=" $(echo "${BINFMT_PLATFORMS}" | sed 's/,/ /g' | sed 's/arm64/aarch64/; s/386/i386/') "; \
    for f in /usr/bin/qemu-*; do \
      arch="${f#/usr/bin/qemu-}"; \
      case "$keep" in *" $arch "*) ;; *) rm -f "$f" ;; esac; \
    done; \
    ls /usr/bin/qemu-*

COPY rootfs/ /
# A checkout with CRLF line endings would break the scripts' shebang lines, so normalise them here too.
RUN find /etc/wsl.conf /etc/docker /usr/local/sbin -type f -exec sed -i 's/\r$//' {} + \
 && chmod 0755 /usr/local/sbin/cd-init /usr/local/sbin/cd-stop \
 && mkdir -p /var/lib/docker /var/log /run/container-desktop /data \
 && printf 'NAME="Container Desktop Backend"\nID=container-desktop\nID_LIKE=alpine\nVERSION_ID=%s\nPRETTY_NAME="Container Desktop Backend (Alpine Linux %s, Docker %s)"\nHOME_URL="https://github.com/qxsch/ContainerDesktop"\n' \
      "${ALPINE_VERSION}" "${ALPINE_VERSION}" "${DOCKER_VERSION}" > /etc/os-release \
 && printf '%s\n' "${DOCKER_VERSION}" > /etc/container-desktop-engine-version
