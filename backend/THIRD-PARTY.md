# Third-party software in the full installer

The full installer of Container Desktop bundles the software below next to the app. Each piece keeps its own license; this list says what is included, which version and where its source is.

## Windows command line tools (`bin`)

| Component | Version | License | Source |
| --- | --- | --- | --- |
| Docker CLI (`docker.exe`) | see `backend/versions.json` | Apache-2.0 | https://github.com/docker/cli |
| Docker Compose (`docker-compose.exe`, a CLI plugin) | see `backend/versions.json` | Apache-2.0 | https://github.com/docker/compose |
| Docker Buildx (`docker-buildx.exe`, a CLI plugin) | see `backend/versions.json` | Apache-2.0 | https://github.com/docker/buildx |
| docker-credential-wincred | see `backend/versions.json` | MIT | https://github.com/docker/docker-credential-helpers |

They are the unmodified release binaries, verified against the SHA-256 checksums in `backend/versions.json` when the installer is built (`scripts/fetch-cli-tools.ps1`).

## Linux backend (`backend`)

The backend is a system disk (an ext4 file system in a VHDX) that the app registers as the `container-desktop` WSL 2 distribution. It is built by `backend/Dockerfile` from:

| Component | License | Source |
| --- | --- | --- |
| Alpine Linux minimal root file system (musl libc, BusyBox, apk-tools) | various, mostly MIT, GPL-2.0 and BSD | https://alpinelinux.org, https://git.alpinelinux.org/aports |
| Docker Engine (`dockerd`, `docker-proxy`, `docker-init`), containerd, runc: the official static build from download.docker.com | Apache-2.0 | https://github.com/moby/moby, https://github.com/containerd/containerd, https://github.com/opencontainers/runc |
| QEMU user-mode emulators (`qemu-*`) and the `binfmt` installer, taken from the `tonistiigi/binfmt` image | GPL-2.0 (QEMU), Apache-2.0 (binfmt) | https://github.com/tonistiigi/binfmt, https://www.qemu.org |
| socat | GPL-2.0 | http://www.dest-unreach.org/socat/ |
| netcat-openbsd (`nc`) | BSD-3-Clause | https://github.com/openbsd/src/tree/master/usr.bin/nc |
| Git | GPL-2.0 | https://git-scm.com |
| OpenSSH client | BSD | https://www.openssh.com |
| iptables | GPL-2.0 | https://www.netfilter.org |
| e2fsprogs (`mkfs.ext4`, `e2fsck`, `resize2fs`) | GPL-2.0, LGPL-2.0 (libraries), MIT (libuuid) | https://e2fsprogs.sourceforge.net |
| ca-certificates (Mozilla CA bundle) | MPL-2.0 | https://curl.se/docs/caextract.html |
| xz, pigz | 0BSD / public domain, zlib | https://tukaani.org/xz/, https://zlib.net/pigz/ |

The Alpine packages come from the Alpine release named in `backend/versions.json`; the source of every package is in the aports tree above and in Alpine's source mirrors. The exact image content is reproducible with `backend/build-rootfs.ps1`.
