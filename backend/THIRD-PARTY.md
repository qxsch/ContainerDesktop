# Third-party software in the full installer

The full installer of Container Desktop bundles the software below next to the app. Each piece keeps its own license; this list says what is included, which version, where its source is, and where the installed app keeps the license files (`licenses` in the installation folder, usually `C:\Program Files\Container Desktop\licenses`).

## Windows command line tools (`bin`)

| Component | Version | License | Source | License files |
| --- | --- | --- | --- | --- |
| Docker CLI (`docker.exe`) | see `backend/versions.json` | Apache-2.0 | https://github.com/docker/cli | `licenses\windows\docker-cli` (LICENSE, NOTICE) |
| Docker Compose (`docker-compose.exe`, a CLI plugin) | see `backend/versions.json` | Apache-2.0 | https://github.com/docker/compose | `licenses\windows\compose` (LICENSE, NOTICE) |
| Docker Buildx (`docker-buildx.exe`, a CLI plugin) | see `backend/versions.json` | Apache-2.0 | https://github.com/docker/buildx | `licenses\windows\buildx` (LICENSE) |
| docker-credential-wincred | see `backend/versions.json` | MIT | https://github.com/docker/docker-credential-helpers | `licenses\windows\docker-credential-helpers` (LICENSE) |

They are the unmodified release binaries, verified against the SHA-256 checksums in `backend/versions.json` when the installer is built (`scripts/fetch-cli-tools.ps1`), which also fetches each tool's license and NOTICE files from its source at the version shipped.

## Linux backend (`backend`)

The backend is a system disk (an ext4 file system in a VHDX) that the app registers as the `container-desktop` WSL 2 distribution. It is built by `backend/Dockerfile` from:

| Component | License | Source |
| --- | --- | --- |
| Alpine Linux minimal root file system (musl libc, BusyBox, apk-tools) | various, mostly MIT, GPL-2.0 and BSD | https://alpinelinux.org, https://gitlab.alpinelinux.org/alpine/aports |
| Docker Engine (`dockerd`, `docker-proxy`, the `docker` CLI), containerd, runc: the official static build from download.docker.com | Apache-2.0 | https://github.com/moby/moby, https://github.com/docker/cli, https://github.com/containerd/containerd, https://github.com/opencontainers/runc |
| tini (`docker-init`), part of the same static build | MIT | https://github.com/krallin/tini |
| QEMU user-mode emulators (`qemu-*`) and the `binfmt` installer, taken from the `tonistiigi/binfmt` image | GPL-2.0 (QEMU), MIT (binfmt) | https://www.qemu.org, https://github.com/tonistiigi/binfmt |
| socat | GPL-2.0 | http://www.dest-unreach.org/socat/ |
| netcat-openbsd (`nc`) | BSD-3-Clause | https://github.com/openbsd/src/tree/master/usr.bin/nc |
| Git | GPL-2.0 | https://git-scm.com |
| OpenSSH client | BSD | https://www.openssh.com |
| iptables | GPL-2.0 | https://www.netfilter.org |
| e2fsprogs (`mkfs.ext4`, `e2fsck`, `resize2fs`) | GPL-2.0, LGPL-2.0 (libraries), MIT (libuuid) | https://e2fsprogs.sourceforge.net |
| ca-certificates (Mozilla CA bundle) | MPL-2.0 | https://curl.se/docs/caextract.html |
| xz, pigz | 0BSD / public domain, zlib | https://tukaani.org/xz/, https://zlib.net/pigz/ |

The Alpine packages come from the Alpine release named in `backend/versions.json`, together with the libraries they need. `licenses\system` in the installation folder has:

- `packages.txt`: every Alpine package in the system disk with its version, license, origin and the aports commit it was built from;
- `versions.txt`: the versions of the engine components and the emulators;
- the license and NOTICE files of moby, the Docker CLI, containerd, runc, tini, binfmt and QEMU, fetched from their source at the versions in the disk.

`backend/third-party.sh` writes them when the system disk is built (`backend/build-rootfs.ps1`). The exact disk content is reproducible with `backend/build-rootfs.ps1`.

## Source code

Every release carries `ContainerDesktop-<version>-system-sources.tar` next to its installers: the source code of the system disk of that release's full installer. It holds Alpine's source package of every Alpine package in the disk (made with `abuild srcpkg` from aports at the commit the package was built from: the APKBUILD, Alpine's patches and the upstream sources), the QEMU release of the emulators and the tonistiigi/binfmt revision that built them, with the patches it applies to QEMU. A README and SHA-256 checksums are inside. `backend/build-rootfs.ps1 -Sources <file>` collects the same archive.

The Docker Engine, the Docker CLI, containerd, runc, tini and the Windows command line tools are unmodified builds of Apache-2.0 and MIT code; their source is at the links above, at the versions in `backend/versions.json` and `licenses\system\versions.txt`.
