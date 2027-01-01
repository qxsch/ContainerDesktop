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
| btrfs-progs (`mkfs.btrfs`, `btrfs`) | GPL-2.0-or-later | https://github.com/kdave/btrfs-progs |
| util-linux (`blkid`) | GPL-2.0-or-later, LGPL-2.1-or-later | https://github.com/util-linux/util-linux |
| ca-certificates (Mozilla CA bundle) | MPL-2.0 | https://curl.se/docs/caextract.html |
| xz, pigz | 0BSD / public domain, zlib | https://tukaani.org/xz/, https://zlib.net/pigz/ |

The system disk also holds `cd-imds`, the managed identity endpoint. It is built from this repository (`crates/imds-agent`) and statically links the Rust standard library (MIT or Apache-2.0, https://github.com/rust-lang/rust) and musl libc (MIT, https://musl.libc.org). The macOS full edition bundles the same program as `backend/guest/cd-imds`.

The Alpine packages come from the Alpine release named in `backend/versions.json`, together with the libraries they need. `licenses\system` in the installation folder has:

- `packages.txt`: every Alpine package in the system disk with its version, license, origin and the aports commit it was built from;
- `versions.txt`: the versions of the engine components and the emulators;
- the license and NOTICE files of moby, the Docker CLI, containerd, runc, tini, binfmt and QEMU, fetched from their source at the versions in the disk.

`backend/third-party.sh` writes them when the system disk is built (`backend/build-rootfs.ps1`). The exact disk content is reproducible with `backend/build-rootfs.ps1`.

## Experimental cdsbx microVM CLI (`bin\cdsbx.exe`, `bin\cdsbx-runtime`)

Only the Windows x64 full installer bundles [cdsbx](../docs/cdsbx.md), and it is experimental. `cdsbx.exe` and the guest agent `cdsbx-init` are built from this repository. The runtime next to it contains:

| Component | License | Source | License files |
| --- | --- | --- | --- |
| NVX (the library in `cdsbx.exe`, `nvx-exit` and the Alpine guest that the images start from) | MIT | https://github.com/microsoft/nvx | `licenses\cdsbx\nvx` (LICENSE, THIRD_PARTY_NOTICES.md, SOURCE-MANIFEST.json, provenance) |
| OpenVMM (`openvmm.exe`), the NVX release build | MIT | https://github.com/microsoft/openvmm | `licenses\cdsbx\nvx\licenses` |
| Linux (`vmlinux` from the NVX release, and `vmlinux-docker`, built by `scripts/cdsbx/kernel.sh` with the NVX patches) | GPL-2.0 WITH Linux-syscall-note | https://kernel.org | `licenses\cdsbx\linux` (COPYING, LICENSES, both kernel configurations) |
| Alpine Linux packages in `base.erofs`, `dev.erofs` (adds Git and curl) and `docker.erofs` (adds iptables) | various, mostly MIT, GPL-2.0 and BSD | https://gitlab.alpinelinux.org/alpine/aports | `licenses\cdsbx\packages.txt` |
| Docker Engine static build, Compose and Buildx for Linux in `docker.erofs`, the same releases as above | Apache-2.0, MIT (tini) | see above | `licenses\system`, `licenses\windows` |

`scripts/cdsbx/notices.sh` writes `licenses\cdsbx` when the runtime is built (`scripts/cdsbx/build.ps1 -Licenses`), with the source links that `scripts/cdsbx/stage.ps1` appends to `licenses\sources.txt`.

## Source code

`licenses\sources.txt` in the installation folder lists where to download the source code of everything the full installer bundles, pinned to the versions in it: the Docker Engine components, QEMU and the tonistiigi/binfmt revision that built the emulators (with the patches it applies to QEMU), the Windows command line tools and, for every Alpine package in the system disk, its recipe in aports at the commit the package was built from, its upstream sources (with Alpine's copies of them, where Alpine's distfiles mirror has one) and Alpine's patches. On x64 its last sections cover the experimental cdsbx runtime the same way: this repository's commit, NVX, OpenVMM, Linux, the Docker components of the docker image and every Alpine package in the guest images. `backend/third-party.sh` and, on x64, `scripts/cdsbx/notices.sh` write it with the notices. Each release carries the same files as `ContainerDesktop-<version>-sources.txt` (x64) and `ContainerDesktop-<version>-arm64-sources.txt` (ARM64).

## macOS full edition

The macOS full edition's app bundle carries the software below in `Contents/Resources`, with the license files in `Contents/Resources/licenses/macos` and the links to all sources in `Contents/Resources/licenses/sources.txt`. `scripts/fetch-macos-tools.sh` downloads each piece, checks it against the checksums in `backend/versions.json` (the `macos` section) and fetches its license and NOTICE files at the version shipped.

| Component | License | Source | License files |
| --- | --- | --- | --- |
| Lima (`lima/bin/limactl` and the Linux guest agent) | Apache-2.0 | https://github.com/lima-vm/lima | `licenses/macos/lima` (LICENSE) |
| Docker CLI (`bin/docker`), Compose and Buildx (`bin/cli-plugins`) | Apache-2.0 | https://github.com/docker/cli, https://github.com/docker/compose, https://github.com/docker/buildx | `licenses/macos/docker-cli`, `compose`, `buildx` |
| docker-credential-osxkeychain | MIT | https://github.com/docker/docker-credential-helpers | `licenses/macos/docker-credential-helpers` (LICENSE) |
| Docker Engine, containerd, runc, tini: the official static Linux build (`backend/guest/docker-<version>.tgz`), installed in the VM | Apache-2.0 (tini: MIT) | https://github.com/moby/moby, https://github.com/containerd/containerd, https://github.com/opencontainers/runc, https://github.com/krallin/tini | `licenses/macos/moby` (LICENSE, NOTICE) |
| Debian data disk tools and dependencies (`backend/guest/*.deb`): btrfs-progs, liblzo2-2, libreiserfscore0t64 | GPL-2.0, GPL-2.0-or-later (see packages) | https://sources.debian.org/src/btrfs-progs/, https://sources.debian.org/src/lzo2/, https://sources.debian.org/src/reiserfsprogs/ | `/usr/share/doc/<package>/copyright` inside each package and in the VM |

The VM's system is the Debian 13 cloud image named in `backend/versions.json`, downloaded from cloud.debian.org on the first start and checked against its SHA-512 (or bundled with `--bundle-image`). Its packages keep their Debian licenses (`/usr/share/doc/*/copyright` in the VM); QEMU's user-mode emulators (GPL-2.0) are installed in the VM from Debian's `qemu-user-binfmt` package.
